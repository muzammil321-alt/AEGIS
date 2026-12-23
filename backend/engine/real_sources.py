"""REAL data collectors — AEGIS v2 monitors the machine it runs on.

Every collector returns:
    {"source": str, "available": bool, "events": [normalized event, ...],
     "error": str | None, ...optional extras like "snapshot"/"note"}

Nothing is ever fabricated: if a source cannot be read on this machine the
collector reports available=False with the exact reason, and events=[].
Only the Python standard library is used (subprocess for OS tools).
All events carry ground_truth="unknown" and origin="real:<source>".
"""
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .logparse import _Aggregator, _match_sshd, make_real_event

IS_WINDOWS = platform.system() == "Windows"

# Network thresholds (real, applied to live connection data)
CONN_THRESHOLD = 10    # >= this many live connections from one remote IP
PORT_THRESHOLD = 8     # >= this many distinct remote ports for one IP

# Remote-access / offensive tool names — detection only, matched by name.
PROCESS_WATCHLIST = {"ncat", "netcat", "nc", "mimikatz", "psexec", "cobaltstrike"}

_SENSITIVE_FILE_HINTS = (".env", ".key", ".pem", "credential", "secret")


def _run(cmd, timeout=25):
    """Run a command, return (returncode, stdout, stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return None, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return None, "", f"command timed out after {timeout}s: {' '.join(cmd)}"
    except Exception as exc:  # pragma: no cover - defensive
        return None, "", f"{type(exc).__name__}: {exc}"


def _result(source, available, events, error=None, **extra):
    r = {"source": source, "available": available, "events": events, "error": error}
    r.update(extra)
    return r


# ---------------------------------------------------------------------------
# 1) Login events (SSH / Windows Security log)
# ---------------------------------------------------------------------------

_ZERO_LOGIN_STATS = {"failed_logins": 0, "successful_logins": 0}


def _windows_logins():
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return _result("logins", False, [], "PowerShell not found on this Windows machine",
                       stats=dict(_ZERO_LOGIN_STATS))
    script = (
        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4624} "
        "-MaxEvents 50 -ErrorAction Stop | ForEach-Object { "
        "$m = ($_.Message -replace '\\r?\\n',' '); "
        "\"$($_.TimeCreated.ToString('o'))|$($_.Id)|$m\" }")
    rc, out, err = _run([ps, "-NoProfile", "-Command", script], timeout=60)
    if rc != 0:
        detail = (err or out).strip()
        if "No events were found" in detail:
            # The query RAN (permission was sufficient) - the Security log
            # simply contains no 4625/4624 events. That is a finding, not a
            # failure: report it as available with 0 events.
            return _result("logins", True, [], None,
                           stats=dict(_ZERO_LOGIN_STATS),
                           note="Windows Security log readable, but it contains no "
                                "failed (4625) or successful (4624) logon events - "
                                "either no logons were recorded yet or logon auditing "
                                "is off on this machine")
        return _result("logins", False, [],
                       "Get-WinEvent Security failed (reading the Security log usually "
                       f"requires Administrator): {detail[:300]}",
                       stats=dict(_ZERO_LOGIN_STATS))
    failed, accepted = {}, {}
    for line in out.splitlines():
        parts = line.split("|", 2)
        if len(parts) < 3:
            continue
        ts_raw, eid, msg = parts
        user_m = re.findall(r"Account Name:\s*(\S+)", msg)
        ip_m = re.search(r"Source Network Address:\s*([0-9a-fA-F.:]+)", msg)
        user = user_m[-1] if user_m else "unknown"
        ip = ip_m.group(1) if ip_m else "unknown"
        try:
            hour = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).hour
            ts = ts_raw
        except Exception:
            ts, hour = datetime.now(timezone.utc).isoformat(), datetime.now(timezone.utc).hour
        target = failed if eid.strip() == "4625" else accepted
        g = target.setdefault((user, ip), {"count": 0, "ts": ts, "hour": hour})
        g["count"] += 1
    events = []
    from .logparse import _Aggregator
    agg = _Aggregator("real:windows_security_log")
    for (user, ip), g in failed.items():
        for _ in range(g["count"]):
            agg.add_failed(user, ip, g["ts"], g["hour"])
    for (user, ip), g in accepted.items():
        for _ in range(g["count"]):
            agg.add_accepted(user, ip, g["ts"], g["hour"])
    events = agg.build()
    return _result("logins", True, events, None,
                   stats={"failed_logins": sum(g["count"] for g in failed.values()),
                          "successful_logins": sum(g["count"] for g in accepted.values())},
                   note=f"Windows Security log: {sum(g['count'] for g in failed.values())} failed "
                        f"(4625) and {sum(g['count'] for g in accepted.values())} successful "
                        "(4624) logons in the last 50 matching events")


def _sshd_stats_events(lines, origin):
    """Aggregate sshd lines exactly like logparse.sshd_events_from_lines, but
    also return the REAL total failed/successful logon counts."""
    agg = _Aggregator(origin)
    parsed = 0
    for line in lines:
        if line.strip() and _match_sshd(line, agg):
            parsed += 1
    stats = {"failed_logins": sum(g["count"] for g in agg.failed.values()),
             "successful_logins": sum(g["count"] for g in agg.accepted.values())}
    return agg.build(), parsed, stats


def _linux_logins():
    for path in ("/var/log/auth.log", "/var/log/secure"):
        p = Path(path)
        if p.is_file():
            try:
                lines = p.read_text(errors="replace").splitlines()[-5000:]
            except Exception as exc:
                return _result("logins", False, [],
                               f"{path} exists but could not be read: {type(exc).__name__}: {exc}",
                               stats=dict(_ZERO_LOGIN_STATS))
            events, parsed, stats = _sshd_stats_events(lines, "real:auth_log")
            return _result("logins", True, events, None, stats=stats,
                           note=f"read {path}: {parsed} sshd logon line(s) parsed")
    jc = shutil.which("journalctl")
    if jc:
        rc, out, err = _run([jc, "-u", "ssh", "-u", "sshd", "--no-pager", "-n", "300"])
        if rc == 0:
            lines = [ln for ln in out.splitlines() if "sshd" in ln]
            events, parsed, stats = _sshd_stats_events(lines, "real:journal_sshd")
            return _result("logins", True, events, None, stats=stats,
                           note=f"no /var/log/auth.log; journalctl sshd units returned "
                                f"{parsed} logon line(s)")
        return _result("logins", False, [],
                       f"no /var/log/auth.log and journalctl failed: {(err or out).strip()[:300]}",
                       stats=dict(_ZERO_LOGIN_STATS))
    return _result("logins", False, [],
                   "no /var/log/auth.log (or /var/log/secure) on this machine and journalctl is not available",
                   stats=dict(_ZERO_LOGIN_STATS))


def collect_logins():
    try:
        return _windows_logins() if IS_WINDOWS else _linux_logins()
    except Exception as exc:  # never raise
        return _result("logins", False, [], f"{type(exc).__name__}: {exc}",
                       stats=dict(_ZERO_LOGIN_STATS))


# ---------------------------------------------------------------------------
# 2) Network connections (ss / netstat)
# ---------------------------------------------------------------------------

def _split_host_port(addr):
    addr = addr.strip()
    if addr.startswith("["):  # [::1]:443
        host, _, port = addr[1:].partition("]:")
        return host, port
    host, _, port = addr.rpartition(":")
    return host or addr, port


def _aggregate_network(pairs):
    """pairs: list of (remote_ip, remote_port). Returns (events, snapshot).

    Event timestamps are truncated to the current hour (the observation
    window), so re-scanning within the same hour dedupes instead of
    creating a fresh incident for identical live state."""
    per_ip = {}
    loopback = 0
    for ip, port in pairs:
        if ip in ("127.0.0.1", "::1", "localhost"):
            loopback += 1
            continue
        if ip in ("0.0.0.0", "*", "::", ""):
            continue
        g = per_ip.setdefault(ip, {"conns": 0, "ports": set()})
        g["conns"] += 1
        if port and port != "*":
            g["ports"].add(port)
    hour_ts = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0).isoformat()
    events = []
    for ip, g in sorted(per_ip.items()):
        nports = len(g["ports"])
        if g["conns"] >= CONN_THRESHOLD or nports >= PORT_THRESHOLD:
            events.append(make_real_event(
                "real:network", "unusual_traffic", "network_flow", f"net|{ip}|{g['conns']}|{nports}",
                source_ip=ip, timestamp=hour_ts, requests_per_min=g["conns"], distinct_ports=nports,
                resource="network",
                detail=f"live connection snapshot: {g['conns']} connection(s) to/from {ip} "
                       f"across {nports} distinct remote port(s) "
                       f"(thresholds: >={CONN_THRESHOLD} connections or >={PORT_THRESHOLD} ports). "
                       "requests_per_min holds the live connection count; byte counts are "
                       "not exposed by ss/netstat and are reported as 0."))
    total_conns = sum(g["conns"] for g in per_ip.values()) + loopback
    total_ports = len({p for g in per_ip.values() for p in g["ports"]})
    events.append(make_real_event(
        "real:network", "normal", "network_summary", f"netsummary|{total_conns}|{total_ports}|{len(per_ip)}",
        user="system", source_ip="local_host", timestamp=hour_ts, requests_per_min=total_conns,
        distinct_ports=total_ports, resource="network",
        detail=f"live network snapshot: {total_conns} total connection(s), "
               f"{len(per_ip)} unique remote IP(s), {loopback} loopback connection(s)"))
    top = sorted(per_ip.items(), key=lambda kv: -kv[1]["conns"])[:5]
    snapshot = {"total_connections": total_conns, "unique_remote_ips": len(per_ip),
                "loopback_connections": loopback,
                "top_remote_ips": [{"ip": ip, "connections": g["conns"],
                                    "distinct_ports": len(g["ports"])} for ip, g in top]}
    return events, snapshot


def collect_network():
    try:
        pairs = []
        if IS_WINDOWS:
            rc, out, err = _run(["netstat", "-ano"])
            if rc != 0:
                return _result("network", False, [], f"netstat -ano failed: {(err or out).strip()[:300]}",
                               stats={"total_connections": 0, "unique_remote_ips": 0})
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0].upper() in ("TCP", "UDP"):
                    host, port = _split_host_port(parts[2])
                    pairs.append((host, port))
        else:
            cmd = None
            if shutil.which("ss"):
                cmd = ["ss", "-tun"]
            elif shutil.which("netstat"):
                cmd = ["netstat", "-tun"]
            if not cmd:
                return _result("network", False, [], "neither 'ss' nor 'netstat' is available on this machine",
                               stats={"total_connections": 0, "unique_remote_ips": 0})
            rc, out, err = _run(cmd)
            if rc != 0:
                return _result("network", False, [],
                               f"{' '.join(cmd)} failed: {(err or out).strip()[:300]}",
                               stats={"total_connections": 0, "unique_remote_ips": 0})
            for line in out.splitlines()[1:]:
                parts = line.split()
                if cmd[0] == "ss":
                    if len(parts) < 6:
                        continue
                    host, port = _split_host_port(parts[5])
                else:
                    if len(parts) < 5:
                        continue
                    host, port = _split_host_port(parts[4])
                pairs.append((host, port))
        events, snapshot = _aggregate_network(pairs)
        return _result("network", True, events, None, snapshot=snapshot,
                       stats={"total_connections": snapshot["total_connections"],
                              "unique_remote_ips": snapshot["unique_remote_ips"]})
    except Exception as exc:
        return _result("network", False, [], f"{type(exc).__name__}: {exc}",
                       stats={"total_connections": 0, "unique_remote_ips": 0})


# ---------------------------------------------------------------------------
# 3) Processes (ps / tasklist) — snapshot + watchlist hits only
# ---------------------------------------------------------------------------

def collect_processes():
    try:
        counts = Counter()
        if IS_WINDOWS:
            rc, out, err = _run(["tasklist", "/fo", "csv", "/nh"])
            if rc != 0:
                return _result("processes", False, [], f"tasklist failed: {(err or out).strip()[:300]}",
                               stats={"distinct_processes": 0, "watchlist_hits": 0})
            for line in out.splitlines():
                m = re.match(r'"([^"]+)"', line.strip())
                if m:
                    counts[m.group(1).lower()] += 1
        else:
            if not shutil.which("ps"):
                return _result("processes", False, [], "'ps' is not available on this machine",
                               stats={"distinct_processes": 0, "watchlist_hits": 0})
            rc, out, err = _run(["ps", "-eo", "comm="])
            if rc != 0:
                return _result("processes", False, [], f"ps failed: {(err or out).strip()[:300]}",
                               stats={"distinct_processes": 0, "watchlist_hits": 0})
            for line in out.splitlines():
                name = line.strip().split("/")[-1].lower()
                if name:
                    counts[name] += 1
        events = []
        for name in sorted(counts):
            base = name[:-4] if name.endswith(".exe") else name
            if base in PROCESS_WATCHLIST:
                events.append(make_real_event(
                    "real:processes", "watchlist_process", "process", f"proc|{base}",
                    user="system", source_ip="local_host", resource=base,
                    detail=f"process watchlist hit: '{base}' is running on this machine "
                           f"({counts[name]} instance(s)). Detection by process name only — "
                           "this can be a legitimate admin tool; a human must verify."))
        top = [{"name": n, "count": c} for n, c in counts.most_common(15)]
        return _result("processes", True, events, None,
                       snapshot={"distinct_processes": len(counts), "top_processes": top,
                                 "watchlist": sorted(PROCESS_WATCHLIST)},
                       stats={"distinct_processes": len(counts),
                              "watchlist_hits": len(events)})
    except Exception as exc:
        return _result("processes", False, [], f"{type(exc).__name__}: {exc}",
                       stats={"distinct_processes": 0, "watchlist_hits": 0})


# ---------------------------------------------------------------------------
# 4) File integrity (SHA-256 snapshot vs previous snapshot)
# ---------------------------------------------------------------------------

def _default_watch_dir():
    env = os.environ.get("AEGIS_WATCH_DIR")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent  # the backend/ directory


def _default_fim_state():
    env = os.environ.get("AEGIS_FIM_STATE")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "aegis_fim_state.json"


def _hash_tree(watch_dir, exclude_path=None):
    hashes = {}
    for root, dirs, files in os.walk(watch_dir):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", "node_modules")]
        for fn in files:
            if fn.endswith((".pyc", ".db")):
                continue
            p = Path(root) / fn
            if exclude_path is not None and p.resolve() == exclude_path.resolve():
                continue
            try:
                h = hashlib.sha256()
                with open(p, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                hashes[str(p.relative_to(watch_dir))] = h.hexdigest()
            except Exception:
                continue  # unreadable files are skipped, never invented
    return hashes


def collect_file_integrity(watch_dir=None, state_path=None):
    try:
        watch_dir = Path(watch_dir) if watch_dir else _default_watch_dir()
        state_path = Path(state_path) if state_path else _default_fim_state()
        if not watch_dir.is_dir():
            return _result("file_integrity", False, [],
                           f"watch directory does not exist: {watch_dir}",
                           stats={"files_tracked": 0, "files_changed": 0, "files_new": 0,
                                  "files_deleted": 0, "baseline_created": False})
        current = _hash_tree(watch_dir, exclude_path=state_path)
        if not state_path.is_file():
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(json.dumps(
                {"created_at": datetime.now(timezone.utc).isoformat(), "files": current}, indent=1))
            return _result("file_integrity", True, [], None, baseline=True,
                           stats={"files_tracked": len(current), "files_changed": 0,
                                  "files_new": 0, "files_deleted": 0, "baseline_created": True},
                           note=f"baseline created: {len(current)} file(s) hashed in {watch_dir}; "
                                "this first scan reports 0 events by design — changes are "
                                "reported from the next scan onwards",
                           snapshot={"files_tracked": len(current), "watch_dir": str(watch_dir)})
        try:
            previous = json.loads(state_path.read_text()).get("files", {})
        except Exception as exc:
            return _result("file_integrity", False, [],
                           f"integrity state file is corrupt ({state_path}): {exc}",
                           stats={"files_tracked": 0, "files_changed": 0, "files_new": 0,
                                  "files_deleted": 0, "baseline_created": False})
        new = sorted(set(current) - set(previous))
        deleted = sorted(set(previous) - set(current))
        changed = sorted(k for k in current if k in previous and current[k] != previous[k])
        events = []
        for kind, paths in (("created", new), ("modified", changed), ("deleted", deleted)):
            for rel in paths[:100]:
                sensitive = any(h in rel.lower() for h in _SENSITIVE_FILE_HINTS)
                events.append(make_real_event(
                    "real:file_integrity", "file_integrity", "file_change",
                    f"fim|{kind}|{rel}|{current.get(rel, 'gone')}",
                    user="local_system", source_ip="local_host", resource=rel,
                    sensitive_resource=sensitive,
                    detail=f"file {kind}: {rel} in watched directory {watch_dir} "
                           "(SHA-256 differs from the previous snapshot)" if kind == "modified"
                           else f"file {kind}: {rel} in watched directory {watch_dir} "
                                "(compared against the previous SHA-256 snapshot)"))
        state_path.write_text(json.dumps(
            {"created_at": datetime.now(timezone.utc).isoformat(), "files": current}, indent=1))
        return _result("file_integrity", True, events, None, baseline=False,
                       snapshot={"files_tracked": len(current), "watch_dir": str(watch_dir),
                                 "new": len(new), "modified": len(changed), "deleted": len(deleted)},
                       stats={"files_tracked": len(current), "files_changed": len(changed),
                              "files_new": len(new), "files_deleted": len(deleted),
                              "baseline_created": False})
    except Exception as exc:
        return _result("file_integrity", False, [], f"{type(exc).__name__}: {exc}",
                       stats={"files_tracked": 0, "files_changed": 0, "files_new": 0,
                              "files_deleted": 0, "baseline_created": False})


# ---------------------------------------------------------------------------
# Status + combined scan
# ---------------------------------------------------------------------------

COLLECTORS = [collect_logins, collect_network, collect_processes, collect_file_integrity]


def collect_all():
    return [fn() for fn in COLLECTORS]


def sources_status():
    """Side-effect-free availability check for THIS machine (no FIM baseline
    is created here — that only happens on a real scan)."""
    out = []
    if IS_WINDOWS:
        ps = shutil.which("powershell") or shutil.which("pwsh")
        out.append({"source": "logins", "available": bool(ps),
                    "reason": "PowerShell available — Security event log (4625/4624) readable "
                              "when AEGIS runs as Administrator" if ps else
                              "PowerShell not found"})
        out.append({"source": "network", "available": bool(shutil.which("netstat")),
                    "reason": "netstat available" if shutil.which("netstat") else "netstat not found"})
        out.append({"source": "processes", "available": bool(shutil.which("tasklist")),
                    "reason": "tasklist available" if shutil.which("tasklist") else "tasklist not found"})
    else:
        auth = next((p for p in ("/var/log/auth.log", "/var/log/secure") if Path(p).is_file()), None)
        if auth:
            login_reason, login_ok = f"found {auth}", True
        elif shutil.which("journalctl"):
            login_reason, login_ok = "no /var/log/auth.log; journalctl available (sshd units)", True
        else:
            login_reason, login_ok = "no /var/log/auth.log and journalctl not available", False
        out.append({"source": "logins", "available": login_ok, "reason": login_reason})
        net = shutil.which("ss") or shutil.which("netstat")
        out.append({"source": "network", "available": bool(net),
                    "reason": f"{net} available" if net else "neither ss nor netstat available"})
        out.append({"source": "processes", "available": bool(shutil.which("ps")),
                    "reason": "ps available" if shutil.which("ps") else "ps not available"})
    wd = _default_watch_dir()
    out.append({"source": "file_integrity", "available": wd.is_dir(),
                "reason": f"watch directory: {wd}" if wd.is_dir()
                          else f"watch directory missing: {wd}"})
    return {"platform": platform.system(), "sources": out, "watch_dir": str(wd)}
