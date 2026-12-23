"""Real log ingestion parsers — turns real log text into normalized events.

Supported formats:
- OpenSSH / Linux auth.log lines ("Failed password ...", "Accepted ...",
  PAM "authentication failure; ... rhost=...")
- Windows Security event text (Event ID 4625 failed logon / 4624 logon,
  Event-Viewer text export blocks or single lines carrying the fields)
- Apache / Nginx combined log lines
- Generic syslog lines (only when they carry an IPv4 address — the fields
  we can honestly extract; anything else is counted as unparseable)

Parsed events use the SAME normalized shape as the synthetic generator
(see backend/engine/events.py) plus:
  ground_truth = "unknown"   (real data has no ground-truth label)
  origin       = "real:<source>"
  detail       = human-readable note of what was extracted

Failed logons are grouped by (user, source_ip): failed_logins is the REAL
count of matching lines in the supplied text. Lines that match nothing are
counted in lines_unparseable — never silently dropped.
"""
import hashlib
import re
from datetime import datetime, timezone

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

_SYSLOG_PREFIX = re.compile(r"^(\w{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\s")
_SSHD_FAILED = re.compile(
    r"Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?(\S+) "
    r"from ([0-9a-fA-F.:]+) port (\d+)")
_SSHD_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) "
    r"from ([0-9a-fA-F.:]+) port (\d+)")
_PAM_FAILED = re.compile(r"authentication failure;")
_PAM_RHOST = re.compile(r"rhost=([0-9a-fA-F.:]+)")
_PAM_USER = re.compile(r"user=(\S+)")
_APACHE = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) ([^"]*?) HTTP/[^"]*" (\d{3}) (\d+|-)')
_GENERIC_SYSLOG = re.compile(r"^\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ ([\w.\-/]+)(?:\[\d+\])?: (.*)$")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_WIN_EVENT_ID = re.compile(r"\b(4624|4625)\b")
_SENSITIVE_PATH_HINTS = ("/admin", "wp-login", "/.env", "phpmyadmin", "/config", "/etc/passwd")


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _syslog_ts(line):
    """(iso_timestamp, hour) from a syslog prefix, else (now, current hour)."""
    m = _SYSLOG_PREFIX.match(line)
    if m and m.group(1) in _MONTHS:
        now = datetime.now(timezone.utc)
        try:
            dt = datetime(now.year, _MONTHS[m.group(1)], int(m.group(2)),
                          int(m.group(3)), int(m.group(4)), int(m.group(5)),
                          tzinfo=timezone.utc)
            return dt.isoformat(), dt.hour
        except ValueError:
            pass
    now = datetime.now(timezone.utc)
    return now.isoformat(), now.hour


def _eid(origin, key):
    return "real-" + hashlib.sha256(f"{origin}|{key}".encode()).hexdigest()[:12]


def make_real_event(origin, category, event_type, eid_key, user="unknown",
                    source_ip="unknown", timestamp=None, hour=None,
                    failed_logins=0, requests_per_min=0, bytes_out_mb=0.0,
                    distinct_ports=0, resource="unknown", new_location=False,
                    sensitive_resource=False, detail=""):
    ts = timestamp or _now_iso()
    if hour is None:
        try:
            hour = datetime.fromisoformat(ts).hour
        except Exception:
            hour = datetime.now(timezone.utc).hour
    return {"event_id": _eid(origin, eid_key), "timestamp": ts, "user": user,
            "source_ip": source_ip, "category": category, "ground_truth": "unknown",
            "event_type": event_type, "failed_logins": int(failed_logins),
            "requests_per_min": int(requests_per_min),
            "bytes_out_mb": round(float(bytes_out_mb), 4),
            "hour": int(hour), "distinct_ports": int(distinct_ports),
            "resource": resource, "new_location": bool(new_location),
            "sensitive_resource": bool(sensitive_resource),
            "origin": origin, "detail": detail}


class _Aggregator:
    """Groups raw log records into normalized events (real counts)."""

    def __init__(self, origin):
        self.origin = origin
        self.failed = {}    # (user, ip) -> {count, ts, hour}
        self.accepted = {}  # (user, ip) -> {count, ts, hour}
        self.apache = {}    # ip -> {count, bytes, errors, user, ts, hour, paths}
        self.events = []

    # -- sshd / windows logons -----------------------------------------
    def add_failed(self, user, ip, ts, hour):
        g = self.failed.setdefault((user, ip), {"count": 0, "ts": ts, "hour": hour})
        g["count"] += 1

    def add_accepted(self, user, ip, ts, hour):
        g = self.accepted.setdefault((user, ip), {"count": 0, "ts": ts, "hour": hour})
        g["count"] += 1

    # -- apache ----------------------------------------------------------
    def add_apache(self, ip, user, ts, hour, status, nbytes, path):
        g = self.apache.setdefault(ip, {"count": 0, "bytes": 0, "errors": 0,
                                        "user": user, "ts": ts, "hour": hour, "paths": []})
        g["count"] += 1
        g["bytes"] += nbytes
        if status in (401, 403):
            g["errors"] += 1
        g["paths"].append(path)
        if g["user"] in ("-", "unknown") and user not in ("-", ""):
            g["user"] = user

    def build(self):
        out = list(self.events)
        for (user, ip), g in sorted(self.failed.items()):
            n = g["count"]
            cat = "brute_force_pattern" if n >= 10 else "suspicious_login"
            out.append(make_real_event(
                self.origin, cat, "login", f"failed|{user}|{ip}|{n}|{g['ts']}",
                user=user, source_ip=ip, timestamp=g["ts"], hour=g["hour"],
                failed_logins=n, distinct_ports=1, resource="ssh",
                detail=f"{n} failed logon(s) for user '{user}' from {ip} in the supplied log"))
        for (user, ip), g in sorted(self.accepted.items()):
            off = g["hour"] in (0, 1, 2, 3, 4)
            out.append(make_real_event(
                self.origin, "off_hours_access" if off else "normal", "login",
                f"accepted|{user}|{ip}|{g['count']}|{g['ts']}",
                user=user, source_ip=ip, timestamp=g["ts"], hour=g["hour"],
                distinct_ports=1, resource="ssh",
                detail=f"{g['count']} accepted logon(s) for user '{user}' from {ip}"
                       + (" during off-hours (00:00-04:59)" if off else "")))
        for ip, g in sorted(self.apache.items()):
            sensitive = any(any(h in p for h in _SENSITIVE_PATH_HINTS) for p in g["paths"])
            if g["count"] >= 100:
                cat = "unusual_traffic"
            elif g["errors"] >= 5:
                cat = "suspicious_login"
            else:
                cat = "normal"
            resource = "web"
            if g["paths"]:
                first = g["paths"][0].strip("/").split("/")[0]
                if first:
                    resource = first
            out.append(make_real_event(
                self.origin, cat, "http_request", f"apache|{ip}|{g['count']}|{g['ts']}",
                user=g["user"] if g["user"] != "-" else "unknown", source_ip=ip,
                timestamp=g["ts"], hour=g["hour"], failed_logins=g["errors"],
                requests_per_min=g["count"], bytes_out_mb=g["bytes"] / 1_000_000.0,
                distinct_ports=1, resource=resource, sensitive_resource=sensitive,
                detail=f"{g['count']} HTTP request(s) from {ip} in the supplied log "
                       f"({g['errors']} returned 401/403); requests_per_min is the "
                       "count within the uploaded log, bytes are summed response sizes"))
        return out


def _match_sshd(line, agg):
    m = _SSHD_FAILED.search(line)
    if m:
        ts, hour = _syslog_ts(line)
        agg.add_failed(m.group(1), m.group(2), ts, hour)
        return True
    m = _SSHD_ACCEPTED.search(line)
    if m:
        ts, hour = _syslog_ts(line)
        agg.add_accepted(m.group(1), m.group(2), ts, hour)
        return True
    if _PAM_FAILED.search(line):
        rhost = _PAM_RHOST.search(line)
        if rhost:
            user = _PAM_USER.search(line)
            ts, hour = _syslog_ts(line)
            agg.add_failed(user.group(1) if user else "unknown", rhost.group(1), ts, hour)
            return True
    return False


def _match_apache(line, agg):
    m = _APACHE.match(line)
    if not m:
        return False
    ip, user, ts_raw, _method, path, status, nbytes = m.groups()
    try:
        dt = datetime.strptime(ts_raw.split()[0], "%d/%b/%Y:%H:%M:%S").replace(tzinfo=timezone.utc)
        ts, hour = dt.isoformat(), dt.hour
    except Exception:
        ts, hour = _now_iso(), datetime.now(timezone.utc).hour
    agg.add_apache(ip, user, ts, hour, int(status),
                   0 if nbytes == "-" else int(nbytes), path)
    return True


def _match_generic_syslog(line, agg):
    m = _GENERIC_SYSLOG.match(line)
    if not m:
        return False
    ip = _IPV4.search(m.group(2))
    if not ip:
        return False
    ts, hour = _syslog_ts(line)
    agg.events.append(make_real_event(
        agg.origin, "normal", "syslog", f"syslog|{line[:120]}",
        source_ip=ip.group(0), timestamp=ts, hour=hour, resource=m.group(1),
        detail=f"syslog line from {m.group(1)}: {m.group(2)[:160]}"))
    return True


def _windows_blocks(lines, origin, agg):
    """Parse Windows Security event text. Returns set of consumed line indexes."""
    consumed = set()
    i = 0
    while i < len(lines):
        line = lines[i]
        has_id = ("Event ID:" in line or "EventID:" in line) and _WIN_EVENT_ID.search(line)
        single = bool(_WIN_EVENT_ID.search(line)) and (
            "Account Name" in line or "failed to log on" in line.lower())
        if not (has_id or single):
            i += 1
            continue
        # Event Viewer text exports put the record header (Log Name / Source /
        # Date) on the lines ABOVE "Event ID:" — include that contiguous
        # non-blank header block in this record.
        start = i
        while start - 1 >= 0 and lines[start - 1].strip() != "" and (start - 1) not in consumed:
            start -= 1
        block = [lines[k] for k in range(start, i + 1)]
        j = i
        while j + 1 < len(lines) and len(block) < 60:
            nxt = lines[j + 1]
            if "Event ID:" in nxt and _WIN_EVENT_ID.search(nxt):
                break
            if nxt.strip() == "" and len(block) > 3:
                break
            block.append(nxt)
            j += 1
        text = "\n".join(block)
        eid = _WIN_EVENT_ID.search(line).group(1)
        users = re.findall(r"Account Name:\s*([^\r\n]+)", text)
        user = users[-1].strip() if users else "unknown"
        ip_m = re.search(r"Source Network Address:\s*([0-9a-fA-F.:]+)", text)
        ip = ip_m.group(1) if ip_m else "unknown"
        ts, hour = _now_iso(), datetime.now(timezone.utc).hour
        date_m = re.search(r"Date:\s*(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})", text)
        if date_m:
            try:
                dt = datetime(*[int(x) for x in date_m.groups()], tzinfo=timezone.utc)
                ts, hour = dt.isoformat(), dt.hour
            except ValueError:
                pass
        if eid == "4625":
            agg.add_failed(user, ip, ts, hour)
        else:
            agg.add_accepted(user, ip, ts, hour)
        consumed.update(range(start, j + 1))
        i = j + 1
    return consumed


def parse_log_text(text, origin="real:log_upload"):
    """Parse mixed log text -> {events, lines_total, lines_parsed,
    lines_unparseable, formats}. Counts are honest: a non-blank line is
    'parsed' only if a parser actually consumed it."""
    lines = text.splitlines()
    agg = _Aggregator(origin)
    formats = {"windows_event": 0, "sshd": 0, "apache": 0, "syslog": 0}
    consumed = _windows_blocks(lines, origin, agg)
    formats["windows_event"] = len([i for i in consumed if lines[i].strip()])
    parsed = set(i for i in consumed if lines[i].strip())
    for idx, line in enumerate(lines):
        if not line.strip() or idx in consumed:
            continue
        if _match_apache(line, agg):
            formats["apache"] += 1
        elif _match_sshd(line, agg):
            formats["sshd"] += 1
        elif _match_generic_syslog(line, agg):
            formats["syslog"] += 1
        else:
            continue
        parsed.add(idx)
    total = len([ln for ln in lines if ln.strip()])
    return {"events": agg.build(), "lines_total": total,
            "lines_parsed": len(parsed), "lines_unparseable": total - len(parsed),
            "formats": formats}


def sshd_events_from_lines(lines, origin):
    """sshd/auth.log lines -> normalized events (used by the real collector)."""
    agg = _Aggregator(origin)
    parsed = 0
    for line in lines:
        if line.strip() and _match_sshd(line, agg):
            parsed += 1
    return agg.build(), parsed
