"""Approved-action executor — AEGIS v2 REAL edition.

Only TWO Defense-recommended action types can ever be executed, and only
after a human approves with confirm=true:

- "block_ip"   : add an OS firewall DROP rule for the incident's source IP
                 (Windows: netsh advfirewall; Linux: iptables, root only)
- "monitor_ip" : add the IP to the AEGIS watchlist file (always works)

Every other action type returns executed=False, "not executable by design".
The executor NEVER raises and NEVER claims success it did not get:
executed=True only when the OS command's exit code is 0 (or the watchlist
file was actually written). Failures return the exact error, e.g.
"requires Administrator".
"""
import ipaddress
import json
import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"


def _watchlist_path():
    env = os.environ.get("AEGIS_WATCHLIST_PATH")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "aegis_watchlist.json"


def classify_action(action_name):
    """Map a Defense action name to an executable type, or None."""
    name = (action_name or "").lower()
    if name == "block_ip" or ("block" in name and "ip" in name):
        return "block_ip"
    if name == "monitor_ip" or "monitor" in name:
        return "monitor_ip"
    return None


def _load_watchlist():
    p = _watchlist_path()
    if p.is_file():
        try:
            data = json.loads(p.read_text())
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return []


def list_watchlist():
    return _load_watchlist()


def add_to_watchlist(ip, incident_id=None):
    entries = _load_watchlist()
    if any(e.get("ip") == ip for e in entries):
        return {"added": False, "detail": f"{ip} is already on the AEGIS watchlist"}
    entries.append({"ip": ip, "added_at": datetime.now(timezone.utc).isoformat(),
                    "incident_id": incident_id, "source": "approved_action"})
    p = _watchlist_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(entries, indent=1))
    return {"added": True, "detail": f"{ip} added to the AEGIS watchlist ({p})"}


def _result(action, action_type, ip, executed, error=None, detail=""):
    return {"action": action, "action_type": action_type, "target_ip": ip,
            "executed": executed, "error": error, "detail": detail,
            "executed_at": datetime.now(timezone.utc).isoformat(),
            "platform": platform.system()}


def _block_ip_windows(action, ip):
    if not shutil.which("netsh"):
        return _result(action, "block_ip", ip, False, "netsh not found on this Windows machine")
    rule = f"AEGIS block {ip}"
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule}",
           "dir=in", "action=block", f"remoteip={ip}"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return _result(action, "block_ip", ip, False, f"{type(exc).__name__}: {exc}")
    out = ((p.stdout or "") + " " + (p.stderr or "")).strip()
    if p.returncode == 0:
        return _result(action, "block_ip", ip, True, None,
                       f"Windows Firewall rule '{rule}' added: inbound traffic from {ip} is blocked")
    return _result(action, "block_ip", ip, False,
                   f"netsh exited {p.returncode}: {out[:300]} "
                   "(adding firewall rules requires Administrator — run AEGIS as Administrator)")


def _block_ip_linux(action, ip):
    try:
        euid = os.geteuid()
    except AttributeError:
        euid = None
    if euid != 0:
        return _result(action, "block_ip", ip, False,
                       f"requires root: current euid={euid}. Run AEGIS with sudo/root "
                       "to add iptables rules (on Windows: run as Administrator)")
    if not shutil.which("iptables"):
        return _result(action, "block_ip", ip, False,
                       "iptables not found on this system — cannot add a firewall rule")
    cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as exc:
        return _result(action, "block_ip", ip, False, f"{type(exc).__name__}: {exc}")
    out = ((p.stdout or "") + " " + (p.stderr or "")).strip()
    if p.returncode == 0:
        return _result(action, "block_ip", ip, True, None,
                       f"iptables rule added: INPUT traffic from {ip} is DROPped")
    return _result(action, "block_ip", ip, False,
                   f"iptables exited {p.returncode}: {out[:300]}")


def execute_action(action_name, source_ip, confirm=False, incident_id=None):
    """Execute one approved Defense action. NEVER raises.

    Returns {action, action_type, target_ip, executed, error, detail, ...}.
    executed=True only on a verified OS-level success.
    """
    try:
        action_type = classify_action(action_name)
        if not confirm:
            return _result(action_name, action_type, source_ip, False,
                           "confirmation required: a human must approve with confirm=true "
                           "before anything is executed")
        if action_type is None:
            return _result(action_name, None, source_ip, False,
                           f"not executable by design: '{action_name}' is a simulate-only "
                           "recommendation. Only block_ip and monitor_ip can be executed, "
                           "and only after human approval")
        try:
            ip = str(ipaddress.ip_address((source_ip or "").strip()))
        except Exception:
            return _result(action_name, action_type, source_ip, False,
                           f"invalid target IP address: {source_ip!r}")
        if action_type == "monitor_ip":
            try:
                r = add_to_watchlist(ip, incident_id=incident_id)
                return _result(action_name, action_type, ip, True, None, r["detail"])
            except Exception as exc:
                return _result(action_name, action_type, ip, False,
                               f"watchlist write failed: {type(exc).__name__}: {exc}")
        # block_ip
        return _block_ip_windows(action_name, ip) if IS_WINDOWS else _block_ip_linux(action_name, ip)
    except Exception as exc:  # absolute last resort — never raise
        return _result(action_name, None, source_ip, False, f"{type(exc).__name__}: {exc}")
