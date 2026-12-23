"""Synthetic security event generation — safe, labelled, reproducible.

Ground truth: `ground_truth` is "anomalous" for every non-normal category
and "benign" for normal events. `category` is the fine-grained label used
for evaluation and threat classification.
"""
import random
from datetime import datetime, timedelta, timezone

CATEGORIES = ["normal", "suspicious_login", "unusual_traffic",
              "brute_force_pattern", "off_hours_access"]
ANOMALOUS = {"suspicious_login", "unusual_traffic", "brute_force_pattern", "off_hours_access"}
_USERS = ["alice", "bob", "carol", "dave", "erin", "frank"]
_IPS = ["10.0.0.11", "10.0.0.12", "10.0.0.13", "192.168.1.20", "192.168.1.21", "172.16.0.5"]
_RESOURCES = ["mail", "files", "vpn", "admin_panel", "database", "hr_portal"]


def make_event(rng, idx, category, base_time):
    ts = (base_time + timedelta(minutes=idx * 7)).isoformat()
    user, ip = rng.choice(_USERS), rng.choice(_IPS)
    common = {"event_id": f"evt-{idx:05d}", "timestamp": ts, "user": user,
              "source_ip": ip, "category": category,
              "ground_truth": "anomalous" if category in ANOMALOUS else "benign"}
    if category == "normal":
        return {**common, "event_type": "login_and_browse", "failed_logins": rng.randint(0, 1),
                "requests_per_min": rng.randint(10, 60), "bytes_out_mb": round(rng.uniform(0.5, 8.0), 2),
                "hour": rng.randint(8, 17), "distinct_ports": rng.randint(1, 3),
                "resource": rng.choice(["mail", "files", "hr_portal"]), "new_location": False, "sensitive_resource": False}
    if category == "suspicious_login":
        return {**common, "event_type": "login", "failed_logins": rng.randint(3, 5),
                "requests_per_min": rng.randint(15, 50), "bytes_out_mb": round(rng.uniform(0.5, 5.0), 2),
                "hour": rng.randint(8, 20), "distinct_ports": rng.randint(1, 2),
                "resource": rng.choice(_RESOURCES), "new_location": True, "sensitive_resource": False}
    if category == "unusual_traffic":
        return {**common, "event_type": "network_flow", "failed_logins": rng.randint(0, 1),
                "requests_per_min": rng.randint(800, 2000), "bytes_out_mb": round(rng.uniform(200.0, 900.0), 2),
                "hour": rng.randint(0, 23), "distinct_ports": rng.randint(8, 30),
                "resource": "files", "new_location": False, "sensitive_resource": False}
    if category == "brute_force_pattern":
        return {**common, "event_type": "login", "failed_logins": rng.randint(15, 40),
                "requests_per_min": rng.randint(60, 140), "bytes_out_mb": round(rng.uniform(0.1, 2.0), 2),
                "hour": rng.randint(0, 23), "distinct_ports": 1,
                "resource": rng.choice(["vpn", "admin_panel"]), "new_location": rng.random() < 0.5, "sensitive_resource": False}
    # off_hours_access
    return {**common, "event_type": "resource_access", "failed_logins": rng.randint(0, 2),
            "requests_per_min": rng.randint(10, 40), "bytes_out_mb": round(rng.uniform(1.0, 20.0), 2),
            "hour": rng.choice([0, 1, 2, 3, 4]), "distinct_ports": rng.randint(1, 2),
            "resource": rng.choice(["admin_panel", "database"]), "new_location": False, "sensitive_resource": True}


def generate_events(n=100, seed=42):
    """Deterministic mix: ~50% normal, rest spread over anomalous categories."""
    rng = random.Random(seed)
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for i in range(n):
        r = rng.random()
        if r < 0.50:
            cat = "normal"
        elif r < 0.625:
            cat = "suspicious_login"
        elif r < 0.75:
            cat = "unusual_traffic"
        elif r < 0.875:
            cat = "brute_force_pattern"
        else:
            cat = "off_hours_access"
        events.append(make_event(rng, i, cat, base))
    return events


def fingerprint(event):
    import hashlib, json
    core = {k: event.get(k) for k in ("event_id", "timestamp", "user", "source_ip",
                                       "event_type", "failed_logins", "requests_per_min",
                                       "bytes_out_mb", "hour", "category")}
    return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()
