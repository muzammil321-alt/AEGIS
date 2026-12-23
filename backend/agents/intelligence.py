"""Threat Intelligence Agent — classification and context only.

Never invents attribution: `attribution` is always "unknown" because
AEGIS works from local synthetic/defensive data with no external feed.
"""
from . import make_finding

_CATEGORY_INFO = {
    "brute_force_pattern": ("credential_attack_pattern", "Repeated failed logins against one account/service."),
    "suspicious_login": ("suspicious_authentication", "Failed logins combined with a new location."),
    "unusual_traffic": ("traffic_anomaly", "Request rate / outbound volume far above baseline."),
    "off_hours_access": ("policy_anomaly", "Sensitive resource accessed outside working hours."),
    "normal": ("none", "No threat pattern matched."),
}


class IntelligenceAgent:
    name = "intelligence"

    def analyze(self, event, context=None):
        # Classify from observable features, not from any hidden label.
        if int(event.get("failed_logins", 0)) >= 10:
            cat = "brute_force_pattern"
        elif int(event.get("requests_per_min", 0)) > 500 or float(event.get("bytes_out_mb", 0)) > 100:
            cat = "unusual_traffic"
        elif event.get("sensitive_resource") and not (7 <= int(event.get("hour", 12)) <= 19):
            cat = "off_hours_access"
        elif int(event.get("failed_logins", 0)) >= 3 and event.get("new_location"):
            cat = "suspicious_login"
        else:
            cat = "normal"
        label, desc = _CATEGORY_INFO[cat]
        threat = cat != "normal"
        return make_finding(
            self.name,
            f"Classified as {label}" if threat else "No known threat pattern matched",
            [desc, f"observed category signals from event features (user={event.get('user')}, ip={event.get('source_ip')})"],
            0.8 if threat else 0.75,
            "Classification is derived only from this event's observable features. "
            "No external threat feed is connected, so no actor attribution is made.",
            "Pass classification to risk assessment",
            "threat" if threat else "benign",
            threat_category=label, attribution="unknown — not attributed (no external feed)")
