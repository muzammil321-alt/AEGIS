"""Investigation Agent — timeline, supporting vs contradictory evidence."""
from . import make_finding


class InvestigationAgent:
    name = "investigation"

    def analyze(self, event, context=None):
        context = context or {}
        related = context.get("related_events", [])
        same_user = [e for e in related if e.get("user") == event.get("user") and e.get("event_id") != event.get("event_id")]
        same_ip = [e for e in related if e.get("source_ip") == event.get("source_ip") and e.get("event_id") != event.get("event_id")]
        timeline = sorted([event] + same_user + same_ip, key=lambda e: e.get("timestamp", ""))
        timeline_ids = [e.get("event_id") for e in timeline]

        supporting, contradictory = [], []
        if int(event.get("failed_logins", 0)) >= 4:
            supporting.append(f"failed_logins={event['failed_logins']} in this event")
        if same_user:
            supporting.append(f"{len(same_user)} related event(s) from same user in the context window")
        if same_ip:
            supporting.append(f"{len(same_ip)} related event(s) from same source IP")
        if event.get("new_location"):
            supporting.append("activity from a new location")
        if not supporting:
            contradictory.append("no corroborating related events and no failure pattern")
        if int(event.get("failed_logins", 0)) <= 1 and not event.get("new_location"):
            contradictory.append("login behaviour looks ordinary (<=1 failure, known location)")

        threat = len(supporting) > len(contradictory)
        conf = 0.55 + 0.15 * min(len(supporting), 3) - 0.1 * len(contradictory)
        return make_finding(
            self.name,
            "Corroborating evidence found" if threat else "No corroboration for a threat",
            supporting + [f"timeline events: {', '.join(timeline_ids)}"],
            conf,
            f"Supporting evidence: {supporting or 'none'}; contradictory: {contradictory or 'none'}",
            "Hand timeline to threat intelligence" if threat else "Close as likely benign",
            "threat" if threat else "benign",
            timeline=timeline_ids, supporting=supporting, contradictory=contradictory)
