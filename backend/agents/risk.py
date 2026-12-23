"""Risk Assessment Agent — transparent, reproducible risk scoring.

risk_score (0-100) = 35*login_factor + 30*traffic_factor + 20*context_factor
                     + 15*resource_factor, each factor in [0,1].
Severity and confidence are reported separately, as required.
"""
from . import make_finding


def severity_for(score):
    return "critical" if score >= 75 else "high" if score >= 55 else "medium" if score >= 35 else "low"


class RiskAgent:
    name = "risk"

    def analyze(self, event, context=None):
        login_factor = min(1.0, int(event.get("failed_logins", 0)) / 20.0)
        traffic_factor = min(1.0, max(int(event.get("requests_per_min", 0)) / 1000.0,
                                      float(event.get("bytes_out_mb", 0)) / 500.0))
        hour = int(event.get("hour", 12))
        context_factor = (0.5 if event.get("new_location") else 0.0) + (0.5 if not (7 <= hour <= 19) else 0.0)
        resource_factor = 1.0 if event.get("sensitive_resource") else 0.3
        score = round(35 * login_factor + 30 * traffic_factor + 20 * context_factor + 15 * resource_factor, 1)
        sev = severity_for(score)
        threat = score >= 35
        calc = (f"score = 35*{login_factor:.2f} + 30*{traffic_factor:.2f} + "
                f"20*{context_factor:.2f} + 15*{resource_factor:.2f} = {score}")
        return make_finding(
            self.name, f"Risk score {score}/100 ({sev})",
            [calc], 0.7 if threat else 0.65,
            "Deterministic weighted formula over login, traffic, context and resource factors; "
            "every input is shown in the evidence so the score can be recomputed by hand.",
            "Recommend proportionate defensive actions" if threat else "Monitor only",
            "threat" if threat else "benign", risk_score=score, severity=sev)
