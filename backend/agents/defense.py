"""Defense Agent — recommends and SIMULATES actions only.

Nothing here touches a real system: every action has executed=False and
simulated=True. Consequential actions are flagged requires_human_approval.
"""
from . import make_finding

_CATALOG = {
    "brute_force_pattern": [
        ("rate_limit_login_attempts", False), ("require_mfa_for_account", False),
        ("temporarily_block_source_ip", True), ("disable_targeted_account", True)],
    "suspicious_login": [("step_up_authentication_challenge", False), ("notify_account_owner", False)],
    "unusual_traffic": [("enable_traffic_rate_limiting", False), ("snapshot_affected_service_logs", False),
                        ("isolate_affected_service", True)],
    "off_hours_access": [("notify_security_team", False), ("revoke_off_hours_session", True)],
    "normal": [("continue_monitoring", False)],
}


class DefenseAgent:
    name = "defense"

    def analyze(self, event, context=None):
        context = context or {}
        intel = context.get("findings", {}).get("intelligence", {})
        label = intel.get("threat_category", "none")
        cat = {"credential_attack_pattern": "brute_force_pattern",
               "suspicious_authentication": "suspicious_login",
               "traffic_anomaly": "unusual_traffic",
               "policy_anomaly": "off_hours_access"}.get(label, "normal")
        actions = [{"action": a, "simulated": True, "executed": False,
                    "requires_human_approval": approval,
                    "simulation_result": "simulated in isolated model: action would be applied, no real system touched"}
                   for a, approval in _CATALOG[cat]]
        needs_approval = any(a["requires_human_approval"] for a in actions)
        threat = cat != "normal"
        return make_finding(
            self.name,
            f"{len(actions)} defensive action(s) recommended and simulated" if threat else "No defensive action needed",
            [f"simulated: {a['action']}" + (" (needs human approval)" if a["requires_human_approval"] else "") for a in actions],
            0.75 if threat else 0.8,
            "Actions are recommendations evaluated in simulation only. Consequential actions "
            "(blocking, disabling, isolating, revoking) are never auto-executed.",
            "Route approval-required actions to a human operator" if needs_approval else "Log recommendation and monitor",
            "threat" if threat else "benign",
            recommended_actions=actions, requires_human_approval=needs_approval)
