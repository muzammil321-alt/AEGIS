"""Central Command (Boss) Agent — coordinates and resolves via EBMAC."""
from ..engine.consensus import reach_consensus
from . import make_finding


class BossAgent:
    name = "boss"
    AGENT_ORDER = ["detection", "investigation", "intelligence", "risk", "defense"]

    def coordinate(self, findings, decision_history=None):
        """findings: dict agent_name -> finding dict. Returns boss finding
        whose `consensus` and updated `decision_history` preserve the record."""
        ordered = [findings[a] for a in self.AGENT_ORDER if a in findings]
        consensus = reach_consensus(ordered)
        history = list(decision_history or [])
        history.append({"step": len(history) + 1, "decision": consensus["decision"],
                        "disagreement": consensus["disagreement"],
                        "weights": consensus["weights"], "explanation": consensus["explanation"]})
        verdict = {"confirmed_threat": "threat", "benign": "benign"}.get(consensus["decision"], "uncertain")
        boss = make_finding(
            self.name,
            f"Final decision: {consensus['decision']}",
            [f"{f['agent']}: {f['finding']} (confidence {f['confidence']})" for f in ordered],
            max((f["confidence"] for f in ordered), default=0.0),
            consensus["explanation"],
            "Approve defense plan" if verdict == "threat" else "Close incident / keep monitoring",
            verdict, consensus=consensus, decision_history=history)
        return boss
