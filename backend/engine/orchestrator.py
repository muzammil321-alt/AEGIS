"""Orchestrator — runs one event through the full agent pipeline."""
import time

from ..agents.boss import BossAgent
from ..agents.defense import DefenseAgent
from ..agents.detection import DetectionAgent
from ..agents.intelligence import IntelligenceAgent
from ..agents.investigation import InvestigationAgent
from ..agents.risk import RiskAgent
from .events import fingerprint


class Orchestrator:
    def __init__(self, db=None):
        self.db = db
        self.detection = DetectionAgent()
        self.investigation = InvestigationAgent()
        self.intelligence = IntelligenceAgent()
        self.risk = RiskAgent()
        self.defense = DefenseAgent()
        self.boss = BossAgent()

    def investigate(self, event, related_events=None):
        start = time.perf_counter()
        fp = fingerprint(event)
        if self.db:
            existing = self.db.get_incident_by_fingerprint(fp)
            if existing:
                return {**existing, "duplicate": True,
                        "findings": existing.get("decision", {}).get("findings", {}) if existing.get("decision") else {},
                        "decision_history": existing.get("decision", {}).get("decision_history", []) if existing.get("decision") else []}

        context = {"related_events": related_events or [], "findings": {}}
        findings = {}
        for agent in (self.detection, self.investigation, self.intelligence, self.risk, self.defense):
            f = agent.analyze(event, context)
            findings[agent.name] = f
            context["findings"] = findings
        boss = self.boss.coordinate(findings)
        findings["boss"] = boss
        elapsed = time.perf_counter() - start
        decision = {"final_decision": boss["consensus"]["decision"],
                    "consensus": boss["consensus"], "findings": findings,
                    "decision_history": boss["decision_history"],
                    "severity": findings["risk"]["severity"],
                    "requires_human_approval": findings["defense"]["requires_human_approval"],
                    "investigation_seconds": round(elapsed, 6)}

        incident = None
        if self.db:
            incident, created = self.db.create_incident(
                event, fp, severity=decision["severity"], decision=decision)
            if created:
                for name, f in findings.items():
                    self.db.add_agent_message(incident["id"], name, f)
                self.db.add_audit("investigate", f"incident {incident['id']} decision {decision['final_decision']}")
            incident = {**incident, "duplicate": not created}
        else:
            incident = {"id": None, "fingerprint": fp, "event": event, "status": "open",
                        "severity": decision["severity"], "decision": decision, "duplicate": False}
        return {**incident, "findings": findings, "decision_history": boss["decision_history"],
                "investigation_seconds": decision["investigation_seconds"]}
