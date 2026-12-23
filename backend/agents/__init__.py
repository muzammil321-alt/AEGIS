"""Shared agent finding schema for AEGIS."""

def make_finding(agent, finding, evidence, confidence, reasoning, next_step, verdict, **extra):
    out = {"agent": agent, "finding": finding, "evidence": list(evidence),
           "confidence": round(max(0.0, min(1.0, float(confidence))), 3),
           "reasoning": reasoning, "next_step": next_step, "verdict": verdict}
    out.update(extra)
    return out
