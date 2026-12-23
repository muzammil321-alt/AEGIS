"""EBMAC — Evidence-Based Multi-Agent Consensus.

Each finding carries a verdict ("threat" | "benign" | "uncertain"),
a confidence (0-1) and evidence. Weight = confidence * evidence_quality,
where evidence_quality = 0.4 + 0.6 * min(1, len(evidence)/3): an agent
with no evidence can never outweigh an agent with solid evidence.
"""


def evidence_quality(finding):
    return 0.4 + 0.6 * min(1.0, len(finding.get("evidence", [])) / 3.0)


def weight(finding):
    return round(float(finding.get("confidence", 0.0)) * evidence_quality(finding), 4)


def reach_consensus(findings):
    threat_w = sum(weight(f) for f in findings if f.get("verdict") == "threat")
    benign_w = sum(weight(f) for f in findings if f.get("verdict") == "benign")
    verdicts = {f.get("verdict") for f in findings if f.get("verdict") in ("threat", "benign")}
    disagreement = len(verdicts) > 1
    total = threat_w + benign_w
    if total == 0:
        decision, share = "uncertain", 0.0
    elif threat_w > benign_w:
        decision, share = "confirmed_threat", threat_w / total
    elif benign_w > threat_w:
        decision, share = "benign", benign_w / total
    else:
        decision, share = "uncertain", 0.5
    agreeing = [f["agent"] for f in findings
                if (decision == "confirmed_threat" and f.get("verdict") == "threat")
                or (decision == "benign" and f.get("verdict") == "benign")]
    agreement_rate = round(len(agreeing) / len(findings), 3) if findings else 0.0
    explanation = (
        f"EBMAC weighted vote: threat weight={threat_w:.2f}, benign weight={benign_w:.2f} "
        f"(weight = confidence x evidence quality). Decision '{decision}' carries "
        f"{share:.0%} of the total weight. "
        + ("Agents disagreed; the side with higher confidence x evidence quality won. "
           if disagreement else "Agents did not disagree on the verdict. "))
    return {"decision": decision, "threat_weight": round(threat_w, 3),
            "benign_weight": round(benign_w, 3), "disagreement": disagreement,
            "agreement_rate": agreement_rate, "agreeing_agents": agreeing,
            "weights": {f["agent"]: weight(f) for f in findings},
            "explanation": explanation}
