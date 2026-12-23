"""Detection Agent — wraps the ML/rule detector."""
from ..ml.detector import Detector
from . import make_finding


class DetectionAgent:
    name = "detection"

    def __init__(self, detector=None):
        self.detector = detector or Detector()

    def analyze(self, event, context=None):
        r = self.detector.detect(event)
        verdict = "threat" if r["is_anomaly"] else "benign"
        return make_finding(
            self.name,
            "Anomalous event detected" if r["is_anomaly"] else "Event within normal behaviour",
            r["reasons"] or ["all features within baseline ranges"],
            r["anomaly_score"] if r["is_anomaly"] else 1.0 - r["anomaly_score"],
            f"Detector mode={r['mode']}; anomaly_score={r['anomaly_score']}; z-scores={r['zscores']}",
            "Escalate to investigation" if r["is_anomaly"] else "No action; keep monitoring",
            verdict, anomaly_score=r["anomaly_score"], detection_mode=r["mode"],
            is_anomaly=r["is_anomaly"])
