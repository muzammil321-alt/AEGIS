"""Anomaly detector: rule-based + statistical (z-score).

scikit-learn IsolationForest is used ONLY if it is importable AND the
caller asks for it (use_sklearn=True) AND fit() data was supplied. The
returned dict always states which mode actually ran in `mode`.
"""
from .preprocessing import extract_features, zscore

try:
    from sklearn.ensemble import IsolationForest  # optional
    SKLEARN_AVAILABLE = True
except Exception:
    IsolationForest = None
    SKLEARN_AVAILABLE = False


class Detector:
    def __init__(self, use_sklearn=False):
        self.use_sklearn = bool(use_sklearn and SKLEARN_AVAILABLE)
        self._model = None
        self.mode = "sklearn_isolation_forest" if self.use_sklearn else "rule_statistical"

    def fit(self, events):
        if not self.use_sklearn:
            return self
        rows = [[v for k, v in extract_features(e).items()] for e in events]
        self._model = IsolationForest(contamination=0.3, random_state=42).fit(rows)
        return self

    def detect(self, event):
        f = extract_features(event)
        reasons, rule_score = [], 0.0
        if f["failed_logins"] >= 10:
            reasons.append(f"failed_logins={int(f['failed_logins'])} >= 10 (brute-force pattern)")
            rule_score = max(rule_score, 0.95)
        elif f["failed_logins"] >= 4:
            reasons.append(f"failed_logins={int(f['failed_logins'])} >= 4 (suspicious logins)")
            rule_score = max(rule_score, 0.65)
        if f["requests_per_min"] > 500:
            reasons.append(f"requests_per_min={int(f['requests_per_min'])} > 500 (unusual traffic)")
            rule_score = max(rule_score, 0.9)
        if f["bytes_out_mb"] > 100:
            reasons.append(f"bytes_out_mb={f['bytes_out_mb']} > 100 (large outbound transfer)")
            rule_score = max(rule_score, 0.85)
        if f["hour_deviation"] > 0 and f["sensitive_resource"]:
            reasons.append("off-hours access to a sensitive resource")
            rule_score = max(rule_score, 0.7)
        if f["new_location"] and f["failed_logins"] >= 3:
            reasons.append("login failures from a new location")
            rule_score = max(rule_score, 0.6)

        zs = {k: zscore(k, f[k]) for k in ("failed_logins", "requests_per_min", "bytes_out_mb", "distinct_ports")}
        max_z = max(zs.values())
        stat_score = max(0.0, min(1.0, (max_z - 2.0) / 6.0)) if max_z > 2.0 else 0.0
        if max_z > 3.0:
            top = max(zs, key=zs.get)
            reasons.append(f"statistical outlier: {top} z-score={zs[top]:.1f}")

        score = max(rule_score, stat_score)
        mode = "rule_statistical"
        if self.use_sklearn and self._model is not None:
            row = [[v for v in f.values()]]
            pred = int(self._model.predict(row)[0])  # -1 anomaly, 1 normal
            mode = "sklearn_isolation_forest"
            if pred == -1:
                score = max(score, 0.75)
                reasons.append("IsolationForest classified this event as anomalous")
        return {"is_anomaly": score >= 0.5, "anomaly_score": round(score, 3),
                "reasons": reasons, "features": f, "zscores": {k: round(v, 2) for k, v in zs.items()},
                "mode": mode, "sklearn_available": SKLEARN_AVAILABLE}
