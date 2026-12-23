"""Confusion-matrix metrics computed from actual run outcomes."""
def compute_metrics(tp, fp, tn, fn):
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4),
            "f1_score": round(f1, 4), "false_positive_rate": round(fpr, 4),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}
