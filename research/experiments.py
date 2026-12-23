"""Single-agent vs multi-agent comparison — both arms really run on the
same seeded synthetic dataset; every number below is computed from those runs.
"""
import sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.engine.events import generate_events          # noqa: E402
from backend.engine.orchestrator import Orchestrator       # noqa: E402
from backend.ml.detector import Detector                   # noqa: E402
from research.evaluation import compute_metrics            # noqa: E402


def run_comparison(n=60, seed=42):
    events = generate_events(n=n, seed=seed)
    detector, orch = Detector(), Orchestrator(db=None)

    def tally(predicted_threat, truth_anomalous, counts):
        if predicted_threat and truth_anomalous:
            counts[0] += 1
        elif predicted_threat:
            counts[1] += 1
        elif truth_anomalous:
            counts[3] += 1
        else:
            counts[2] += 1

    single, multi = [0, 0, 0, 0], [0, 0, 0, 0]  # tp, fp, tn, fn
    single_times, multi_times, agreements = [], [], []
    for e in events:
        truth = e["ground_truth"] == "anomalous"
        t0 = time.perf_counter(); pred = detector.detect(e)["is_anomaly"]; single_times.append(time.perf_counter() - t0)
        tally(pred, truth, single)
        t0 = time.perf_counter(); result = orch.investigate(e, related_events=events); multi_times.append(time.perf_counter() - t0)
        tally(result["decision"]["final_decision"] == "confirmed_threat", truth, multi)
        agreements.append(result["decision"]["consensus"]["agreement_rate"])

    def arm(counts, times, agreement):
        m = compute_metrics(*counts)
        m["avg_investigation_seconds"] = round(sum(times) / len(times), 6) if times else 0.0
        m["agent_agreement_rate"] = round(agreement, 4)
        return m

    return {"dataset_size": n, "seed": seed,
            "single_agent": arm(single, single_times, 1.0),  # one agent: agreement with itself is 1 by definition
            "multi_agent": arm(multi, multi_times, sum(agreements) / len(agreements) if agreements else 0.0),
            "note": "All metrics computed from actual runs on the seeded synthetic dataset; no fabricated values."}


if __name__ == "__main__":
    import json
    print(json.dumps(run_comparison(), indent=2))
