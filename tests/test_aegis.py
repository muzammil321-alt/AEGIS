"""AEGIS tests — plain asserts. Run with pytest OR directly:
    python3 -m tests.test_aegis
"""
import sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.agents.boss import BossAgent
from backend.agents.defense import DefenseAgent
from backend.agents.detection import DetectionAgent
from backend.agents.intelligence import IntelligenceAgent
from backend.agents.investigation import InvestigationAgent
from backend.agents.risk import RiskAgent
from backend.database.db import Database
from backend.engine.consensus import reach_consensus
from backend.engine.events import generate_events, fingerprint, make_event
from backend.engine.orchestrator import Orchestrator
from backend.ml.detector import Detector
import random
from datetime import datetime, timezone

SCHEMA_KEYS = {"agent", "finding", "evidence", "confidence", "reasoning", "next_step"}


def _event(category):
    return make_event(random.Random(7), 0, category, datetime(2026, 1, 1, tzinfo=timezone.utc))


def test_generator_labels_and_seed():
    a, b = generate_events(50, seed=42), generate_events(50, seed=42)
    assert a == b, "same seed must reproduce identical events"
    assert generate_events(50, seed=1) != a
    for e in a:
        assert e["category"] in ("normal", "suspicious_login", "unusual_traffic", "brute_force_pattern", "off_hours_access")
        assert e["ground_truth"] == ("benign" if e["category"] == "normal" else "anomalous")


def test_detector_brute_force_and_normal():
    d = Detector()
    bf = _event("brute_force_pattern"); bf["failed_logins"] = 25
    assert d.detect(bf)["is_anomaly"] is True
    normal = _event("normal"); normal.update(failed_logins=0, requests_per_min=20, bytes_out_mb=2.0, hour=10, new_location=False, sensitive_resource=False)
    r = d.detect(normal)
    assert r["is_anomaly"] is False and r["mode"] == "rule_statistical"


def test_agent_schemas():
    e = _event("brute_force_pattern")
    ctx = {"related_events": [e], "findings": {}}
    findings = {}
    for agent in (DetectionAgent(), InvestigationAgent(), IntelligenceAgent(), RiskAgent(), DefenseAgent()):
        f = agent.analyze(e, ctx); findings[agent.name] = f; ctx["findings"] = findings
        assert SCHEMA_KEYS <= set(f), agent.name
        assert isinstance(f["evidence"], list) and 0.0 <= f["confidence"] <= 1.0
    boss = BossAgent().coordinate(findings)
    assert SCHEMA_KEYS <= set(boss) and boss["decision_history"]


def test_consensus_resolves_disagreement():
    weak_benign = {"agent": "a", "verdict": "benign", "confidence": 0.4, "evidence": ["one weak signal"]}
    strong_threat = {"agent": "b", "verdict": "threat", "confidence": 0.95,
                     "evidence": ["e1", "e2", "e3", "e4"]}
    c = reach_consensus([weak_benign, strong_threat])
    assert c["disagreement"] is True and c["decision"] == "confirmed_threat", c


def test_orchestrator_end_to_end():
    db = Database(":memory:")
    orch = Orchestrator(db=db)
    e = _event("brute_force_pattern")
    result = orch.investigate(e, related_events=[e])
    assert result["id"] is not None and result["duplicate"] is False
    assert result["decision"]["final_decision"] == "confirmed_threat", result["decision"]
    assert result["decision_history"], "decision history must be preserved"
    defense = result["findings"]["defense"]
    assert defense["requires_human_approval"] is True
    assert all(a["executed"] is False and a["simulated"] is True for a in defense["recommended_actions"])
    assert db.get_incident(result["id"]) is not None
    assert db.list_agent_messages(result["id"]), "agent messages must be stored"


def test_db_duplicate_prevention():
    db = Database(":memory:")
    e = _event("suspicious_login")
    inc1, created1 = db.create_incident(e, fingerprint(e))
    inc2, created2 = db.create_incident(e, fingerprint(e))
    assert created1 is True and created2 is False and inc1["id"] == inc2["id"]
    orch = Orchestrator(db=db)
    assert orch.investigate(e)["duplicate"] is True


def test_research_comparison_metrics():
    from research.experiments import run_comparison
    r = run_comparison(n=40, seed=42)
    for arm in ("single_agent", "multi_agent"):
        for k in ("precision", "recall", "f1_score", "false_positive_rate",
                  "avg_investigation_seconds", "agent_agreement_rate", "tp", "fp", "tn", "fn"):
            assert k in r[arm], (arm, k)
        assert r[arm]["tp"] + r[arm]["fp"] + r[arm]["tn"] + r[arm]["fn"] == 40
    assert r["multi_agent"]["recall"] > 0.5, r["multi_agent"]


# ---------------------------------------------------------------------------
# v2 REAL edition tests
# ---------------------------------------------------------------------------
from backend.engine import executor, logparse, real_sources

SSHD_FAILED = ("Nov 30 15:04:22 aegis sshd[1234]: Failed password for invalid user "
               "admin from 203.0.113.5 port 51234 ssh2")
SSHD_ACCEPTED = ("Nov 30 09:12:01 aegis sshd[1300]: Accepted password for alice "
                 "from 192.168.1.20 port 54321 ssh2")
APACHE_LINE = ('198.51.100.23 - frank [30/Nov/2026:15:04:22 +0000] '
               '"GET /admin/login HTTP/1.1" 403 512 "-" "curl/8.0"')
WINDOWS_4625 = (
    "Log Name: Security\n"
    "Source: Microsoft-Windows-Security-Auditing\n"
    "Date: 2026-11-30T15:04:22\n"
    "Event ID: 4625\n"
    "Task Category: Logon\n"
    "Keywords: Audit Failure\n"
    "Subject:\n\tAccount Name: AEGIS-PC$\n"
    "Account For Which Logon Failed:\n\tAccount Name: bob\n"
    "Failure Information:\n\tFailure Reason: Unknown user name or bad password.\n"
    "Network Information:\n\tWorkstation Name: ATTACKER\n\tSource Network Address: 203.0.113.9\n")


def test_logparse_sshd_real_lines():
    text = "\n".join([SSHD_FAILED.replace("51234", str(51230 + i)) for i in range(3)]
                     + [SSHD_ACCEPTED])
    r = logparse.parse_log_text(text)
    assert r["lines_total"] == 4 and r["lines_parsed"] == 4 and r["lines_unparseable"] == 0, r
    failed = [e for e in r["events"] if e["category"] == "suspicious_login"]
    assert len(failed) == 1, r["events"]
    e = failed[0]
    assert e["user"] == "admin" and e["source_ip"] == "203.0.113.5"
    assert e["failed_logins"] == 3, "failed_logins must be the REAL grouped count"
    assert e["hour"] == 15 and e["ground_truth"] == "unknown"
    assert e["origin"] == "real:log_upload"
    ok = [e for e in r["events"] if e["category"] == "normal"]
    assert len(ok) == 1 and ok[0]["user"] == "alice" and ok[0]["source_ip"] == "192.168.1.20"


def test_logparse_apache_real_line():
    r = logparse.parse_log_text(APACHE_LINE)
    assert r["lines_parsed"] == 1 and r["lines_unparseable"] == 0, r
    assert len(r["events"]) == 1
    e = r["events"][0]
    assert e["source_ip"] == "198.51.100.23" and e["user"] == "frank"
    assert e["failed_logins"] == 1, "the 403 must be counted"
    assert e["requests_per_min"] == 1 and e["bytes_out_mb"] > 0
    assert e["sensitive_resource"] is True, "/admin path is sensitive"
    assert e["origin"] == "real:log_upload" and e["ground_truth"] == "unknown"


def test_logparse_windows_4625_block():
    r = logparse.parse_log_text(WINDOWS_4625)
    assert r["lines_unparseable"] == 0, r
    assert len(r["events"]) == 1, r["events"]
    e = r["events"][0]
    assert e["user"] == "bob", e  # target account, not the subject machine account
    assert e["source_ip"] == "203.0.113.9"
    assert e["failed_logins"] == 1 and e["hour"] == 15
    assert e["category"] == "suspicious_login"


def test_logparse_unparseable_counted():
    r = logparse.parse_log_text("total gibberish line one\n??? ###\n" + SSHD_ACCEPTED)
    assert r["lines_total"] == 3 and r["lines_unparseable"] == 2, r
    assert r["lines_parsed"] == 1


def test_file_integrity_baseline_then_change():
    with tempfile.TemporaryDirectory() as td:
        watch = Path(td) / "watch"; watch.mkdir()
        state = Path(td) / "state.json"
        target = watch / "app.py"; target.write_text("print('v1')\n")
        r1 = real_sources.collect_file_integrity(watch_dir=watch, state_path=state)
        assert r1["available"] is True and r1["baseline"] is True and r1["events"] == []
        target.write_text("print('v2 — tampered')\n")
        r2 = real_sources.collect_file_integrity(watch_dir=watch, state_path=state)
        assert r2["baseline"] is False
        mods = [e for e in r2["events"] if e["category"] == "file_integrity"]
        assert len(mods) == 1 and mods[0]["resource"] == "app.py", r2["events"]
        assert mods[0]["origin"] == "real:file_integrity"
        (watch / "new_file.txt").write_text("surprise\n")
        r3 = real_sources.collect_file_integrity(watch_dir=watch, state_path=state)
        assert any("new_file.txt" in e["resource"] for e in r3["events"])


def test_collectors_contract():
    expected_stats = {
        "logins": {"failed_logins", "successful_logins"},
        "network": {"total_connections", "unique_remote_ips"},
        "processes": {"distinct_processes", "watchlist_hits"},
        "file_integrity": {"files_tracked", "files_changed", "files_new",
                           "files_deleted", "baseline_created"},
    }
    results = {}
    for fn in (real_sources.collect_logins, real_sources.collect_network,
               real_sources.collect_processes):
        r = fn()  # must never raise on this VM
        results[r["source"]] = r
    with tempfile.TemporaryDirectory() as td:
        watch = Path(td) / "watch"; watch.mkdir()
        (watch / "a.txt").write_text("x\n")
        results["file_integrity"] = real_sources.collect_file_integrity(
            watch_dir=watch, state_path=Path(td) / "state.json")
    for source, r in results.items():
        assert {"source", "available", "events", "error"} <= set(r), r
        assert isinstance(r["events"], list) and isinstance(r["available"], bool)
        if not r["available"]:
            assert r["error"], "unavailable collectors must give the exact reason"
        for e in r["events"]:
            assert e["ground_truth"] == "unknown" and e["origin"].startswith("real:")
        # v2.2: every collector result carries a stats dict with its keys
        assert isinstance(r.get("stats"), dict), r
        assert expected_stats[source] <= set(r["stats"]), (source, r["stats"])
    # FIM baseline stats are real: 1 file tracked, baseline just created
    fim = results["file_integrity"]["stats"]
    assert fim["files_tracked"] == 1 and fim["baseline_created"] is True, fim
    st = real_sources.sources_status()
    assert st["platform"] and len(st["sources"]) == 4


def test_executor_safety():
    # No confirmation -> never executes, clear reason.
    r = executor.execute_action("temporarily_block_source_ip", "203.0.113.5", confirm=False)
    assert r["executed"] is False and "confirm" in r["error"]
    # Non-executable action type -> refused by design, even with confirmation.
    r = executor.execute_action("disable_targeted_account", "203.0.113.5", confirm=True)
    assert r["executed"] is False and "not executable by design" in r["error"]
    # Invalid IP -> refused, never raises.
    r = executor.execute_action("block_ip", "not-an-ip", confirm=True)
    assert r["executed"] is False and "invalid" in r["error"]
    # block_ip with confirmation must never raise; on a machine without the
    # required privilege/tool it must honestly report executed=False.
    # (203.0.113.250 is TEST-NET-3 documentation space; if this machine CAN
    # add the rule, the test removes it again immediately.)
    r = executor.execute_action("block_ip", "203.0.113.250", confirm=True)
    assert "executed" in r and isinstance(r["executed"], bool)
    if r["executed"]:
        import subprocess
        subprocess.run(["iptables", "-D", "INPUT", "-s", "203.0.113.250", "-j", "DROP"],
                       capture_output=True)
    else:
        assert r["error"]
    # monitor_ip always works (watchlist file in a temp location).
    with tempfile.TemporaryDirectory() as td:
        import os
        old = os.environ.get("AEGIS_WATCHLIST_PATH")
        os.environ["AEGIS_WATCHLIST_PATH"] = str(Path(td) / "watchlist.json")
        try:
            r = executor.execute_action("monitor_ip", "203.0.113.99", confirm=True)
            assert r["executed"] is True and r["error"] is None, r
            assert any(e["ip"] == "203.0.113.99" for e in executor.list_watchlist())
        finally:
            if old is None:
                os.environ.pop("AEGIS_WATCHLIST_PATH", None)
            else:
                os.environ["AEGIS_WATCHLIST_PATH"] = old


def test_windows_logins_no_events_is_not_a_failure():
    # Regression (user's laptop, 2026-11-30): Get-WinEvent exits non-zero with
    # "No events were found" when the Security log has no 4625/4624 events.
    # The query ran, so this must be available=True with 0 events - not a
    # red failure and not an Administrator complaint.
    orig_run, orig_which = real_sources._run, real_sources.shutil.which
    try:
        real_sources.shutil.which = lambda name: "powershell.exe"
        real_sources._run = lambda *a, **k: (1, "", "Get-WinEvent : No events were "
                                              "found that match the specified selection criteria.")
        r = real_sources._windows_logins()
        assert r["available"] is True and r["events"] == [] and r["error"] is None, r
        assert "no failed" in r["note"].lower(), r
        # A genuine access-denied failure must still be reported as unavailable.
        real_sources._run = lambda *a, **k: (1, "", "Attempted to perform an unauthorized operation.")
        r = real_sources._windows_logins()
        assert r["available"] is False and r["error"], r
    finally:
        real_sources._run, real_sources.shutil.which = orig_run, orig_which


ALL = [v for k, v in list(globals().items()) if k.startswith("test_")]

if __name__ == "__main__":
    passed = failed = 0
    for fn in ALL:
        try:
            fn(); passed += 1; print(f"PASS {fn.__name__}")
        except Exception as exc:
            failed += 1; print(f"FAIL {fn.__name__}: {type(exc).__name__}: {exc}")
    print(f"\n{passed} passed, {failed} failed, {passed + failed} total")
    sys.exit(1 if failed else 0)
