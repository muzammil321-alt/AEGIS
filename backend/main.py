"""AEGIS FastAPI app — v2 REAL edition: backend + GUI + real system monitoring."""
try:
    from fastapi import FastAPI, HTTPException, Request, WebSocket
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import FileResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
except ImportError as exc:  # pragma: no cover
    raise RuntimeError(
        "FastAPI is not installed. Run: pip install -r requirements.txt "
        "before starting the AEGIS server.") from exc

import json as _json
import platform as _platform
from pathlib import Path

from .config import load_config
from .database.db import Database
from .engine import executor, logparse, real_sources
from .engine.events import generate_events
from .engine.orchestrator import Orchestrator

config = load_config()
db = Database(config.db_path)
orch = Orchestrator(db=db)
app = FastAPI(title="AEGIS", version="2.0.0-real")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                   allow_methods=["*"], allow_headers=["*"])

AGENTS = ["boss", "detection", "investigation", "intelligence", "risk", "defense"]

_FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"


@app.get("/")
def root():
    index = _FRONTEND_DIST / "index.html"
    if index.is_file():
        return FileResponse(index)
    return PlainTextResponse(
        "AEGIS backend is running. The Phase 4 GUI is not built yet — run "
        "`npm install && npm run build` in frontend/, or use /api/status, "
        "/api/agents, /api/incidents and /docs.")


@app.get("/api/status")
def status():
    return {"system": "AEGIS", "status": "online", "demo_mode": config.demo_mode,
            "llm_provider": config.llm_provider, "llm_key_present": config.llm_api_key_present,
            "incidents_stored": len(db.list_incidents(limit=10000)),
            "phase": "v2 REAL edition (real system monitoring + backend + GUI)",
            "platform": _platform.system(),
            "real_monitoring": True}


@app.get("/api/agents")
def agents():
    return {"agents": [{"name": a, "role": r} for a, r in [
        ("boss", "Central Command — coordination and EBMAC decisions"),
        ("detection", "Rule + statistical anomaly detection"),
        ("investigation", "Timeline and evidence correlation"),
        ("intelligence", "Threat classification (no invented attribution)"),
        ("risk", "Transparent risk scoring"),
        ("defense", "Simulated defensive recommendations (human approval for consequential actions)")]]}


@app.post("/api/events/ingest")
def ingest(payload: dict):
    event = payload.get("event", payload)
    if not event.get("event_id"):
        raise HTTPException(400, "event must include event_id")
    result = orch.investigate(event)
    return {"incident_id": result["id"], "duplicate": result["duplicate"],
            "decision": result["decision"]["final_decision"]}


@app.post("/api/investigate")
def investigate(payload: dict):
    event = payload.get("event", payload)
    if not event.get("event_id"):
        # allow a demo investigation from the synthetic generator
        event = generate_events(n=1, seed=config.seed)[0] if not event else event
    result = orch.investigate(event, related_events=payload.get("related_events"))
    return result


@app.get("/api/incidents")
def incidents():
    return {"incidents": db.list_incidents()}


@app.get("/api/incidents/{incident_id}")
def incident(incident_id: int):
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    inc["agent_messages"] = db.list_agent_messages(incident_id)
    return inc


# ---------------------------------------------------------------------------
# v2 REAL edition — real system monitoring, log ingestion, approved actions
# ---------------------------------------------------------------------------

@app.get("/api/real/sources")
def real_sources_status():
    """Which REAL collectors are available on THIS machine, and why not."""
    return real_sources.sources_status()


@app.post("/api/real/scan")
def real_scan():
    """Run every REAL collector on this machine now and feed the collected
    events through the multi-agent orchestrator. Counts are whatever the
    machine actually produced — unavailable sources report their reason."""
    results = real_sources.collect_all()
    sources, incidents, created, total_events = [], [], 0, 0
    for r in results:
        events = r.get("events", [])
        total_events += len(events)
        src = {k: v for k, v in r.items() if k != "events"}
        src["events"] = len(events)
        sources.append(src)
        for event in events:
            res = orch.investigate(event)
            if not res.get("duplicate"):
                created += 1
            incidents.append({"id": res["id"], "duplicate": res["duplicate"],
                              "severity": res["decision"]["severity"],
                              "decision": res["decision"]["final_decision"],
                              "event": event})
    db.add_audit("real_scan", f"events_collected={total_events} incidents_created={created}")
    return {"sources": sources, "events_collected": total_events,
            "incidents_created": created, "incidents": incidents}


@app.post("/api/events/upload")
async def upload_log(request: Request):
    """Parse REAL log text (raw body, or JSON {"text": ...}) — sshd/auth.log,
    Windows Security event text, Apache combined, generic syslog — and run
    every parsed event through the orchestrator."""
    body = (await request.body()).decode("utf-8", errors="replace")
    text = body
    if "json" in (request.headers.get("content-type") or ""):
        try:
            obj = _json.loads(body)
            if isinstance(obj, dict):
                text = obj.get("text", "") or ""
        except Exception:
            text = body
    if not text.strip():
        raise HTTPException(400, "no log text provided (send raw text or JSON {\"text\": ...})")
    parsed = logparse.parse_log_text(text, origin="real:log_upload")
    incidents, created = [], 0
    for event in parsed["events"]:
        res = orch.investigate(event)
        if not res.get("duplicate"):
            created += 1
        incidents.append({"id": res["id"], "duplicate": res["duplicate"],
                          "severity": res["decision"]["severity"],
                          "decision": res["decision"]["final_decision"],
                          "event": event})
    db.add_audit("log_upload", f"lines={parsed['lines_total']} parsed={parsed['lines_parsed']} "
                               f"unparseable={parsed['lines_unparseable']} incidents_created={created}")
    return {"lines_total": parsed["lines_total"], "lines_parsed": parsed["lines_parsed"],
            "lines_unparseable": parsed["lines_unparseable"], "formats": parsed["formats"],
            "events_created": len(parsed["events"]), "incidents_created": created,
            "incidents": incidents}


@app.post("/api/incidents/{incident_id}/approve-action")
def approve_action(incident_id: int, payload: dict):
    """Human approval for ONE Defense-recommended action of an incident.

    Body: {"action_index": int, "confirm": true}. Only block_ip / monitor_ip
    can execute (see backend/engine/executor.py); everything else returns
    executed=false 'not executable by design'. Every attempt is audit-logged.
    """
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    decision = inc.get("decision") or {}
    actions = (decision.get("findings", {}).get("defense", {}) or {}).get("recommended_actions", [])
    idx = payload.get("action_index")
    if not isinstance(idx, int) or idx < 0 or idx >= len(actions):
        raise HTTPException(400, f"action_index must be an integer in [0, {len(actions) - 1}]")
    action = actions[idx]
    confirm = payload.get("confirm") is True
    result = executor.execute_action(action.get("action", ""), inc["event"].get("source_ip", ""),
                                     confirm=confirm, incident_id=incident_id)
    db.add_audit("approve_action",
                 _json.dumps({"incident_id": incident_id, "action_index": idx,
                              "action": action.get("action"), "confirm": confirm,
                              "executed": result["executed"], "error": result["error"]}))
    # Persist the real outcome on the incident's Defense action.
    action["executed"] = result["executed"]
    action["execution"] = result
    db.update_incident(incident_id, decision=decision)
    return {"incident_id": incident_id, "action_index": idx,
            "action": action.get("action"), "execution": result}


@app.get("/api/research/comparison")
def comparison(n: int = 60, seed: int = 42):
    from research.experiments import run_comparison
    return run_comparison(n=n, seed=seed)


@app.get("/api/research/report")
def research_report(n: int = 60, seed: int = 42):
    """Phase 6: exportable research report (Markdown) computed live from a
    real single-agent vs multi-agent run on the seeded synthetic dataset."""
    from research.experiments import run_comparison
    r = run_comparison(n=n, seed=seed)
    s, m = r["single_agent"], r["multi_agent"]

    def row(label, a, b):
        return f"| {label} | {a} | {b} |"

    lines = [
        "# AEGIS Research Report — Single-Agent vs Multi-Agent (EBMAC)",
        "",
        f"Dataset: {r['dataset_size']} synthetic security events (seed {r['seed']}). "
        "All metrics below were computed from actual runs on this dataset; no fabricated values.",
        "",
        "| Metric | Single-Agent | Multi-Agent |",
        "|---|---|---|",
        row("Precision", s["precision"], m["precision"]),
        row("Recall", s["recall"], m["recall"]),
        row("F1-score", s["f1_score"], m["f1_score"]),
        row("False positive rate", s["false_positive_rate"], m["false_positive_rate"]),
        row("TP / FP / TN / FN", f"{s['tp']} / {s['fp']} / {s['tn']} / {s['fn']}",
            f"{m['tp']} / {m['fp']} / {m['tn']} / {m['fn']}"),
        row("Avg investigation time (s)", s["avg_investigation_seconds"], m["avg_investigation_seconds"]),
        row("Agent agreement rate", s["agent_agreement_rate"], m["agent_agreement_rate"]),
        "",
        "Note: the synthetic categories are cleanly separable by construction, so high "
        "scores reflect the dataset, not a real-world performance claim.",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown",
                             headers={"Content-Disposition": "attachment; filename=aegis-research-report.md"})


@app.websocket("/ws")
async def ws(websocket: WebSocket):
    await websocket.accept()
    await websocket.send_json({"type": "status", "system": "AEGIS", "status": "online",
                               "demo_mode": config.demo_mode})
    try:
        while True:
            await websocket.receive_text()
            await websocket.send_json({"type": "status", "status": "online",
                                       "incidents_stored": len(db.list_incidents(limit=10000))})
    except Exception:
        pass


# Serve the built Phase 4 GUI (assets) when frontend/dist exists. API and
# WebSocket routes above are matched first, so this never shadows them.
if _FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=str(_FRONTEND_DIST), html=True), name="frontend")
