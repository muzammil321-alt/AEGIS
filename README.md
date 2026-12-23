# AEGIS — Autonomous Multi-Agent Cyber Defense Intelligence

**v2 REAL edition.** AEGIS monitors the real machine it runs on: real login
logs, real network connections, real processes and real file changes are
collected, investigated by six cooperating agents with Evidence-Based
Multi-Agent Consensus (EBMAC), and shown in a 3D command-center GUI.
The synthetic event generator from v1 is still available, clearly labelled
**DEMO** everywhere it appears.

## Run it — where and how

**Run AEGIS on the machine you want to defend.** It reads that machine's own
logs, connections, processes and files; it cannot see any other machine.

```bash
cd AEGIS
start-aegis.bat            # Windows: installs FastAPI/uvicorn, starts the server
# or manually:
pip install -r requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Then open http://127.0.0.1:8000 — the GUI is prebuilt in `frontend/dist`
(no Node.js needed at runtime). No API key is required.

### Windows: run as Administrator for full real monitoring

- Reading the **Security event log** (failed/successful logons, IDs
  4625/4624) requires AEGIS to run **as Administrator**.
- Executing an approved **block_ip** action (Windows Firewall rule via
  `netsh`) also requires Administrator.
- Without it, AEGIS still works — the affected source/action simply reports
  the exact reason (e.g. "requires Administrator") instead of fake data.
- On Linux, log reading needs read access to `/var/log/auth.log` (or
  journald), and `block_ip` needs root plus `iptables`.

## Real mode — what it monitors (backend/engine/real_sources.py)

Every collector returns `{source, available, events, error}` and **never
fabricates data**: if a source cannot be read, `available` is `false` with
the exact reason. Real events carry `ground_truth: "unknown"` and
`origin: "real:<source>"`.

| Source | Windows | Linux | What becomes an event |
|---|---|---|---|
| Logins | Security log 4625 (failed) / 4624 (success), last 50, via PowerShell `Get-WinEvent` | `/var/log/auth.log` (or `/var/log/secure`), fallback `journalctl` sshd units | Failed logons grouped by (user, IP) — `failed_logins` is the real count; ≥10 = brute_force_pattern, ≥3 = suspicious_login; accepted logons (off-hours flagged) |
| Network | `netstat -ano` | `ss -tun` (fallback `netstat`) | One remote IP with ≥10 live connections or ≥8 distinct ports, plus a per-scan summary event |
| Processes | `tasklist` | `ps` | Only watchlist hits (remote-access/offensive tool names, e.g. ncat, mimikatz — detection by name only, human must verify); full snapshot returned in status |
| File integrity | any folder | any folder | SHA-256 snapshot of the watch folder (`AEGIS_WATCH_DIR`, default `backend/`); first scan = baseline (0 events, stated as baseline), later scans report created/modified/deleted files |

Press **SCAN THIS SYSTEM NOW** in the GUI's *Real System Monitor* panel
(or `POST /api/real/scan`): every collected event is run through the full
agent pipeline and stored as an incident, labelled REAL with its origin.

## Real log ingestion (backend/engine/logparse.py)

Paste real log lines into the *Analyze a real log* box in the GUI (or
`POST /api/events/upload` with raw text or JSON `{"text": ...}`):

- OpenSSH / auth.log lines (`Failed password…`, `Accepted…`, PAM failures)
- Windows Security event text (4625/4624 Event Viewer exports)
- Apache/Nginx combined log lines (grouped per IP; 401/403 counted)
- Generic syslog lines carrying an IPv4 address

Unparseable lines are **counted and reported**, never silently dropped.

## Approved real actions (backend/engine/executor.py)

The Defense agent recommends; a human approves; only then can anything
execute — and only two action types exist in the executor:

- **block_ip** — Windows: `netsh advfirewall` rule; Linux: `iptables -A
  INPUT -s <ip> -j DROP` (root only).
- **monitor_ip** — adds the IP to the AEGIS watchlist file.

Everything else returns `executed: false, "not executable by design"`.
`executed: true` is returned **only** when the OS command's exit code is 0;
failures return the exact OS error. Approving without `confirm: true`
executes nothing. Every approval attempt is written to the audit log.
Approve from the GUI's Incident Response page or via
`POST /api/incidents/{id}/approve-action` with
`{"action_index": N, "confirm": true}`.

## Agents + EBMAC (unchanged from v1)

Six agents in `backend/agents/` (Boss/Central Command, Detection,
Investigation, Threat Intelligence, Risk, Defense). Every agent returns
`agent, finding, evidence, confidence, reasoning, next_step, verdict`.
EBMAC (`backend/engine/consensus.py`) does a weighted vote
(confidence × evidence quality), detects disagreements, and the Boss
preserves the full decision history in SQLite (`incidents`,
`agent_messages`, `audit_log`, duplicate prevention by event fingerprint).
Threat Intelligence never invents attribution. Detection
(`backend/ml/detector.py`) combines rules with statistical z-score anomaly
detection; scikit-learn IsolationForest is used only if importable *and*
explicitly enabled, and the output states which mode ran.

## Research module

`research/experiments.py` actually runs single-agent (detector only) vs
multi-agent (full pipeline) on the same seeded **synthetic** dataset and
computes precision, recall, F1, false-positive rate, average investigation
time and agent agreement (`research/evaluation.py`). No fabricated numbers.
Note: the synthetic categories are cleanly separable, so scores on that
dataset are high — a property of the synthetic data, not a real-world
claim. Export a Markdown report at `GET /api/research/report`.

## API endpoints

`GET /api/status` · `GET /api/agents` · `POST /api/investigate` (DEMO
synthetic event when no event is supplied) · `POST /api/events/ingest` ·
`GET /api/incidents` · `GET /api/incidents/{id}` ·
`GET /api/real/sources` · `POST /api/real/scan` ·
`POST /api/events/upload` ·
`POST /api/incidents/{id}/approve-action` ·
`GET /api/research/comparison` · `GET /api/research/report` ·
WebSocket `/ws` · `GET /` serves the built GUI.

## Tests

```bash
cd AEGIS
python3 -m tests.test_aegis     # plain-assert runner, no dependencies
# or, if pytest is installed:
python3 -m pytest tests/
```

The core (agents, detector, consensus, database, research, real
collectors, log parsers, executor) is **pure Python stdlib** — tests run
with no pip installs. FastAPI is only needed for the server; scikit-learn
is optional.

## Demo mode

No API key is ever required. With no LLM key set (or
`AEGIS_DEMO_MODE=true`), AEGIS uses its rule/ML agents and says so in
`/api/status`. The synthetic generator remains available for demos and the
research comparison, and is labelled DEMO in the API and GUI. **Real
monitoring data is never mixed with or replaced by demo data** — when a
real source is unavailable, you see the reason, not invented numbers.
