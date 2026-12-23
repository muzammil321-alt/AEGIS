"""SQLite persistence: incidents, agent_messages, audit_log (pure stdlib)."""
import json, sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT UNIQUE NOT NULL,
  event_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  severity TEXT, decision_json TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER, agent TEXT NOT NULL, message_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL, detail TEXT, created_at TEXT NOT NULL);
"""


def _now():
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, path=":memory:"):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    # incidents ---------------------------------------------------------
    def create_incident(self, event, fingerprint, severity=None, decision=None):
        """Returns (incident_dict, created_bool). Duplicate fingerprint -> existing, False."""
        existing = self.get_incident_by_fingerprint(fingerprint)
        if existing:
            return existing, False
        now = _now()
        cur = self.conn.execute(
            "INSERT INTO incidents(fingerprint,event_json,status,severity,decision_json,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (fingerprint, json.dumps(event), "open", severity, json.dumps(decision) if decision else None, now, now))
        self.conn.commit()
        return self.get_incident(cur.lastrowid), True

    def get_incident(self, incident_id):
        row = self.conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        return _row_to_incident(row) if row else None

    def get_incident_by_fingerprint(self, fingerprint):
        row = self.conn.execute("SELECT * FROM incidents WHERE fingerprint=?", (fingerprint,)).fetchone()
        return _row_to_incident(row) if row else None

    def list_incidents(self, limit=100):
        rows = self.conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [_row_to_incident(r) for r in rows]

    def update_incident(self, incident_id, status=None, severity=None, decision=None):
        inc = self.get_incident(incident_id)
        if not inc:
            return None
        self.conn.execute(
            "UPDATE incidents SET status=?, severity=?, decision_json=?, updated_at=? WHERE id=?",
            (status if status is not None else inc["status"],
             severity if severity is not None else inc["severity"],
             json.dumps(decision) if decision is not None else (json.dumps(inc["decision"]) if inc["decision"] else None),
             _now(), incident_id))
        self.conn.commit()
        return self.get_incident(incident_id)

    # agent messages ----------------------------------------------------
    def add_agent_message(self, incident_id, agent, message):
        cur = self.conn.execute(
            "INSERT INTO agent_messages(incident_id,agent,message_json,created_at) VALUES(?,?,?,?)",
            (incident_id, agent, json.dumps(message), _now()))
        self.conn.commit()
        return cur.lastrowid

    def list_agent_messages(self, incident_id=None):
        if incident_id is None:
            rows = self.conn.execute("SELECT * FROM agent_messages ORDER BY id").fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM agent_messages WHERE incident_id=? ORDER BY id", (incident_id,)).fetchall()
        return [{"id": r["id"], "incident_id": r["incident_id"], "agent": r["agent"],
                 "message": json.loads(r["message_json"]), "created_at": r["created_at"]} for r in rows]

    # audit -------------------------------------------------------------
    def add_audit(self, action, detail=""):
        cur = self.conn.execute("INSERT INTO audit_log(action,detail,created_at) VALUES(?,?,?)",
                                (action, detail, _now()))
        self.conn.commit()
        return cur.lastrowid

    def list_audit(self, limit=100):
        rows = self.conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{"id": r["id"], "action": r["action"], "detail": r["detail"], "created_at": r["created_at"]} for r in rows]


def _row_to_incident(row):
    return {"id": row["id"], "fingerprint": row["fingerprint"],
            "event": json.loads(row["event_json"]), "status": row["status"],
            "severity": row["severity"],
            "decision": json.loads(row["decision_json"]) if row["decision_json"] else None,
            "created_at": row["created_at"], "updated_at": row["updated_at"]}
