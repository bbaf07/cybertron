"""Persistance SQLite et journal d'audit immuable (doc. technique §3.2, §7.3, SNF-02).

* L'état (incidents, IP bloquées, comptes en quarantaine, tickets, notifications, retours analyste, mesures)
  est stocké dans SQLite pour survivre à un redémarrage.
* Le journal d'audit est double : table SQLite ``audit_log`` + fichier JSON append-only.
  Chaque ligne est scellée par un hash SHA-256 chaîné au hash précédent ; des déclencheurs
  SQLite interdisent toute modification ou suppression. ``verify_audit`` détecte la moindre altération.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    detected_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    first_event_ts TEXT, last_event_ts TEXT,
    attack_type TEXT NOT NULL, entity_type TEXT, entity TEXT NOT NULL,
    severity TEXT, confidence REAL, detector TEXT, trigger TEXT,
    playbook TEXT, action_proposed TEXT, action_taken TEXT, status TEXT NOT NULL,
    key_vars TEXT, feature_vector TEXT, ml_source TEXT, raw_log TEXT,
    explanation TEXT, explanation_mode TEXT, latency_ms REAL, event_count INTEGER DEFAULT 1,
    decided_by TEXT, decided_at TEXT, decision TEXT, decision_comment TEXT,
    feedback_label TEXT, ground_truth TEXT,
    decision_mode TEXT, decision_reason TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE, timestamp TEXT NOT NULL, record_type TEXT NOT NULL,
    incident_id TEXT, raw_log_snapshot TEXT, detection_metadata TEXT,
    llm_explanation TEXT, explanation_mode TEXT, action_proposed TEXT, action_taken TEXT,
    human_operator_id TEXT, decision TEXT, comment TEXT,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'journal d''audit immuable : modification interdite'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'journal d''audit immuable : suppression interdite'); END;
CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, blocked_at TEXT, incident_id TEXT);
CREATE TABLE IF NOT EXISTS quarantined_accounts (user TEXT PRIMARY KEY, quarantined_at TEXT, incident_id TEXT,
                                                 approved_by TEXT);
CREATE TABLE IF NOT EXISTS locked_accounts (user TEXT PRIMARY KEY, locked_at TEXT, incident_id TEXT, locked_by TEXT);
CREATE TABLE IF NOT EXISTS tickets (ticket_id TEXT PRIMARY KEY, created_at TEXT, incident_id TEXT,
                                    priority TEXT, assignee TEXT, summary TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS notifications (notification_id TEXT PRIMARY KEY, created_at TEXT, incident_id TEXT,
                                          recipient TEXT, channel TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, incident_id TEXT,
                                     label TEXT, source TEXT, vector TEXT, analyst TEXT, comment TEXT,
                                     used_in_version INTEGER);
CREATE TABLE IF NOT EXISTS real_actions (action_id TEXT PRIMARY KEY, created_at TEXT, incident_id TEXT, kind TEXT,
                                         target TEXT, host TEXT, backend TEXT, dry_run INTEGER, status TEXT,
                                         command TEXT, rollback TEXT, output TEXT, operator TEXT,
                                         rolled_back_at TEXT, rolled_back_by TEXT);
CREATE TABLE IF NOT EXISTS evaluations (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, name TEXT,
                                        model_version INTEGER, metrics TEXT);
"""

AUDIT_FIELDS = ["event_id", "timestamp", "record_type", "incident_id", "raw_log_snapshot", "detection_metadata",
                "llm_explanation", "explanation_mode", "action_proposed", "action_taken", "human_operator_id",
                "decision", "comment", "prev_hash"]
JSON_COLUMNS = {"key_vars", "feature_vector", "raw_log", "ground_truth", "raw_log_snapshot",
                "detection_metadata", "vector", "metrics", "command", "rollback"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _dumps(value) -> str | None:
    return None if value is None else json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def seal(record: dict) -> str:
    """Hash SHA-256 d'une ligne d'audit (champs canoniques + hash précédent)."""
    canonical = json.dumps({k: record.get(k) for k in AUDIT_FIELDS}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, db_path: str = ":memory:", audit_jsonl: str | None = None):
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.audit_jsonl = Path(audit_jsonl) if audit_jsonl else None
        if self.audit_jsonl:
            self.audit_jsonl.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        # Base créée par une version précédente : colonnes ajoutées sans perte de données
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(incidents)")}
        for col in ("decision_mode", "decision_reason"):
            if col not in cols:
                self.conn.execute(f"ALTER TABLE incidents ADD COLUMN {col} TEXT")
        self.conn.commit()

    # ------------------------------------------------------------- outils
    def _rows(self, sql: str, params=()) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for key in JSON_COLUMNS & item.keys():
                if item[key] is not None:
                    item[key] = json.loads(item[key])
            out.append(item)
        return out

    def _exec(self, sql: str, params=()) -> None:
        with self._lock:
            self.conn.execute(sql, params)
            self.conn.commit()

    # ---------------------------------------------------------- incidents
    def add_incident(self, inc: dict) -> None:
        cols = list(inc)
        values = [_dumps(v) if k in JSON_COLUMNS else v for k, v in inc.items()]
        self._exec(f"INSERT INTO incidents ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", values)

    def update_incident(self, incident_id: str, **fields) -> None:
        fields["updated_at"] = utc_now()
        sets = ", ".join(f"{k} = ?" for k in fields)
        values = [_dumps(v) if k in JSON_COLUMNS else v for k, v in fields.items()]
        self._exec(f"UPDATE incidents SET {sets} WHERE incident_id = ?", values + [incident_id])

    def touch_incident(self, incident_id: str, last_event_ts: str, ground_truth: list | None,
                       vector: list | None = None, max_vectors: int = 500) -> None:
        """Rattache un nouvel événement suspect à un incident déjà ouvert (regroupement)."""
        with self._lock:
            row = self.conn.execute("SELECT ground_truth, feature_vector FROM incidents WHERE incident_id=?",
                                    (incident_id,)).fetchone()
            if row is None:
                return
            truth = set(json.loads(row["ground_truth"]) if row["ground_truth"] else [])
            truth.update(ground_truth or [])
            vectors = json.loads(row["feature_vector"]) if row["feature_vector"] else []
            if vector is not None and len(vectors) < max_vectors:
                vectors.append(vector)
            self.conn.execute(
                "UPDATE incidents SET event_count = event_count + 1, last_event_ts = ?, ground_truth = ?, "
                "feature_vector = ?, updated_at = ? WHERE incident_id = ?",
                (last_event_ts, _dumps(sorted(truth)), _dumps(vectors), utc_now(), incident_id))
            self.conn.commit()

    def get_incident(self, incident_id: str) -> dict | None:
        rows = self._rows("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        return rows[0] if rows else None

    def list_incidents(self, status: str | None = None, limit: int | None = None) -> list[dict]:
        sql, params = "SELECT * FROM incidents", []
        if status:
            sql += " WHERE status = ?"
            params.append(status)
        sql += " ORDER BY detected_at DESC"
        if limit:
            sql += f" LIMIT {int(limit)}"
        return self._rows(sql, params)

    # -------------------------------------------------------- actions labo
    def clear_incidents(self) -> int:
        """Efface les incidents et l'etat operationnel associe (blocages, tickets, notifications).
        Conserve le journal d'audit inviolable, les modeles ML, les retours et les evaluations.
        Renvoie le nombre d'incidents effaces."""
        n = len(self.list_incidents())
        for table in ("incidents", "tickets", "notifications",
                      "blocked_ips", "quarantined_accounts", "locked_accounts"):
            self._exec(f"DELETE FROM {table}")
        return n

    def block_ip(self, ip: str, incident_id: str) -> None:
        self._exec("INSERT OR IGNORE INTO blocked_ips VALUES (?,?,?)", (ip, utc_now(), incident_id))

    def quarantine(self, user: str, incident_id: str, approved_by: str) -> None:
        self._exec("INSERT OR REPLACE INTO quarantined_accounts VALUES (?,?,?,?)",
                   (user, utc_now(), incident_id, approved_by))

    def lock_account(self, user: str, incident_id: str, locked_by: str) -> None:
        self._exec("INSERT OR REPLACE INTO locked_accounts VALUES (?,?,?,?)", (user, utc_now(), incident_id, locked_by))

    def locked_accounts(self) -> list[dict]:
        return self._rows("SELECT * FROM locked_accounts ORDER BY locked_at DESC")

    def create_ticket(self, incident_id: str, priority: str, assignee: str, summary: str) -> str:
        ticket_id = f"TCK-{uuid.uuid4().hex[:8].upper()}"
        self._exec("INSERT INTO tickets VALUES (?,?,?,?,?,?,?)",
                   (ticket_id, utc_now(), incident_id, priority, assignee, summary, "OUVERT"))
        return ticket_id

    def notify(self, incident_id: str, recipient: str, message: str, channel: str = "tableau de bord") -> str:
        """Notification simulée (aucun envoi réel : elle est seulement inscrite dans la base)."""
        notification_id = f"NTF-{uuid.uuid4().hex[:8].upper()}"
        self._exec("INSERT INTO notifications VALUES (?,?,?,?,?,?)",
                   (notification_id, utc_now(), incident_id, recipient, channel, message))
        return notification_id

    def notifications(self, incident_id: str | None = None) -> list[dict]:
        if incident_id:
            return self._rows("SELECT * FROM notifications WHERE incident_id = ? ORDER BY created_at DESC",
                              (incident_id,))
        return self._rows("SELECT * FROM notifications ORDER BY created_at DESC")

    def blocked_ips(self) -> list[dict]:
        return self._rows("SELECT * FROM blocked_ips ORDER BY blocked_at DESC")

    def quarantined_accounts(self) -> list[dict]:
        return self._rows("SELECT * FROM quarantined_accounts ORDER BY quarantined_at DESC")

    def tickets(self) -> list[dict]:
        return self._rows("SELECT * FROM tickets ORDER BY created_at DESC")

    # ------------------------------------------- actions réelles (mode real)
    def add_real_action(self, action: dict) -> None:
        cols = list(action)
        values = [_dumps(v) if k in JSON_COLUMNS else v for k, v in action.items()]
        self._exec(f"INSERT INTO real_actions ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", values)

    def update_real_action(self, action_id: str, **fields) -> None:
        sets = ", ".join(f"{k} = ?" for k in fields)
        self._exec(f"UPDATE real_actions SET {sets} WHERE action_id = ?", list(fields.values()) + [action_id])

    def get_real_action(self, action_id: str) -> dict | None:
        rows = self._rows("SELECT * FROM real_actions WHERE action_id = ?", (action_id,))
        return rows[0] if rows else None

    def real_actions(self, status: str | None = None) -> list[dict]:
        if status:
            return self._rows("SELECT * FROM real_actions WHERE status = ? ORDER BY created_at DESC", (status,))
        return self._rows("SELECT * FROM real_actions ORDER BY created_at DESC")

    def active_real_action(self, kind: str, target: str, host: str, dry_run: bool = False) -> dict | None:
        """Action encore en place (exécutée ou à blanc, pas annulée) sur la même cible et la même machine."""
        rows = self._rows("SELECT * FROM real_actions WHERE kind = ? AND target = ? AND host = ? "
                          "AND dry_run = ? AND status IN ('executed', 'dry_run') ORDER BY created_at DESC LIMIT 1",
                          (kind, target, host, int(bool(dry_run))))
        return rows[0] if rows else None

    # ----------------------------------------------------- retours analyste
    def add_feedback(self, incident_id: str | None, label: str, source: str, vector: list | None,
                     analyst: str, comment: str = "") -> None:
        self._exec("INSERT INTO feedback (created_at, incident_id, label, source, vector, analyst, comment) "
                   "VALUES (?,?,?,?,?,?,?)", (utc_now(), incident_id, label, source, _dumps(vector), analyst, comment))

    def pending_feedback(self) -> list[dict]:
        return self._rows("SELECT * FROM feedback WHERE used_in_version IS NULL ORDER BY id")

    def all_feedback(self) -> list[dict]:
        return self._rows("SELECT * FROM feedback ORDER BY id DESC")

    def mark_feedback_used(self, version: int) -> None:
        self._exec("UPDATE feedback SET used_in_version = ? WHERE used_in_version IS NULL", (version,))

    # --------------------------------------------------------- évaluations
    def add_evaluation(self, name: str, model_version: int, metrics: dict) -> None:
        self._exec("INSERT INTO evaluations (created_at, name, model_version, metrics) VALUES (?,?,?,?)",
                   (utc_now(), name, model_version, _dumps(metrics)))

    def evaluations(self) -> list[dict]:
        return self._rows("SELECT * FROM evaluations ORDER BY id")

    # --------------------------------------------------- journal d'audit
    def append_audit(self, record_type: str, incident_id: str | None = None, raw_log=None, detection=None,
                     explanation: str | None = None, explanation_mode: str | None = None,
                     action_proposed: str | None = None, action_taken: str | None = None,
                     operator: str | None = None, decision: str | None = None, comment: str | None = None) -> dict:
        with self._lock:
            last = self.conn.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            record = {
                "event_id": str(uuid.uuid4()), "timestamp": utc_now(), "record_type": record_type,
                "incident_id": incident_id, "raw_log_snapshot": _dumps(raw_log),
                "detection_metadata": _dumps(detection), "llm_explanation": explanation,
                "explanation_mode": explanation_mode, "action_proposed": action_proposed,
                "action_taken": action_taken, "human_operator_id": operator, "decision": decision,
                "comment": comment, "prev_hash": last["hash"] if last else GENESIS,
            }
            record["hash"] = seal(record)
            cols = AUDIT_FIELDS + ["hash"]
            self.conn.execute(f"INSERT INTO audit_log ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                              [record[c] for c in cols])
            self.conn.commit()
            if self.audit_jsonl:
                with open(self.audit_jsonl, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def audit_records(self, record_type: str | None = None, incident_id: str | None = None) -> list[dict]:
        sql, params, where = "SELECT * FROM audit_log", [], []
        if record_type:
            where.append("record_type = ?")
            params.append(record_type)
        if incident_id:
            where.append("incident_id = ?")
            params.append(incident_id)
        if where:
            sql += " WHERE " + " AND ".join(where)
        return self._rows(sql + " ORDER BY seq", params)

    def audit_count(self) -> int:
        with self._lock:
            return self.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

    def verify_audit(self) -> dict:
        """Recalcule toute la chaîne de hash (SQLite et, si présent, fichier JSON)."""
        problems: list[str] = []
        with self._lock:
            rows = [dict(r) for r in self.conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()]
        prev = GENESIS
        for row in rows:
            if row["prev_hash"] != prev:
                problems.append(f"SQLite ligne {row['seq']} : chaînage rompu")
            if seal(row) != row["hash"]:
                problems.append(f"SQLite ligne {row['seq']} : contenu altéré")
            prev = row["hash"]
        if self.audit_jsonl and self.audit_jsonl.exists():
            lines = self.audit_jsonl.read_text(encoding="utf-8").splitlines()
            prev = GENESIS
            for i, line in enumerate(lines, start=1):
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    problems.append(f"JSON ligne {i} : illisible")
                    continue
                if rec.get("prev_hash") != prev or seal(rec) != rec.get("hash"):
                    problems.append(f"JSON ligne {i} : contenu ou chaînage altéré")
                prev = rec.get("hash")
            if len(lines) != len(rows):
                problems.append(f"Nombre de lignes différent : SQLite {len(rows)}, JSON {len(lines)}")
        return {"ok": not problems, "records": len(rows), "problems": problems}
