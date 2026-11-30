"""SQLite storage: targets, authorizations, runs, findings, coverage, audit log."""
from __future__ import annotations

import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, name TEXT, config TEXT, verify_token TEXT,
    verified_method TEXT DEFAULT '', verified_at REAL DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS authorizations(id INTEGER PRIMARY KEY, target_id INTEGER, approver TEXT,
    environment TEXT, scope TEXT, statement TEXT, created REAL, expires_at REAL, revoked REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target_id INTEGER, auth_id INTEGER,
    baseline_run_id INTEGER, status TEXT, stop_reason TEXT DEFAULT '', started REAL, finished REAL DEFAULT 0,
    options TEXT, summary TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, run_id INTEGER, fingerprint TEXT, check_id TEXT,
    check_version INTEGER, status TEXT, severity TEXT, title TEXT, route TEXT, role TEXT, summary TEXT,
    impact TEXT, repro TEXT, evidence TEXT, fix TEXT, note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY, run_id INTEGER, check_id TEXT, key TEXT,
    outcome TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS inventory(id INTEGER PRIMARY KEY, run_id INTEGER, kind TEXT, method TEXT, url TEXT,
    role TEXT, status INTEGER, source TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, target_id INTEGER, run_id INTEGER,
    event TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS audit_target ON audit(target_id, id);
CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);
"""

JSON_COLS = {"config", "scope", "options", "summary", "detail_json"}


class Store:
    def __init__(self, path):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(SCHEMA)
            self._db.commit()

    def close(self):
        with self._lock:
            self._db.close()

    def q(self, sql, args=()):
        with self._lock:
            return [_row(r) for r in self._db.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql, args=()):
        with self._lock:
            cur = self._db.execute(sql, args)
            self._db.commit()
            return cur.lastrowid

    def insert(self, table, **cols):
        cols = {k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in cols.items()}
        names = ",".join(cols)
        marks = ",".join("?" * len(cols))
        return self.x(f"INSERT INTO {table}({names}) VALUES({marks})", tuple(cols.values()))

    def audit(self, event, target_id=None, run_id=None, **detail):
        self.insert("audit", ts=time.time(), target_id=target_id, run_id=run_id,
                    event=event, detail=json.dumps(detail))

    # -- deletion and retention -------------------------------------------
    def delete_run_data(self, run_id):
        for t in ("findings", "results", "inventory"):
            self.x(f"DELETE FROM {t} WHERE run_id=?", (run_id,))
        self.x("DELETE FROM runs WHERE id=?", (run_id,))

    def delete_target(self, target_id):
        for r in self.q("SELECT id FROM runs WHERE target_id=?", (target_id,)):
            self.delete_run_data(r["id"])
        self.x("DELETE FROM authorizations WHERE target_id=?", (target_id,))
        self.x("DELETE FROM targets WHERE id=?", (target_id,))
        # request-level audit rows go too; the deletion itself stays on record
        self.x("DELETE FROM audit WHERE target_id=? AND event IN ('request','blocked')", (target_id,))
        self.audit("target-deleted", target_id=target_id)

    def purge_older_than(self, days: int) -> int:
        cutoff = time.time() - days * 86400
        old = self.q("SELECT id, target_id FROM runs WHERE started < ? AND status != 'running'", (cutoff,))
        for r in old:
            self.delete_run_data(r["id"])
            self.x("DELETE FROM audit WHERE run_id=? AND event IN ('request','blocked')", (r["id"],))
            self.audit("run-purged", target_id=r["target_id"], run_id=r["id"], retention_days=days)
        return len(old)


def _row(r):
    d = dict(r)
    for k in ("config", "scope", "options", "summary"):
        if k in d and isinstance(d[k], str):
            try:
                d[k] = json.loads(d[k])
            except ValueError:
                pass
    if "detail" in d and isinstance(d["detail"], str) and d["detail"][:1] in "{[":
        try:
            d["detail"] = json.loads(d["detail"])
        except ValueError:
            pass
    return d
