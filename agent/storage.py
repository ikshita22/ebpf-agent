import json
import sqlite3
import time
from pathlib import Path


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Store:
    def __init__(self, path, max_events=None, max_bytes=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        self.db = sqlite3.connect(self.path, timeout=5)
        self.path.chmod(0o640)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA synchronous=FULL")
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version > 2:
            raise ValueError("Database schema is newer than this agent")
        settings = dict(self.db.execute("SELECT key,value FROM settings")) if version else {}
        if max_events is None:
            max_events = json.loads(settings.get("max_events", "5000"))
        if max_bytes is None:
            max_bytes = json.loads(settings.get("max_database_bytes", str(64 * 1024 * 1024)))
        if not 0 <= max_events <= 100000 or max_bytes < 4 * 1024 * 1024:
            raise ValueError("Invalid database retention limits")
        page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
        page_limit = max_bytes // page_size
        applied_limit = self.db.execute(f"PRAGMA max_page_count={page_limit}").fetchone()[0]
        if applied_limit != page_limit:
            raise ValueError("Existing database exceeds configured byte cap; archive it explicitly")
        if version == 0:
            self.db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE containers(instance_id TEXT PRIMARY KEY, body TEXT NOT NULL, seen REAL NOT NULL);
                CREATE TABLE events(
                    n INTEGER PRIMARY KEY, session TEXT NOT NULL, sequence INTEGER NOT NULL,
                    body TEXT NOT NULL, recorded REAL NOT NULL, UNIQUE(session,sequence));
                CREATE TABLE incidents(id INTEGER PRIMARY KEY, body TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE policy_audit(id INTEGER PRIMARY KEY, body TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE metrics(key TEXT PRIMARY KEY, body TEXT NOT NULL, updated REAL NOT NULL);
                CREATE TABLE profiles(
                    workload TEXT PRIMARY KEY, state TEXT NOT NULL CHECK(state IN ('Learning','Active','Updating')),
                    active_version INTEGER, generation INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE versions(
                    workload TEXT NOT NULL REFERENCES profiles(workload), version INTEGER NOT NULL,
                    body TEXT NOT NULL, created REAL NOT NULL, PRIMARY KEY(workload,version));
                CREATE TRIGGER immutable_versions_update BEFORE UPDATE ON versions
                    BEGIN SELECT RAISE(ABORT,'trusted profile versions are immutable'); END;
                CREATE TRIGGER immutable_versions_delete BEFORE DELETE ON versions
                    BEGIN SELECT RAISE(ABORT,'trusted profile versions are immutable'); END;
                CREATE TABLE candidates(
                    workload TEXT PRIMARY KEY REFERENCES profiles(workload), body TEXT NOT NULL);
                CREATE TABLE windows(
                    id INTEGER PRIMARY KEY, workload TEXT NOT NULL, body TEXT NOT NULL);
                CREATE TABLE profile_audit(
                    id INTEGER PRIMARY KEY, workload TEXT NOT NULL, action TEXT NOT NULL,
                    body TEXT NOT NULL, created REAL NOT NULL);
                PRAGMA user_version=1;
                COMMIT;
            """)
        if version < 2:
            self.db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE sessions(id TEXT PRIMARY KEY, body TEXT NOT NULL, updated REAL NOT NULL);
                PRAGMA user_version=2;
                COMMIT;
            """)
        self.max_events = max_events
        self.event_ttl = 3600
        with self.db:
            for key, value in (("max_events", max_events), ("max_database_bytes", max_bytes),
                               ("event_ttl_seconds", self.event_ttl)):
                self.db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, encode(value)))

    def close(self):
        self.db.close()

    def metric(self, key, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO metrics VALUES (?,?,?)",
                            (key, encode(value), time.time()))

    def retain(self):
        self.db.execute("DELETE FROM events WHERE recorded < ?", (time.time() - self.event_ttl,))
        self.db.execute(
            "DELETE FROM events WHERE n NOT IN (SELECT n FROM events ORDER BY n DESC LIMIT ?)",
            (self.max_events,))
        for table, limit in (("windows", 512), ("profile_audit", 1000),
                             ("incidents", 1000), ("policy_audit", 1000)):
            self.db.execute(f"DELETE FROM {table} WHERE id NOT IN "
                            f"(SELECT id FROM {table} ORDER BY id DESC LIMIT ?)", (limit,))
        self.db.execute("DELETE FROM containers WHERE seen < ?", (time.time() - 86400,))
        self.db.execute("DELETE FROM sessions WHERE id NOT IN "
                        "(SELECT id FROM sessions ORDER BY updated DESC LIMIT 128)")

    def event(self, record):
        body = encode(record)
        if len(body) > 16384:
            raise ValueError("Normalized record exceeds storage/recording budget")
        cursor = self.db.execute(
            "INSERT OR IGNORE INTO events(session,sequence,body,recorded) VALUES (?,?,?,?)",
            (record["session_id"], record["sequence"], body, time.time()))
        self.db.execute(
            "DELETE FROM events WHERE n NOT IN (SELECT n FROM events ORDER BY n DESC LIMIT ?)",
            (self.max_events,))
        return cursor.rowcount == 1

    def containers(self, identities):
        with self.db:
            for key, body in self.db.execute("SELECT instance_id,body FROM containers").fetchall():
                previous = json.loads(body)
                if previous.get("running"):
                    previous["running"] = False
                    self.db.execute("UPDATE containers SET body=? WHERE instance_id=?", (encode(previous), key))
            for identity in identities:
                self.db.execute("INSERT OR REPLACE INTO containers VALUES (?,?,?)",
                                (identity["instance_id"], encode({**identity, "running": True}), time.time()))
            self.db.execute("DELETE FROM containers WHERE instance_id NOT IN "
                            "(SELECT instance_id FROM containers ORDER BY seen DESC LIMIT 2048)")

    def session(self, identity, value):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?)",
                            (identity, encode(value), time.time()))
            self.db.execute("DELETE FROM sessions WHERE id NOT IN "
                            "(SELECT id FROM sessions ORDER BY updated DESC LIMIT 128)")


def status(path, stale_seconds=5):
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=2) as db:
        rows = db.execute("SELECT key,body,updated FROM metrics").fetchall()
        metrics = {key: json.loads(body) for key, body, _ in rows}
        heartbeat = next((updated for key, _, updated in rows if key == "health"), 0)
        metrics["heartbeat_stale"] = time.time() - heartbeat > stale_seconds
        metrics["profiles"] = [
            {"workload": workload, "state": state, "active_version": version, "generation": generation}
            for workload, state, version, generation in db.execute("SELECT * FROM profiles")
        ]
        if metrics["heartbeat_stale"] and metrics.get("health", {}).get("state") not in ("stopped", "failed"):
            metrics["health"] = {**metrics.get("health", {}), "state": "degraded",
                                 "reason": "heartbeat_stale"}
        return metrics
