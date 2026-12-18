import copy
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from agent.pipeline import Discovery, normalize, replay, validate_source
from agent.profiles import Profiles, transition
from agent.storage import Store, encode, status


def source(sequence=1, path="/etc/config", timestamp=100):
    from agent.pipeline import SOURCE_FIELDS
    result = dict.fromkeys(SOURCE_FIELDS, 0)
    result.update(abi_version=1, size=336, id=sequence, timestamp_ns=timestamp,
                  entry_timestamp_ns=timestamp - 1, type=2, flags=1 | 8 | 16 | 32,
                  syscall_nr=257, path=path, comm="fixture", cgroup_id=17,
                  tgid=22, tid=23, process_start_ns=42, parent_tgid=12)
    return result


def record(sequence=1, workload="web", path="/etc/config"):
    return {"schema_version": 1, "session_id": "test-run", "sequence": sequence,
            "received_ns": 200, "source": source(sequence, path, sequence * 100),
            "attribution": {"status": "resolved", "workload_id": workload,
                            "container_id": "c1", "instance_id": "c1:start"}}


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.store = Store(self.root / "agent.db", max_events=3)

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def test_bracketing_nested_cgroups_and_restart(self):
        cgroups = self.root / "cgroups"
        nested = cgroups / "docker" / "c1" / "nested"
        nested.mkdir(parents=True)
        item = {"Id": "c1", "Image": "sha256:image",
                "State": {"Running": True, "Pid": 21, "StartedAt": "first"},
                "Config": {"Labels": {"io.ebpf-agent.workload": "web"}}}

        def command(*args):
            return "c1\n" if args[0] == "ps" else json.dumps([item])

        discovery = Discovery(command, cgroups)
        with patch("agent.pipeline.process_cgroup", return_value=("/docker/c1", "42")), \
                patch("agent.pipeline.time.monotonic_ns", side_effect=[100, 200, 300, 400]):
            self.assertTrue(discovery.refresh())
            event = source(timestamp=150)
            event["cgroup_id"] = nested.stat().st_ino
            self.assertEqual(discovery.resolve(event)["status"], "unattributed")
            self.assertTrue(discovery.refresh())
            self.assertEqual(discovery.resolve(event)["instance_id"], "c1:first")
            item["State"]["StartedAt"] = "restart"
            self.assertTrue(discovery.refresh())
            event["timestamp_ns"] = 250
            self.assertEqual(discovery.resolve(event)["status"], "unattributed")
            self.assertTrue(discovery.refresh())
            event["timestamp_ns"] = 350
            self.assertEqual(discovery.resolve(event)["instance_id"], "c1:restart")
        discovery.command = lambda *args: (_ for _ in ()).throw(OSError("Docker unavailable"))
        self.assertFalse(discovery.refresh())
        self.assertEqual(discovery.resolve(event)["status"], "unattributed")
        self.assertIn("Docker unavailable", discovery.error)

    def test_pid_reuse_does_not_attribute(self):
        from agent.pipeline import process_cgroup
        directory = self.root / "21"
        directory.mkdir()
        first = "21 (name with spaces) " + " ".join(["0"] * 19 + ["42"])
        second = first[:-2] + "43"
        with patch.object(Path, "read_text", side_effect=[first, "0::/docker\n", second]):
            with self.assertRaisesRegex(ValueError, "reused"):
                process_cgroup(21, self.root)

    def test_record_replay_retention_and_stale_health(self):
        discovery = Discovery()
        raw = source()
        original = copy.deepcopy(raw)
        normalized = normalize(raw, "run", 9, 123, discovery)
        self.assertEqual(normalized["source"], original)
        path = self.root / "recording.jsonl"
        path.write_text(encode(normalized) + "\n", encoding="utf-8")
        self.assertEqual(list(replay(path)), [normalized])
        for i in range(8):
            self.store.event(record(i + 1))
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM events").fetchone()[0], 3)
        self.store.metric("health", {"state": "running"})
        self.assertFalse(status(self.store.path)["heartbeat_stale"])
        with self.store.db:
            self.store.db.execute("UPDATE metrics SET updated=0")
        self.assertEqual(status(self.store.path)["health"]["reason"], "heartbeat_stale")
        with self.assertRaises(ValueError):
            validate_source({**raw, "id": True})
        path.write_text(encode({**normalized, "sequence": -1}) + "\n")
        with self.assertRaises(ValueError):
            list(replay(path))

    def test_profiles_are_immutable_and_explicit(self):
        profiles = Profiles(self.store)
        for i in range(1, 129):
            profiles.add(record(i))
            profiles.add(record(i, "database", "/var/data"))
        candidates = dict(self.store.db.execute("SELECT workload,body FROM candidates"))
        self.assertNotEqual(json.loads(candidates["web"])["normalized"],
                            json.loads(candidates["database"])["normalized"])
        self.assertEqual(transition(self.store, "web", "promote", "operator", "approved fixture"), 1)
        trusted = self.store.db.execute("SELECT body FROM versions WHERE workload='web'").fetchone()[0]
        for i in range(129, 257):
            profiles.add(record(i, path="/proc/suspicious"))
        self.assertEqual(self.store.db.execute("SELECT state FROM profiles WHERE workload='web'").fetchone()[0],
                         "Updating")
        self.assertEqual(self.store.db.execute("SELECT body FROM versions WHERE workload='web'").fetchone()[0],
                         trusted)
        transition(self.store, "web", "reject", "operator", "untrusted candidate")
        self.assertIsNone(self.store.db.execute("SELECT body FROM candidates WHERE workload='web'").fetchone())
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.db:
                self.store.db.execute("UPDATE versions SET body='tampered'")
        profiles.add(record(300, path="/tmp/new"))
        profiles.flush_all()
        self.assertEqual(transition(self.store, "web", "promote", "operator", "approved update"), 2)
        transition(self.store, "web", "rollback", "operator", "regression", 1)
        self.assertEqual(self.store.db.execute("SELECT active_version FROM profiles WHERE workload='web'").fetchone()[0], 1)
        transition(self.store, "web", "reset", "operator", "new learning session")
        self.assertEqual(self.store.db.execute("SELECT state,active_version FROM profiles WHERE workload='web'").fetchone(),
                         ("Learning", None))
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM versions").fetchone()[0], 2)
        self.store.close()
        self.store = Store(self.root / "agent.db")
        self.assertEqual(self.store.max_events, 3)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM versions").fetchone()[0], 2)

    def test_reset_discards_inflight_candidate_and_missing_paths(self):
        profiles = Profiles(self.store)
        event = record()
        event["source"]["flags"] = 0
        profiles.add(event)
        transition(self.store, "web", "reset", "operator", "reject in-flight observations")
        profiles.flush_all()
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM candidates").fetchone()[0], 0)
        profiles.add(record(2))
        profiles.flush_all()
        candidate = json.loads(self.store.db.execute("SELECT body FROM candidates").fetchone()[0])
        self.assertEqual(candidate["events"], 1)
        self.assertEqual(candidate["first"]["first_sequence"], 2)

    def test_bounded_queue_reports_drops_and_keeps_source_order(self):
        from agent.service import Reader
        lines = b"".join((encode(source(i)) + "\n").encode() for i in range(1, 21))
        process = SimpleNamespace(stdout=io.BytesIO(lines), stderr=io.BytesIO(b'{"health":"ready"}\n'))
        reader = Reader(process, 2)
        for thread in reader.threads:
            thread.join(timeout=2)
        counts, health, _ = reader.snapshot()
        self.assertEqual(counts["queue_dropped"], 18)
        self.assertEqual(reader.events.qsize(), 2)
        self.assertEqual([reader.events.get()[1], reader.events.get()[1]], [1, 2])
        self.assertEqual(health["health"], "ready")

    def test_database_full_and_unknown_schema_fail_explicitly(self):
        self.store.close()
        self.store = Store(self.root / "agent.db", max_bytes=4 * 1024 * 1024)
        with self.assertRaises(sqlite3.OperationalError):
            with self.store.db:
                self.store.db.execute("INSERT INTO incidents(body,created) VALUES (?,?)",
                                      ("x" * (5 * 1024 * 1024), time.time()))
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM incidents").fetchone()[0], 0)
        with self.store.db:
            self.store.db.execute("PRAGMA user_version=1")
            self.store.db.execute("DROP TABLE sessions")
        self.store.close()
        self.store = Store(self.root / "agent.db")
        self.assertEqual(self.store.db.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertEqual(self.store.db.execute("SELECT count(*) FROM sessions").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
