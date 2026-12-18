import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from agent.pipeline import replay
from agent.storage import status


ROOT = Path(__file__).resolve().parents[1]


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=30).strip()


class ServiceAcceptance(unittest.TestCase):
    def test_collector_stops_when_supervisor_dies(self):
        helper = """
import os
import subprocess
import sys
collector = subprocess.Popen(
    [sys.argv[1], '--parent-pid', str(os.getpid())],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
while True:
    line = collector.stderr.readline()
    if not line:
        raise RuntimeError('Collector exited before ready')
    if '"health":"ready"' in line:
        print(collector.pid, flush=True)
        os._exit(0)
"""
        result = subprocess.run(
            [sys.executable, "-c", helper, str(ROOT / ".local-vm/build/collector")],
            check=True, text=True, capture_output=True, timeout=20)
        pid = int(result.stdout.strip())
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                return
            if state == "Z":
                return
            time.sleep(.1)
        self.fail("Orphan collector remained live after its supervisor died")

    def test_collector_failure_is_durable_and_nonzero(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local-vm") as directory:
            work = Path(directory)
            collector = work / "failed-collector"
            collector.write_text("#!/bin/sh\nexit 7\n")
            collector.chmod(0o755)
            database = work / "agent.db"
            process = subprocess.run(
                [sys.executable, "-m", "agent", "--database", str(database), "run",
                 "--collector", str(collector)], capture_output=True, text=True, cwd=ROOT, timeout=30)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(status(database)["health"]["state"], "failed")
            self.assertIn("status 7", status(database)["health"]["reason"])

    def test_containers_restart_replay_and_profile_durability(self):
        self.assertEqual(os.geteuid(), 0, "Run this test in the isolated VM as root")
        prefix = "ebpf-p234-" + uuid.uuid4().hex[:8]
        containers = []
        engine = None
        with tempfile.TemporaryDirectory(dir=ROOT / ".local-vm") as directory:
            work = Path(directory)
            db = work / "agent.db"
            log = (work / "service.log").open("w+")

            def wait_for(predicate, description, timeout=30):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if engine is not None and engine.poll() is not None:
                        log.seek(0)
                        self.fail(f"Engine exited while {description}: {log.read()}")
                    if predicate():
                        return
                    time.sleep(0.25)
                log.seek(0)
                self.fail(f"Timed out: {description}\n{log.read()}")

            def query(sql, values=()):
                if not db.exists():
                    return []
                with sqlite3.connect(db, timeout=5) as connection:
                    if not connection.execute("PRAGMA user_version").fetchone()[0]:
                        return []
                    return connection.execute(sql, values).fetchall()

            def start_engine():
                return subprocess.Popen(
                    [sys.executable, "-m", "agent", "--database", str(db), "run",
                     "--max-events", "2000", "--discovery-seconds", "1"],
                    cwd=ROOT, stdout=log, stderr=log)

            def stop_engine():
                engine.send_signal(signal.SIGTERM)
                self.assertEqual(engine.wait(timeout=30), 0)

            try:
                # Persistent, simultaneous containers; trigger workloads only after discovery.
                for index, path in enumerate(("/etc/os-release", "/proc/version")):
                    mount = work / str(index)
                    mount.mkdir()
                    name = prefix + "-" + str(index)
                    workload = prefix + "-workload-" + str(index)
                    script = (
                        "while :; do while test ! -f /work/go; do sleep 0.1; done; "
                        f"rm /work/go; for i in $(seq 1 12); do cat {path} >/dev/null; done; "
                        "done")
                    identity = docker("run", "-d", "--name", name,
                                      "--label", "io.ebpf-agent.workload=" + workload,
                                      "--mount", f"type=bind,src={mount},dst=/work",
                                      "alpine:3.21", "sh", "-c", script)
                    containers.append((name, identity, workload))
                engine = start_engine()
                wait_for(lambda: len(query("SELECT * FROM containers")) == 2, "initial discovery")
                time.sleep(2)
                for index in range(2):
                    (work / str(index) / "go").touch()
                wait_for(lambda: len(query("SELECT workload FROM candidates")) == 2,
                         "two persistent workload candidates", timeout=45)
                before_restart = [json.loads(body) for (body,) in query("SELECT body FROM events ORDER BY n")]
                first_instances = {json.loads(body)["container_id"]: key
                                   for key, body in query("SELECT instance_id,body FROM containers")}
                docker("restart", containers[0][0])
                wait_for(lambda: any(key != first_instances[containers[0][1]]
                                     for (key,) in query("SELECT instance_id FROM containers WHERE body LIKE ?",
                                                         ("%" + containers[0][1] + "%",))),
                         "restarted container instance")
                time.sleep(2)
                (work / "0" / "go").touch()
                time.sleep(6)
                stop_engine()
                engine = None
                rows = query("SELECT body FROM events ORDER BY n")
                records = [json.loads(body) for (body,) in rows]
                matched = [r for r in records if r["attribution"]["status"] == "resolved"]
                for _, identity, workload in containers:
                    events = [r for r in matched if r["attribution"]["container_id"] == identity]
                    self.assertTrue(events, f"No attributed events for {identity}")
                    self.assertTrue(all(r["attribution"]["workload_id"] == workload for r in events))
                instances = {r["attribution"]["instance_id"] for r in [*before_restart, *records]
                             if r["attribution"]["status"] == "resolved"
                             and r["attribution"]["container_id"] == containers[0][1]}
                self.assertGreaterEqual(len(instances), 2)
                self.assertTrue(any(r["attribution"]["status"] == "unattributed" for r in records))
                self.assertLessEqual(len(records), 2000)
                recording = work / "recording.jsonl"
                subprocess.run([sys.executable, "-m", "agent", "--database", str(db),
                                "export", str(recording)], cwd=ROOT, check=True)
                self.assertEqual(list(replay(recording)), records)
                candidates = dict(query("SELECT workload,body FROM candidates"))
                self.assertNotEqual(json.loads(candidates[containers[0][2]])["normalized"],
                                    json.loads(candidates[containers[1][2]])["normalized"])
                workload = containers[0][2]
                def operation(action, *extra):
                    subprocess.run([sys.executable, "-m", "agent", "--database", str(db),
                                    "profile", action, workload, "--actor", "test-operator",
                                    "--reason", "controlled acceptance fixture", *extra], cwd=ROOT, check=True)
                operation("promote")
                trusted = query("SELECT body FROM versions")
                engine = start_engine()
                wait_for(lambda: query("SELECT state FROM profiles WHERE workload=?", (workload,))[0][0] == "Updating",
                         "restart preserves trust and creates only candidates", timeout=45)
                self.assertEqual(query("SELECT body FROM versions"), trusted)
                operation("reject")
                stop_engine()
                engine = None
                operation("rollback", "--version", "1")
                self.assertEqual(query("SELECT active_version FROM profiles WHERE workload=?", (workload,))[0][0], 1)
                operation("reset")
                self.assertEqual(query("SELECT state,active_version FROM profiles WHERE workload=?", (workload,))[0],
                                 ("Learning", None))
                self.assertEqual(query("SELECT body FROM versions"), trusted)
                self.assertEqual(status(db)["health"]["state"], "stopped")
            finally:
                if engine is not None and engine.poll() is None:
                    engine.terminate()
                    try:
                        engine.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        engine.kill()
                        engine.wait(timeout=5)
                for name, _, _ in containers:
                    docker("rm", "-f", name)
                log.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
