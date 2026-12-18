import errno
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time
import unittest
import uuid


ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / ".local-vm" / "build"
COLLECTOR = BUILD / "collector"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, capture_output=True, **kwargs)


class SensorAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise RuntimeError("Run acceptance tests as root inside the isolated VM")
        run("gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
            str(ROOT / "tests" / "fixture.c"), "-o", str(BUILD / "fixture"))
        run("docker", "image", "inspect", "alpine:3.21")

    def capture(self, pressure=False, abandon=False):
        with tempfile.TemporaryDirectory(dir=ROOT / ".local-vm") as directory:
            work = Path(directory)
            (work / "fixture").write_bytes((BUILD / "fixture").read_bytes())
            (work / "fixture").chmod(0o755)
            if abandon:
                os.mkfifo(work / "fifo")
            name = "ebpf-agent-test-" + uuid.uuid4().hex[:12]
            process = None
            try:
                command = ["docker", "run", "-d", "--name", name,
                           "--mount", f"type=bind,src={work},dst=/work",
                           "--entrypoint", "/work/fixture", "alpine:3.21"]
                if abandon:
                    command.append("block")
                run(*command)
                pid = int(run("docker", "inspect", "-f", "{{.State.Pid}}", name).stdout)
                membership = Path(f"/proc/{pid}/cgroup").read_text().strip()
                self.assertTrue(membership.startswith("0::"))
                cgroup = (Path("/sys/fs/cgroup") / membership[3:].lstrip("/")).stat().st_ino
                with (work / "events").open("w+") as events, (work / "health").open("w+") as health:
                    command = [str(COLLECTOR), "--cgroup-id", str(cgroup)]
                    if pressure:
                        command += ["--ring-bytes", "4096", "--poll-delay-ms", "1000"]
                    process = subprocess.Popen(command, stdout=events, stderr=subprocess.PIPE, text=True)
                    initial = []
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        readable, _, _ = select.select([process.stderr], [], [], 0.2)
                        if readable:
                            line = process.stderr.readline()
                            if not line:
                                self.fail("Collector exited before ready: " + "".join(initial))
                            initial.append(line)
                            if '"health":"ready"' in line:
                                break
                    else:
                        self.fail("Collector readiness timeout")
                    (work / "go").touch()
                    if abandon:
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            readable, _, _ = select.select([process.stderr], [], [], 0.2)
                            if readable:
                                line = process.stderr.readline()
                                self.assertTrue(line, "Collector stopped during blocked syscall")
                                initial.append(line)
                                if line.startswith("{") and json.loads(line)["pending"] > 0:
                                    break
                        else:
                            self.fail("Blocked openat never appeared in the pending map")
                        run("docker", "kill", name)
                    completion = run("docker", "wait", name, timeout=30)
                    self.assertEqual(completion.stdout.strip(), "137" if abandon else "0")
                    process.send_signal(signal.SIGTERM)
                    _, diagnostics = process.communicate(timeout=10)
                    health.write("".join(initial) + diagnostics)
                    self.assertEqual(process.returncode, 0, diagnostics)
                    health.seek(0)
                    records = [json.loads(line) for line in health if line.startswith("{")]
                    self.assertEqual(records[-1]["health"], "stopped")
                    events.seek(0)
                    captured = [json.loads(line) for line in events]
                    return captured, records[-1], cgroup
            finally:
                if process is not None:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()
                    process.stderr.close()
                run("docker", "rm", "-f", name)

    def test_real_threaded_container_events(self):
        events, health, cgroup = self.capture()
        self.assertEqual(health["ringbuf_dropped"], 0)
        self.assertEqual(health["pending_failed"], 0)
        self.assertEqual(health["pending"], 0)
        self.assertEqual(health["invalid"], 0)
        self.assertEqual(health["unmatched_exit"], 0)
        self.assertEqual(health["submitted"], health["received"])
        self.assertEqual(len(events), health["received"])
        self.assertTrue(all(e["cgroup_id"] == cgroup for e in events))
        self.assertEqual(len({e["id"] for e in events}), len(events))
        self.assertTrue(all(e["abi_version"] == 1 for e in events))
        opens = [e for e in events if e["type"] == 2 and e["path"].startswith("/work/thread-")]
        self.assertEqual(len(opens), 640)
        thread_ids = {}
        for event in opens:
            _, index, iteration = event["path"].rsplit("-", 2)
            self.assertIn(int(iteration), range(80))
            thread_ids.setdefault(index, set()).add(event["tid"])
            self.assertGreaterEqual(event["result"], 0)
            self.assertEqual(event["dirfd"], -100)
            self.assertEqual(event["open_flags"], os.O_CREAT | os.O_WRONLY)
            self.assertEqual(event["syscall_nr"], 257)
            self.assertTrue(event["flags"] & 1)
            self.assertTrue(event["flags"] & 8)
            self.assertTrue(event["flags"] & 16)
            self.assertGreaterEqual(event["timestamp_ns"], event["entry_timestamp_ns"])
            self.assertGreater(event["process_start_ns"], 0)
        self.assertEqual(len(thread_ids), 8)
        self.assertTrue(all(len(ids) == 1 for ids in thread_ids.values()))
        self.assertEqual(len(set.union(*thread_ids.values())), 8)
        self.assertTrue(any(e["path"] == "/work/missing" and e["result"] == -errno.ENOENT for e in events))
        self.assertTrue(any(e["flags"] & 4 and e["result"] == -errno.EFAULT for e in events))
        self.assertTrue(any(e["flags"] & 2 and len(e["path"]) == 191 for e in events))
        self.assertTrue(any(e["path"] == '/work/quote-"\n' for e in events))
        execs = [e for e in events if e["type"] == 1]
        self.assertTrue(any(e["path"] == "/work/missing-exec" and e["result"] == -errno.ENOENT for e in execs))
        self.assertEqual(sum(e["path"] == "/bin/true" and e["result"] == 0 for e in execs), 2,
                         f"exec events: {execs}; health: {health}")
        self.assertTrue(any(e["type"] == 3 and e["child_tid"] > 0 for e in events))
        self.assertTrue(any(e["type"] == 4 for e in events))

    def test_buffer_pressure_is_accounted(self):
        events, health, _ = self.capture(pressure=True)
        self.assertGreater(health["ringbuf_dropped"], 0)
        self.assertEqual(health["attempted"], health["submitted"] + health["ringbuf_dropped"])
        self.assertEqual(health["submitted"], len(events))
        self.assertEqual(health["pending"], 0)

    def test_exit_cleans_incomplete_syscall(self):
        events, health, _ = self.capture(abandon=True)
        self.assertEqual(health["pending"], 0)
        self.assertTrue(any(e["type"] == 4 for e in events))
        interrupted = [e for e in events if e["type"] == 2 and e["path"] == "/work/fifo"]
        self.assertEqual(len(interrupted) + health["abandoned"], 1)
        self.assertTrue(all(e["result"] < 0 and e["flags"] & 8 for e in interrupted))

    def test_invalid_configuration_fails(self):
        for arguments in (["--ring-bytes", "4000"], ["--duration", "-1"],
                          ["--cgroup-id", "junk"], ["--cgroup-id", " -1"],
                          ["--duration"], ["--unknown", "1"]):
            process = subprocess.run([str(COLLECTOR), *arguments], capture_output=True, text=True)
            self.assertNotEqual(process.returncode, 0)
            self.assertTrue(process.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
