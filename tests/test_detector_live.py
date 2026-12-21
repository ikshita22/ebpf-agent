import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
import uuid

from agent.detector import evaluate, fit, load_model, recording, write_model
from agent.comparison import compare
from agent.pipeline import Discovery, normalize
from agent.storage import encode


ROOT = Path(__file__).resolve().parents[1]


def command(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


class LiveDetectorAcceptance(unittest.TestCase):
    def test_controlled_container_recordings(self):
        self.assertEqual(os.geteuid(), 0, "Run this acceptance in the isolated VM as root")
        with tempfile.TemporaryDirectory(dir=ROOT / ".local-vm") as directory:
            work = Path(directory)
            fixture = work / "fixture"
            command("gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(ROOT / "tests/detector_fixture.c"), "-o", str(fixture))

            def capture(role, mode):
                run = work / role
                run.mkdir()
                name = "ebpf-detector-" + uuid.uuid4().hex[:12]
                collector = None
                try:
                    command("docker", "run", "-d", "--name", name,
                            "--label", "io.ebpf-agent.workload=detector-fixture",
                            "--mount", f"type=bind,src={run},dst=/work",
                            "--mount", f"type=bind,src={fixture},dst=/fixture,readonly",
                            "--entrypoint", "/fixture", "alpine:3.21", mode)
                    discovery = Discovery()
                    self.assertTrue(discovery.refresh(), discovery.error)
                    pid = int(command("docker", "inspect", "-f", "{{.State.Pid}}", name))
                    member = Path(f"/proc/{pid}/cgroup").read_text().strip()[3:]
                    cgroup = (Path("/sys/fs/cgroup") / member.lstrip("/")).stat().st_ino
                    with (run / "raw.jsonl").open("w+") as output:
                        collector = subprocess.Popen(
                            [str(ROOT / ".local-vm/build/collector"), "--cgroup-id", str(cgroup)],
                            stdout=output, stderr=subprocess.PIPE, text=True)
                        ready, _, _ = select.select([collector.stderr], [], [], 15)
                        self.assertTrue(ready, "Collector readiness timeout")
                        first = collector.stderr.readline()
                        self.assertIn('"health":"ready"', first)
                        (run / "go").touch()
                        deadline = time.monotonic() + 20
                        while not (run / "done").exists():
                            self.assertIsNone(collector.poll(), "Collector exited during fixture")
                            self.assertLess(time.monotonic(), deadline, "Controlled fixture timeout")
                            time.sleep(.02)
                        self.assertTrue(discovery.refresh(), discovery.error)
                        collector.send_signal(signal.SIGTERM)
                        _, diagnostics = collector.communicate(timeout=10)
                        self.assertEqual(collector.returncode, 0, diagnostics)
                        health = [json.loads(line) for line in diagnostics.splitlines() if line.startswith("{")][-1]
                        self.assertEqual(health["ringbuf_dropped"], 0)
                        self.assertEqual(health["pending_failed"], 0)
                        output.seek(0)
                        records = []
                        session = str(uuid.uuid4())
                        for sequence, line in enumerate(output, 1):
                            source = json.loads(line)
                            result = normalize(source, session, sequence, source["timestamp_ns"], discovery)
                            self.assertEqual(result["attribution"]["status"], "resolved")
                            records.append(result)
                    path = work / (role + ".jsonl")
                    path.write_text("".join(encode(item) + "\n" for item in records))
                    return recording(path, "detector-fixture")
                finally:
                    if collector is not None:
                        if collector.poll() is None:
                            collector.terminate()
                            collector.communicate(timeout=10)
                        collector.stderr.close()
                    command("docker", "rm", "-f", name)

            training = capture("training", "normal")
            calibration = capture("calibration", "normal")
            normal = capture("held-normal", "normal")
            anomaly = capture("held-controlled-anomaly", "anomaly")
            model = fit(training, calibration, "detector-fixture")
            path = work / "model.json"
            write_model(path, model)
            model = load_model(path)
            normal_scores = list(evaluate(model, normal))
            anomaly_scores = list(evaluate(model, anomaly))
            self.assertEqual(normal_scores, list(evaluate(model, normal)))
            self.assertEqual(anomaly_scores, list(evaluate(model, anomaly)))
            normal_mean = sum(row["scores"]["combined"] for row in normal_scores) / len(normal_scores)
            anomaly_mean = sum(row["scores"]["combined"] for row in anomaly_scores) / len(anomaly_scores)
            self.assertGreater(anomaly_mean, normal_mean)
            self.assertTrue(any(row["anomalous"] and row["reasons"] for row in anomaly_scores))
            evidence = {
                "model_id": model["model_id"], "normal_windows": len(normal_scores),
                "controlled_anomaly_windows": len(anomaly_scores),
                "normal_mean_combined": normal_mean, "controlled_anomaly_mean_combined": anomaly_mean,
                "normal_flagged": sum(row["anomalous"] for row in normal_scores),
                "controlled_anomaly_flagged": sum(row["anomalous"] for row in anomaly_scores),
                "note": "Controlled syscall-mix change, not attack-detection accuracy",
            }
            evidence_directory = ROOT / ".local-vm" / ("phase5-evidence-" + uuid.uuid4().hex[:12])
            evidence_directory.mkdir(mode=0o700)
            for role in ("training", "calibration", "held-normal", "held-controlled-anomaly"):
                shutil.copy2(work / (role + ".jsonl"), evidence_directory / (role + ".jsonl"))
            shutil.copy2(path, evidence_directory / "model.json")
            for name, rows in (("normal-scores", normal_scores), ("controlled-anomaly-scores", anomaly_scores)):
                (evidence_directory / (name + ".jsonl")).write_text(
                    "".join(encode(row) + "\n" for row in rows))
            evidence["evidence_directory"] = str(evidence_directory.relative_to(ROOT))
            (ROOT / ".local-vm/phase5-live-results.json").write_text(encode(evidence) + "\n")
            print(encode(evidence))

            # Same syscall schedule, different harmless paths/access: a contextual-only shift.
            contextual = capture("held-controlled-context", "context")
            self.assertEqual([row["features"] for row in normal["windows"]],
                             [row["features"] for row in contextual["windows"]])
            phase6 = ROOT / ".local-vm" / ("phase6-evidence-" + uuid.uuid4().hex[:12])
            phase6.mkdir(mode=0o700)
            for role in ("training", "calibration", "held-normal",
                         "held-controlled-anomaly", "held-controlled-context"):
                shutil.copy2(work / (role + ".jsonl"), phase6 / (role + ".jsonl"))
            manifest = {
                "schema_version": 1, "evidence_kind": "controlled_fixture",
                "workload_id": "detector-fixture",
                "label_protocol": "Explicit run labels; changed context/mix are not attack labels; tails inherit run labels",
                "training": [{"recording": "training.jsonl", "run_id": "train", "label": 0}],
                "calibration": [{"recording": "calibration.jsonl", "run_id": "calibrate", "label": 0}],
                "evaluation": [{"recording": "held-normal.jsonl", "run_id": "normal", "label": 0},
                               {"recording": "held-controlled-context.jsonl", "run_id": "context", "label": 1}],
            }
            manifest_path = phase6 / "manifest-context.json"
            manifest_path.write_text(encode(manifest) + "\n")
            report = compare(manifest_path, phase6 / "context-comparison")
            self.assertEqual(report["window_count"], len(normal["windows"]) + len(contextual["windows"]))
            self.assertEqual(report["metrics"]["A"]["false_positive"], 0)
            self.assertEqual(report["metrics"]["A"]["true_positive"], 0)
            self.assertEqual(report["metrics"]["B"]["false_positive"], 0)
            rows = [json.loads(line) for line in (phase6 / "context-comparison/paired.jsonl").read_text().splitlines()]
            self.assertTrue(all(row["A"]["window_id"] == row["B"]["window_id"] for row in rows))
            context_means = {
                label: sum(row["B"]["scores"]["context"] for row in rows if row["label"] == label) /
                sum(row["label"] == label for row in rows) for label in (0, 1)
            }
            self.assertGreater(context_means[1], context_means[0])
            self.assertTrue(any(reason["kind"] == "context_excess" and reason["events"]
                                for row in rows if row["label"] == 1 for reason in row["B"]["reasons"]))
            for key in ("A", "B"):
                reloaded = load_model(phase6 / ("context-comparison/model-" + key + ".json"))
                replayed = list(evaluate(reloaded, recording(phase6 / "held-controlled-context.jsonl",
                                                            "detector-fixture", key)))
                self.assertEqual(replayed, [row[key] for row in rows if row["label"] == 1])
            manifest["evaluation"][1] = {
                "recording": "held-controlled-anomaly.jsonl", "run_id": "syscall-mix", "label": 1}
            mix_path = phase6 / "manifest-mix.json"
            mix_path.write_text(encode(manifest) + "\n")
            mix_report = compare(mix_path, phase6 / "mix-comparison")
            phase6_result = {
                "evidence_directory": str(phase6.relative_to(ROOT)),
                "context_metrics": report["metrics"], "mix_metrics": mix_report["metrics"],
                "context_latency": report["latency"], "mix_latency": mix_report["latency"],
                "context_score_means": {"normal": context_means[0], "changed": context_means[1]},
                "note": "Paired controlled fixtures only, not production attack-detection accuracy",
            }
            (ROOT / ".local-vm/phase6-live-results.json").write_text(encode(phase6_result) + "\n")
            print(encode(phase6_result))


if __name__ == "__main__":
    unittest.main(verbosity=2)
