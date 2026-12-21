import copy
import json
from pathlib import Path
import tempfile
import unittest

from agent.detector import (
    FEATURES, digest, evaluate, fit, forest_score, load_model, recording, write_model,
)
from agent.storage import encode
from test_engine import record


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()

    def dataset(self, name, windows=10, anomalous=False, context=False):
        path = self.root / (name + ".jsonl")
        with path.open("w") as stream:
            for index in range(windows * 128):
                event = record(index + 1)
                event["session_id"] = name
                source = event["source"]
                source["timestamp_ns"] = index * 1000 + 100
                source["entry_timestamp_ns"] = index * 1000 + 99
                is_exec = (index % 8 < 6) if anomalous else index % (16 + index // 128 % 4) == 0
                source["type"] = 1 if is_exec else 2
                source["syscall_nr"] = 59 if is_exec else 257
                if context:
                    source.update(path="/tmp/completely-different", comm="changed",
                                  parent_tgid=123456, parent_start_ns=9, uid=1234, gid=42,
                                  open_flags=999, result=-1, dirfd=5, flags=0,
                                  tgid=77, tid=index + 80, process_start_ns=123)
                stream.write(encode(event) + "\n")
        return recording(path, "web")

    def trained(self):
        return fit(self.dataset("train"), self.dataset("calibrate", 4), "web")

    def test_reproducible_reload_explanations_and_context_exclusion(self):
        training = self.dataset("train")
        calibration = self.dataset("calibrate", 4)
        first = fit(training, calibration, "web")
        second = fit(training, calibration, "web")
        self.assertEqual(first, second)
        model_path = self.root / "model.json"
        write_model(model_path, first)
        with self.assertRaises(FileExistsError):
            write_model(model_path, first)
        reloaded = load_model(model_path)
        normal = self.dataset("held-out", 4)
        output = list(evaluate(reloaded, normal))
        self.assertEqual(output, list(evaluate(reloaded, recording(self.root / "held-out.jsonl", "web"))))
        altered = self.dataset("held-out", 4, context=True)
        self.assertEqual([window["features"] for window in normal["windows"]],
                         [window["features"] for window in altered["windows"]])
        self.assertEqual(output, list(evaluate(reloaded, altered)))
        altered_model = fit(self.dataset("train", context=True),
                            self.dataset("calibrate", 4, context=True), "web")
        for component in ("baseline", "forest", "thresholds"):
            self.assertEqual(first[component], altered_model[component])
        anomalous = list(evaluate(reloaded, self.dataset("controlled-anomaly", 4, anomalous=True)))
        self.assertGreater(min(row["scores"]["combined"] for row in anomalous),
                           max(row["scores"]["combined"] for row in output))
        self.assertTrue(all(row["anomalous"] and row["reasons"] for row in anomalous))
        self.assertTrue(all(reason["events"] for row in anomalous for reason in row["reasons"]))
        self.assertTrue(all(key.startswith(("frequency:", "pair:")) for key in FEATURES))
        self.assertEqual(forest_score(first["forest"], [0] * len(FEATURES)),
                         forest_score(reloaded["forest"], [0] * len(FEATURES)))

    def test_disjoint_sessions_and_wrong_workload_rejected(self):
        training = self.dataset("same")
        with self.assertRaisesRegex(ValueError, "disjoint"):
            fit(training, training, "web")
        model = self.trained()
        with self.assertRaisesRegex(ValueError, "held out"):
            list(evaluate(model, self.dataset("train")))
        with self.assertRaisesRegex(ValueError, "held out"):
            list(evaluate(model, self.dataset("calibrate", 4)))
        wrong = self.dataset("evaluation")
        wrong["windows"][0]["workload_id"] = "different"
        with self.assertRaisesRegex(ValueError, "workload"):
            list(evaluate(model, wrong))
        with self.assertRaisesRegex(ValueError, "eight training"):
            fit(self.dataset("small", 2), self.dataset("calibrate", 4), "web")

    def test_recording_order_ids_and_gaps(self):
        dataset = self.dataset("windows", 2)
        self.assertEqual(len(dataset["windows"]), 2)
        path = self.root / "windows.jsonl"
        records = [json.loads(line) for line in path.read_text().splitlines()]
        records[1]["sequence"] = 1
        path.write_text("\n".join(encode(event) for event in records) + "\n")
        with self.assertRaisesRegex(ValueError, "sequences"):
            recording(path, "web")
        records[1]["sequence"] = 2
        records[1]["source"]["id"] = 1
        path.write_text("\n".join(encode(event) for event in records) + "\n")
        with self.assertRaisesRegex(ValueError, "unique"):
            recording(path, "web")
        self.dataset("windows", 2)
        records = [json.loads(line) for line in path.read_text().splitlines()]
        del records[10]
        path.write_text("\n".join(encode(event) for event in records) + "\n")
        broken = recording(path, "web")
        self.assertEqual(broken["reference"]["counts"]["arrival_gaps"], 1)
        self.assertEqual(broken["windows"][0]["close_reason"], "arrival_gap")

    def test_time_boundaries_unknown_syscalls_and_unattributed_records(self):
        self.dataset("boundary", 1)
        path = self.root / "boundary.jsonl"
        records = [json.loads(line) for line in path.read_text().splitlines()]
        records[0]["attribution"] = {"status": "unattributed", "reason": "fixture"}
        records[1]["source"]["syscall_nr"] = 9999
        for event in records[64:]:
            event["source"]["timestamp_ns"] += 5_000_000_000
        path.write_text("\n".join(encode(event) for event in records) + "\n")
        dataset = recording(path, "web")
        self.assertEqual(dataset["reference"]["counts"]["unattributed"], 1)
        self.assertEqual(len(dataset["windows"]), 2)
        self.assertEqual(dataset["windows"][0]["event_count"], 63)
        self.assertEqual(dataset["windows"][0]["close_reason"], "time_boundary")
        self.assertEqual(dataset["windows"][0]["observations"][0]["syscall"], "other")
        self.assertIsNone(dataset["windows"][1]["observations"][0]["pair"])

    def test_bad_artifacts_and_parameters_rejected(self):
        model = self.trained()
        path = self.root / "model.json"
        write_model(path, model)
        changed = copy.deepcopy(model)
        changed["thresholds"]["combined"] = 0
        path.write_text(encode(changed))
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            load_model(path)
        # A recomputed fingerprint does not permit malformed executable graphs.
        changed = copy.deepcopy(model)
        tree = changed["forest"]["trees"][0]
        tree[0][0] = 0
        changed.pop("model_id")
        changed["model_id"] = digest(changed)
        path.write_text(encode(changed))
        with self.assertRaises(ValueError):
            load_model(path)
        training = self.dataset("train")
        calibration = self.dataset("calibrate", 4)
        for rate in (0, 1, float("nan")):
            with self.assertRaises(ValueError):
                fit(training, calibration, "web", false_positive_rate=rate)


if __name__ == "__main__":
    unittest.main(verbosity=2)
