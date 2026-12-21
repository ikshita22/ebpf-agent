import copy
import json
import unittest

from agent.comparison import compare, load_manifest, metrics, paired_results
from agent.context import FEATURES as CONTEXT_FEATURES, GROUPS, categories
from agent.detector import FEATURES, digest, evaluate, fit, load_model, recording, write_model
from agent.storage import encode
import test_detector
from test_engine import source


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = test_detector.DetectorTests(methodName="runTest")
        self.fixtures.setUp()
        self.root = self.fixtures.root

    def tearDown(self):
        self.fixtures.tearDown()

    def dataset(self, name, windows=4, context=False, detector="B"):
        self.fixtures.dataset(name, windows, context=context)
        return recording(self.root / (name + ".jsonl"), "web", detector)

    def manifest(self):
        for name, count, context in (("train", 10, False), ("calibrate", 4, False),
                                     ("normal", 4, False), ("context", 4, True)):
            self.dataset(name, count, context)
        manifest = {
            "schema_version": 1, "evidence_kind": "controlled_fixture", "workload_id": "web",
            "training": [{"recording": "train.jsonl", "run_id": "train", "label": 0}],
            "calibration": [{"recording": "calibrate.jsonl", "run_id": "calibrate", "label": 0}],
            "evaluation": [{"recording": "normal.jsonl", "run_id": "normal", "label": 0},
                           {"recording": "context.jsonl", "run_id": "context", "label": 1}],
        }
        path = self.root / "manifest.json"
        path.write_text(encode(manifest))
        return path, manifest

    def test_bounded_context_and_explicit_missing_unknown_categories(self):
        event = source()
        event["parent_start_ns"] = 1
        values = categories(event)
        self.assertIn("context:file:etc", values)
        self.assertIn("context:access:read", values)
        self.assertIn("context:lineage:parent_before_child", values)
        self.assertEqual(len(values), len(GROUPS))
        self.assertTrue(set(values) <= set(CONTEXT_FEATURES))
        for path, flags, expected in (("/unknown/secret", 1, "other"),
                                      ("relative", 1, "relative"),
                                      ("/etc/config", 3, "truncated"),
                                      ("/etc/config", 0, "missing")):
            event.update(path=path, flags=flags)
            self.assertIn("context:file:" + expected, categories(event))
            self.assertIn("context:access:missing", categories(event))
            self.assertIn("context:lineage:missing", categories(event))
        event.update(flags=1 | 16 | 32, open_flags=3, parent_start_ns=0)
        self.assertIn("context:access:other", categories(event))
        self.assertIn("context:lineage:unknown_time", categories(event))
        event.update(parent_tgid=1, parent_start_ns=100)
        self.assertIn("context:parent:host_init", categories(event))
        self.assertIn("context:lineage:inconsistent", categories(event))
        event.update(type=1)
        self.assertIn("context:file:not_applicable", categories(event))
        self.assertIn("context:access:not_applicable", categories(event))

    def test_context_changes_b_not_a_and_preserves_window_pairing(self):
        training_b = self.dataset("train", 10)
        calibration_b = self.dataset("calibrate")
        b = fit(training_b, calibration_b, "web")
        self.assertEqual(b, fit(training_b, calibration_b, "web"))
        path = self.root / "model-B.json"
        write_model(path, b)
        self.assertEqual(b, load_model(path))
        normal_b = self.dataset("held-out")
        normal_a = recording(self.root / "held-out.jsonl", "web")
        changed_b = self.dataset("held-out", context=True)
        changed_a = recording(self.root / "held-out.jsonl", "web")
        self.assertEqual([row["window_id"] for row in normal_a["windows"]],
                         [row["window_id"] for row in changed_b["windows"]])
        self.assertEqual([row["features"] for row in normal_a["windows"]],
                         [row["features"][:len(FEATURES)] for row in changed_b["windows"]])
        a = fit(recording(self.root / "train.jsonl", "web"),
                recording(self.root / "calibrate.jsonl", "web"), "web")
        self.assertEqual(list(evaluate(a, normal_a)), list(evaluate(a, changed_a)))
        normal_scores = list(evaluate(b, normal_b))
        changed_scores = list(evaluate(b, changed_b))
        self.assertLess(max(row["scores"]["context"] for row in normal_scores),
                        min(row["scores"]["context"] for row in changed_scores))
        self.assertTrue(all(row["anomalous"] and row["scores"]["context"] > 0 for row in changed_scores))
        reasons = [reason for row in changed_scores for reason in row["reasons"]
                   if reason["kind"] == "context_excess"]
        self.assertTrue(reasons)
        self.assertTrue(all(reason["events"] for reason in reasons))
        with self.assertRaisesRegex(ValueError, "schema"):
            list(evaluate(b, changed_a))
        with self.assertRaisesRegex(ValueError, "schemas"):
            fit(training_b, recording(self.root / "calibrate.jsonl", "web"), "web")
        with self.assertRaisesRegex(ValueError, "held out"):
            list(evaluate(b, training_b))

    def test_b_artifact_validates_context_baseline_and_feature_indices(self):
        model = fit(self.dataset("train", 10), self.dataset("calibrate"), "web")
        changed = copy.deepcopy(model)
        changed["baseline"]["context"][0] = 1
        changed.pop("model_id")
        changed["model_id"] = digest(changed)
        path = self.root / "bad.json"
        path.write_text(encode(changed))
        with self.assertRaisesRegex(ValueError, "sum to one"):
            load_model(path)
        changed = copy.deepcopy(model)
        tree = next(tree for tree in changed["forest"]["trees"] if len(tree) > 1)
        tree[0][2] = len(model["feature_schema"]["features"])
        changed.pop("model_id")
        changed["model_id"] = digest(changed)
        path.write_text(encode(changed))
        with self.assertRaisesRegex(ValueError, "forest edges"):
            load_model(path)

    def test_paired_report_persists_models_metrics_labels_and_replay(self):
        path, manifest = self.manifest()
        output = self.root / "comparison"
        report = compare(path, output)
        self.assertEqual(report["window_count"], 8)
        self.assertEqual(report["manifest"], manifest)
        self.assertEqual(report["metrics"]["A"]["false_negative"], 4)
        self.assertEqual(report["metrics"]["A"]["recall"], 0)
        self.assertIsNone(report["metrics"]["A"]["precision"])
        self.assertEqual(report["metrics"]["B"]["recall"], 1)
        self.assertEqual(report["metrics"]["B"]["false_positive_rate"], 0)
        self.assertEqual(report["disagreements"], 4)
        self.assertEqual(report, json.loads((output / "report.json").read_text()))
        paired = [json.loads(line) for line in (output / "paired.jsonl").read_text().splitlines()]
        for key in ("A", "B"):
            model = load_model(output / ("model-" + key + ".json"))
            replayed = list(evaluate(model, recording(self.root / "context.jsonl", "web", key)))
            self.assertEqual(replayed, [row[key] for row in paired if row["label"] == 1])
            self.assertEqual(report["latency"][key]["count"], 8)
            self.assertGreater(report["latency"][key]["p99"], 0)
        with self.assertRaises(FileExistsError):
            compare(path, output)
        _, datasets, labels, run_ids = load_manifest(path)
        a = load_model(output / "model-A.json")
        b = load_model(output / "model-B.json")
        datasets["evaluation"]["B"]["windows"][0]["window_id"] = "wrong"
        with self.assertRaisesRegex(ValueError, "windows"):
            paired_results(a, b, datasets["evaluation"]["A"], datasets["evaluation"]["B"], labels, run_ids)

    def test_manifest_rejects_leakage_and_ambiguous_labels(self):
        path, original = self.manifest()
        for mutation in ("duplicate_run", "shared_session", "boolean_label", "missing_label",
                         "anomalous_training", "one_class", "external_unverified", "empty_role"):
            manifest = copy.deepcopy(original)
            if mutation == "duplicate_run":
                manifest["evaluation"][0]["run_id"] = "train"
            elif mutation == "shared_session":
                manifest["evaluation"][0]["recording"] = "train.jsonl"
            elif mutation == "boolean_label":
                manifest["evaluation"][0]["label"] = True
            elif mutation == "missing_label":
                manifest["evaluation"][0].pop("label")
            elif mutation == "anomalous_training":
                manifest["training"][0]["label"] = 1
            elif mutation == "one_class":
                manifest["evaluation"][1]["label"] = 0
            elif mutation == "external_unverified":
                manifest["evidence_kind"] = "external_reduced_features"
            else:
                manifest["calibration"] = []
            path.write_text(encode(manifest))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                load_manifest(path)
        self.assertFalse((self.root / "comparison").exists())

    def test_metrics_keep_undefined_denominators_null(self):
        self.assertEqual(metrics([1, 0, 0, 1], [True, True, False, False]), {
            "true_positive": 1, "false_positive": 1, "true_negative": 1, "false_negative": 1,
            "precision": .5, "recall": .5, "f1": .5, "false_positive_rate": .5})
        normal = metrics([0], [False])
        self.assertIsNone(normal["precision"])
        self.assertIsNone(normal["recall"])
        self.assertIsNone(normal["f1"])
        self.assertEqual(normal["false_positive_rate"], 0)
        self.assertIsNone(metrics([1], [True])["false_positive_rate"])
        with self.assertRaises(ValueError):
            metrics([True], [False])
        with self.assertRaises(ValueError):
            metrics([0], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
