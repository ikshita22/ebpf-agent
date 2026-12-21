"""Paired, session-disjoint Detector A/B evaluation."""

from collections import Counter
import json
import math
import os
from pathlib import Path
import statistics
import time

from .detector import MAX_RECORDS, MAX_WINDOWS, digest, evaluate, fit, recording, write_model
from .storage import encode


def metrics(labels, predictions):
    if not labels or len(labels) != len(predictions):
        raise ValueError("Metrics require paired nonempty labels and decisions")
    if any(type(value) is not int or value not in (0, 1) for value in labels):
        raise ValueError("Labels must be integer 0 (normal) or 1 (anomaly)")
    if any(type(value) is not bool for value in predictions):
        raise ValueError("Predictions must be Boolean")
    tp = sum(label == 1 and predicted for label, predicted in zip(labels, predictions))
    fp = sum(label == 0 and predicted for label, predicted in zip(labels, predictions))
    tn = sum(label == 0 and not predicted for label, predicted in zip(labels, predictions))
    fn = sum(label == 1 and not predicted for label, predicted in zip(labels, predictions))
    return {
        "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
    }


def latency_summary(durations):
    ordered = sorted(durations)
    if not ordered or any(type(value) is not int or value < 0 for value in ordered):
        raise ValueError("Latency samples must be nonempty monotonic durations")
    return {
        "unit": "nanoseconds", "count": len(ordered), "mean": statistics.mean(ordered),
        **{name: ordered[min(len(ordered) - 1, math.ceil(len(ordered) * percentile) - 1)]
           for name, percentile in (("p50", .5), ("p95", .95), ("p99", .99))},
    }


def paired_results(model_a, model_b, data_a, data_b, labels, run_ids):
    if model_a["detector"] != "A" or model_b["detector"] != "B":
        raise ValueError("Comparison requires Detector A and Detector B models")
    if (model_a["seed"] != model_b["seed"] or
            model_a["calibration_false_positive_rate"] != model_b["calibration_false_positive_rate"]):
        raise ValueError("Paired models must use matching seed and calibration procedure")
    for role in ("training", "calibration"):
        if model_a[role] != model_b[role]:
            raise ValueError("Paired models must use the exact same training/calibration inputs")
    if len(labels) != len(data_a["windows"]) or len(run_ids) != len(labels):
        raise ValueError("Labels/run IDs must match evaluation windows")
    if (data_a["reference"] != data_b["reference"] or
            [window["window_id"] for window in data_a["windows"]] !=
            [window["window_id"] for window in data_b["windows"]]):
        raise ValueError("Paired evaluation windows or inputs differ")
    # Validate labels before scoring; undefined denominators remain null.
    metrics(labels, [False] * len(labels))
    rows = []
    latencies = {"A": [], "B": []}
    iterators = {"A": iter(evaluate(model_a, data_a)), "B": iter(evaluate(model_b, data_b))}
    for index, (label, run_id) in enumerate(zip(labels, run_ids)):
        scores = {}
        # Alternate order to avoid always giving one model the warm-cache slot.
        for detector in (("A", "B") if index % 2 == 0 else ("B", "A")):
            start = time.perf_counter_ns()
            scores[detector] = next(iterators[detector])
            elapsed = time.perf_counter_ns() - start
            latencies[detector].append(elapsed)
        if scores["A"]["window_id"] != scores["B"]["window_id"]:
            raise ValueError("Scored window pairing mismatch")
        rows.append({"window_id": scores["A"]["window_id"], "run_id": run_id, "label": label,
                     "A": scores["A"], "B": scores["B"],
                     "latency_ns": {key: value[-1] for key, value in latencies.items()}})
    summaries = {key: metrics(labels, [row[key]["anomalous"] for row in rows]) for key in ("A", "B")}
    runs = {}
    for run_id in sorted(set(run_ids)):
        selected = [row for row in rows if row["run_id"] == run_id]
        runs[run_id] = {"windows": len(selected), **{
            key: metrics([row["label"] for row in selected], [row[key]["anomalous"] for row in selected])
            for key in ("A", "B")}}
    return rows, {
        "metrics": summaries, "per_run": runs,
        "latency": {key: latency_summary(value) for key, value in latencies.items()},
        "disagreements": sum(row["A"]["anomalous"] != row["B"]["anomalous"] for row in rows),
        "conclusion": "Descriptive paired results only; no general improvement or significance claim",
    }


def load_manifest(path):
    path = Path(path)
    with path.open("rb") as stream:
        body = stream.read(1024 * 1024 + 1)
    if len(body) > 1024 * 1024:
        raise ValueError("Comparison manifest exceeds 1 MiB")
    manifest = json.loads(body)
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Unsupported comparison manifest")
    if manifest.get("evidence_kind") not in ("controlled_fixture", "live_contextual"):
        raise ValueError("Manifest must explicitly distinguish controlled fixtures from live-contextual evidence")
    workload = manifest.get("workload_id")
    if not isinstance(workload, str) or not workload or len(workload) > 256:
        raise ValueError("Explicit workload required")
    run_ids = set()
    sessions = set()
    datasets = {}
    labels = []
    evaluation_runs = []
    for role in ("training", "calibration", "evaluation"):
        entries = manifest.get(role)
        if not isinstance(entries, list) or not 1 <= len(entries) <= 64:
            raise ValueError(f"Manifest requires 1-64 {role} recordings")
        by_detector = {key: [] for key in ("A", "B")}
        references = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Manifest entry must be an object")
            run_id, label = entry.get("run_id"), entry.get("label")
            if not isinstance(run_id, str) or not run_id or len(run_id) > 128 or run_id in run_ids:
                raise ValueError("Every recording must declare a unique independent run ID")
            if type(label) is not int or label not in (0, 1) or (role != "evaluation" and label != 0):
                raise ValueError("Explicit binary labels required; training/calibration must be normal")
            if not isinstance(entry.get("recording"), str) or not entry["recording"]:
                raise ValueError("Manifest recording path required")
            source = (path.parent / entry["recording"]).resolve()
            a = recording(source, workload, "A")
            b = recording(source, workload, "B")
            if a["reference"] != b["reference"]:
                raise ValueError("Recording changed between paired reads; use immutable exports")
            if sessions & set(a["reference"]["sessions"]):
                raise ValueError("Recordings/splits must not share collector sessions")
            sessions.update(a["reference"]["sessions"])
            run_ids.add(run_id)
            reference = {**a["reference"], "run_id": run_id, "label": label}
            references.append(reference)
            if sum(item["counts"]["records"] for item in references) > MAX_RECORDS:
                raise ValueError("Comparison split record limit exceeded")
            by_detector["A"].extend(a["windows"])
            by_detector["B"].extend(b["windows"])
            if len(by_detector["A"]) > MAX_WINDOWS:
                raise ValueError("Comparison split window limit exceeded")
            if role == "evaluation":
                labels.extend([label] * len(a["windows"]))
                evaluation_runs.extend([run_id] * len(a["windows"]))
        counts = Counter()
        for reference in references:
            counts.update(reference["counts"])
        reference = {"split": role, "files": references, "counts": dict(counts),
                     "sessions": sorted({session for item in references for session in item["sessions"]}),
                     "window_ids": [window["window_id"] for window in by_detector["A"]]}
        datasets[role] = {key: {"reference": reference, "windows": windows, "detector": key}
                          for key, windows in by_detector.items()}
    if set(labels) != {0, 1}:
        raise ValueError("Paired evaluation requires both normal and anomalous labeled runs")
    return manifest, datasets, labels, evaluation_runs


def compare(manifest_path, output_directory, seed=42, false_positive_rate=.05):
    manifest, datasets, labels, run_ids = load_manifest(manifest_path)
    output = Path(output_directory)
    output.mkdir(mode=0o700)  # Refuse overwriting an earlier experiment.
    models = {
        key: fit(datasets["training"][key], datasets["calibration"][key],
                 manifest["workload_id"], seed, false_positive_rate)
        for key in ("A", "B")
    }
    rows, summary = paired_results(models["A"], models["B"],
                                   datasets["evaluation"]["A"], datasets["evaluation"]["B"],
                                   labels, run_ids)
    for key, model in models.items():
        write_model(output / ("model-" + key + ".json"), model)
    report = {
        "schema_version": 1, "evidence_kind": manifest["evidence_kind"],
        "workload_id": manifest["workload_id"], "manifest": manifest,
        "manifest_sha256": digest(manifest), "scoring_unit": "one paired observed-syscall window",
        "window_count": len(rows), "models": {key: model["model_id"] for key, model in models.items()},
        "labeling_unit": "Each window inherits its recording's explicit run label; no inferred attack labels",
        "splits": {role: value["A"]["reference"] for role, value in datasets.items()},
        "latency_scope": "offline score and explanations per window; excludes IO, extraction and training; not mitigation latency",
        "latency_method": "perf_counter_ns; single replay pass; alternating A/B order; no warmup",
        "capabilities": "not collected; excluded from Detector B",
        "external_dataset": "LID-DS not used; field/label availability unverified; no reduced-feature adapter",
        **summary,
    }
    for name, records in (("paired.jsonl", rows), ("report.json", [report])):
        descriptor = os.open(output / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            for record in records:
                stream.write(encode(record) + "\n")
    return report
