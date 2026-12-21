"""Offline paired detectors over normalized recordings."""

from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path

from .pipeline import replay
from .storage import encode


SYSCALLS = ("59", "257", "other")
FEATURES = tuple("frequency:" + name for name in SYSCALLS) + tuple(
    "pair:" + left + ":" + right for left in SYSCALLS for right in SYSCALLS
)
WINDOW_EVENTS = 128
WINDOW_NS = 5_000_000_000
MAX_RECORDS = 250000
MAX_WINDOWS = 8192
MAX_MODEL_BYTES = 16 * 1024 * 1024
SCHEMA = {
    "version": 1, "architecture": "x86_64", "features": list(FEATURES),
    "window_events": WINDOW_EVENTS, "window_ns": WINDOW_NS,
    "sequence": "adjacent syscall arrivals per container instance within a window",
}


def feature_schema(detector):
    if detector == "A":
        return SCHEMA
    if detector == "B":
        from .context import FEATURES as CONTEXT_FEATURES
        return {**SCHEMA, "features": [*FEATURES, *CONTEXT_FEATURES],
                "context_encoding": "bounded categories v1; capabilities unavailable"}
    raise ValueError("Detector must be A or B")


def digest(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def bucket(number):
    return str(number) if str(number) in SYSCALLS else "other"


def event_reference(record):
    return {"session_id": record["session_id"], "sequence": record["sequence"],
            "event_id": record["source"]["id"]}


def finalize(records, workload, reason, detector="A"):
    frequencies = Counter()
    pairs = Counter()
    previous = None
    previous_reference = None
    observations = []
    context_counts = Counter()
    for record in records:
        source = record["source"]
        syscall = bucket(source["syscall_nr"])
        pair = None if previous is None else previous + ":" + syscall
        frequencies[syscall] += 1
        if pair is not None:
            pairs[pair] += 1
        previous = syscall
        reference = event_reference(record)
        observations.append({"reference": reference, "syscall": syscall, "pair": pair,
                             "pair_previous": previous_reference})
        if detector == "B":
            from .context import categories
            observed = categories(source)
            observations[-1]["context"] = observed
            context_counts.update(observed)
        previous_reference = reference
    # Frequencies and pair contributions share an observed-syscall denominator.
    vector = [frequencies[name] / len(records) for name in SYSCALLS]
    vector += [pairs[left + ":" + right] / len(records) for left in SYSCALLS for right in SYSCALLS]
    if detector == "B":
        vector += [context_counts[name] / len(records)
                   for name in feature_schema("B")["features"][len(FEATURES):]]
    first, last = records[0], records[-1]
    identity = {"schema": SCHEMA, "workload": workload,
                "instance_id": first["attribution"]["instance_id"],
                "first": event_reference(first), "last": event_reference(last)}
    return {"window_id": digest(identity), "workload_id": workload,
            "session_id": first["session_id"], "instance_id": identity["instance_id"],
            "first": identity["first"], "last": identity["last"],
            "start_ns": first["source"]["timestamp_ns"], "end_ns": last["source"]["timestamp_ns"],
            "event_count": len(records), "close_reason": reason,
            "features": vector, "observations": observations}


def recording(path, workload, detector="A"):
    feature_schema(detector)
    if not workload or len(workload) > 256:
        raise ValueError("A bounded, explicit workload identity is required")
    pending = {}
    windows = []
    sessions = set()
    last_sequences = {}
    ids = set()
    counts = Counter()
    content = hashlib.sha256()

    def close(key, reason):
        windows.append(finalize(pending.pop(key), workload, reason, detector))
        if len(windows) > MAX_WINDOWS:
            raise ValueError("Recording window limit exceeded; split by independent run")

    for record in replay(path):
        counts["records"] += 1
        if counts["records"] > MAX_RECORDS:
            raise ValueError("Recording limit exceeded; split by independent run")
        session = record["session_id"]
        sequence = record["sequence"]
        source = record["source"]
        if sequence <= last_sequences.get(session, 0):
            raise ValueError("Recording arrival sequences must increase within each session")
        if source["id"] < 1 or (session, source["id"]) in ids:
            raise ValueError("Recording event IDs must be positive and unique per session")
        ids.add((session, source["id"]))
        # A dropped queue record breaks all possible syscall pairs in that session.
        if session in last_sequences and sequence != last_sequences[session] + 1:
            counts["arrival_gaps"] += sequence - last_sequences[session] - 1
            for key in list(pending):
                if key[0] == session:
                    close(key, "arrival_gap")
        last_sequences[session] = sequence
        sessions.add(session)
        content.update((encode(record) + "\n").encode())
        attribution = record["attribution"]
        if attribution["status"] != "resolved":
            counts["unattributed"] += 1
            continue
        if attribution["workload_id"] != workload:
            counts["other_workload"] += 1
            continue
        if source["type"] not in (1, 2):
            counts["lifecycle"] += 1
            continue
        key = (session, attribution["instance_id"])
        current = pending.get(key)
        if current and (source["timestamp_ns"] < current[-1]["source"]["timestamp_ns"] or
                        source["timestamp_ns"] - current[0]["source"]["timestamp_ns"] >= WINDOW_NS):
            close(key, "time_boundary")
            current = None
        if current is None:
            if len(pending) >= 128:
                raise ValueError("Concurrent instance limit exceeded")
            current = pending[key] = []
        current.append(record)
        counts["syscalls"] += 1
        if len(current) == WINDOW_EVENTS:
            close(key, "event_limit")
    for key in list(pending):
        close(key, "recording_end")
    if not windows:
        raise ValueError("Recording contains no resolved syscall windows for this workload")
    windows.sort(key=lambda window: (window["session_id"], window["first"]["sequence"]))
    return {"reference": {"path": str(Path(path)), "sha256": content.hexdigest(),
                          "sessions": sorted(sessions), "counts": dict(counts),
                          "window_ids": [window["window_id"] for window in windows]},
            "windows": windows, "detector": detector}


def average_path(samples):
    if samples <= 1:
        return 0.0
    if samples == 2:
        return 1.0
    return 2.0 * (math.log(samples - 1) + 0.5772156649015329) - 2.0 * (samples - 1) / samples


def forest_score(forest, vector):
    depth_sum = 0.0
    # sklearn uses float32 features when traversing fitted trees.
    import struct
    values = [struct.unpack("f", struct.pack("f", value))[0] for value in vector]
    for tree in forest["trees"]:
        index, depth = 0, 0
        while tree[index][0] != -1:
            left, right, feature, threshold, _ = tree[index]
            index = left if values[feature] <= threshold else right
            depth += 1
        depth_sum += depth + average_path(tree[index][4])
    denominator = len(forest["trees"]) * average_path(forest["max_samples"])
    return 2.0 ** (-depth_sum / denominator)


def scores(model, window):
    vector = window["features"]
    baseline = model["baseline"]
    frequency = sum(abs(vector[i] - baseline["frequencies"][i]) for i in range(3)) / 2
    pairs = [observation["pair"] for observation in window["observations"] if observation["pair"] is not None]
    sequence = sum(baseline["pairs"].get(pair, 0) == 0 for pair in pairs) / len(pairs) if pairs else 0.0
    isolation = forest_score(model["forest"], vector)
    measured = {"frequency": frequency, "sequence": sequence, "isolation_forest": isolation}
    if model["detector"] == "B":
        from .context import GROUPS
        measured["context"] = sum(abs(observed - expected) for observed, expected in zip(
            vector[len(FEATURES):], baseline["context"])) / (2 * len(GROUPS))
    measured["combined"] = sum(measured.values()) / len(measured)
    return measured


def fit(training, calibration, workload, seed=42, false_positive_rate=0.05):
    detector = training.get("detector", "A")
    schema = feature_schema(detector)
    if calibration.get("detector", "A") != detector:
        raise ValueError("Training/calibration detector feature schemas differ")
    if type(seed) is not int or not 0 <= seed < 2 ** 32:
        raise ValueError("Seed must be an unsigned 32-bit integer")
    if not math.isfinite(false_positive_rate) or not 0 < false_positive_rate < 1:
        raise ValueError("Calibration false-positive rate must be between 0 and 1")
    overlap = set(training["reference"]["sessions"]) & set(calibration["reference"]["sessions"])
    if overlap:
        raise ValueError("Training and calibration must use disjoint collector sessions")
    if len(training["windows"]) < 8 or len(calibration["windows"]) < 4:
        raise ValueError("At least eight training and four calibration windows are required")
    if any(window["workload_id"] != workload
           for dataset in (training, calibration) for window in dataset["windows"]):
        raise ValueError("Training/calibration workload does not match model")
    try:
        import sklearn
        from sklearn.ensemble import IsolationForest
    except ImportError as error:
        raise RuntimeError("Training requires the optional requirements-detector.txt environment") from error

    matrix = [window["features"] for window in training["windows"]]
    estimator = IsolationForest(n_estimators=64, max_samples=min(128, len(matrix)),
                               random_state=seed, n_jobs=1, contamination="auto")
    estimator.fit(matrix)
    trees = []
    for tree in estimator.estimators_:
        nodes = tree.tree_
        trees.append([[int(nodes.children_left[i]), int(nodes.children_right[i]),
                       int(nodes.feature[i]), float(nodes.threshold[i]), int(nodes.n_node_samples[i])]
                      for i in range(nodes.node_count)])
    pair_counts = Counter(observation["pair"] for window in training["windows"]
                          for observation in window["observations"] if observation["pair"] is not None)
    model = {
        "format_version": 1, "detector": detector, "feature_schema": schema, "workload_id": workload,
        "seed": seed, "sklearn_version": sklearn.__version__,
        "training": training["reference"], "calibration": calibration["reference"],
        "baseline": {"frequencies": [sum(row[i] for row in matrix) / len(matrix) for i in range(3)],
                     "pairs": dict(sorted(pair_counts.items()))},
        "forest": {"trees": trees, "max_samples": int(estimator.max_samples_)},
        "calibration_false_positive_rate": false_positive_rate,
    }
    if detector == "B":
        model["baseline"]["context"] = [
            sum(row[i] for row in matrix) / len(matrix) for i in range(len(FEATURES), len(schema["features"]))
        ]
    # Verify portable JSON traversal against the established implementation.
    verification = matrix + [window["features"] for window in calibration["windows"]]
    expected = -estimator.score_samples(verification)
    if any(abs(forest_score(model["forest"], vector) - float(target)) > 1e-12
           for vector, target in zip(verification, expected)):
        raise RuntimeError("Portable Isolation Forest scores differ from sklearn")
    calibrated = [scores(model, window) for window in calibration["windows"]]
    rank = min(len(calibrated) - 1, math.ceil((len(calibrated) + 1) * (1 - false_positive_rate)) - 1)
    model["thresholds"] = {name: sorted(row[name] for row in calibrated)[rank]
                           for name in calibrated[0]}
    model["model_id"] = digest(model)
    return model


def write_model(path, model):
    body = encode(model) + "\n"
    if len(body) > MAX_MODEL_BYTES:
        raise ValueError("Model exceeds the artifact size limit")
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(body)


def load_model(path):
    with Path(path).open("rb") as stream:
        body = stream.read(MAX_MODEL_BYTES + 1)
    if len(body) > MAX_MODEL_BYTES:
        raise ValueError("Model exceeds the artifact size limit")
    try:
        model = json.loads(body)
        identity = model.pop("model_id")
        if identity != digest(model):
            raise ValueError("Model fingerprint mismatch")
        model["model_id"] = identity
        schema = feature_schema(model["detector"])
        if model["format_version"] != 1 or model["feature_schema"] != schema:
            raise ValueError("Unsupported detector model/schema")
        if not isinstance(model["workload_id"], str) or not model["workload_id"]:
            raise ValueError("Invalid model workload")
        baseline = model["baseline"]
        if len(baseline["frequencies"]) != 3 or any(
                type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1
                for value in baseline["frequencies"]):
            raise ValueError("Invalid frequency baseline")
        if abs(sum(baseline["frequencies"]) - 1) > 1e-8:
            raise ValueError("Frequency baseline must sum to one")
        allowed_pairs = {left + ":" + right for left in SYSCALLS for right in SYSCALLS}
        if not isinstance(baseline["pairs"], dict) or any(
                key not in allowed_pairs or type(value) is not int or value < 1
                for key, value in baseline["pairs"].items()):
            raise ValueError("Invalid pair baseline")
        expected_scores = {"frequency", "sequence", "isolation_forest", "combined"}
        if model["detector"] == "B":
            from .context import GROUPS
            context = baseline["context"]
            if len(context) != len(schema["features"]) - len(FEATURES) or any(
                    type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1
                    for value in context):
                raise ValueError("Invalid context baseline")
            offset = 0
            for values in GROUPS.values():
                if abs(sum(context[offset:offset + len(values)]) - 1) > 1e-8:
                    raise ValueError("Context group baseline must sum to one")
                offset += len(values)
            expected_scores.add("context")
        if set(model["thresholds"]) != expected_scores or any(
                type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1
                for value in model["thresholds"].values()):
            raise ValueError("Invalid model thresholds")
        samples = model["forest"]["max_samples"]
        trees = model["forest"]["trees"]
        if type(samples) is not int or not 8 <= samples <= 128 or len(trees) != 64:
            raise ValueError("Invalid forest dimensions")
        for tree in trees:
            if not isinstance(tree, list) or not 1 <= len(tree) <= 255:
                raise ValueError("Invalid forest tree")
            reached = {0}
            for i, node in enumerate(tree):
                if not isinstance(node, list) or len(node) != 5:
                    raise ValueError("Invalid forest node")
                left, right, feature, threshold, population = node
                if any(type(value) is not int for value in (left, right, feature, population)) or (
                        type(threshold) not in (int, float) or not math.isfinite(threshold)):
                    raise ValueError("Invalid forest node types")
                if not 1 <= population <= samples or i not in reached:
                    raise ValueError("Invalid forest population/reachability")
                if left == right == -1:
                    if feature != -2:
                        raise ValueError("Invalid leaf")
                elif not (i < left < len(tree) and i < right < len(tree) and left != right
                          and left not in reached and right not in reached and 0 <= feature < len(schema["features"])):
                    raise ValueError("Invalid or cyclic forest edges")
                else:
                    reached.update((left, right))
        for role in ("training", "calibration"):
            reference = model[role]
            if not isinstance(reference["sessions"], list) or not reference["sessions"] or any(
                    not isinstance(value, str) or not value for value in reference["sessions"]):
                raise ValueError("Invalid data provenance")
        if set(model["training"]["sessions"]) & set(model["calibration"]["sessions"]):
            raise ValueError("Model training and calibration sessions overlap")
    except (KeyError, TypeError, IndexError, AttributeError) as error:
        raise ValueError("Malformed detector model") from error
    return model


def evaluate(model, dataset):
    if dataset.get("detector", "A") != model["detector"]:
        raise ValueError("Recording feature schema does not match detector model")
    used = set(model["training"]["sessions"]) | set(model["calibration"]["sessions"])
    if used & set(dataset["reference"]["sessions"]):
        raise ValueError("Evaluation sessions must be held out from training and calibration")
    for window in dataset["windows"]:
        if window["workload_id"] != model["workload_id"]:
            raise ValueError("Evaluation workload does not match model")
        measured = scores(model, window)
        baseline = model["baseline"]
        reasons = []
        for i, name in enumerate(SYSCALLS):
            excess = window["features"][i] - baseline["frequencies"][i]
            if excess > 1e-12:
                reasons.append({"kind": "frequency_excess", "syscall": name, "excess": excess,
                                "events": [item["reference"] for item in window["observations"]
                                           if item["syscall"] == name]})
        novel = {}
        for item in window["observations"]:
            if item["pair"] is not None and baseline["pairs"].get(item["pair"], 0) == 0:
                for reference in (item["pair_previous"], item["reference"]):
                    novel[reference["sequence"]] = reference
        if novel:
            reasons.append({"kind": "unseen_sequence", "events": list(novel.values())})
        if measured["isolation_forest"] > model["thresholds"]["isolation_forest"]:
            reasons.append({"kind": "isolation_window_outlier",
                            "scope": "Whole-window evidence, not causal per-event attribution",
                            "events": [item["reference"] for item in window["observations"]]})
        if model["detector"] == "B":
            names = model["feature_schema"]["features"][len(FEATURES):]
            deviations = sorted(
                ((name, value - expected) for name, value, expected in zip(
                    names, window["features"][len(FEATURES):], baseline["context"])
                 if value - expected > 1e-12), key=lambda item: (-item[1], item[0]))
            for name, excess in deviations[:8]:
                reasons.append({"kind": "context_excess", "feature": name, "excess": excess,
                                "events": [item["reference"] for item in window["observations"]
                                           if name in item["context"]]})
        yield {
            "schema_version": 1, "detector": model["detector"], "model_id": model["model_id"],
            **{key: window[key] for key in ("window_id", "workload_id", "session_id", "instance_id",
                                          "first", "last", "start_ns", "end_ns", "event_count", "close_reason")},
            "scores": measured, "thresholds": model["thresholds"],
            "features": dict(zip(model["feature_schema"]["features"], window["features"])),
            "anomalous": measured["combined"] > model["thresholds"]["combined"],
            "exceeded": [key for key, value in measured.items() if value > model["thresholds"][key]],
            "reasons": reasons,
            "explanation_scope": "Exact frequency/sequence evidence; not causal Isolation Forest attribution",
        }
