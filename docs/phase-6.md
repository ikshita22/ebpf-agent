# Phase 6: contextual Detector B and paired comparison

Detector B and the A/B harness run **offline** on normalized recordings. They
do not change the live service, approve profiles, create incidents, or block
operations. Detector A retains its original 12 syscall-only features, saved
model format, window IDs, and scores. Training uses the optional environment
described in [Phase 5](phase-5.md); saved-model scoring needs only Python's
standard library.

## Context features and missing data

B appends 47 bounded categorical-frequency dimensions to A's 12 dimensions:

| Group | Categories |
|---|---|
| Executable path on exec events | `not_applicable`, `missing`, `truncated`, `relative`, `etc`, `usr`, `bin`, `sbin`, `lib`, `tmp`, `var`, `proc`, `sys`, `dev`, `other` |
| File path on open events | The same 15 categories |
| Open access | `not_applicable`, `missing`, `read`, `write`, `read_write`, `other` |
| UID and GID, separately | `root`, `nonroot` |
| Immediate parent | `missing`, `host_init`, `process` |
| Parent/child start-time relationship | `missing`, `parent_before_child`, `unknown_time`, `inconsistent` |

Each event contributes one category to each group. Frequencies use the total
observed syscall count as denominator, so each group's contributions sum to
one, including missing/not-applicable categories. There is no learned string
vocabulary or unbounded identity encoding.

Path validity/truncation, open-argument validity, and parent validity follow
the native ABI flags. Unrecognized absolute top-level directories map to
`other`; relative paths are not resolved against a guessed working directory.
Access uses the two access-mode bits, not an arbitrary flags vocabulary.
UID/GID are always captured in the current native ABI; numeric identities
collapse to root/nonroot. Missing parent timestamps are distinct from an
absent parent record. Unknown categories do not silently become zero vectors.
Root/nonroot means zero/nonzero sensor IDs, not inferred container-user-namespace
privileges.

These features describe **observed requested paths**, including failed execs,
not canonicalized filesystem objects. The executable group does not supply
the current executable for every open. Different filenames under `/etc`,
different nonroot users, and different parents in the same category collapse
together. Lineage is only the captured immediate-parent relationship, not a
reconstructed ancestry graph. Command names, arguments, full paths, numeric
process IDs, and syscall results are not B feature dimensions.
Capabilities are not collected reliably by this ABI and are explicitly excluded.

## Model, scores, and calibration

B uses a 64-tree Isolation Forest over all 59 dimensions, with the same seed,
sample-count limit, single training job, and portable JSON traversal as A.
It retains A's frequency and sequence components and adds `context`:
for each of the seven groups, take half the L1 distance from the mean normal
training-window distribution, then average the seven distances.

B's `combined` score is the unweighted mean of frequency, sequence, contextual
Isolation Forest, and context distance. A still averages its original three
components. The additional distance is intentional: a forest cannot split a
feature that was constant throughout training, so an unseen category alone
could otherwise go unnoticed. This is a comparison of two detector recipes,
not an isolated causal ablation of forest features.

Both recipes use exactly the same normal training and calibration windows,
requested false-positive rate, seed, quantile rule, and strict greater-than
decision rule. Their frozen numeric thresholds need not match because their
score definitions differ. No evaluation labels enter fitting or calibration.
Few calibration windows and short tails can make thresholds conservative;
the requested calibration rate is not a guaranteed deployment false-positive
rate. Tails are retained, not filtered to improve the result.

B artifacts record detector identity, all feature names, encoding version,
context baselines, training/calibration provenance, forest, and thresholds.
Loading validates each context baseline group's finite probabilities and
unit sum, and validates forest feature indices against the correct schema.
Scoring refuses the wrong detector's feature vectors. Explanations link up to
eight overrepresented context categories to their actual contributing source
events, alongside syscall/sequence and whole-window forest evidence. They are
not causal explanations or proof of an attack.

Train B directly, without changing the existing default A command:

```bash
.local-vm/detector-env/bin/python -m agent detector train \
  --detector B --training .local-vm/train.jsonl \
  --calibration .local-vm/calibrate.jsonl --workload my-workload \
  --model .local-vm/detector-b-v1.json

python3 -m agent detector score \
  --model .local-vm/detector-b-v1.json \
  --recording .local-vm/held-out.jsonl > .local-vm/b-scores.jsonl
```

The scorer selects the schema from the model. Models refuse overwrite.

## Independent labeled runs and paired reports

Create a manifest beside the recordings. Paths are relative to the manifest
directory, or absolute. This example explicitly labels an operator-reviewed
controlled change, not a verified attack:

```json
{
  "schema_version": 1,
  "evidence_kind": "controlled_fixture",
  "workload_id": "my-workload",
  "training": [
    {"recording": "train.jsonl", "run_id": "normal-training-run", "label": 0}
  ],
  "calibration": [
    {"recording": "calibrate.jsonl", "run_id": "normal-calibration-run", "label": 0}
  ],
  "evaluation": [
    {"recording": "normal.jsonl", "run_id": "held-out-normal-run", "label": 0},
    {"recording": "changed.jsonl", "run_id": "held-out-changed-run", "label": 1}
  ]
}
```

Use `live_contextual` only for genuinely labeled live-contextual evidence, not
these controlled fixtures. Every window inherits its recording's explicit
binary run label: zero means normal and one means the declared anomaly/change.
Mixed-label recordings are not supported; collect separately labeled independent
runs instead. The harness does not infer malicious events or manufacture labels
from scores.
Training/calibration labels must be zero; evaluation must include both classes.

```bash
.local-vm/detector-env/bin/python -m agent detector compare \
  --manifest .local-vm/experiment.json \
  --output-directory .local-vm/comparison-v1 \
  --seed 42 --false-positive-rate 0.05
```

The output directory must not already exist. A successful experiment contains
`model-A.json`, `model-B.json`, `paired.jsonl`, and `report.json`. Errors are
reported rather than producing a success-shaped fallback. Interrupted/failed
directories may be partial; do not treat them as completed experiments.
Directories are private and generated artifacts are owner-readable/writable.
Keep recordings, outputs, and optional environments in ignored `.local-vm`
on the D-backed Linux VM; none belong in source control.

Each role permits 1-64 recordings and at most 250,000 records / 8,192 windows.
All runs must have unique declared IDs and disjoint collector sessions,
including across files within the same role. All inputs target the same explicit
workload. Duplicate event IDs, sequence errors, and attribution filtering follow
Phase 5. A/B reads must have identical normalized-content hashes, counts,
sessions, and window IDs; immutable exports are required.

The harness partitions by **entire independent runs/sessions**, never random
neighboring windows. It checks matching train/calibration provenance and exact
evaluation window pairing before scoring. It does not prove that operator-supplied
run IDs are independent or that labels are correct. Do not copy/re-ID a run
across roles. For several workloads, run separate experiments and report them
separately; this is not a cross-workload generalization claim.

`paired.jsonl` preserves each common window ID, label, run ID, source boundaries,
features, score, threshold, decision, explanations, and measured scoring latency.
`report.json` preserves the manifest/fingerprint, per-file content hashes,
sessions, window counts, model IDs, confusion counts, aggregate and per-run
precision/recall/F1/false-positive rate, decision disagreements, and latency
mean/P50/P95/P99. Undefined denominators produce JSON `null`, not invented zeros.
Metrics count **windows**, not events, runs, attacks, or independent samples.
There is no confidence interval or significance claim from correlated windows.

Latency is one monotonic `perf_counter_ns` measurement per window, including
score/explanation construction (and initial evaluation validation), with no
warmup and alternating A/B scoring order. It excludes file IO, feature extraction,
training, serialization, collection delay, and mitigation. It is nondeterministic
and noisy in a one-vCPU VM; it is not end-to-end response latency. Models and score
records replay deterministically, but timing samples/report timing fields do not.

LID-DS has **not** been downloaded or used. Its contextual field availability
and label interpretation remain unverified. No dataset converter or
reduced-feature dataset result is presented; do not substitute missing external
fields with plausible-looking UID/path/lineage values. Verify and document its
actual fields and labels before a separate reduced-feature experiment.

## Acceptance and observed limitations

```bash
sudo make test test-detector
```

The 26 regression/acceptance cases passed in the isolated Linux VM. Focused
tests cover B's bounded missing/unseen encodings, deterministic training and
reload, invalid context artifacts, unchanged A results under context mutation,
same A/B window identities and A feature prefix, split/label rejection, exact
metric denominators, and paired artifact replay. Synthetic unit fixtures show
B can flag a context change A cannot; they are not accuracy evidence.

Real Docker acceptance captures five separate kernel-recorded runs: normal
training, normal calibration, held-out normal, a harmless syscall-mix change,
and a harmless path/access change with **exactly the same syscall vectors**
as normal. Both comparisons use the same trained/calibrated models. Each
evaluation has 13 normal and 13 changed windows, including one-event tails.
Labels are controlled run labels, not attack labels.

| Held-out change | Detector | TP / FP / TN / FN | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|---|---|
| Paths/access only | A | 0 / 0 / 13 / 13 | undefined | 0 | 0 | 0 |
| Paths/access only | B | 0 / 0 / 13 / 13 | undefined | 0 | 0 | 0 |
| Syscall mix | A | 12 / 0 / 13 / 1 | 1 | 0.9231 | 0.96 | 0 |
| Syscall mix | B | 12 / 0 / 13 / 1 | 1 | 0.9231 | 0.96 | 0 |

**No decision-level advantage for B was observed in this live fixture.**
Its mean context distance increased from about 0.04184 to 0.26754 on the
path/access change, but its combined score did not exceed the frozen threshold.
The calibration tail's unusual path/access/pair density raised the conservative
threshold; its B combined threshold was about 0.29502. Neither thresholds nor
tail inclusion were changed after inspecting held-out results.
This is a useful negative result, not evidence that contextual detection
improves attack accuracy.

In that single acceptance replay, context-comparison scoring mean/P95 was
approximately 0.159/0.272 ms for A and 0.378/0.409 ms for B. These are descriptive
offline measurements, not stable performance guarantees. Raw timing samples,
both comparisons, models, manifests, normalized recordings, and summaries are
retained under the directory named by `.local-vm/phase6-live-results.json`.
The full acceptance log is `.local-vm/phase6-acceptance.log`.
Additional CLI checks in `.local-vm/phase6-cli-acceptance.log` verify byte-identical
B fits/replay without ML scoring dependencies, original Phase 5 A artifact
compatibility, rejected session leakage, unchanged paired models/results across
replay, and cleanup of fixture containers and sensor hooks.
