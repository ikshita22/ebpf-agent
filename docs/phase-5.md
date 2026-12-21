# Phase 5: syscall-only Detector A

Detector A is an **offline, per-workload baseline** over Phase 2 normalized
recordings. It provides frequency-shift scoring, short-sequence novelty, and
a scikit-learn Isolation Forest. It does not install policies, create incidents,
automatically approve profiles, or change the running collection service.
Online risk decisions remain a later phase; [Phase 6](phase-6.md) now adds
offline contextual Detector B without changing Detector A's features or scores.

## Optional training environment

The collection service and replay scoring still need only Python's standard
library. Training additionally needs the pinned dependency in
`requirements-detector.txt`. In the isolated Linux VM, from the guest copy:

```bash
python3 -m venv .local-vm/detector-env
.local-vm/detector-env/bin/python -m pip install -r requirements-detector.txt
```

Install `python3-venv` if Ubuntu reports missing ensurepip. The local VM already
has this environment. Packages, recordings, model files, and build artifacts
remain inside its D-drive virtual disk; the authoritative checkout remains
`D:\PROJECTS\ebpf-agent`. Never commit raw recordings or local model artifacts.

## Independent splits and commands

Collect and export separate controlled runs using the Phase 2-4 service.
Use **independent collector sessions** for training, calibration, and held-out
evaluation, with the same explicit workload label across runs.
Training and calibration should contain reviewed normal activity; this command
does not determine whether its input is safe to trust. Do not select thresholds
on the held-out evaluation results.

```bash
.local-vm/detector-env/bin/python -m agent detector train \
  --training .local-vm/train.jsonl \
  --calibration .local-vm/calibrate.jsonl \
  --workload my-workload \
  --model .local-vm/detector-a-v1.json \
  --seed 42 --false-positive-rate 0.05

python3 -m agent detector score \
  --model .local-vm/detector-a-v1.json \
  --recording .local-vm/held-out.jsonl > .local-vm/scores.jsonl
```

Models refuse overwrite: choose a new output filename for each version.
Training needs at least eight syscall windows and calibration at least four.
All sessions in a recording, even ones whose events are filtered out, must
be disjoint across the three roles. Reusing the same session in a different
file is rejected; splitting adjacent windows into different files cannot
bypass that check. Different session IDs are not proof that two workload runs
were genuinely independent: operators must also avoid duplicating data under
new IDs and document experimental splits.

Only resolved events matching the selected workload enter windows.
Unattributed, other-workload, and lifecycle records are counted in the input
reference but do not become features. Duplicate per-session kernel event IDs,
nonincreasing arrival sequences, unknown recording schemas, and invalid source
records are rejected. Recordings must be in collector arrival order, not
re-sorted by kernel event ID.

## Window and feature schema

Feature schema 1 targets the documented native x86_64 sensor. A window is
scoped to one collector session and container instance, and contains at most
128 observed syscall events or five seconds of monotonic event time.
A backward timestamp starts a new window rather than inventing kernel order.
The end of the recording flushes a shorter tail. The five-second boundary
is event-driven; idle gaps emit no empty windows.
Arrival-sequence gaps flush pending windows in that session and are reported
in provenance, so no syscall pair crosses a known queue-loss gap.
This cannot reconstruct unknown kernel loss; consult the recording's session
health and use loss-free controlled runs for experiments.

The 12 fixed feature dimensions are:

- Three syscall-frequency contributions: `59` (execve), `257` (openat), and
  `other` for previously unseen syscall identifiers.
- Nine adjacent-pair contributions over those three buckets.

All contributions are divided by the number of observed syscalls in the window.
Frequency contributions sum to one; pair contributions sum to `(n-1)/n`.
Pairs follow **arrival order within the instance/window**, not causal thread
order. Concurrent threads can interleave. Process IDs, lineage, users,
paths, arguments, open flags, results, command names, and validity flags
do not enter these feature vectors. Identity/timestamps are used only for
workload selection, window boundaries, and source references.

The feature extractor is separate from Phase 4's contextual profiling:
Detector A never copies a Phase 4 candidate's mixed feature dictionary.
Context-only mutations are tested to leave training baselines, forests,
thresholds, and replay scores unchanged.

Each deterministic window ID hashes the window schema, workload and instance
identity, and first/last source references. Output preserves these boundaries,
event count, timestamps, arrival sequences, session ID, and original kernel
event IDs for comparison and explanation. IDs are identifiers, not a claim
that different recordings have byte-identical contents; input content has
separate provenance hashes.

## Scores and calibration

Higher scores mean less like the training baseline:

| Component | Definition |
|---|---|
| `frequency` | Half the L1 distance between the window's three frequencies and the mean normal training window frequencies. |
| `sequence` | Fraction of observed adjacent pairs absent from training; zero if the window contains no pair. |
| `isolation_forest` | Positive isolation anomaly score, equivalent to negated scikit-learn `score_samples`, not its `predict` label. |
| `combined` | Unweighted mean of the three component scores. |

The forest has 64 trees, `max_samples=min(128, training_windows)`, fixed
random seed (default 42), all 12 features, and one training job.
Calibration computes each score on the separate normal calibration windows
and freezes a conservative upper empirical quantile: sorted rank
`ceil((n+1)*(1-alpha))`, capped at `n`, for requested rate `alpha`.
A window is flagged only when its combined score is **strictly greater**
than the frozen combined threshold. Component exceedances are reported
separately. Ties are not flagged.

With four calibration windows the default threshold is simply the maximum.
The requested calibration rate is **not** a guaranteed real false-positive
rate, especially with few or dependent windows. Use substantially more
independent normal runs before drawing accuracy conclusions.
Short tails are scored and explicitly marked; they can differ from full
windows because pair density changes. No partial windows are silently hidden
to improve results.

Explanations include overrepresented syscall buckets and their exact source
event references, and previously unseen pairs with both source endpoints.
An Isolation Forest component exceedance references the whole contributing
window. These are aggregate evidence links, **not causal per-event forest
attributions**. Model decisions are research observations, not proof of an
attack and not permission to block.

## Artifacts, safety, and reproducibility

Models are data-only JSON: versioned format and schema, workload identity,
training/calibration references and canonical normalized-content SHA-256
hashes, source sessions, window IDs/counts, seed, scikit-learn version,
frequency/pair baselines, exported forest trees, and calibrated thresholds.
The content-addressed `model_id` versions the complete artifact.
Timestamps are not injected during training, allowing byte-identical fits
with the same inputs, paths, seed, and dependency environment.

No pickle or joblib model is deserialized. Loading validates the fingerprint,
schema, bounded tree shapes, forward-only child links, numeric ranges and
finite thresholds. A fingerprint detects accidental modification, not a
maliciously replaced model with a recomputed fingerprint; obtain artifacts
only from a trusted training process.
The portable scorer implements tree path lengths including leaf population
correction, with float32 input comparisons matching scikit-learn.
Training explicitly checks its exported scores against scikit-learn on
training and calibration windows. Reload/replay does not need scikit-learn.

One input is limited to 250,000 records, 8,192 windows, and 128 concurrently
buffered instance streams; bounds fail explicitly instead of sampling.
Artifacts are limited to 16 MiB. This is bounded offline processing, not a
streaming/live-model integration. Source reference paths are provenance,
not commands, and model files are created with owner-only permissions.
Model storage is separate from the service database's retention cap; operators
manage their local recording/model/evaluation retention.

## Acceptance and evidence

```bash
sudo make test
sudo make test-detector
```

The optional detector target uses `.local-vm/detector-env/bin/python`;
override `DETECTOR_PYTHON` if needed. The ordinary regression suite does not
require installing the ML environment.

Detector tests cover deterministic repeated fits, model round trips,
unchanged results under contextual/lineage mutations, safe artifact
validation, split leakage rejection, source ordering, queue-gap boundaries,
unknown syscall buckets, and missing attribution. A live Docker fixture
collects four independent real kernel recordings: normal training, normal
calibration, held-out normal, and a controlled change from mostly file opens
to mostly failed execution attempts. All attempts use harmless local fixtures.
Replay must reproduce identical scores, and the controlled-change average
must exceed the normal average with event-linked explanations.

The local VM retains `.local-vm/phase5-acceptance.log` and
`.local-vm/phase5-live-results.json`; the latter names a private
`.local-vm/phase5-evidence-*` directory containing the four normalized
recordings, JSON model, and held-out score outputs. These remain untracked.
This controlled syscall-mix experiment is not an attack corpus, accuracy
benchmark, evidence of contextual detection, or proof of mitigation.

On 2026-12-22, all 20 Phase 1-5 regression/acceptance cases passed, followed by
CLI checks for deterministic repeated training, byte-identical replay without
the optional ML environment, and rejected training-session leakage.
In the controlled live run, zero of 13 normal windows and 12 of 13 changed-mix
windows exceeded the combined threshold. The one-event tail was retained;
these fixture counts are not precision/recall estimates. CLI check evidence
is in `.local-vm/phase5-cli-acceptance.log`.
