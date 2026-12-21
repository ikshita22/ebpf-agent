# eBPF Agent: phased implementation plan

## Goal and scope

Build a host-level Linux container runtime security agent with eBPF telemetry,
per-container behavioral profiles, two comparable anomaly detectors, controlled
profile adaptation, and policy-based BPF LSM enforcement. A dashboard exposes the
agent's real state but is not required for protection.

Initial scope: Ubuntu 24.04 on one isolated Linux VM, Docker, cgroup v2, one
documented CPU architecture, and explicitly supported kernel hooks. containerd,
multi-host operation, PostgreSQL, and broad syscall enforcement are deferred.

Retain the proposed stack: C, libbpf/CO-RE, BPF ring buffer, Python,
scikit-learn, FastAPI, SQLite, React, Tailwind CSS, and Recharts.
Behavioral profiling and ML run in user space; observation and supported
enforcement run in the kernel.

This is a plan, not an implementation status report. The public repository is
https://github.com/ikshita22/ebpf-agent, with the local project checkout at
`D:\PROJECTS\ebpf-agent`. Repository and documentation setup do not complete
Phase 0 by themselves.

Current local progress (2026-12-22): the isolated Linux VM passed the
[capability gate](linux-vm.md), and the native sensor/collector passed
[Phase 1 acceptance](phase-1.md). Phases 2-4 now add attributed record/replay,
a durable standalone service, and immutable trusted profiles with explicit
approval; see [acceptance and limitations](phases-2-4.md).
Phase 5 adds a syscall-only offline baseline and Isolation Forest, independent
calibration, safe versioned models, and deterministic recording scores;
see [usage and acceptance](phase-5.md). Phase 6 adds offline contextual Detector B
and paired labeled A/B reports, including an honest negative live-fixture result;
see [comparison and limitations](phase-6.md). Phases 7-11 remain unimplemented.

## Delivery rules

- Implement one phase at a time; stop at its acceptance gate before expanding scope.
- Each phase includes its code, focused tests, directly related documentation,
  and reproducible commands.
- Report completed functionality, evidence, limitations, and blockers honestly.
- No placeholder telemetry presented as live data, invented benchmark values,
  or claimed blocking based only on a policy-map write.
- Kernel-dependent phases require validation on the target Linux VM. Windows
  can support editing and some user-space checks, not kernel acceptance.
- Protection must continue with the dashboard closed or the API unavailable.
- Use only disposable test containers and controlled test fixtures for demonstrations.

## Phase 0 - Repository and Linux capability gate

### Work

- Use the configured repository and existing D-drive coding session; keep local
  project files in `D:\PROJECTS\ebpf-agent`.
- Record kernel version, CPU architecture, BTF availability, cgroup mode,
  Docker configuration, permissions, and installed build dependencies.
- Check kernel BPF/LSM configuration and the active LSM list; Ubuntu release
  alone is insufficient evidence.
- Compile, load, attach, and unload a minimal tracing program and a harmless,
  narrowly scoped LSM probe for the proposed protected operation.
- Establish repeatable VM setup, teardown, and recovery instructions.

### Acceptance

A repeatable capability report proves tracing and the selected BPF LSM hook
can attach. If LSM support is missing, fix the VM configuration and re-check;
do not silently substitute detection-only behavior for blocking.

## Phase 1 - Kernel sensor and native collector

### Work

- Define a versioned event ABI with monotonic timestamps, event IDs, syscall
  identifiers, host PID/TID, parent identity, UID/GID, cgroup ID, and validity flags.
- Begin with execution and file-access telemetry plus process lifecycle events.
  Expand the syscall set deliberately, rather than copying all arguments for all calls.
- Correlate syscall entry and exit by thread identity; clean up incomplete state.
- Copy only bounded, relevant argument data at suitable hooks. Mark truncation,
  unavailable fields, and failed reads explicitly.
- Build the libbpf loader and ring-buffer reader with orderly shutdown.
- Count ring-buffer reservation failures, received events, and collector health.
- Exclude the agent's own activity where appropriate to avoid feedback loops.

### Acceptance

A disposable container generates real execution and file events in the collector.
Results are correlated correctly across concurrent threads, and induced buffer
pressure appears as loss counters rather than silently disappearing.

## Phase 2 - Container attribution and normalized event pipeline

### Work

- Discover Docker containers and map their cgroups to stable container identities.
- Handle start, stop, restart, nested cgroups, process exits, and PID reuse.
- Separate logical workload/profile identity from ephemeral container instances.
- Normalize events for Python, preserving source and enrichment validity.
- Add bounded queues, documented backpressure behavior, and pipeline loss metrics.
- Keep unresolved events explicitly unattributed; do not guess their container.
- Provide record/replay using the same normalized schema for later experiments.

### Acceptance

Events from two simultaneous containers remain correctly separated across a
restart. Unresolved attribution and losses are visible. Replaying a recording
preserves event IDs, ordering metadata, and field validity.

## Phase 3 - Independent agent service and durable storage

### Work

- Run collection and the Python processing engine independently of any web UI.
- Define service lifecycle, shutdown, restart, heartbeat, and degraded-state behavior.
- Separate privileged kernel/map operations from unprivileged API responsibilities.
- Store container state, configuration, incidents, policy audit records, metrics,
  and profile metadata in SQLite with migrations.
- Bound raw event retention and disk usage; do not persist every syscall forever.
- Expose a minimal read-only health/status interface.

### Acceptance

The agent collects events without a browser or API process. Restart behavior,
bounded retention, and degraded status are observable and documented.

## Phase 4 - Trusted behavioral profiling

### Work

- Build per-workload profiles from syscall frequencies, short sequences,
  bounded argument categories, and process relationships.
- Define fixed event/time windows, feature schemas, normalization, and missing-data handling.
- Implement Learning, Active, and Updating states with explicit transitions.
- Version immutable trusted profiles and their training provenance.
- Keep novel behavior in candidate profiles; do not automatically trust it.
- Support explicit promotion, reset, and rollback.

### Acceptance

Two workloads produce distinct persistent profiles. Profiles survive restarts;
reset and rollback behave correctly. Unapproved novel behavior cannot modify
the trusted baseline.

## Phase 5 - Detector A: syscall-only baseline

### Work

- Implement frequency/sequence scoring and a syscall-only Isolation Forest.
- Define window-level scores and map explanations back to contributing events.
- Separate training, threshold calibration, and held-out evaluation.
- Save model version, feature schema, training data references, and thresholds.
- Support deterministic replay with fixed random seeds where applicable.

### Acceptance

Normal and controlled anomalous recordings generate reproducible scores with
interpretable reasons. No argument or lineage features enter Detector A.

## Phase 6 - Detector B and RQ1 comparison harness

### Work

- Add contextual features from executable/path categories, access flags,
  UID/GID, and process lineage; capabilities only where collected reliably.
- Use bounded encodings and explicit handling of unseen or missing categories.
- Run Detector B over the same event/window IDs as Detector A.
- Hold training windows, splits, calibration procedure, and evaluation data comparable.
- Verify LID-DS field availability and labeling before using it. If needed,
  report reduced-feature dataset results separately from live contextual results.

### Acceptance

Produce a paired, labeled A/B report with precision, recall, F1, false-positive
rate, and latency at a documented scoring unit. Split by workload/run/time to
avoid neighboring-window leakage. Report inconclusive or negative results honestly.

## Phase 7 - Risk decisions and incident evidence

### Work

- Combine detector scores with explicit policy conditions and context.
- Support Monitor, Alert, and Active Protection modes.
- Build incidents containing source events, lineage, detector explanations,
  model/profile versions, risk decision, and response state.
- Separate proposed response, policy installation, observed denial, failure,
  expiry, and outcome-unknown states.
- Deduplicate related events without dropping the underlying evidence.

### Acceptance

A controlled suspicious execution produces an explainable incident in Monitor
or Alert mode without blocking. Missing context or an ML score alone cannot
create a permanent broad deny policy.

## Phase 8 - Narrow BPF LSM enforcement and safety

### Work

- Start with one explicitly supported operation, such as access to a protected
  test file through a verified LSM hook.
- Design kernel policy keys from identifiers the enforcement hook can actually
  resolve. Handle file lifetime, container identity, and PID reuse deliberately.
- Install an explicit policy before the protected attempt to demonstrate
  synchronous denial. Use ML-triggered temporary policies only for subsequent operations.
- Preserve earlier LSM errors and never turn another LSM's denial into an allow.
- Add bounded policy maps, monotonic expiry, mode control, emergency disable,
  critical-service safeguards, audit records, and rollback.
- Define restart, stale-policy, and heartbeat failure behavior explicitly:
  no new ML-derived policies during detector failure; temporary entries expire;
  administrator-installed policies retain their documented lifetime.
- Record enforcement telemetry and verify return values. Treat optional process
  termination as separate containment, not proof the triggering action was prevented.

### Acceptance

The protected test operation returns EPERM and its intended side effect does
not occur. Unrelated containers and permitted operations continue normally.
Expiry, emergency disable, rollback, map-capacity errors, and detector loss are
exercised. Protection remains operational with the dashboard/API stopped.

## Phase 9 - Drift detection and controlled adaptation (RQ2)

### Work

- Replay legitimate version updates, traffic changes, and new normal processes.
- Detect changes relative to the trusted baseline and collect candidate updates.
- Require explicit approval for promotion in the first implementation.
- Keep suspected incidents and denied activity out of automatic baseline promotion.
- Compare frozen and adapted profiles on independent labeled post-change runs.
- Preserve previous model/profile versions for regression analysis and rollback.

### Acceptance

Report false-positive behavior before drift, during drift, and after approved
adaptation, alongside attack recall. Demonstrate rejection of a contaminated
candidate and successful rollback. Improvement is an experimental result, not a gate.

## Phase 10 - API and dashboard over real engine state

### Work

- Add authenticated REST operations and bounded WebSocket updates.
- Treat the UI as a control client; validate and audit protection-changing requests.
- Implement overview, containers, profiles, detector comparison, incidents,
  protection controls, and performance/research views.
- Expose start/stop monitoring, mode changes, candidate approval, profile rollback,
  and emergency disable with appropriate authorization and confirmation.
- Show source health, data loss, stale state, and unknown outcomes explicitly.

### Acceptance

Screens display real agent state and recorded evidence. Stopping monitoring
does not stop Docker containers. Closing the browser or stopping the API does
not stop protection; reconnecting refreshes authoritative state.

## Phase 11 - Performance experiments, RQ3, and final demonstration

### Work

- Run repeated experiments with identical VM resources and workload settings:
  agent disabled, monitoring plus detection, and active enforcement.
- Use ApacheBench and sysbench for defined workloads; record warmup, run
  duration, concurrency, dataset/model versions, and environment details.
- Measure agent CPU/memory, application throughput/latency, event rate, queue
  depth, loss counters, and detection latency distributions.
- Measure score-to-policy-installation latency separately from the LSM hook's
  synchronous decision cost and first verified denial after policy activation.
- Define timestamps and clocks precisely; use monotonic clocks for durations.
- Define the CPU-overhead denominator before evaluating the under-5% target.
  Report application performance degradation separately.
- Treat under-10-ms mitigation and under-5% CPU overhead as hypotheses to test,
  not guaranteed outcomes. Include P50/P95/P99, variation, and failures.
- Complete five demonstrations: normal operation, anomalous execution,
  protected-file denial, approved adaptation, and reproducible benchmark results.

### Acceptance

Publish reproducible scripts, raw result files, generated graphs, and an honest
RQ1/RQ2/RQ3 analysis. Claims of prevention are backed by denied operations and
absence of the protected side effect, not merely alerts or successful map updates.

## Dependency order

0 -> 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8 -> 9 -> 10 -> 11

The first real-event milestone is Phase 2. Detection is demonstrable after
Phase 7. Verified protection is demonstrable after Phase 8. The dashboard comes
after the core agent, not before it.

## Inputs required before implementation

1. Repository setup is available: https://github.com/ikshita22/ebpf-agent and
   the authorized local checkout at `D:\PROJECTS\ebpf-agent`.
2. An isolated Ubuntu VM/Linux host for privileged kernel validation, with a
   recovery path and explicit permission for setup or reboot changes when needed.
   The local isolated VM has passed the initial capability checks; any
   replacement environment must be verified independently.

No phase is considered complete merely because its code has been written.
