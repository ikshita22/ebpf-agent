# eBPF Agent

A host-level Linux container runtime security agent in development. The planned
system combines eBPF telemetry, per-workload behavioral profiling, anomaly
detection, controlled adaptation, and narrow policy-based BPF LSM enforcement.

**Status:** Phases 0-6 have passed their local functional acceptance gates.
The native collector observes `execve`, `openat`, fork, and exit. A standalone
Python service adds conservative Docker/cgroup attribution, bounded recording
and replay, SQLite storage, and per-workload candidate/trusted profiles with
explicit promotion, rejection, reset, and rollback.
Offline Detector A adds syscall-only frequency/sequence and Isolation Forest
scores, independent calibration, versioned models, and deterministic replay.
Offline Detector B adds bounded context features and a paired, labeled A/B
comparison harness reporting accuracy metrics and scoring latency.

Online risk decisions, automated drift evaluation, enforcement, and a dashboard
are not implemented. The controlled live comparison did not show a decision-level
advantage for B; these fixtures are not attack-accuracy benchmarks. Offline anomaly scores
are not proof of an attack, and BPF LSM capability checks are not proof of blocking.

See [Phase 1 build, usage, ABI, and limitations](docs/phase-1.md).
See [phases 2-4 usage, service setup, retention, and profile controls](docs/phases-2-4.md).
See [Phase 5 detector training, calibration, replay, and limitations](docs/phase-5.md).
See [Phase 6 contextual features, paired evaluation, and negative results](docs/phase-6.md).

See the [phased implementation plan](docs/implementation-plan.md) for phases
0-11 and their acceptance gates.

**Initial prerequisite:** An isolated Ubuntu 24.04 Linux VM with Docker and
cgroup v2, a recovery path, and permission for privileged kernel validation.
BTF, tracing, and the selected BPF LSM hook must be verified on each target host.
They have been verified in the local development VM, not in WSL. Windows can
be used for editing, but not kernel acceptance.

See [local Linux VM setup and capability checks](docs/linux-vm.md) for the
isolated D-drive validation environment.
