# eBPF Agent

A host-level Linux container runtime security agent in development. The planned
system combines eBPF telemetry, per-workload behavioral profiling, anomaly
detection, controlled adaptation, and narrow policy-based BPF LSM enforcement.

**Status:** The isolated Linux capability gate and Phase 1 sensor acceptance
have passed locally. The native collector observes `execve`, `openat`, fork,
and exit, with versioned events and explicit loss counters. Container
attribution, behavioral detection, adaptation, enforcement, and a dashboard
are not implemented.

See [Phase 1 build, usage, ABI, and limitations](docs/phase-1.md).

See the [phased implementation plan](docs/implementation-plan.md) for phases
0-11 and their acceptance gates.

**Initial prerequisite:** An isolated Ubuntu 24.04 Linux VM with Docker and
cgroup v2, a recovery path, and permission for privileged kernel validation.
BTF, tracing, and the selected BPF LSM hook must be verified on each target host.
They have been verified in the local development VM, not in WSL. Windows can
be used for editing, but not kernel acceptance.

See [local Linux VM setup and capability checks](docs/linux-vm.md) for the
isolated D-drive validation environment.
