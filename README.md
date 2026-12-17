# eBPF Agent

A planned host-level Linux container runtime security agent combining eBPF
telemetry, per-workload behavioral profiling, anomaly detection, controlled
adaptation, and narrow policy-based BPF LSM enforcement.

**Status:** Repository and documentation setup only. The agent is not yet
implemented; no implementation phase or Linux capability gate is complete.

See the [phased implementation plan](docs/implementation-plan.md) for phases
0-11 and their acceptance gates.

**Initial prerequisite:** An isolated Ubuntu 24.04 Linux VM with Docker and
cgroup v2, a recovery path, and permission for privileged kernel validation.
BTF, tracing, and the selected BPF LSM hook must be verified on the target host;
Linux capabilities are currently unverified. Windows can be used for editing,
but not kernel acceptance.
