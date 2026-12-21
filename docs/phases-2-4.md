# Phases 2-4: attributed pipeline, durable service, and trusted profiles

These phases add a Python 3 standard-library engine over the Phase 1 collector.
There is no web dependency and no new Python package to install. Detection
models are separate from this engine: [Phase 5](phase-5.md) provides offline
Detector A and [Phase 6](phase-6.md) adds contextual Detector B and paired
comparison. Online risk decisions, enforcement, and a dashboard remain later phases.

## Run and inspect

Use the isolated [Linux VM](linux-vm.md). Build the collector first, then run
from the repository root in the guest:

```bash
sudo make
sudo python3 -m agent --database .local-vm/agent.sqlite3 run
```

SIGINT/SIGTERM stops intake, stops/detaches the collector, drains the bounded
queue, flushes candidate windows, and persists final health. For a finite
development run append `--duration 30`. Only one engine may own a database;
an OS file lock prevents a second supervisor on that database.

Read-only inspection, in another shell with filesystem read access:

```bash
python3 -m agent --database .local-vm/agent.sqlite3 status
python3 -m agent --database .local-vm/agent.sqlite3 profile show WORKLOAD
```

`status` and `profile show` open SQLite in read-only mode. They require no
Docker-socket access, BPF capability, root API, or running browser/server.
There is intentionally no HTTP endpoint in this phase.

## Phase 2: attribution and normalized recording

Discovery polls Docker's CLI every second (configurable from 1 to 10 seconds).
It inspects running containers, obtains the init PID's cgroup v2 membership,
checks the PID's `/proc/PID/stat` start time before and after the cgroup walk,
and maps cgroup inode IDs, including nested cgroups, to container instances.
The host cgroup ancestry must also contain the exact Docker ID or
`docker-ID.scope`; nonstandard layouts without that ownership evidence fail
discovery rather than assigning a potentially reused init PID.
PID identity is not cached for event attribution. Event process identities
also retain the kernel's process start timestamp, so a reused PID is not
treated as the same process by profile sequence tracking.

An event is attributed **only when its monotonic timestamp is bracketed by
consecutive successful snapshots with identical cgroup ownership**. The first
snapshot alone cannot resolve an event. Starting, stopping, restarting,
short-lived containers, disappearing cgroups, unknown host activity, or a
failed discovery can therefore yield explicitly unattributed events.
This intentionally prefers missing attribution to assigning the wrong
container. Polling is not complete coverage of very short-lived containers.
Changing ownership between snapshots is never guessed from a PID or name.

Instance identity is `Docker ID:StartedAt`, including restarts of the same
Docker container. Workload identity is the explicit Docker label
`io.ebpf-agent.workload`, or, if absent, `image:<immutable Docker image ID>`.
Use an explicit stable label to share a profile across legitimate image
updates. Container names, environment variables, and credentials are not
copied into the database. Only IDs, the workload label, init start ticks,
last-observed running state, and observation time are persisted. A failed
discovery does not falsely mark containers stopped; consult discovery health
and observation age.

The version 1 normalized record contains:

| Field | Meaning |
|---|---|
| `schema_version` | Normalized schema version, currently 1. |
| `session_id` | UUID for one collector/engine run. |
| `sequence` | Collector stdout arrival order, including gaps for dropped records. |
| `received_ns` | Host monotonic timestamp when Python read the record. |
| `source` | The original Phase 1 event, including its event ID, timestamps and validity flags. |
| `attribution` | Resolved identities or explicit `unattributed` with a reason. |

Kernel event IDs can be out of order across CPUs. Arrival sequence is not
presented as a total kernel execution order. Monotonic timestamps from different
boots must not be directly compared. JSON validation rejects unsupported ABIs,
invalid field types, and oversized records; records are limited to 16 KiB.

Export the retained normalized records in insertion order, then replay them:

```bash
python3 -m agent --database .local-vm/agent.sqlite3 export .local-vm/recording.jsonl
python3 -m agent replay .local-vm/recording.jsonl > .local-vm/replayed.jsonl
```

Export refuses to overwrite an existing file. Replay validates and emits the
same normalized objects without re-enrichment, generating new IDs, or changing
validity/order metadata. It does not import historical events into trusted
profiles. The export is a consistent snapshot of **retained** raw records,
not a promise to recover records already lost or expired. Session loss/health
summaries remain in SQLite separately.

### Bounds and backpressure

The reader has a drop-newest queue of 2,048 events by default
(`--queue-capacity`, 1-65,536). The consumer can hold one additional event while
waiting for a discovery bracket. Events that cannot be bracketed within the
discovery interval plus one second proceed as unattributed. Eight snapshot
intervals, at most 1,024 containers per poll, and 16,384 cgroup entries per
snapshot bound discovery memory. Exceeding discovery limits clears ownership
and reports failure rather than reusing stale mappings.

The collector retains the existing bounded kernel ring and loss counters.
Python exposes `queue_dropped`, `invalid_source`, `processed`, and `unattributed`,
queue depth, collector counters, diagnostics, and discovery errors in health.
Only the last eight bounded collector diagnostic messages are held in memory;
diagnostics are also logged. Source health is read independently of the event
queue. A slow SQLite/disk consumer can cause visible queue drops; it does not
create a hidden unbounded backlog. Engine and collector TGIDs are excluded
from kernel telemetry to prevent storage feedback loops.

## Phase 3: durable independent service

`deploy/ebpf-agent.service` runs the privileged kernel/collection engine as root,
with a restricted filesystem and Unix-domain networking only. It has no web
API. Read-only operators belong to a separate `ebpf-agent` group; that group is
**not** granted Docker socket access. Profile-changing operations require a
database writer/root operator, not a read-only status client.

To install on a dedicated Linux host, create the system group `ebpf-agent`,
deploy root-owned `agent/` and the built collector under `/opt/ebpf-agent`,
and install the unit under `/etc/systemd/system/ebpf-agent.service`.
The collector must be at `/opt/ebpf-agent/.local-vm/build/collector`.
Do not install an operator-writable Python package under a root service.
Then run:

```bash
sudo systemd-analyze verify /etc/systemd/system/ebpf-agent.service
sudo systemctl daemon-reload
sudo systemctl start ebpf-agent
sudo systemctl status ebpf-agent --no-pager
sudo journalctl -u ebpf-agent --no-pager -n 40
sudo systemctl stop ebpf-agent
```

The local VM has this deployment installed and exercised, but it is left
**stopped and disabled for boot** after acceptance. `enable` is a separate
operator choice. All guest data lives inside its D-drive virtual disk.

SQLite migrations currently use `PRAGMA user_version=2`: v1 creates settings,
containers, events, incidents, policy audit, metrics, profiles, candidates,
windows and profile audit; v2 adds bounded session history. Unknown newer
schema versions are refused. Incidents/policy audit tables establish storage
only; no incidents or enforcement outcomes are fabricated in these phases.

Raw events retain at most 5,000 rows and one hour by default
(`--max-events`, 0-100,000). There are at most 512 diagnostic windows, 1,000
audit/incident rows per table, 128 session summaries, and 2,048 last-seen
container instances; container history expires after one day.
Retention runs during collection, not only on shutdown.
The database has a 64 MiB page cap (`--max-database-bytes`, minimum 4 MiB).
SQLite rollback journaling can temporarily require up to approximately another
database's worth of disk; export files are caller-managed and outside that cap.
Freed pages are reused, not vacuumed on every event. Immutable trusted versions
are never silently deleted to make room. Disk-full or quota errors fail the
engine explicitly and are logged; if disk is full, even final health may be
unwritable, so stale heartbeat plus the service journal are authoritative.

The engine writes health roughly once per second; a read-only client flags
a live-state heartbeat older than five seconds as degraded. Docker CLI
operations have an eight-second timeout, so slow discovery can also produce
stale health. Unattributed records, losses, stale collector heartbeats, and
discovery failures are visible degraded states, not fabricated success.
Ordinary host events outside Docker can make the conservative global pipeline
degraded even while both collector and Docker work.

Unexpected collector termination fails the engine with a nonzero exit.
Systemd restarts failed engines after three seconds, with a five-starts/minute
limit. The collector requests a parent-death signal so it also exits if its
supervisor disappears outside systemd. An interrupted prior session is
explicitly reported after restart. Completed windows/candidates/trusted
versions survive; an unfinished in-memory window can be lost on abrupt death
and is never assumed to have been fully learned. There is no exactly-once
crash recovery or promise of raw-event recovery after loss. Clean shutdown
flushes partial windows, detaches hooks, drains remaining records, and stores
`stopped`. No kernel programs or maps are pinned.

## Phase 4: candidate and immutable trusted profiles

Features use schema version 1. A window ends at 128 observed events or five
seconds; a shutdown flush can produce a shorter window. Backward timestamps
or a new collector session begin a fresh window. Windows are per workload.
Features include event/syscall frequencies, adjacent syscall pairs per
instance/process-start/TID, coarse path categories, open access modes,
success/error/missing results, root/non-root user categories, parent-presence
categories, and thread/process fork relationships. Missing and truncated
paths have explicit categories. No arbitrary path strings become feature
dimensions. Sequence tracking is bounded to 128 process/thread identities
per window; eviction is itself counted.

Counts are normalized by the number of observed events, not by an invented
total of all syscalls on the host. Pair/argument values are contributions per
event, not probabilities that must sum to one across different feature groups.
These are features, **not an anomaly detector**. The sensor still observes
only its documented syscall set. Reordered delivery and data loss can affect
sequences; profiles do not reconstruct missing history.

Workloads begin in `Learning`. All observed windows go into an untrusted
candidate. A trusted version exists only after explicit operator promotion.
New candidate windows then set the state to `Updating`, without modifying the
active trusted version. Promotion sets `Active`; further windows can set
`Updating` again. The active pointer remains usable throughout updating.

```bash
sudo python3 -m agent --database .local-vm/agent.sqlite3 profile promote WORKLOAD \
  --actor local-operator --reason 'Reviewed controlled training run'
sudo python3 -m agent --database .local-vm/agent.sqlite3 profile reject WORKLOAD \
  --actor local-operator --reason 'Candidate includes untrusted activity'
sudo python3 -m agent --database .local-vm/agent.sqlite3 profile rollback WORKLOAD \
  --version 1 --actor local-operator --reason 'Regression in newer baseline'
sudo python3 -m agent --database .local-vm/agent.sqlite3 profile reset WORKLOAD \
  --actor local-operator --reason 'Start a new explicit learning cycle'
```

Promotion creates an immutable version with features, approval actor/reason,
time, feature schema/window settings, event/window counts, bounded session
references, first/last window provenance, and a rolling SHA-256 chain over
window provenance. Each window hashes the normalized observed records.
Raw evidence can expire; a hash does not restore expired data or prove that
training activity was benign. Approval is the operator's trust decision.
SQLite triggers reject trusted-version UPDATE/DELETE. Rollback changes only
the active pointer. Reject discards candidates and returns to Active (or
Learning without an active version). Reset clears the active pointer and
candidate, returns to Learning, and preserves historical trusted versions.
Each transition increments a generation so stale in-flight windows cannot
reintroduce rejected observations, and writes an audit entry.

Bounds are 128 workload profiles, 64 immutable versions per workload, 100,000
candidate windows, 128 candidate source sessions, and 256 feature dimensions.
Exhaustion requires an explicit reset/promotion or database archival as
appropriate; the agent reports an error instead of silently trusting or
discarding history.

## Acceptance

Run `sudo make test` in the VM for Phase 1 regressions, pipeline/storage/profile
unit checks, and real-Docker service checks. Live fixtures create two simultaneous
containers, restart one without mixing identities, export/replay retained
events exactly, produce distinct persistent workload features, restart the
engine, and verify that candidates do not mutate a trusted baseline. Unit
checks cover nested cgroups, PID reuse, queue loss, schema migration, disk
limits, stale health, immutable versions, reset/rejection, and rollback.
Systemd crash restart and unprivileged read-only status are also exercised
on the local VM. These are local functional results, not production-scale
or multi-host guarantees.

On 2026-12-19, all 14 regression/acceptance cases passed, followed by the
deployed systemd lifecycle checks. Local evidence is retained on D: under
`.local-vm/phases234-acceptance.log` and `.local-vm/systemd-acceptance.log`.
