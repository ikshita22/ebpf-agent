# Phase 1: kernel sensor and native collector

## Supported scope

The initial sensor targets native x86_64 Linux with BTF and libbpf CO-RE.
It observes `execve` and `openat`, plus thread/process fork and exit.
This is not all-syscall coverage: `execveat`, `openat2`, compat/32-bit syscalls,
io_uring, file reads/writes, network activity, and policy enforcement are not
implemented. BPF LSM attachment is verified separately by the Phase 0 probe;
the Phase 1 sensor is observation-only.

## Build and run

Use the isolated [Linux VM](linux-vm.md), not Windows or an unverified host.
Required packages include clang, LLVM, GCC, make, matching bpftool/kernel
tools, libbpf development headers, libelf development headers, zlib development
headers, and pkg-config. Docker and Python 3 are needed for acceptance tests.

From a guest copy of the repository:

```bash
sudo make
sudo .local-vm/build/collector --duration 10 > events.jsonl 2> health.jsonl
sudo make test
```

In the configured VM, the guest copy is `/home/ubuntu/ebpf-agent`.
Its files and build outputs reside inside the virtual disk on D:; the
authoritative Windows checkout remains `D:\PROJECTS\ebpf-agent`.
Guest edits are not automatically synchronized back to that checkout.
Build artifacts are in `.local-vm/build`, excluded from Git.
Keep recordings under `.local-vm` too if they should remain local.

The collector runs until SIGINT/SIGTERM by default. `--duration SECONDS` sets
a bounded run (0 means unlimited). `--cgroup-id ID` optionally selects an
exact cgroup v2 ID; 0 observes all cgroups. This is a raw kernel filter, not
Docker discovery or container attribution. The tests obtain the ID from the
running fixture's cgroup directory inode. Descendant cgroups are not
implicitly included. The collector's own TGID is always excluded.
The Python supervisor also passes `--exclude-tgid PID` to exclude its own
storage activity. `--parent-pid PID` requests termination when that supervisor
dies and rejects a mismatched parent at startup; standalone collection
does not require either option.

`--ring-bytes BYTES` configures a power-of-two ring size from one memory page
through 64 MiB (default 1 MiB). `--poll-delay-ms MILLISECONDS` deliberately
slows the reader for loss experiments; leave it at 0 normally. Do not pipe
unbounded production traffic to slow consumers: stdout backpressure can fill
the ring, and output errors terminate collection with a nonzero exit.

## Event ABI and validity

`include/event.h` defines version 1, a fixed-size 336-byte event record.
The collector rejects unknown record sizes, ABI versions, and event types.
It writes one JSON event per stdout line; libbpf diagnostics and JSON health
records go to stderr. Do not parse every stderr line as JSON.

Every event carries a load-local, globally allocated event ID, a monotonic
timestamp, host TGID/TID, process start time, parent identity/start time,
UID/GID, cgroup ID, and command name. IDs reset on sensor reload; include a
recording/session identity when combining runs. IDs can have gaps under
pressure and need not arrive numerically sorted across CPUs. Timestamps use
kernel monotonic nanoseconds, not wall-clock time; successful syscall events
contain both entry and completion timestamps. Process and parent start times
identify group leaders and help distinguish reused PIDs.

Event types are 1 (exec), 2 (open), 3 (fork), and 4 (exit).
Fork records describe the current parent and carry child TGID, TID, and
group-leader start time. Exit records are per thread, not proof the entire
process has exited. Syscall fields are meaningful only on exec/open events;
child fields are meaningful only on fork events.

| Flag bit | Meaning |
|---|---|
| 0 | Path bytes are available. |
| 1 | Path may be truncated at the 191-byte payload boundary. |
| 2 | The syscall-entry user-memory path read failed. |
| 3 | Syscall return value is available, including negative errno values. |
| 4 | Open arguments (`dirfd`, `open_flags`) were captured. |
| 5 | Parent identity is available. |
| 6 | Path was recovered from the successful exec hook's kernel filename. |

Failed user-memory reads cannot fault pages in from eBPF. A successful exec
therefore retries a missing filename from the scheduler exec hook; bit 2
remains set to preserve the original failure, alongside bits 0 and 6 on
successful recovery. For failed exec/open calls the path may remain unavailable.
A read exactly filling the buffer is conservatively marked possibly truncated.
Paths are observed arguments, not canonical/resolved filesystem identities;
relative paths require `dirfd` context. No argv/environment content is copied.
Non-ASCII path bytes are escaped bytewise as `\u00XX` in JSON; consumers
requiring original bytes must reverse that byte mapping before UTF-8 decoding.

## Correlation, bounds, and shutdown

Entry/exit correlation uses the full host TGID/TID, with a bounded 16,384-entry
hash map. Successful exec is emitted at `sched_process_exec`; it looks up the
old TID so exec from a non-leader thread is correlated across the TID change.
Failed exec and open completion use syscall exit. Interrupted/restarted calls
remain raw kernel syscall observations, not reconstructed application calls;
results can include kernel-internal restart codes such as `-ERESTARTSYS`.
The exit hook removes incomplete state. Replaced entries and exit-abandoned
entries increment `abandoned`; map insertion failure increments `pending_failed`.
There is no silent LRU eviction. Calls still blocked when the collector stops
are reported in the final `pending` count and freed when maps are destroyed.

Health records report `attempted`, `submitted`, `ringbuf_dropped`,
`pending_failed`, `unmatched_exit`, `abandoned`, `pending`, `received`, and
`invalid`. Ring reservation failures increment `ringbuf_dropped`.
`unmatched_exit` can occur when attaching mid-syscall or changing cgroup
membership; it is not guessed into a completed event. Live health snapshots
are approximate under concurrency. During orderly shutdown, hooks detach
first, the ring drains, and the final counters are stable:
`attempted = submitted + ringbuf_dropped` and, with successful output,
`submitted = received`.

No programs/maps are pinned. Failed attachment tears down already attached
links; orderly shutdown detaches all hooks. SIGKILL also closes kernel
references but cannot emit final health or drain buffered records.

## Acceptance evidence

The focused suite uses disposable `alpine:3.21` containers with a statically
compiled fixture; it does not depend on container names being attributed by
the sensor. Pull the fixture image once with `sudo docker pull alpine:3.21`.
Tests check real open/exec/lifecycle events, 640 opens from eight concurrent
threads with distinct path/TID correlation, failed syscalls, unreadable and
long paths, JSON escaping, normal and non-leader-thread exec, incomplete
syscall cleanup, and induced loss with a one-page ring and a delayed reader.
Final shutdown counters must account for submitted and dropped events.

On 2026-12-18, all four acceptance tests passed on the documented local VM.
The local run log is `.local-vm/phase1-acceptance.log` (not committed).

This is functional validation on a single-vCPU development VM, not a
multi-CPU stress benchmark, complete visibility guarantee, or proof of
blocking. Container attribution and normalized replay are provided by the
[phases 2-4 engine](phases-2-4.md), not by the native collector itself.
