import json
import os
from pathlib import Path
import subprocess
import time


MAX_RECORD_BYTES = 16384
MAX_CGROUPS = 16384
SOURCE_FIELDS = (
    "abi_version size id timestamp_ns entry_timestamp_ns process_start_ns "
    "parent_start_ns cgroup_id type flags syscall_nr tgid tid parent_tgid uid gid "
    "result dirfd open_flags child_tgid child_tid child_start_ns"
).split()


def validate_source(source):
    if not isinstance(source, dict):
        raise ValueError("Source must be an object")
    for field in SOURCE_FIELDS:
        value = source.get(field)
        if type(value) is not int or not -(1 << 63) <= value < (1 << 64):
            raise ValueError(f"Invalid source field: {field}")
        if field not in ("result", "dirfd") and value < 0:
            raise ValueError(f"Negative source field: {field}")
    if source["abi_version"] != 1 or source["size"] != 336 or source["type"] not in (1, 2, 3, 4):
        raise ValueError("Unsupported source ABI/size/type")
    for field, maximum in (("path", 191), ("comm", 15)):
        if not isinstance(source.get(field), str) or len(source[field]) > maximum:
            raise ValueError(f"Invalid {field}")
    return source


def validate_record(record):
    if not isinstance(record, dict) or record.get("schema_version") != 1:
        raise ValueError("Unsupported recording schema")
    validate_source(record.get("source"))
    if not isinstance(record.get("session_id"), str) or not record["session_id"]:
        raise ValueError("Missing recording session")
    if type(record.get("sequence")) is not int or record["sequence"] < 1:
        raise ValueError("Invalid ordering sequence")
    if type(record.get("received_ns")) is not int or record["received_ns"] < 0:
        raise ValueError("Invalid receive timestamp")
    attribution = record.get("attribution")
    if not isinstance(attribution, dict) or attribution.get("status") not in ("resolved", "unattributed"):
        raise ValueError("Invalid attribution")
    if attribution["status"] == "resolved":
        for field in ("container_id", "instance_id", "workload_id"):
            if not isinstance(attribution.get(field), str) or not attribution[field]:
                raise ValueError(f"Invalid attribution {field}")
    return record


def replay(path):
    with Path(path).open(encoding="utf-8") as stream:
        while True:
            line = stream.readline(MAX_RECORD_BYTES + 1)
            if not line:
                return
            if len(line.encode("utf-8")) > MAX_RECORD_BYTES:
                raise ValueError("Oversized recording line")
            yield validate_record(json.loads(line))


def docker(*arguments):
    result = subprocess.run(
        ["docker", *arguments], capture_output=True, text=True, timeout=8, check=True
    )
    return result.stdout


def process_cgroup(pid, proc=Path("/proc")):
    directory = proc / str(pid)
    before = (directory / "stat").read_text()
    start = before.rsplit(")", 1)[1].split()[19]
    lines = (directory / "cgroup").read_text().splitlines()
    membership = next((line[3:] for line in lines if line.startswith("0::")), None)
    after = (directory / "stat").read_text()
    if before.rsplit(")", 1)[1].split()[19] != after.rsplit(")", 1)[1].split()[19]:
        raise ValueError("Container PID was reused during discovery")
    if membership is None:
        raise ValueError("cgroup v2 membership unavailable")
    return membership, start


class Discovery:
    """Only attribute events bracketed by matching, consecutive snapshots."""

    def __init__(self, command=docker, cgroup_root=Path("/sys/fs/cgroup"), proc=Path("/proc")):
        self.command = command
        self.root = cgroup_root
        self.proc = proc
        self.snapshot = {}
        self.previous_ns = None
        self.intervals = []
        self.latest_ns = 0
        self.containers = []
        self.error = "Discovery has not run"

    def refresh(self):
        try:
            ids = self.command("ps", "-q", "--no-trunc").split()
            if len(ids) > 1024:
                raise ValueError("Container discovery limit exceeded")
            items = json.loads(self.command("inspect", *ids)) if ids else []
            snapshot = {}
            containers = []
            for item in items:
                if not item["State"]["Running"]:
                    continue
                pid = item["State"]["Pid"]
                try:
                    membership, start = process_cgroup(pid, self.proc)
                    owners = Path(membership).parts
                    if item["Id"] not in owners and ("docker-" + item["Id"] + ".scope") not in owners:
                        raise ValueError("Init PID cgroup does not prove Docker container ownership")
                    directory = (self.root / membership.lstrip("/")).resolve()
                    if not directory.is_relative_to(self.root.resolve()):
                        raise ValueError("Container cgroup escapes cgroup root")
                    identity = {
                        "container_id": item["Id"],
                        "instance_id": item["Id"] + ":" + item["State"]["StartedAt"],
                        "workload_id": (item["Config"].get("Labels") or {}).get(
                            "io.ebpf-agent.workload", "image:" + item["Image"]),
                        "pid_start_ticks": start,
                    }
                    if not identity["workload_id"] or len(identity["workload_id"]) > 256:
                        raise ValueError("Invalid workload identity label")
                    nodes = []
                    for parent, directories, _ in os.walk(directory, onerror=self._walk_error):
                        nodes.append(Path(parent))
                        if len(nodes) + len(snapshot) > MAX_CGROUPS:
                            raise ValueError("Cgroup discovery limit exceeded")
                    mappings = {node.stat().st_ino: identity for node in nodes}
                    # Check again after walking to avoid racing init PID replacement.
                    if process_cgroup(pid, self.proc) != (membership, start):
                        raise ValueError("Container identity changed during discovery")
                except (FileNotFoundError, ProcessLookupError):
                    continue
                for key, value in mappings.items():
                    if key in snapshot and snapshot[key] != value:
                        raise ValueError("Ambiguous cgroup ownership")
                    snapshot[key] = value
                containers.append(identity)
            now = time.monotonic_ns()
            if self.previous_ns is not None:
                stable = {key: value for key, value in snapshot.items()
                          if self.snapshot.get(key) == value}
                self.intervals.append((self.previous_ns, now, stable))
            self.intervals = self.intervals[-8:]
            self.snapshot = snapshot
            self.previous_ns = self.latest_ns = now
            self.containers = containers
            self.error = None
            return True
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            self.error = f"{type(error).__name__}: {error}"
            self.snapshot = {}
            self.previous_ns = None
            self.intervals = []
            self.containers = []
            return False

    @staticmethod
    def _walk_error(error):
        raise error

    def resolve(self, source):
        timestamp = source["timestamp_ns"]
        for start, end, identities in reversed(self.intervals):
            if start <= timestamp <= end:
                identity = identities.get(source["cgroup_id"])
                if identity is not None:
                    return {"status": "resolved", **identity}
                break
        return {"status": "unattributed", "reason": self.error or "no_stable_cgroup_interval"}


def normalize(source, session, sequence, received_ns, discovery):
    validate_source(source)
    return {
        "schema_version": 1,
        "session_id": session,
        "sequence": sequence,
        "received_ns": received_ns,
        "source": source,
        "attribution": discovery.resolve(source),
    }
