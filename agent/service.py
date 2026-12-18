from collections import Counter, deque
import fcntl
import json
import logging
import os
from pathlib import Path
import queue
import signal
import subprocess
import threading
import time
import uuid

from .pipeline import Discovery, MAX_RECORD_BYTES, normalize
from .profiles import Profiles
from .storage import Store


LOG = logging.getLogger(__name__)


class Reader:
    def __init__(self, process, capacity):
        self.process = process
        self.events = queue.Queue(capacity)
        self.lock = threading.Lock()
        self.counts = Counter()
        self.health = {}
        self.diagnostics = deque(maxlen=8)
        self.threads = [threading.Thread(target=self.read_events, daemon=True),
                        threading.Thread(target=self.read_health, daemon=True)]
        for thread in self.threads:
            thread.start()

    def read_events(self):
        sequence = 0
        while True:
            line = self.process.stdout.readline(MAX_RECORD_BYTES + 1)
            if not line:
                return
            sequence += 1
            if len(line) > MAX_RECORD_BYTES or not line.endswith(b"\n"):
                with self.lock:
                    self.counts["invalid_source"] += 1
                LOG.error("Oversized or incomplete collector event")
                if not line.endswith(b"\n"):
                    while line and not line.endswith(b"\n"):
                        line = self.process.stdout.readline(MAX_RECORD_BYTES + 1)
                continue
            try:
                item = (json.loads(line), sequence, time.monotonic_ns())
            except (ValueError, UnicodeError) as error:
                with self.lock:
                    self.counts["invalid_source"] += 1
                LOG.error("Invalid collector JSON: %s", error)
                continue
            try:
                self.events.put_nowait(item)
            except queue.Full:
                with self.lock:
                    self.counts["queue_dropped"] += 1

    def read_health(self):
        while True:
            line = self.process.stderr.readline(MAX_RECORD_BYTES + 1)
            if not line:
                return
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or "health" not in record:
                    raise ValueError("Not a health record")
                with self.lock:
                    self.health = {**record, "observed_ns": time.monotonic_ns()}
            except (ValueError, UnicodeError) as error:
                message = line[:1024].decode(errors="replace").strip()
                LOG.warning("Collector diagnostic (%s): %s", error, message)
                with self.lock:
                    self.diagnostics.append(message)

    def snapshot(self):
        with self.lock:
            return dict(self.counts), dict(self.health), list(self.diagnostics)

    def done(self):
        return all(not thread.is_alive() for thread in self.threads)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                LOG.error("Collector did not stop gracefully; terminating its exact process")
                self.process.kill()
                self.process.wait(timeout=5)
        for thread in self.threads:
            thread.join(timeout=5)
            if thread.is_alive():
                raise RuntimeError("Collector reader did not terminate")
        self.process.stdout.close()
        self.process.stderr.close()


def run_service(args):
    if not 1 <= args.queue_capacity <= 65536 or not 1 <= args.discovery_seconds <= 10:
        raise ValueError("Invalid queue/discovery bounds")
    db_path = Path(args.database)
    db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with (db_path.parent / (db_path.name + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _run(args)


def _run(args):
    store = Store(args.database, args.max_events, args.max_database_bytes)
    profiles = Profiles(store)
    discovery = Discovery()
    session = str(uuid.uuid4())
    counts = Counter()
    stop = threading.Event()
    old_handlers = {}
    process = None
    reader = None
    held = None
    state = "stopped"
    failure = None
    started = time.monotonic()
    last_health = 0
    last_discovery = 0
    previous = store.db.execute("SELECT body FROM metrics WHERE key='health'").fetchone()
    if previous:
        previous = json.loads(previous[0])
        if previous.get("state") in ("running", "starting", "degraded"):
            counts["unclean_previous_session"] += 1
            store.metric("previous_unclean_session", previous)

    def heartbeat(current, reason=None):
        reader_counts, collector, diagnostics = reader.snapshot() if reader else ({}, {}, [])
        value = {
            "state": current, "reason": reason, "session_id": session, "pid": os.getpid(),
            "heartbeat_at": time.time(), "collector": collector,
            "pipeline": dict(counts + Counter(reader_counts)),
            "queue_depth": reader.events.qsize() + (held is not None) if reader else 0,
            "discovery_error": discovery.error, "diagnostics": diagnostics,
        }
        store.metric("health", value)
        store.session(session, value)

    def consume(item, force=False):
        source, sequence, received = item
        if not force and source.get("timestamp_ns", 0) > discovery.latest_ns:
            if time.monotonic_ns() - received < (args.discovery_seconds + 1) * 1_000_000_000:
                return False
        record = normalize(source, session, sequence, received, discovery)
        if store.event(record):
            counts["processed"] += 1
            if record["attribution"]["status"] == "unattributed":
                counts["unattributed"] += 1
            profiles.add(record)
        return True

    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            old_handlers[sig] = signal.signal(sig, lambda *_: stop.set())
        if discovery.refresh():
            store.containers(discovery.containers)
        last_discovery = time.monotonic()
        process = subprocess.Popen([str(Path(args.collector).resolve()),
                                    "--exclude-tgid", str(os.getpid()),
                                    "--parent-pid", str(os.getpid())],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        reader = Reader(process, args.queue_capacity)
        heartbeat("starting")
        while not stop.is_set() and (not args.duration or time.monotonic() - started < args.duration):
            now = time.monotonic()
            if now - last_discovery >= args.discovery_seconds:
                if not discovery.refresh():
                    LOG.error("Docker discovery failed: %s", discovery.error)
                else:
                    store.containers(discovery.containers)
                last_discovery = time.monotonic()
            with store.db:
                for _ in range(128):
                    if held is None:
                        try:
                            held = reader.events.get_nowait()
                        except queue.Empty:
                            break
                    try:
                        if not consume(held):
                            break
                    except (ValueError, TypeError, KeyError) as error:
                        counts["invalid_source"] += 1
                        LOG.error("Event processing failed: %s", error)
                        held = None
                        raise
                    held = None
            profiles.flush_due(time.monotonic_ns())
            if process.poll() is not None:
                raise RuntimeError(f"Collector exited unexpectedly with status {process.returncode}")
            if now - last_health >= 1:
                reader_counts, collector, _ = reader.snapshot()
                reasons = []
                if discovery.error:
                    reasons.append("discovery_failed")
                if not collector or time.monotonic_ns() - collector.get("observed_ns", 0) > 3_000_000_000:
                    reasons.append("collector_heartbeat_stale")
                if any(reader_counts.values()) or counts["unattributed"]:
                    reasons.append("pipeline_loss_or_unattributed")
                if counts["unclean_previous_session"]:
                    reasons.append("unclean_previous_session")
                if any(collector.get(key, 0) for key in
                       ("ringbuf_dropped", "pending_failed", "unmatched_exit", "invalid")):
                    reasons.append("collector_loss")
                state = "degraded" if reasons else "running"
                heartbeat(state, ",".join(reasons) or None)
                with store.db:
                    store.retain()
                last_health = now
            stop.wait(0.02)
        state = "stopped"
    except BaseException as error:
        state = "failed"
        failure = error
        LOG.exception("Agent stopped with an error")
    finally:
        try:
            if reader:
                reader.close()
                discovery.refresh()
                with store.db:
                    while held is not None or not reader.events.empty():
                        if held is None:
                            held = reader.events.get_nowait()
                        consume(held, force=True)
                        held = None
            profiles.flush_all()
            heartbeat(state, str(failure) if failure else None)
        finally:
            store.close()
            for sig, previous in old_handlers.items():
                signal.signal(sig, previous)
    if failure:
        raise failure
