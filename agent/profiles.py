from collections import Counter, OrderedDict
import hashlib
import json
import time

from .storage import encode


WINDOW_EVENTS = 128
WINDOW_NS = 5_000_000_000
MAX_WORKLOADS = 128
MAX_PROCESSES = 128
MAX_FEATURES = 256


def path_category(source):
    if not source["flags"] & 1:
        return "missing"
    if source["flags"] & 2:
        return "truncated"
    path = source["path"]
    if not path.startswith("/"):
        return "relative"
    top = path.split("/", 2)[1]
    return top if top in {"etc", "usr", "bin", "sbin", "lib", "tmp", "var", "proc", "sys", "dev"} else "other"


def empty_candidate(generation):
    return {"schema_version": 1, "generation": generation,
            "window_event_limit": WINDOW_EVENTS, "window_time_limit_ns": WINDOW_NS,
            "windows": 0, "events": 0,
            "counts": {}, "sessions": [], "first": None, "last": None}


class Profiles:
    def __init__(self, store):
        self.store = store
        self.windows = {}

    def add(self, record):
        attribution = record["attribution"]
        if attribution["status"] != "resolved":
            return
        workload = attribution["workload_id"]
        source = record["source"]
        db = self.store.db
        row = db.execute("SELECT generation FROM profiles WHERE workload=?", (workload,)).fetchone()
        if row is None:
            if db.execute("SELECT count(*) FROM profiles").fetchone()[0] >= MAX_WORKLOADS:
                raise ValueError("Workload limit reached; explicit operator cleanup required")
            with db:
                db.execute("INSERT INTO profiles(workload,state) VALUES (?,'Learning')", (workload,))
            generation = 1
        else:
            generation = row[0]
        current = self.windows.get(workload)
        if current and (current["generation"] != generation or
                        record["session_id"] != current["session"] or
                        source["timestamp_ns"] < current["last_ns"] or
                        source["timestamp_ns"] - current["start_ns"] >= WINDOW_NS):
            self.flush(workload)
            current = None
        if current is None:
            current = {"generation": generation, "session": record["session_id"],
                       "start_ns": source["timestamp_ns"], "last_ns": source["timestamp_ns"],
                       "events": 0, "counts": Counter(), "previous": OrderedDict(),
                       "digest": hashlib.sha256(),
                       "first_sequence": record["sequence"], "last_sequence": record["sequence"]}
            self.windows[workload] = current
        current["events"] += 1
        current["digest"].update(encode(record).encode())
        current["last_ns"] = source["timestamp_ns"]
        current["last_sequence"] = record["sequence"]
        counts = current["counts"]
        kind = str(source["type"])
        counts["event:" + kind] += 1
        if source["type"] in (1, 2):
            syscall = str(source["syscall_nr"]) if source["syscall_nr"] in (59, 257) else "other"
            counts["syscall:" + syscall] += 1
            counts["path:" + kind + ":" + path_category(source)] += 1
            if source["type"] == 2:
                access = str(source["open_flags"] & 3) if source["flags"] & 16 else "missing"
                counts["access:" + access] += 1
            counts["result:" + ("ok" if source["result"] >= 0 else "error")
                   if source["flags"] & 8 else "result:missing"] += 1
            key = (attribution["instance_id"], source["tgid"], source["process_start_ns"], source["tid"])
            previous = current["previous"]
            if key in previous:
                counts["pair:" + previous[key] + ":" + syscall] += 1
            previous[key] = syscall
            previous.move_to_end(key)
            if len(previous) > MAX_PROCESSES:
                previous.popitem(last=False)
                counts["sequence:evicted"] += 1
        counts["user:" + ("root" if source["uid"] == 0 else "nonroot")] += 1
        relation = "missing"
        if source["flags"] & 32:
            relation = "host-init" if source["parent_tgid"] in (0, 1) else "parent-present"
        counts["lineage:" + relation] += 1
        if source["type"] == 3:
            counts["fork:" + ("thread" if source["child_tgid"] == source["tgid"] else "process")] += 1
        if source["type"] == 4:
            current["previous"].pop(
                (attribution["instance_id"], source["tgid"], source["process_start_ns"], source["tid"]), None)
        if len(counts) > MAX_FEATURES:
            raise ValueError("Feature schema exceeded fixed dimension budget")
        if current["events"] >= WINDOW_EVENTS:
            self.flush(workload)

    def flush_due(self, now_ns):
        for workload, window in list(self.windows.items()):
            if now_ns - window["start_ns"] >= WINDOW_NS:
                self.flush(workload)

    def flush(self, workload):
        window = self.windows.pop(workload, None)
        if window is None:
            return
        db = self.store.db
        with db:
            row = db.execute("SELECT generation FROM profiles WHERE workload=?", (workload,)).fetchone()
            if row[0] != window["generation"]:
                # Reset was authorized while this window was in flight.
                return
            saved = db.execute("SELECT body FROM candidates WHERE workload=?", (workload,)).fetchone()
            candidate = json.loads(saved[0]) if saved else empty_candidate(row[0])
            if candidate["windows"] >= 100000:
                raise ValueError("Candidate window budget exhausted; promote or reset explicitly")
            for key, value in window["counts"].items():
                candidate["counts"][key] = candidate["counts"].get(key, 0) + value
            candidate["windows"] += 1
            candidate["events"] += window["events"]
            provenance = {"session": window["session"], "first_sequence": window["first_sequence"],
                          "last_sequence": window["last_sequence"], "start_ns": window["start_ns"],
                          "end_ns": window["last_ns"], "sha256": window["digest"].hexdigest()}
            if candidate["first"] is None:
                candidate["first"] = provenance
            candidate["last"] = provenance
            candidate["provenance_sha256"] = hashlib.sha256(
                (candidate.get("provenance_sha256", "") + encode(provenance)).encode()
            ).hexdigest()
            if window["session"] not in candidate["sessions"]:
                if len(candidate["sessions"]) >= 128:
                    raise ValueError("Candidate session provenance budget exhausted; reset explicitly")
                candidate["sessions"].append(window["session"])
            candidate["normalized"] = {
                key: value / candidate["events"] for key, value in sorted(candidate["counts"].items())
            }
            db.execute("INSERT OR REPLACE INTO candidates VALUES (?,?)", (workload, encode(candidate)))
            db.execute("UPDATE profiles SET state='Updating' WHERE workload=? AND active_version IS NOT NULL",
                       (workload,))
            body = {key: value for key, value in window.items() if key not in ("previous", "digest")}
            body["provenance"] = provenance
            db.execute("INSERT INTO windows(workload,body) VALUES (?,?)", (workload, encode(body)))
            self.store.retain()

    def flush_all(self):
        for workload in list(self.windows):
            self.flush(workload)


def transition(store, workload, action, actor, reason, version=None):
    if not actor.strip() or not reason.strip() or len(actor) > 128 or len(reason) > 1024:
        raise ValueError("An operator and a bounded approval reason are required")
    db = store.db
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT state,active_version,generation FROM profiles WHERE workload=?",
                         (workload,)).fetchone()
        if row is None:
            raise ValueError("Unknown workload")
        if action == "promote":
            candidate = db.execute("SELECT body FROM candidates WHERE workload=?", (workload,)).fetchone()
            if candidate is None:
                raise ValueError("No candidate windows available")
            candidate = json.loads(candidate[0])
            versions = db.execute("SELECT count(*),coalesce(max(version),0) FROM versions WHERE workload=?",
                                  (workload,)).fetchone()
            if versions[0] >= 64:
                raise ValueError("Immutable version limit reached; archive database explicitly")
            version = versions[1] + 1
            body = {"schema_version": 1, "features": candidate, "actor": actor, "reason": reason,
                    "approved_at": time.time(),
                    "sha256": hashlib.sha256(encode(candidate).encode()).hexdigest()}
            db.execute("INSERT INTO versions VALUES (?,?,?,?)", (workload, version, encode(body), time.time()))
            db.execute("UPDATE profiles SET active_version=?,state='Active',generation=generation+1 WHERE workload=?",
                       (version, workload))
        elif action == "rollback":
            if db.execute("SELECT 1 FROM versions WHERE workload=? AND version=?", (workload, version)).fetchone() is None:
                raise ValueError("Unknown trusted version")
            db.execute("UPDATE profiles SET active_version=?,state='Active',generation=generation+1 WHERE workload=?",
                       (version, workload))
        elif action == "reset":
            db.execute("UPDATE profiles SET active_version=NULL,state='Learning',generation=generation+1 WHERE workload=?",
                       (workload,))
        elif action == "reject":
            db.execute("UPDATE profiles SET state=?,generation=generation+1 WHERE workload=?",
                       ("Active" if row[1] is not None else "Learning", workload))
        else:
            raise ValueError("Unknown profile transition")
        db.execute("DELETE FROM candidates WHERE workload=?", (workload,))
        db.execute("INSERT INTO profile_audit(workload,action,body,created) VALUES (?,?,?,?)",
                   (workload, action, encode({"actor": actor, "reason": reason, "version": version}), time.time()))
        store.retain()
    return version
