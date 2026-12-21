"""Bounded Detector B context encodings; never consumed by Detector A."""

from .profiles import path_category


PATHS = ("not_applicable", "missing", "truncated", "relative", "etc", "usr",
         "bin", "sbin", "lib", "tmp", "var", "proc", "sys", "dev", "other")
GROUPS = {
    "executable": PATHS,
    "file": PATHS,
    "access": ("not_applicable", "missing", "read", "write", "read_write", "other"),
    "uid": ("root", "nonroot"),
    "gid": ("root", "nonroot"),
    "parent": ("missing", "host_init", "process"),
    "lineage": ("missing", "parent_before_child", "unknown_time", "inconsistent"),
}
FEATURES = tuple("context:" + group + ":" + value for group, values in GROUPS.items() for value in values)


def categories(source):
    values = {
        "executable": path_category(source) if source["type"] == 1 else "not_applicable",
        "file": path_category(source) if source["type"] == 2 else "not_applicable",
        "access": "not_applicable",
        "uid": "root" if source["uid"] == 0 else "nonroot",
        "gid": "root" if source["gid"] == 0 else "nonroot",
        "parent": "missing", "lineage": "missing",
    }
    if source["type"] == 2:
        values["access"] = ("read", "write", "read_write", "other")[source["open_flags"] & 3] \
            if source["flags"] & 16 else "missing"
    if source["flags"] & 32:
        values["parent"] = "host_init" if source["parent_tgid"] <= 1 else "process"
        if not source["parent_start_ns"] or not source["process_start_ns"]:
            values["lineage"] = "unknown_time"
        else:
            values["lineage"] = ("parent_before_child" if source["parent_start_ns"] <= source["process_start_ns"]
                                 else "inconsistent")
    return ["context:" + group + ":" + value for group, value in values.items()]
