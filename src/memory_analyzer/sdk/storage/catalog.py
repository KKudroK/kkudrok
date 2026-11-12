"""Project saved kernel evidence into browsable sections without reanalysis."""

import hashlib
import json
import re

from ..engine_contracts import EvidenceRecord
from ..util import SDKError, contained, load_json, pointer, pointer_part, sha256

SECTIONS = {
    "memory": ("address_spaces", "shared_memory"),
    "calls": ("threads", "pending_resources"),
    "ipc": ("ipc", "ptrace"),
    "network": ("network", "network_topology"),
    "identity": (
        "process_name",
        "host_pid",
        "host_ppid",
        "namespace_pid",
        "pid_namespace_inum",
        "pod_uid",
        "container_id",
        "cgroup",
        "start_boottime_ns",
        "task_address",
    ),
}


def record_id(path, ptr=""):
    return "record:" + hashlib.sha256((path + "\0" + ptr).encode()).hexdigest()


def saved_json(writer, relative):
    registered = writer.conn.execute("SELECT sha256 FROM artifacts WHERE path=?", (relative,)).fetchone()
    if registered is None:
        raise SDKError("unregistered_artifact", relative)
    path = contained(writer.output_dir, relative)
    if sha256(path) != registered[0]:
        raise SDKError("detail_integrity_error", relative)
    return load_json(path)


def build_catalog(writer):
    conn = writer.conn
    if conn.execute("SELECT 1 FROM storage_state WHERE key='catalog_complete'").fetchone():
        return  # A finished catalogue is immutable, including after read-memory.
    processes = [dict(r) for r in conn.execute("SELECT * FROM processes ORDER BY host_pid,process_key")]
    documents = {}
    made = set()

    def document(path):
        if path not in documents:
            documents[path] = saved_json(writer, path)
        return documents[path]

    def section(process, name, payload, path, ptr="", status="complete"):
        rid = record_id(path, ptr + ":" + name)
        if rid not in made:
            writer.records.record(
                EvidenceRecord(
                    rid, name, payload, None if name == "terminal" else process["target_id"], None, path, ptr
                ),
                "core" if path == "details/core_metadata.json" else "kernel",
            )
            made.add(rid)
        engine = "core" if path == "details/core_metadata.json" else "kernel"
        conn.execute(
            "INSERT INTO process_sections VALUES(?,?,?,?,?)", (process["process_key"], name, engine, rid, status)
        )
        return rid

    for process in processes:
        path, ptr = process["detail_file"], process["json_pointer"]
        data = pointer(document(path), ptr)
        if path == "details/core_metadata.json":
            section(process, "execution", data, path, ptr)
        else:
            for name, fields in SECTIONS.items():
                section(process, name, {k: data[k] for k in fields if k in data}, path, ptr)
        if process["core_input_id"] and process["target_id"]:
            core_path = "details/core_metadata.json"
            core_ptr = "/processes/" + pointer_part(process["target_id"])
            core = pointer(document(core_path), core_ptr)
            section(
                process, "memory", {"segments": core["segments"], "provenance": core["provenance"]}, core_path, core_ptr
            )
            if path != core_path:
                section(process, "execution", core, core_path, core_ptr)

    artifacts = [r[0] for r in conn.execute("SELECT path FROM artifacts ORDER BY path")]
    for path in artifacts:
        match = re.search(r"/forensics/pid_(\d+)/(code|memfd|isolation|peek)\.json$", path)
        if match:
            data = document(path)
            for process in processes:
                if process["host_pid"] != int(match[1]) or process["task_address"] != data.get("task_address"):
                    continue
                name = {"peek": "execution"}.get(match[2], match[2])
                rid = section(process, name, data, path, status=data.get("status", "partial"))
                if name == "code":
                    unit = "k" + str(process["host_pid"]) + ":" + process["process_key"].split(":")[-1]
                    input_id = conn.execute("SELECT input_id FROM inputs WHERE input_kind='kernel_lime'").fetchone()
                    if input_id:
                        conn.execute(
                            "INSERT INTO code_units VALUES(?,?,?,?,?,?,?,?)",
                            (
                                unit,
                                "kernel",
                                process["target_id"] or process["process_key"],
                                input_id[0],
                                "kernel_regions",
                                process["comm"] or str(process["host_pid"]),
                                "region_inspection",
                                rid,
                            ),
                        )
                        conn.execute(
                            "INSERT INTO code_representations VALUES(?,?,?,?,?,?,?)",
                            (
                                unit + ":inspection",
                                unit,
                                "region_inspection",
                                "kernel.forensics.code",
                                "saved",
                                data.get("status", "partial"),
                                rid,
                            ),
                        )
        elif path.endswith("/terminal/analysis.json"):
            data = document(path)
            pids = {p.get("pid") for p in data.get("processes", [])}
            for process in processes:
                if process["host_pid"] in pids:
                    section(
                        process,
                        "terminal",
                        {"scope": "shared_capture_terminal_report", "report": data},
                        path,
                        status=data.get("status", "partial"),
                    )

    resource_ids = {}
    for row in conn.execute("SELECT * FROM kernel_fds ORDER BY id"):
        key = (row["detail_file"], row["file_address"])
        if key not in resource_ids:
            rid = "r" + str(len(resource_ids) + 1)
            resource_ids[key] = rid
            conn.execute(
                "INSERT INTO resources VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    rid,
                    "kernel",
                    row["kind"],
                    row["path"],
                    row["file_address"],
                    row["inode_address"],
                    row["sk_address"],
                    row["detail_file"],
                    row["json_pointer"],
                ),
            )
        conn.execute(
            "INSERT OR IGNORE INTO resource_owners VALUES(?,?,?,?,?)",
            (resource_ids[key], row["process_key"], row["fd"], row["binding_pointer"], row["json_pointer"]),
        )
    for row in conn.execute("SELECT id,owner_pids_json FROM kernel_sockets"):
        conn.executemany(
            "INSERT OR IGNORE INTO socket_owners VALUES(?,?)", ((row[0], pid) for pid in json.loads(row[1]))
        )

    # Existing JSONL is already a record store: index its exact bytes, not a copy.
    paths = [r[0] for r in conn.execute("SELECT DISTINCT detail_file FROM kernel_files_dcache")]
    for path in paths:
        records, bindings = [], []
        with contained(writer.output_dir, path).open("rb") as stream:
            for row in conn.execute(
                "SELECT * FROM kernel_files_dcache WHERE detail_file=? ORDER BY byte_offset", (path,)
            ):
                stream.seek(row["byte_offset"])
                raw = stream.read(row["byte_length"])
                if len(raw) != row["byte_length"]:
                    raise SDKError("truncated_record", path)
                rid = "file:" + row["file_id"]
                records.append(
                    (
                        rid,
                        "file",
                        "kernel",
                        None,
                        None,
                        path,
                        row["byte_offset"],
                        len(raw),
                        hashlib.sha256(raw).hexdigest(),
                        path,
                        None,
                        1,
                    )
                )
                bindings.append((row["file_id"], rid))
                if len(records) == 1000:
                    conn.executemany("INSERT INTO record_refs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", records)
                    conn.executemany("INSERT INTO file_records VALUES(?,?)", bindings)
                    records, bindings = [], []
        conn.executemany("INSERT INTO record_refs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", records)
        conn.executemany("INSERT INTO file_records VALUES(?,?)", bindings)
    for row in conn.execute("SELECT DISTINCT section,engine FROM process_sections"):
        conn.execute(
            "INSERT OR IGNORE INTO capabilities(engine,feature,target_id,status) VALUES(?,?,?,?)",
            (row[1], row[0], "", "available"),
        )
    from .cri import build_cri_catalog

    build_cri_catalog(writer)
    conn.execute("INSERT INTO storage_state VALUES('catalog_complete','1')")
