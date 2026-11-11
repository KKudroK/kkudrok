"""Project observed fields into search rows; preserve source pointers and overrides."""

import json
from pathlib import Path

from ..util import load_json, pointer, pointer_part


def text(value):
    return value if isinstance(value, str) or value is None else json.dumps(value, ensure_ascii=False)


def reference(out, file, ptr):
    return {"detail_file": Path(file).resolve().relative_to(out).as_posix(), "json_pointer": ptr}


def socket_row(value, ref, owners=None):
    local, remote = value.get("local") or {}, value.get("remote") or {}
    local = local if isinstance(local, dict) else {}
    remote = remote if isinstance(remote, dict) else {}
    return {
        "sock_address": value.get("sk_address", value.get("sock_address")),
        "file_address": value.get("file_address"),
        "inode_number": text(value.get("inode", value.get("inode_number"))),
        "netns_inum": value.get("net_namespace_inum", value.get("netns_inum")),
        "family": text(value.get("family_name", value.get("family"))),
        "protocol": text(
            value.get("protocol_name", {6: "TCP", 17: "UDP"}.get(value.get("protocol"), value.get("protocol")))
        ),
        "state": text(value.get("state_name", value.get("state"))),
        "src_ip": value.get("local_ip", local.get("address", local.get("ip"))),
        "src_port": value.get("local_port", local.get("port")),
        "dst_ip": value.get("remote_ip", remote.get("address", remote.get("ip"))),
        "dst_port": value.get("remote_port", remote.get("port")),
        "unix_path": text(value.get("path")),
        "owner_pids_json": json.dumps(sorted(set(owners or []))),
        **ref,
    }


def index_kernel(out, context, reports, clock_ticks):
    from kernel_analyzer.relations.process_output import resolve_file

    result = {
        k: []
        for k in ("processes", "kernel_fds", "kernel_sockets", "kernel_files_dcache", "kernel_threads", "printk_events")
    }
    if "relations" in reports:
        path = Path(reports["relations"])
        data = load_json(path)
        if data.get("schema_version") != 7:
            raise ValueError("Expected kernel relations schema 7")
        rejected = set(data.get("coverage", {}).get("identity_rejected_pids", []))
        for pid_string, p in data.get("processes", {}).items():
            pid = int(pid_string)
            ticks = p.get("start_boottime_ns")
            ticks = ticks * clock_ticks // 1_000_000_000 if ticks is not None else None
            candidates = [
                t
                for t in context.processes.values()
                if t.host_pid == pid
                and t.starttime_ticks == ticks
                and t.pod_uid
                and t.pod_uid == p.get("pod_uid")
                and t.container_id
                and t.container_id == p.get("container_id")
            ]
            target = candidates[0] if len(candidates) == 1 and pid not in rejected else None
            key = f"kernel:{pid}:{p.get('task_address', 'unknown')}"
            pref = "/processes/" + pointer_part(pid_string)
            result["processes"].append(
                {
                    "process_key": key,
                    "host_pid": pid,
                    "host_tgid": pid,
                    "task_address": p.get("task_address"),
                    "ppid": p.get("host_ppid"),
                    "comm": p.get("process_name"),
                    "starttime_ticks": ticks,
                    "pod_uid": p.get("pod_uid"),
                    "container_id": p.get("container_id"),
                    "cgroup_path": text(p.get("cgroup")),
                    "target_id": target.target_id if target else None,
                    "core_input_id": target.core_input_id if target else None,
                    "pod_name": target.pod_name if target else None,
                    "pod_namespace": target.pod_namespace if target else None,
                    "match_status": "matched" if target else "ambiguous" if pid in rejected else "kernel_only",
                    **reference(out, path, pref),
                }
            )
            seen_bindings = set()
            for group in ("files", "network", "ipc"):
                for index, use in enumerate(p.get(group) or []):
                    effective = resolve_file(data, use, pid=pid)
                    uref = pref + "/" + group + "/" + str(index)
                    owners = []
                    for binding_ref in use.get("fd_refs", []):
                        binding = pointer(data, binding_ref)
                        if binding.get("pid") != pid or binding.get("file_address") != use.get("file_address"):
                            raise ValueError("FD binding does not match process observation")
                        owners.append(pid)
                        for fd in binding["fds"]:
                            unique = (binding_ref, fd, uref)
                            if unique in seen_bindings:
                                continue
                            seen_bindings.add(unique)
                            result["kernel_fds"].append(
                                {
                                    "process_key": key,
                                    "host_pid": pid,
                                    "fd": fd,
                                    "file_address": use["file_address"],
                                    "kind": effective.get("kind", group),
                                    "path": text(effective.get("path")),
                                    "inode_address": effective.get("inode_address"),
                                    "inode_number": text(effective.get("inode")),
                                    "sk_address": effective.get("sk_address"),
                                    "binding_pointer": binding_ref,
                                    **reference(out, path, uref),
                                }
                            )
                    if effective.get("sk_address"):
                        result["kernel_sockets"].append(socket_row(effective, reference(out, path, uref), owners))
            for i, t in enumerate(p.get("threads") or []):
                regs = t.get("saved_registers") or {}
                result["kernel_threads"].append(
                    {
                        "process_key": key,
                        "tid": t["tid"],
                        "task_address": t.get("task_address"),
                        "comm": p.get("process_name"),
                        "rip": regs.get("ip"),
                        "rsp": regs.get("sp"),
                        "rbp": regs.get("bp"),
                        "source": "kernel_task",
                        **reference(out, path, pref + "/threads/" + str(i)),
                    }
                )
    if "network" in reports:
        path = Path(reports["network"])
        data = load_json(path)
        for i, s in enumerate(data.get("sockets", [])):
            owners = s.get("owners", [])
            pids = [p if isinstance(p, int) else p.get("pid", p.get("host_pid")) for p in owners]
            result["kernel_sockets"].append(
                socket_row(s, reference(out, path, "/sockets/" + str(i)), [p for p in pids if p is not None])
            )
    if "files" in reports:
        path = Path(reports["files"]).parent / "files.jsonl"
        if path.is_file():
            with path.open("rb") as stream:
                number = 0
                while True:
                    offset = stream.tell()
                    raw = stream.readline(64 * 1024 * 1024 + 1)
                    if not raw:
                        break
                    number += 1
                    if len(raw) > 64 * 1024 * 1024 or not raw.endswith(b"\n"):
                        raise ValueError("Oversized or truncated file catalog row")
                    row = json.loads(raw)
                    result["kernel_files_dcache"].append(
                        {
                            "file_id": str(number),
                            "path": text(row.get("paths", row.get("path"))),
                            "inode_address": row.get("inode_address"),
                            "inode_number": text(row.get("inode", row.get("inode_number"))),
                            "size_bytes": row.get("size"),
                            "cached_pages": row.get("cached_pages"),
                            "cached_bytes": row.get("available_bytes", row.get("recovered_bytes")),
                            "status": row.get("status"),
                            "detail_file": path.relative_to(out).as_posix(),
                            "line_number": number,
                            "byte_offset": offset,
                            "byte_length": len(raw),
                        }
                    )
    if "printk" in reports:
        path = Path(reports["printk"])
        for i, row in enumerate(load_json(path).get("records", [])):
            result["printk_events"].append(
                {
                    "seq": text(row.get("seq")),
                    "ts_nsec": text(row.get("ts_nsec")),
                    "level": row.get("level"),
                    "facility": row.get("facility"),
                    "caller": text(row.get("caller")),
                    "message": row.get("message", ""),
                    **reference(out, path, "/records/" + str(i)),
                }
            )
    return result


def index_cores(writer, context, core_details):
    records = {"processes": [], "kernel_threads": []}
    for target_id, target in context.processes.items():
        row = writer.conn.execute(
            "SELECT process_key FROM processes WHERE core_input_id=?", (target.core_input_id,)
        ).fetchone()
        key = row["process_key"] if row else "core_only:" + target_id
        prefix = "/processes/" + pointer_part(target_id)
        data = core_details["processes"][target_id]
        if row is None:
            records["processes"].append(
                {
                    "process_key": key,
                    "target_id": target_id,
                    "host_pid": target.host_pid,
                    "starttime_ticks": target.starttime_ticks,
                    "comm": (data["notes"].get("prpsinfo") or {}).get("fname"),
                    "pod_name": target.pod_name,
                    "pod_namespace": target.pod_namespace,
                    "pod_uid": target.pod_uid,
                    "container_id": target.container_id,
                    "core_input_id": target.core_input_id,
                    "match_status": "core_only",
                    "detail_file": "details/core_metadata.json",
                    "json_pointer": prefix,
                }
            )
        for i, t in enumerate(data["notes"]["threads"]):
            r = t["registers"]
            records["kernel_threads"].append(
                {
                    "process_key": key,
                    "tid": t["tid"],
                    "rip": r.get("ip"),
                    "rsp": r.get("sp"),
                    "rbp": r.get("bp"),
                    "source": "core_nt_prstatus",
                    "detail_file": "details/core_metadata.json",
                    "json_pointer": prefix + "/notes/threads/" + str(i),
                }
            )
    writer.insert_records(records)
