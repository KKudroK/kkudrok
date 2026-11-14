"""Read-only inventory and deep Kubernetes vertical/horizontal query of Pods."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from ..contracts import QueryResult
from ..net import format_capture_window, is_pseudo_fs_path, normalize_tcp_state
from ..pods import merge_metadata, saved_pods
from ..util import SDKError, load_json
from .runtime_views import extract_process_highlights


def _tables(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def load_pod_inventory(reader):
    """Load every saved Pod with the same metadata/count rules as show pods."""
    processes = [dict(r) for r in reader.conn.execute("SELECT * FROM processes ORDER BY process_key")]
    pods, _ = saved_pods(processes)
    state = {"version": 1, "available": False, "partial": False, "scope": "saved_network_evidence"}
    if reader.version >= 2:
        marker = reader.conn.execute("SELECT value FROM storage_state WHERE key='cri_index'").fetchone()
        if marker:
            state = json.loads(marker[0])
            if state.get("version") != 1:
                state = {**state, "available": False}
    counts, metadata = {}, defaultdict(list)
    if state["available"]:
        counts = dict(
            reader.conn.execute(
                "SELECT pod_uid,count(DISTINCT observation_id) FROM cri_pod_links WHERE status='matched' GROUP BY pod_uid"
            )
        )
        for row in processes:
            metadata[row["pod_uid"]].append(row)
        for row in reader.conn.execute("SELECT pod_uid,pod_name,pod_namespace FROM cri_pod_metadata"):
            metadata[row["pod_uid"]].append(dict(row))
    for uid, pod in pods.items():
        pod["cri_count"] = counts.get(uid, 0) if state["available"] else None
        if metadata[uid]:
            merge_metadata(pod, metadata[uid])
    return pods, state


def resolve_pod(pods, selector, pod_uid):
    """Require an exact, unambiguous saved Pod identity."""
    if selector is None and not pod_uid:
        raise SDKError("missing_pod_selector", "namespace/name 또는 --pod-uid가 필요합니다.")
    if selector is not None:
        parts = selector.split("/")
        if len(parts) != 2 or not all(parts):
            raise SDKError("invalid_pod_selector", "Pod selector는 namespace/name 형식이어야 합니다.")
    if pod_uid is not None:
        pod = pods.get(pod_uid)
        if pod is None:
            raise SDKError("unknown_pod", f"저장된 Pod UID가 없습니다: {pod_uid}")
        if selector is not None and (pod["pod_namespace"], pod["pod_name"]) != tuple(parts):
            raise SDKError("conflicting_pod_selector", "Pod UID와 저장된 namespace/name이 일치하지 않습니다.")
        return pod
    matches = [p for p in pods.values() if (p["pod_namespace"], p["pod_name"]) == tuple(parts)]
    if not matches:
        raise SDKError("unknown_pod", f"저장된 Pod가 없습니다: {selector}")
    if len(matches) > 1:
        candidates = ", ".join(sorted(p["pod_uid"] for p in matches))
        raise SDKError("ambiguous_pod", f"같은 이름의 Pod가 여러 개입니다. --pod-uid로 선택하세요: {candidates}")
    return matches[0]


def query_pods(reader, f, run_status, *, state_filter: str | None = None, node_filter: str | None = None):
    if f.include_raw_detail:
        raise SDKError("unsupported_filter", "Pod inventory does not have a single raw detail record.")
    tables = _tables(reader.conn)
    filtered = bool(f.pod_uid is not None or state_filter is not None or node_filter is not None)
    active_filters = {
        k: v for k, v in (("state", state_filter), ("node", node_filter), ("uid", f.pod_uid)) if v is not None
    }
    if reader.version >= 4 and "pod_inventory" in tables:
        inv_rows = [
            dict(r)
            for r in reader.conn.execute("SELECT * FROM pod_inventory ORDER BY node_name, state, pod_name, pod_uid")
        ]
        if inv_rows or filtered:
            cri_counts = {}
            if "cri_pod_links" in tables:
                cri_counts = dict(
                    reader.conn.execute(
                        "SELECT pod_uid, count(DISTINCT observation_id) FROM cri_pod_links WHERE status='matched' GROUP BY pod_uid"
                    )
                )
            rows = []
            for r in inv_rows:
                if f.pod_uid is not None and r["pod_uid"] != f.pod_uid:
                    continue
                if state_filter is not None and r["state"] != state_filter:
                    continue
                if node_filter is not None and r["node_name"] != node_filter:
                    continue
                basis = []
                try:
                    basis = json.loads(r.get("basis_json") or "[]")
                except ValueError:
                    basis = []
                rows.append({
                    **r,
                    "basis": basis,
                    "cri_count": cri_counts.get(r["pod_uid"], 0),
                })
            return QueryResult(
                "pods",
                run_status,
                tuple(rows[f.offset : f.offset + f.limit]),
                len(rows),
                offset=f.offset,
                limit=f.limit,
                detail_payload={
                    "view": "k8s_pods",
                    "title": "Pods",
                    "state": "AVAILABLE",
                    "filtered": filtered,
                    "filters": active_filters,
                    "counts": {
                        "total": len(rows),
                        "target": sum(1 for r in rows if r["state"] == "target"),
                        "active": sum(1 for r in rows if r["state"] == "active"),
                        "dead": sum(1 for r in rows if r["state"] == "dead"),
                    },
                },
            )

    pods, state = load_pod_inventory(reader)
    rows = [pods[uid] for uid in sorted(pods) if f.pod_uid is None or uid == f.pod_uid]
    return QueryResult(
        "pods",
        run_status,
        tuple(rows[f.offset : f.offset + f.limit]),
        len(rows),
        offset=f.offset,
        limit=f.limit,
        detail_payload={
            "view": "browse",
            "title": "Pods",
            "state": "AVAILABLE",
            "filtered": filtered,
            "filters": active_filters,
            "fields": ["pod_namespace", "pod_name", "pod_uid", "container_count", "process_count", "cri_count"],
            "cri_index": state,
        },
    )


def _match_pod_row(reader, selector: str | None, pod_uid: str | None) -> dict[str, Any]:
    tables = _tables(reader.conn)
    candidates: list[dict[str, Any]] = []
    if reader.version >= 4 and "pod_inventory" in tables:
        candidates = [dict(r) for r in reader.conn.execute("SELECT * FROM pod_inventory ORDER BY node_name, pod_uid")]
    if not candidates:
        pods, _ = load_pod_inventory(reader)
        candidates = [
            {
                "node_name": p.get("node_name") or "-",
                "pod_uid": uid,
                "pod_name": p.get("pod_name"),
                "pod_namespace": p.get("pod_namespace"),
                "pod_ip": None,
                "state": "target" if p.get("process_count") else "active",
                "sandbox_status": None,
                "pause_pid": None,
                "netns_inum": None,
                "mntns_inum": None,
                "live_proc_count": p.get("process_count", 0),
                "dead_slab_count": 0,
                "target_dump_count": p.get("process_count", 0),
                "death_cause": None,
                "confidence": "HIGH",
                "basis_json": json.dumps(["processes table"]),
            }
            for uid, p in pods.items()
        ]
    target = pod_uid or selector
    if not target:
        raise SDKError("missing_pod_selector", "Pod UID 또는 namespace/name을 지정하세요.")

    exact_uid = [c for c in candidates if c["pod_uid"] == target]
    if len(exact_uid) == 1:
        return exact_uid[0]
    if len(exact_uid) > 1:
        raise SDKError("ambiguous_pod", f"Pod UID가 여러 노드에 존재합니다: {target}")

    if "/" in target:
        ns, _, name = target.partition("/")
        matches = [c for c in candidates if (c.get("pod_namespace"), c.get("pod_name")) == (ns, name)]
    else:
        matches = [c for c in candidates if c["pod_uid"].startswith(target) or c.get("pod_name") == target]
    if not matches:
        raise SDKError("unknown_pod", f"저장된 Pod를 찾을 수 없습니다: {target}")
    if len(matches) > 1:
        opts = ", ".join(f"{m['node_name']}:{m['pod_uid']}" for m in matches)
        raise SDKError("ambiguous_pod", f"일치하는 Pod가 여러 개입니다: {opts}")
    return matches[0]


def query_pod_detail(reader, selector: str | None = None, pod_uid: str | None = None, *, run_status: str = "complete") -> QueryResult:
    """Return full vertical + horizontal + memory-only evidence view for a single Pod."""
    tables = _tables(reader.conn)
    pod = _match_pod_row(reader, selector, pod_uid)
    uid = pod["pod_uid"]
    node_name = pod.get("node_name") or "-"

    cnode = None
    if "capture_nodes" in tables:
        row = reader.conn.execute("SELECT * FROM capture_nodes WHERE node_name=? LIMIT 1", (node_name,)).fetchone()
        cnode = dict(row) if row else None

    procs = [
        dict(r)
        for r in reader.conn.execute(
            "SELECT * FROM processes WHERE pod_uid=? ORDER BY container_id, starttime_ticks, host_pid", (uid,)
        )
    ]
    dead_tasks = (
        [dict(r) for r in reader.conn.execute("SELECT * FROM slab_dead_tasks WHERE pod_uid=? ORDER BY host_pid", (uid,))]
        if "slab_dead_tasks" in tables
        else []
    )

    pkeys = [p["process_key"] for p in procs]
    pids = [p["host_pid"] for p in procs if p.get("host_pid")]
    tids_target = [p["target_id"] for p in procs if p.get("target_id")]

    fds: list[dict[str, Any]] = []
    raw_fds: list[dict[str, Any]] = []
    threads: list[dict[str, Any]] = []
    if pkeys:
        marks = ",".join("?" for _ in pkeys)
        raw_fds = [
            dict(r)
            for r in reader.conn.execute(
                f"SELECT * FROM kernel_fds WHERE process_key IN ({marks}) ORDER BY host_pid, fd", pkeys
            )
        ]
        for fr in raw_fds:
            fpath = fr.get("path") or ""
            is_unlinked = bool(fr.get("unlinked")) or "(deleted)" in fpath
            if is_unlinked or not is_pseudo_fs_path(fpath):
                fds.append(fr)
        threads = [
            dict(r)
            for r in reader.conn.execute(f"SELECT * FROM kernel_threads WHERE process_key IN ({marks}) ORDER BY tid", pkeys)
        ]

    sub_dir = (cnode or {}).get("sub_output_dir")

    # Sockets owned by processes in this Pod (deduplicated & normalized TCP states).
    sock_states_by_addr = {}
    if "kernel_socket_states" in tables:
        for r in reader.conn.execute("SELECT * FROM kernel_socket_states"):
            if sub_dir and str(r["detail_file"] or "").startswith("nodes/") and not str(r["detail_file"]).startswith(sub_dir + "/"):
                continue
            if r["sock_address"]:
                sock_states_by_addr[r["sock_address"]] = dict(r)

    sockets_by_sig: dict[tuple[Any, ...], dict[str, Any]] = {}
    pid_set = set(pids)
    for sk in reader.conn.execute("SELECT * FROM kernel_sockets ORDER BY id"):
        if sub_dir and str(sk["detail_file"] or "").startswith("nodes/") and not str(sk["detail_file"]).startswith(sub_dir + "/"):
            continue
        try:
            owners = set(json.loads(sk["owner_pids_json"] or "[]"))
        except ValueError:
            owners = set()
        if owners & pid_set:
            sd = dict(sk)
            sd["state"] = normalize_tcp_state(sd.get("state"))
            st = sock_states_by_addr.get(sd.get("sock_address") or "", {})
            rcv_nxt, copied_seq = st.get("rcv_nxt"), st.get("copied_seq")
            snd_nxt, write_seq = st.get("snd_nxt"), st.get("write_seq")
            unread = (
                (rcv_nxt - copied_seq)
                if (rcv_nxt is not None and copied_seq is not None and rcv_nxt >= copied_seq)
                else st.get("receive_unread_bytes")
            )
            unsent = (
                (write_seq - snd_nxt)
                if (write_seq is not None and snd_nxt is not None and write_seq >= snd_nxt)
                else st.get("send_not_sent_bytes")
            )
            sd["unread_bytes"] = unread
            sd["unsent_bytes"] = unsent
            sd["copied_seq"] = copied_seq
            sd["rcv_nxt"] = rcv_nxt
            sd["snd_nxt"] = snd_nxt
            sd["payload_preview_utf8"] = st.get("payload_preview_utf8")
            sd["payload_status"] = st.get("payload_status")
            sig = (
                sd.get("protocol"),
                sd.get("state"),
                sd.get("src_ip"),
                sd.get("src_port"),
                sd.get("dst_ip"),
                sd.get("dst_port"),
                sd.get("netns_inum"),
            )
            existing = sockets_by_sig.get(sig)
            if existing is None:
                sockets_by_sig[sig] = sd
            else:
                if (unread or 0) > (existing.get("unread_bytes") or 0):
                    existing["unread_bytes"] = unread
                if (unsent or 0) > (existing.get("unsent_bytes") or 0):
                    existing["unsent_bytes"] = unsent
                if sd.get("payload_preview_utf8") and not existing.get("payload_preview_utf8"):
                    existing["payload_preview_utf8"] = sd["payload_preview_utf8"]
    sockets = list(sockets_by_sig.values())

    # TIME_WAIT attributed via netns_inum or Pod IP.
    timewait: list[dict[str, Any]] = []
    if "kernel_timewait_sockets" in tables:
        for tw in reader.conn.execute("SELECT * FROM kernel_timewait_sockets"):
            if sub_dir and str(tw["detail_file"] or "").startswith("nodes/") and not str(tw["detail_file"]).startswith(sub_dir + "/"):
                continue
            if (pod.get("netns_inum") and tw["netns_inum"] == pod["netns_inum"]) or (
                pod.get("pod_ip") and pod["pod_ip"] in (tw["src_ip"], tw["dst_ip"])
            ):
                tw_d = dict(tw)
                tw_d["state"] = normalize_tcp_state(tw_d.get("state")) or "TIME_WAIT"
                timewait.append(tw_d)

    # VFS residuals on node attributed via FD inode match or high-signal dead-pod VFS artifacts.
    fd_by_inode = {f["inode_address"]: f for f in fds if f.get("inode_address")}
    uid_low = uid.lower()
    uid_under = uid_low.replace("-", "_")
    vfs_residuals: list[dict[str, Any]] = []
    if "vfs_residual_files" in tables:
        for vf in reader.conn.execute("SELECT * FROM vfs_residual_files WHERE node_name=? ORDER BY path", (node_name,)):
            vfd = dict(vf)
            vpath = vfd.get("path") or ""
            is_unlinked = bool(vfd.get("unlinked")) or vfd.get("nlink") == 0
            if not is_unlinked and is_pseudo_fs_path(vpath):
                continue
            fd_match = fd_by_inode.get(vfd.get("inode_address"))
            if fd_match:
                vfd["host_pid"] = fd_match.get("host_pid")
                vfd["attribution"] = "FD_INODE_MATCH"
                vfd["content_preview"] = vfd.get("preview") or ""
                vfs_residuals.append(vfd)
            elif pod.get("state") == "dead":
                low_p = vpath.lower()
                is_pod_path = uid_low in low_p or uid_under in low_p
                is_forensic = (
                    is_unlinked
                    or vpath.startswith(("memfd:", "/memfd:", "/dev/shm/"))
                    or is_pod_path
                )
                if is_forensic:
                    vfd["host_pid"] = None
                    vfd["attribution"] = "POD_SLAB_VFS" if is_pod_path else "NODE_VFS_SCAN"
                    vfd["content_preview"] = vfd.get("preview") or ""
                    vfs_residuals.append(vfd)

    # Load slab_pod_residuals paths & recovered container names from slab.json if available.
    slab_residual_paths: list[str] = []
    recovered_containers: list[str] = []
    slab_path = (
        (reader.output_dir / sub_dir / "details/kernel/slab.json")
        if sub_dir
        else (reader.output_dir / "details/kernel/slab.json")
    )
    if slab_path.is_file():
        try:
            slab_doc = load_json(slab_path, 32 * 1024 * 1024)
            for res in slab_doc.get("slab_pod_residuals") or ():
                if isinstance(res, dict) and str(res.get("pod_uid") or "").lower() == uid_low:
                    slab_residual_paths = [str(p) for p in (res.get("paths") or ()) if p]
                    recovered_containers = [str(c) for c in (res.get("container_names") or ()) if c]
                    break
        except (OSError, ValueError):
            pass

    # Runtime objects / goroutines / artifacts + process_peek raw argv/env + high-signal highlights.
    goroutines: list[dict[str, Any]] = []
    runtime_objects: list[dict[str, Any]] = []
    code_units_count = 0
    in_memory_runtime: list[dict[str, Any]] = []
    if tids_target:
        marks = ",".join("?" for _ in tids_target)
        goroutines = [dict(r) for r in reader.conn.execute(f"SELECT * FROM goroutines WHERE target_id IN ({marks}) LIMIT 100", tids_target)]
        if "runtime_objects" in tables:
            runtime_objects = [
                dict(r)
                for r in reader.conn.execute(
                    f"SELECT object_id, target_id, type_name, object_kind, status FROM runtime_objects WHERE target_id IN ({marks}) LIMIT 100",
                    tids_target,
                )
            ]
        if "code_units" in tables:
            code_units_count = reader.conn.execute(
                f"SELECT count(*) FROM code_units WHERE target_id IN ({marks})", tids_target
            ).fetchone()[0]
        for p in procs:
            tid_val = p.get("target_id")
            if tid_val:
                in_memory_runtime.append({
                    "host_pid": p.get("host_pid"),
                    "comm": p.get("comm"),
                    "target_id": tid_val,
                    "runtime_kind": p.get("runtime_kind") or p.get("runtime_family"),
                    "runtime_version": p.get("runtime_version"),
                    **extract_process_highlights(reader, tid_val),
                })

    # Try loading raw unmasked argv/environ & VMA anomalies from kernel forensics artifact.
    raw_process_peeks: list[dict[str, Any]] = []
    for art in reader.conn.execute("SELECT path FROM artifacts WHERE path LIKE '%forensics%report%' OR path LIKE '%process_peek%'"):
        if sub_dir and str(art["path"] or "").startswith("nodes/") and not str(art["path"]).startswith(sub_dir + "/"):
            continue
        try:
            doc = reader.detail(art["path"])
        except (SDKError, OSError, ValueError):
            continue
        items = doc.get("processes") if isinstance(doc, dict) else doc
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, dict) and entry.get("pid") in pid_set:
                    raw_process_peeks.append(entry)

    # SLAB field survival summary across dead tasks.
    slab_survival: list[dict[str, Any]] = []
    if dead_tasks:
        fields = ("pid", "comm", "start_boottime", "cgroups", "real_parent", "nsproxy", "mm")
        parsed_fields = []
        for d in dead_tasks:
            raw_f = d.get("fields_json") or d.get("field_status_json") or "{}"
            try:
                parsed_fields.append(json.loads(raw_f) if isinstance(raw_f, str) else (raw_f or {}))
            except ValueError:
                parsed_fields.append({})
        for fld in fields:
            intact = sum(1 for pf in parsed_fields if pf.get(fld) == "INTACT")
            slab_survival.append({
                "field": fld,
                "survived": f"{intact}/{len(dead_tasks)}",
                "status": "INTACT" if intact == len(dead_tasks) else "ZEROED" if intact == 0 else "PARTIAL",
            })

    # Container restart separation by (container_id, starttime).
    container_instances: list[dict[str, Any]] = []
    for p in procs:
        container_instances.append({
            "state": "TARGET_ALIVE" if p.get("core_input_id") else "ACTIVE_ALIVE",
            "container": p.get("container_name") or (p.get("container_id") or "-")[:12],
            "host_pid": p.get("host_pid"),
            "comm": p.get("comm"),
            "cid_prefix": (p.get("container_id") or "-")[:12],
            "boottime_ticks": p.get("starttime_ticks"),
            "ppid": p.get("ppid"),
            "runtime": f"{p.get('runtime_kind') or p.get('runtime_family') or '-'} {p.get('runtime_version') or ''}".strip(),
        })
    for d in dead_tasks:
        container_instances.append({
            "state": d.get("state") or "EXIT_DEAD",
            "container": (d.get("container_id") or "-")[:12],
            "host_pid": d.get("host_pid"),
            "comm": d.get("comm"),
            "cid_prefix": (d.get("container_id") or "-")[:12],
            "boottime_ticks": d.get("start_boottime_ns"),
            "ppid": None,
            "runtime": "kernel_slab",
        })
    if pod.get("state") == "dead" and not container_instances and recovered_containers:
        for rc in recovered_containers:
            container_instances.append({
                "state": "SLAB_RESIDUAL",
                "container": rc,
                "host_pid": "-",
                "comm": "-",
                "cid_prefix": "-",
                "boottime_ticks": "-",
                "ppid": None,
                "runtime": "dentry/kernfs",
            })

    # Horizontal relations involving this pod (both intra-node & cross-node).
    horizontal: list[dict[str, Any]] = []
    if "horizontal_relations" in tables:
        for r in reader.conn.execute(
            "SELECT * FROM horizontal_relations WHERE src_pod_uid=? OR dst_pod_uid=? ORDER BY relation_id",
            (uid, uid),
        ):
            row = dict(r)
            try:
                row["basis"] = json.loads(row.get("basis_json") or "[]")
            except ValueError:
                row["basis"] = []
            horizontal.append(row)

    policy_str = (cnode or {}).get("capture_policy") or "unknown"
    capture_window = format_capture_window(
        (cnode or {}).get("capture_started_utc"),
        (cnode or {}).get("capture_finished_utc"),
    )

    try:
        basis_list = json.loads(pod.get("basis_json") or "[]")
    except ValueError:
        basis_list = []

    payload = {
        "view": "k8s_pod_detail",
        "identity": {
            **pod,
            "basis": basis_list,
            "capture_policy": policy_str,
            "capture_started_utc": (cnode or {}).get("capture_started_utc"),
            "capture_finished_utc": (cnode or {}).get("capture_finished_utc"),
            "capture_window": capture_window,
            "atomic": False,
        },
        "vertical": {
            "container_instances": container_instances,
            "processes": procs,
            "dead_tasks": dead_tasks,
            "threads": threads,
            "fds": fds,
            "sockets": sockets,
            "timewait": timewait,
            "vfs_residuals": vfs_residuals,
            "slab_residual_paths": slab_residual_paths,
            "recovered_containers": recovered_containers,
            "in_memory_runtime": in_memory_runtime,
            "goroutines": goroutines,
            "runtime_objects": runtime_objects,
            "code_units_count": code_units_count,
            "raw_process_peeks": raw_process_peeks,
        },
        "slab_survival": slab_survival,
        "horizontal": horizontal,
    }
    return QueryResult(
        "pod",
        run_status,
        (payload["identity"],),
        1,
        detail_payload=payload,
    )
