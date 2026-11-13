"""Read-only inventory and deep Kubernetes vertical/horizontal query of Pods."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from ..contracts import QueryResult
from ..pods import merge_metadata, saved_pods
from ..util import SDKError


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
    if reader.version >= 4 and "pod_inventory" in tables:
        inv_rows = [dict(r) for r in reader.conn.execute("SELECT * FROM pod_inventory ORDER BY node_name, state, pod_name, pod_uid")]
        if inv_rows:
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
                    "counts": {
                        "total": len(rows),
                        "target": sum(1 for r in rows if r["state"] == "target"),
                        "active": sum(1 for r in rows if r["state"] == "active"),
                        "dead": sum(1 for r in rows if r["state"] == "dead"),
                    },
                    "notes": [
                        "States distinguish capture/lifecycle only: TARGET (PodDump analyzed), ACTIVE (live in kernel), DEAD (terminated with SLAB/VFS trace).",
                        "Pod state or co-residence does not establish compromise or benign status.",
                    ],
                },
            )

    pods, state = load_pod_inventory(reader)
    notes = ["Pods and container IDs come from saved process evidence; sandbox IDs may be included."]
    if state["available"]:
        notes.append(
            "CRI counts observed messages within saved network scope; requests and responses count separately."
        )
        if state["partial"]:
            notes.append("Some network evidence could not be decoded; CRI counts may be incomplete.")
        if state.get("conflicting_observations"):
            notes.append("Conflicting CRI identity associations are excluded from matched counts.")
        notes.append("CRI observations do not prove execution or delivery.")
    else:
        notes.append("CRI not indexed for this bundle (-); zero is shown only when an index is available.")
    if any(p["identity_conflicts"] or p["metadata_conflicts"] for p in pods.values()):
        notes.append(
            "Conflicting process identities are excluded from counts; conflicting names are shown as - (details: --json)."
        )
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
            "fields": ["pod_namespace", "pod_name", "pod_uid", "container_count", "process_count", "cri_count"],
            "notes": notes,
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
    namespaces = (
        [dict(r) for r in reader.conn.execute("SELECT * FROM slab_namespaces WHERE netns_inum=?", (pod["netns_inum"],))]
        if "slab_namespaces" in tables and pod.get("netns_inum") is not None
        else []
    )

    pkeys = [p["process_key"] for p in procs]
    pids = [p["host_pid"] for p in procs if p.get("host_pid")]
    tids_target = [p["target_id"] for p in procs if p.get("target_id")]

    fds: list[dict[str, Any]] = []
    threads: list[dict[str, Any]] = []
    if pkeys:
        marks = ",".join("?" for _ in pkeys)
        fds = [dict(r) for r in reader.conn.execute(f"SELECT * FROM kernel_fds WHERE process_key IN ({marks}) ORDER BY host_pid, fd", pkeys)]
        threads = [dict(r) for r in reader.conn.execute(f"SELECT * FROM kernel_threads WHERE process_key IN ({marks}) ORDER BY tid", pkeys)]

    # Sockets owned by processes in this Pod.
    sock_states_by_addr = {}
    if "kernel_socket_states" in tables:
        for r in reader.conn.execute("SELECT * FROM kernel_socket_states"):
            if r["sock_address"]:
                sock_states_by_addr[r["sock_address"]] = dict(r)

    sockets: list[dict[str, Any]] = []
    pid_set = set(pids)
    for sk in reader.conn.execute("SELECT * FROM kernel_sockets ORDER BY id"):
        try:
            owners = set(json.loads(sk["owner_pids_json"] or "[]"))
        except ValueError:
            owners = set()
        if owners & pid_set:
            sd = dict(sk)
            st = sock_states_by_addr.get(sd.get("sock_address") or "", {})
            rcv_nxt, copied_seq = st.get("rcv_nxt"), st.get("copied_seq")
            snd_nxt, write_seq = st.get("snd_nxt"), st.get("write_seq")
            unread = (rcv_nxt - copied_seq) if (rcv_nxt is not None and copied_seq is not None and rcv_nxt >= copied_seq) else st.get("receive_unread_bytes")
            unsent = (write_seq - snd_nxt) if (write_seq is not None and snd_nxt is not None and write_seq >= snd_nxt) else st.get("send_not_sent_bytes")
            sd["unread_bytes"] = unread
            sd["unsent_bytes"] = unsent
            sd["copied_seq"] = copied_seq
            sd["rcv_nxt"] = rcv_nxt
            sd["snd_nxt"] = snd_nxt
            sd["payload_preview_utf8"] = st.get("payload_preview_utf8")
            sd["payload_status"] = st.get("payload_status")
            sockets.append(sd)

    # TIME_WAIT attributed via netns_inum or Pod IP.
    timewait: list[dict[str, Any]] = []
    if "kernel_timewait_sockets" in tables:
        for tw in reader.conn.execute("SELECT * FROM kernel_timewait_sockets"):
            if (pod.get("netns_inum") and tw["netns_inum"] == pod["netns_inum"]) or (
                pod.get("pod_ip") and pod["pod_ip"] in (tw["src_ip"], tw["dst_ip"])
            ):
                timewait.append(dict(tw))

    # VFS residuals on node attributed via FD inode match or dead-pod node VFS cache.
    fd_by_inode = {f["inode_address"]: f for f in fds if f.get("inode_address")}
    vfs_residuals: list[dict[str, Any]] = []
    if "vfs_residual_files" in tables:
        for vf in reader.conn.execute("SELECT * FROM vfs_residual_files WHERE node_name=? ORDER BY path", (node_name,)):
            vfd = dict(vf)
            fd_match = fd_by_inode.get(vfd.get("inode_address"))
            if fd_match or pod.get("state") == "dead":
                vfd["host_pid"] = fd_match.get("host_pid") if fd_match else None
                vfd["attribution"] = "FD_INODE_MATCH" if fd_match else "NODE_VFS_SCAN"
                vfd["content_preview"] = vfd.get("preview") or ""
                vfs_residuals.append(vfd)

    # Runtime objects / goroutines / artifacts + process_peek raw argv/env.
    goroutines: list[dict[str, Any]] = []
    runtime_objects: list[dict[str, Any]] = []
    code_units_count = 0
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

    # Try loading raw unmasked argv/environ & VMA anomalies from kernel forensics artifact.
    raw_process_peeks: list[dict[str, Any]] = []
    for art in reader.conn.execute("SELECT path FROM artifacts WHERE path LIKE '%forensics%report%' OR path LIKE '%process_peek%'"):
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
        for fld in fields:
            intact = sum(1 for d in dead_tasks if json.loads(d.get("field_status_json") or "{}").get(fld) == "INTACT")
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
            "host_pid": d.get("host_pid"),
            "comm": d.get("comm"),
            "cid_prefix": (d.get("container_id") or "-")[:12],
            "boottime_ticks": d.get("start_boottime_ns"),
            "ppid": None,
            "runtime": "kernel_slab",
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

    # Explicit Memory-Only vs Logging/API Evidence breakdown.
    policy_str = (cnode or {}).get("capture_policy") or "unknown"
    free_ram_status = "RECOVERABLE" if "full" in str(policy_str).lower() else "POLICY_EXCLUDED"
    spoof_alerts = [vf for vf in vfs_residuals if vf.get("kthread_spoof")]
    unlinked_fds = [f for f in fds if f.get("unlinked")]
    memfds = [f for f in fds if "memfd:" in (f.get("path") or "")]
    unread_socks = [s for s in sockets if (s.get("unread_bytes") or 0) > 0]
    memory_only_evidence = [
        {
            "evidence_class": "Post-termination Pod Identity / SLAB",
            "std_logs_api": "NO" if pod["state"] == "dead" else "PARTIAL",
            "memory_status": "RECOVERED" if dead_tasks or namespaces else "N/A",
            "extraction_source": "SLAB task_struct + cgroups + UTS nodename" if dead_tasks else "No dead SLAB tasks for this Pod",
        },
        {
            "evidence_class": "Unlinked / memfd / tmpfs Files",
            "std_logs_api": "NO",
            "memory_status": "RECOVERED" if (unlinked_fds or memfds or vfs_residuals) else "NONE_OBSERVED",
            "extraction_source": f"VFS dcache + super_blocks ({len(unlinked_fds)} unlinked FDs, {len(memfds)} memfd, {len(vfs_residuals)} VFS residuals)",
        },
        {
            "evidence_class": "Unread / Unsent Socket Buffers & TIME_WAIT",
            "std_logs_api": "NO",
            "memory_status": "RECOVERED" if (unread_socks or timewait) else "NONE_OBSERVED",
            "extraction_source": f"{len(unread_socks)} sockets with sk_buff/seq delta, {len(timewait)} TIME_WAIT",
        },
        {
            "evidence_class": "Runtime Stacks / Objects / CPU Registers",
            "std_logs_api": "NO",
            "memory_status": "RECOVERED" if (tids_target or threads) else "NOT_COLLECTED",
            "extraction_source": f"{len(tids_target)} PodDump targets, {code_units_count} code units, {len(goroutines)} goroutines, {len(threads)} thread regs",
        },
        {
            "evidence_class": "Kernel-Focused Free Page Policy Status",
            "std_logs_api": "NO",
            "memory_status": free_ram_status if not spoof_alerts else "RECOVERED",
            "extraction_source": f"capture_policy={policy_str} (spoof_alerts={len(spoof_alerts)})",
        },
    ]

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
            "goroutines": goroutines,
            "runtime_objects": runtime_objects,
            "code_units_count": code_units_count,
            "raw_process_peeks": raw_process_peeks,
        },
        "slab_survival": slab_survival,
        "horizontal": horizontal,
        "memory_only_evidence": memory_only_evidence,
    }
    return QueryResult(
        "pod",
        run_status,
        (payload["identity"],),
        1,
        detail_payload=payload,
    )
