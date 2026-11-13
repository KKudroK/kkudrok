"""Kubernetes-native query views: nodes, between, net, files, and multi-clock timeline."""

from __future__ import annotations

import json
from typing import Any

from ..contracts import QueryResult
from ..net import normalize_ip
from .pods import _match_pod_row, _tables


def _pid_pod_map(reader) -> dict[int, dict[str, Any]]:
    mapping: dict[int, dict[str, Any]] = {}
    for r in reader.conn.execute("SELECT host_pid, node_name, pod_uid, pod_name, pod_namespace, comm FROM processes"):
        if r["host_pid"]:
            mapping[int(r["host_pid"])] = dict(r)
    return mapping


def query_nodes(reader, run_status: str) -> QueryResult:
    tables = _tables(reader.conn)
    nodes: list[dict[str, Any]] = []
    inv_by_node: dict[str, dict[str, int]] = {}
    if "pod_inventory" in tables:
        for r in reader.conn.execute("SELECT node_name, state FROM pod_inventory"):
            bucket = inv_by_node.setdefault(r["node_name"], {"target": 0, "active": 0, "dead": 0})
            st = r["state"]
            if st in bucket:
                bucket[st] += 1

    if "capture_nodes" in tables:
        for r in reader.conn.execute("SELECT * FROM capture_nodes ORDER BY node_name"):
            nd = dict(r)
            counts = inv_by_node.get(nd["node_name"], {"target": 0, "active": 0, "dead": 0})
            proc_cnt = reader.conn.execute(
                "SELECT count(*) FROM processes WHERE node_name=?", (nd["node_name"],)
            ).fetchone()[0]
            nodes.append({
                "node_name": nd["node_name"],
                "boot_id": nd["boot_id"],
                "kernel_release": nd["kernel_release"] or "-",
                "capture_started_utc": nd["capture_started_utc"] or "-",
                "capture_finished_utc": nd["capture_finished_utc"] or "-",
                "atomic": bool(nd["atomic"]),
                "capture_policy": nd["capture_policy"] or "-",
                "pods_target": counts["target"],
                "pods_active": counts["active"],
                "pods_dead": counts["dead"],
                "process_count": proc_cnt,
            })
    if not nodes:
        run = reader.conn.execute("SELECT node_name, boot_id, kernel_release FROM analysis_runs LIMIT 1").fetchone()
        if run:
            nodes.append({
                "node_name": run["node_name"],
                "boot_id": run["boot_id"],
                "kernel_release": run["kernel_release"] or "-",
                "capture_started_utc": "-",
                "capture_finished_utc": "-",
                "atomic": False,
                "capture_policy": "-",
                "pods_target": 0,
                "pods_active": 0,
                "pods_dead": 0,
                "process_count": reader.conn.execute("SELECT count(*) FROM processes").fetchone()[0],
            })
    return QueryResult(
        "nodes",
        run_status,
        tuple(nodes),
        len(nodes),
        detail_payload={
            "view": "k8s_nodes",
            "title": "Capture Nodes",
            "state": "AVAILABLE" if nodes else "NO_EVIDENCE",
            "notes": [
                "Each node capture window is non-atomic across cluster hosts (atomic=false).",
                "Cross-node monotonic kernel clocks are kept separated by node.",
            ],
        },
    )


def query_between(reader, sel_a: str, sel_b: str, run_status: str) -> QueryResult:
    tables = _tables(reader.conn)
    pod_a = _match_pod_row(reader, sel_a, None)
    pod_b = _match_pod_row(reader, sel_b, None)
    uid_a, uid_b = pod_a["pod_uid"], pod_b["pod_uid"]
    relations: list[dict[str, Any]] = []
    if "horizontal_relations" in tables:
        for r in reader.conn.execute(
            "SELECT * FROM horizontal_relations "
            "WHERE (src_pod_uid=? AND dst_pod_uid=?) OR (src_pod_uid=? AND dst_pod_uid=?) ORDER BY relation_id",
            (uid_a, uid_b, uid_b, uid_a),
        ):
            d = dict(r)
            try:
                d["basis"] = json.loads(d.get("basis_json") or "[]")
            except ValueError:
                d["basis"] = []
            relations.append(d)

    notes = [
        "Observed connections reflect captured network, conntrack, TIME_WAIT, and kernel object state.",
        "Observed communication or absence thereof does not assert compromise or benign status.",
    ]
    return QueryResult(
        "between",
        run_status,
        tuple(relations),
        len(relations),
        detail_payload={
            "view": "k8s_between",
            "pod_a": pod_a,
            "pod_b": pod_b,
            "relations": relations,
            "notes": notes,
        },
    )


def query_net(reader, run_status: str, *, pod_uid: str | None = None, unconsumed_only: bool = False) -> QueryResult:
    tables = _tables(reader.conn)
    pid_map = _pid_pod_map(reader)
    pod_ip_filter = None
    pod_netns_filter = None
    if pod_uid and "pod_inventory" in tables:
        pr = reader.conn.execute("SELECT pod_ip, netns_inum FROM pod_inventory WHERE pod_uid=? LIMIT 1", (pod_uid,)).fetchone()
        if pr:
            pod_ip_filter = pr["pod_ip"]
            pod_netns_filter = pr["netns_inum"]

    states_by_sk: dict[str, dict[str, Any]] = {}
    if "kernel_socket_states" in tables:
        for r in reader.conn.execute("SELECT * FROM kernel_socket_states"):
            if r["sock_address"]:
                states_by_sk[r["sock_address"]] = dict(r)

    sockets_out: list[dict[str, Any]] = []
    for sk in reader.conn.execute("SELECT * FROM kernel_sockets ORDER BY id"):
        try:
            owners = json.loads(sk["owner_pids_json"] or "[]")
        except ValueError:
            owners = []
        owner_proc = next((pid_map.get(int(pid)) for pid in owners if isinstance(pid, int) and int(pid) in pid_map), None)
        resolved_uid = (owner_proc or {}).get("pod_uid")
        if pod_uid and resolved_uid != pod_uid and not (pod_ip_filter and pod_ip_filter in (normalize_ip(sk["src_ip"]), normalize_ip(sk["dst_ip"]))):
            continue
        st = states_by_sk.get(sk["sock_address"] or "", {})
        rcv_nxt, copied_seq = st.get("rcv_nxt"), st.get("copied_seq")
        snd_nxt, write_seq = st.get("snd_nxt"), st.get("write_seq")
        unread = (rcv_nxt - copied_seq) if (rcv_nxt is not None and copied_seq is not None and rcv_nxt >= copied_seq) else (st.get("receive_unread_bytes") or 0)
        unsent = (write_seq - snd_nxt) if (write_seq is not None and snd_nxt is not None and write_seq >= snd_nxt) else (st.get("send_not_sent_bytes") or 0)
        if unconsumed_only and not (unread > 0 or unsent > 0 or st.get("payload_preview_utf8")):
            continue
        sockets_out.append({
            "kind": "LIVE_SOCKET",
            "node_name": (owner_proc or {}).get("node_name") or "-",
            "pod_name": (owner_proc or {}).get("pod_name") or "-",
            "pod_uid": resolved_uid or "-",
            "protocol": sk["protocol"] or sk["family"] or "-",
            "state": sk["state"] or "-",
            "local": f"{sk['src_ip'] or '-'}:{sk['src_port'] if sk['src_port'] is not None else '-'}",
            "remote": f"{sk['dst_ip'] or '-'}:{sk['dst_port'] if sk['dst_port'] is not None else '-'}",
            "unread_bytes": unread,
            "unsent_bytes": unsent,
            "snd_nxt": snd_nxt,
            "rcv_nxt": rcv_nxt,
            "payload_preview": st.get("payload_preview_utf8") or "",
        })

    conntrack_out: list[dict[str, Any]] = []
    if "kernel_conntrack" in tables and not unconsumed_only:
        for ct in reader.conn.execute("SELECT * FROM kernel_conntrack ORDER BY id"):
            orig_s = f"{ct['orig_src_ip']}:{ct['orig_src_port']}"
            orig_d = f"{ct['orig_dst_ip']}:{ct['orig_dst_port']}"
            rep_s = f"{ct['reply_src_ip']}:{ct['reply_src_port']}"
            rep_d = f"{ct['reply_dst_ip']}:{ct['reply_dst_port']}"
            if pod_ip_filter and pod_ip_filter not in (
                normalize_ip(ct["orig_src_ip"]),
                normalize_ip(ct["orig_dst_ip"]),
                normalize_ip(ct["reply_src_ip"]),
                normalize_ip(ct["reply_dst_ip"]),
            ):
                continue
            conntrack_out.append({
                "protocol": ct["protocol"] or "-",
                "orig": f"{orig_s} -> {orig_d}",
                "reply": f"{rep_s} -> {rep_d}",
                "ct_address": ct["ct_address"],
            })

    timewait_out: list[dict[str, Any]] = []
    if "kernel_timewait_sockets" in tables and not unconsumed_only:
        for tw in reader.conn.execute("SELECT * FROM kernel_timewait_sockets ORDER BY id"):
            matches_netns = bool(pod_netns_filter and tw["netns_inum"] == pod_netns_filter)
            matches_ip = bool(pod_ip_filter and pod_ip_filter in (normalize_ip(tw["src_ip"]), normalize_ip(tw["dst_ip"])))
            if pod_uid and not (matches_netns or matches_ip):
                continue
            timewait_out.append(dict(tw))

    return QueryResult(
        "net",
        run_status,
        tuple(sockets_out),
        len(sockets_out),
        detail_payload={
            "view": "k8s_net",
            "sockets": sockets_out,
            "conntrack": conntrack_out,
            "timewait": timewait_out,
            "unconsumed_only": unconsumed_only,
        },
    )


def query_files(
    reader,
    run_status: str,
    *,
    pod_uid: str | None = None,
    unlinked_only: bool = False,
    memfd_only: bool = False,
) -> QueryResult:
    tables = _tables(reader.conn)
    entries: list[dict[str, Any]] = []

    sql = (
        "SELECT f.host_pid, f.fd, f.path, f.unlinked, f.filesystem_magic, "
        "p.node_name, p.pod_uid, p.pod_name, p.comm "
        "FROM kernel_fds f LEFT JOIN processes p USING(process_key) WHERE f.path IS NOT NULL"
    )
    params: list[Any] = []
    if pod_uid:
        sql += " AND p.pod_uid=?"
        params.append(pod_uid)
    for r in reader.conn.execute(sql + " ORDER BY f.host_pid, f.fd", params):
        path = r["path"] or ""
        is_memfd = path.startswith("memfd:") or r["filesystem_magic"] == 0x09041934
        is_unlinked = bool(r["unlinked"]) or "(deleted)" in path
        if memfd_only and not is_memfd:
            continue
        if unlinked_only and not is_unlinked:
            continue
        if path.startswith(("anon_inode:", "socket:[", "pipe:[")) and not (unlinked_only or memfd_only):
            continue
        entries.append({
            "source": "OPEN_FD",
            "node_name": r["node_name"] or "-",
            "pod_uid": r["pod_uid"] or "-",
            "pod_name": r["pod_name"] or "-",
            "pid": r["host_pid"],
            "comm": r["comm"] or "-",
            "path": path,
            "unlinked": is_unlinked,
            "memfd": is_memfd,
            "kthread_spoof": False,
            "content_preview": "",
        })

    if "vfs_residual_files" in tables and not memfd_only:
        inode_owners: dict[str, dict[str, Any]] = {}
        for fr in reader.conn.execute(
            "SELECT f.inode_address, f.host_pid, p.pod_uid, p.pod_name, p.comm "
            "FROM kernel_fds f LEFT JOIN processes p USING(process_key) WHERE f.inode_address IS NOT NULL"
        ):
            inode_owners.setdefault(fr["inode_address"], dict(fr))
        for vf in reader.conn.execute("SELECT * FROM vfs_residual_files ORDER BY node_name, path"):
            owner = inode_owners.get(vf["inode_address"]) or {}
            resolved_uid = owner.get("pod_uid")
            if pod_uid and resolved_uid != pod_uid:
                continue
            is_unlinked = bool(vf["unlinked"]) or (vf["nlink"] == 0)
            if unlinked_only and not is_unlinked:
                continue
            entries.append({
                "source": vf["vfs_state"] or "VFS_RESIDUAL",
                "node_name": vf["node_name"] or "-",
                "pod_uid": resolved_uid or "-",
                "pod_name": owner.get("pod_name") or "-",
                "pid": owner.get("host_pid"),
                "comm": owner.get("comm") or "-",
                "path": vf["path"],
                "unlinked": is_unlinked,
                "memfd": False,
                "kthread_spoof": False,
                "content_preview": vf["preview"] or "",
            })

    dcache_count = reader.conn.execute("SELECT count(*) FROM kernel_files_dcache").fetchone()[0]
    return QueryResult(
        "files",
        run_status,
        tuple(entries),
        len(entries),
        detail_payload={
            "view": "k8s_files",
            "entries": entries,
            "dcache_total": dcache_count,
            "unlinked_only": unlinked_only,
            "memfd_only": memfd_only,
        },
    )


def query_timeline(reader, run_status: str, *, pod_uid: str | None = None, node_name: str | None = None) -> QueryResult:
    tables = _tables(reader.conn)
    events: list[dict[str, Any]] = []

    if "capture_nodes" in tables:
        for n in reader.conn.execute("SELECT * FROM capture_nodes ORDER BY node_name"):
            if node_name and n["node_name"] != node_name:
                continue
            if n["capture_started_utc"]:
                events.append({
                    "clock_domain": "CAPTURE_UTC",
                    "timestamp": n["capture_started_utc"],
                    "node_name": n["node_name"],
                    "provenance": f"capture_nodes:{(n['boot_id'] or '-')[:12]}",
                    "event": f"Kernel capture started (policy={n['capture_policy'] or '-'}, atomic={bool(n['atomic'])})",
                    "_sort_key": (0, str(n["capture_started_utc"])),
                })
            if n["capture_finished_utc"]:
                events.append({
                    "clock_domain": "CAPTURE_UTC",
                    "timestamp": n["capture_finished_utc"],
                    "node_name": n["node_name"],
                    "provenance": f"capture_nodes:{(n['boot_id'] or '-')[:12]}",
                    "event": "Kernel capture finished",
                    "_sort_key": (0, str(n["capture_finished_utc"])),
                })

    if "slab_dead_tasks" in tables:
        for d in reader.conn.execute("SELECT * FROM slab_dead_tasks ORDER BY node_name, start_boottime_ns, host_pid"):
            if node_name and d["node_name"] != node_name:
                continue
            if pod_uid and d["pod_uid"] != pod_uid:
                continue
            ts_ns = d["start_boottime_ns"] or 0
            ts_str = f"+{ts_ns / 1e9:.6f}s" if ts_ns else "+0.000000s"
            events.append({
                "clock_domain": f"KERN_BOOT_NS({d['node_name']})",
                "timestamp": ts_str,
                "node_name": d["node_name"],
                "provenance": f"slab_task@{d['task_address']}",
                "event": f"Dead task started: pid={d['host_pid']} comm={d['comm']} pod={d['pod_uid'] or '-'} state={d['state']}",
                "_sort_key": (1, d["node_name"], ts_ns),
            })

    if "printk_events" in tables:
        for pk in reader.conn.execute("SELECT * FROM printk_events ORDER BY id LIMIT 200"):
            caller = pk["caller"] or ""
            ev_node = caller.split(":", 1)[0] if ":" in caller else "-"
            if node_name and ev_node != node_name:
                continue
            ts_raw = pk["ts_nsec"] or "0"
            try:
                ts_ns = int(str(ts_raw), 0)
            except ValueError:
                ts_ns = 0
            msg = str(pk["message"] or "")
            if any(k in msg.lower() for k in ("killed process", "oom", "panic", "segfault", "memfd", "container")):
                events.append({
                    "clock_domain": f"KERN_BOOT_NS({ev_node})",
                    "timestamp": f"+{ts_ns / 1e9:.6f}s",
                    "node_name": ev_node,
                    "provenance": f"printk#{pk['seq']}",
                    "event": msg[:180],
                    "_sort_key": (1, ev_node, ts_ns),
                })

    events.sort(key=lambda e: e["_sort_key"])
    cleaned = [{k: v for k, v in e.items() if k != "_sort_key"} for e in events]
    return QueryResult(
        "timeline",
        run_status,
        tuple(cleaned),
        len(cleaned),
        detail_payload={
            "view": "k8s_timeline",
            "events": cleaned,
            "notes": [
                "Monotonic KERN_BOOT_NS timestamps are per-node and never merged across hosts as global wall clock.",
                "CAPTURE_UTC reflects non-atomic node capture boundaries.",
            ],
        },
    )
