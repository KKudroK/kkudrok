"""Kubernetes-native query views: nodes, between, net, files, and multi-clock timeline."""

from __future__ import annotations

import json
from typing import Any

from ..contracts import QueryResult
from ..net import (
    format_capture_timestamp,
    format_capture_window,
    is_pseudo_fs_path,
    normalize_ip,
    normalize_tcp_state,
)
from ..util import SDKError
from .pods import _match_pod_row, _tables


def _safe_record(reader, record_id: str) -> dict[str, Any] | None:
    try:
        rec = reader.record(record_id)
    except (SDKError, OSError, ValueError, KeyError):
        return None
    return rec if isinstance(rec, dict) else None


def _pid_pod_map(reader) -> dict[int, dict[str, Any]]:
    mapping: dict[int, dict[str, Any]] = {}
    for r in reader.conn.execute("SELECT * FROM processes"):
        d = dict(r)
        if d.get("host_pid"):
            mapping[int(d["host_pid"])] = d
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
            _, start_disp = format_capture_timestamp(nd["capture_started_utc"])
            _, end_disp = format_capture_timestamp(nd["capture_finished_utc"])
            nodes.append({
                "node_name": nd["node_name"],
                "boot_id": nd["boot_id"],
                "kernel_release": nd["kernel_release"] or "-",
                "capture_started_utc": start_disp or "-",
                "capture_finished_utc": end_disp or "-",
                "capture_window": format_capture_window(nd["capture_started_utc"], nd["capture_finished_utc"]),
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
                "capture_window": "-",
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
        },
    )


def query_net(
    reader,
    run_status: str,
    *,
    pod_uid: str | None = None,
    unconsumed_only: bool = False,
    limit: int | None = None,
    offset: int = 0,
) -> QueryResult:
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
    seen_sockets: set[tuple[Any, ...]] = set()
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
        proto = sk["protocol"] or sk["family"] or "-"
        state_name = normalize_tcp_state(sk["state"]) or "-"
        local_str = f"{sk['src_ip'] or '-'}:{sk['src_port'] if sk['src_port'] is not None else '-'}"
        remote_str = f"{sk['dst_ip'] or '-'}:{sk['dst_port'] if sk['dst_port'] is not None else '-'}"
        node_label = (owner_proc or {}).get("node_name") or "-"
        dedup_key = (node_label, proto, state_name, local_str, remote_str, sk["netns_inum"], unread, unsent)
        if dedup_key in seen_sockets:
            continue
        seen_sockets.add(dedup_key)
        sockets_out.append({
            "kind": "LIVE_SOCKET",
            "node_name": node_label,
            "pod_name": (owner_proc or {}).get("pod_name") or "-",
            "pod_uid": resolved_uid or "-",
            "protocol": proto,
            "state": state_name,
            "local": local_str,
            "remote": remote_str,
            "unread_bytes": unread,
            "unsent_bytes": unsent,
            "snd_nxt": snd_nxt,
            "rcv_nxt": rcv_nxt,
            "payload_preview": st.get("payload_preview_utf8") or "",
        })

    conntrack_out: list[dict[str, Any]] = []
    if "kernel_conntrack" in tables and not unconsumed_only:
        seen_ct: set[tuple[str, str, str]] = set()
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
            orig_pair = f"{orig_s} -> {orig_d}"
            rep_pair = f"{rep_s} -> {rep_d}"
            proto = ct["protocol"] or "-"
            if (proto, orig_pair, rep_pair) in seen_ct:
                continue
            seen_ct.add((proto, orig_pair, rep_pair))
            conntrack_out.append({
                "protocol": proto,
                "orig": orig_pair,
                "reply": rep_pair,
                "ct_address": ct["ct_address"],
            })

    timewait_out: list[dict[str, Any]] = []
    if "kernel_timewait_sockets" in tables and not unconsumed_only:
        for tw in reader.conn.execute("SELECT * FROM kernel_timewait_sockets ORDER BY id"):
            matches_netns = bool(pod_netns_filter and tw["netns_inum"] == pod_netns_filter)
            matches_ip = bool(pod_ip_filter and pod_ip_filter in (normalize_ip(tw["src_ip"]), normalize_ip(tw["dst_ip"])))
            if pod_uid and not (matches_netns or matches_ip):
                continue
            tw_d = dict(tw)
            tw_d["state"] = normalize_tcp_state(tw_d.get("state")) or "TIME_WAIT"
            timewait_out.append(tw_d)

    total_sockets = len(sockets_out)
    end = offset + limit if limit is not None else None
    paged_sockets = sockets_out[offset:end]
    paged_conntrack = conntrack_out[offset:end]
    paged_timewait = timewait_out[offset:end]
    return QueryResult(
        "net",
        run_status,
        tuple(paged_sockets),
        total_sockets,
        detail_payload={
            "view": "k8s_net",
            "sockets": paged_sockets,
            "conntrack": paged_conntrack,
            "timewait": paged_timewait,
            "unconsumed_only": unconsumed_only,
            "total_sockets": total_sockets,
        },
    )


def query_files(
    reader,
    run_status: str,
    *,
    pod_uid: str | None = None,
    unlinked_only: bool = False,
    memfd_only: bool = False,
    limit: int | None = None,
    offset: int = 0,
) -> QueryResult:
    tables = _tables(reader.conn)
    entries: list[dict[str, Any]] = []

    vfs_preview_by_inode: dict[str, str] = {}
    if "vfs_residual_files" in tables:
        for vf in reader.conn.execute("SELECT inode_address, preview FROM vfs_residual_files WHERE preview IS NOT NULL"):
            if vf["inode_address"] and vf["preview"]:
                vfs_preview_by_inode[vf["inode_address"]] = vf["preview"]

    cached_preview_by_inode: dict[str, str] = {}
    if "file_records" in tables:
        for fr in reader.conn.execute(
            "SELECT f.inode_address, r.record_id FROM kernel_files_dcache f "
            "JOIN file_records r USING(file_id) WHERE f.inode_address IS NOT NULL AND f.cached_bytes > 0 LIMIT 200"
        ):
            ia = fr["inode_address"]
            if ia in cached_preview_by_inode or ia in vfs_preview_by_inode:
                continue
            rec = _safe_record(reader, fr["record_id"])
            if rec is None:
                continue
            spans = rec.get("extents") or rec.get("spans") or []
            for sp in spans:
                hex_s = sp.get("data_hex") if isinstance(sp, dict) else None
                if hex_s:
                    raw = bytes.fromhex(hex_s)[:120]
                    txt = raw.decode("utf-8", "replace").strip()
                    if txt:
                        cached_preview_by_inode[ia] = txt[:96]
                        break

    fd_cols = {r[1] for r in reader.conn.execute("PRAGMA table_info(kernel_fds)")}
    proc_cols = {r[1] for r in reader.conn.execute("PRAGMA table_info(processes)")}
    unlinked_expr = "f.unlinked" if "unlinked" in fd_cols else "0 AS unlinked"
    fs_magic_expr = "f.filesystem_magic" if "filesystem_magic" in fd_cols else "NULL AS filesystem_magic"
    node_expr = "p.node_name" if "node_name" in proc_cols else "NULL AS node_name"

    sql = (
        f"SELECT f.host_pid, f.fd, f.path, f.inode_address, {unlinked_expr}, {fs_magic_expr}, "
        f"{node_expr}, p.pod_uid, p.pod_name, p.comm "
        "FROM kernel_fds f LEFT JOIN processes p USING(process_key) WHERE f.path IS NOT NULL"
    )
    params: list[Any] = []
    if pod_uid:
        sql += " AND p.pod_uid=?"
        params.append(pod_uid)
    for r in reader.conn.execute(sql + " ORDER BY f.host_pid, f.fd", params):
        path = r["path"] or ""
        if is_pseudo_fs_path(path):
            continue
        is_memfd = path.startswith(("memfd:", "/memfd:"))
        is_unlinked = bool(r["unlinked"]) or "(deleted)" in path
        if memfd_only and not is_memfd:
            continue
        if unlinked_only and not is_unlinked:
            continue
        preview = vfs_preview_by_inode.get(r["inode_address"] or "", "") or cached_preview_by_inode.get(r["inode_address"] or "", "")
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
            "content_preview": preview,
        })

    if "vfs_residual_files" in tables:
        inode_owners: dict[str, dict[str, Any]] = {}
        for fr in reader.conn.execute(
            "SELECT f.inode_address, f.host_pid, p.pod_uid, p.pod_name, p.comm "
            "FROM kernel_fds f LEFT JOIN processes p USING(process_key) WHERE f.inode_address IS NOT NULL"
        ):
            inode_owners.setdefault(fr["inode_address"], dict(fr))
        for vf in reader.conn.execute("SELECT * FROM vfs_residual_files ORDER BY node_name, path"):
            vpath = vf["path"] or ""
            if is_pseudo_fs_path(vpath):
                continue
            is_memfd = vpath.startswith(("memfd:", "/memfd:"))
            if memfd_only and not is_memfd:
                continue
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
                "path": vpath,
                "unlinked": is_unlinked,
                "memfd": is_memfd,
                "kthread_spoof": False,
                "content_preview": vf["preview"] or "",
            })

    dcache_count = reader.conn.execute("SELECT count(*) FROM kernel_files_dcache").fetchone()[0]
    total_entries = len(entries)
    end = offset + limit if limit is not None else None
    paged_entries = entries[offset:end]
    return QueryResult(
        "files",
        run_status,
        tuple(paged_entries),
        total_entries,
        detail_payload={
            "view": "k8s_files",
            "entries": paged_entries,
            "total_entries": total_entries,
            "dcache_total": dcache_count,
            "unlinked_only": unlinked_only,
            "memfd_only": memfd_only,
        },
    )


def _pod_label_lookup(conn, tables: set[str]) -> dict[str, str]:
    labels: dict[str, str] = {}
    if "pod_inventory" in tables:
        for r in conn.execute("SELECT pod_uid, pod_namespace, pod_name FROM pod_inventory"):
            if r["pod_uid"]:
                ns = r["pod_namespace"] or ""
                nm = r["pod_name"] or ""
                if ns and nm:
                    labels[r["pod_uid"]] = f"{ns}/{nm}"
                elif nm:
                    labels[r["pod_uid"]] = nm
    for r in conn.execute("SELECT DISTINCT pod_uid, pod_namespace, pod_name FROM processes WHERE pod_uid IS NOT NULL"):
        if r["pod_uid"] not in labels:
            ns = r["pod_namespace"] or ""
            nm = r["pod_name"] or ""
            if ns and nm:
                labels[r["pod_uid"]] = f"{ns}/{nm}"
            elif nm:
                labels[r["pod_uid"]] = nm
    return labels


def _collapse_timeline_bursts(events: list[dict[str, Any]], window_sec: float = 5.0) -> list[dict[str, Any]]:
    collapsed: list[dict[str, Any]] = []
    for ev in events:
        group_key = ev.get("_burst_key")
        ev_sec = ev.get("_sec")
        if collapsed and group_key is not None and ev_sec is not None:
            prev = collapsed[-1]
            if (
                prev.get("_burst_key") == group_key
                and prev.get("_sec") is not None
                and abs(ev_sec - prev["_sec"]) <= window_sec
            ):
                prev["_burst_count"] += 1
                prev["_burst_end_ts"] = ev["timestamp"]
                prev["_sec"] = ev_sec
                continue
        collapsed.append({**ev, "_burst_count": 1, "_burst_end_ts": ev["timestamp"]})
    out: list[dict[str, Any]] = []
    for item in collapsed:
        cnt = item.pop("_burst_count", 1)
        end_ts = item.pop("_burst_end_ts", None)
        item.pop("_burst_key", None)
        item.pop("_sec", None)
        item.pop("_sort_key", None)
        if cnt > 1:
            item["event"] = f"{item['event']} (x{cnt}, through {end_ts})"
        out.append(item)
    return out


def query_timeline(
    reader,
    run_status: str,
    *,
    pod_uid: str | None = None,
    node_name: str | None = None,
    show_all: bool = False,
    limit: int | None = None,
    offset: int = 0,
) -> QueryResult:
    tables = _tables(reader.conn)
    pod_labels = _pod_label_lookup(reader.conn, tables)
    raw_events: list[dict[str, Any]] = []
    known_nodes: list[str] = []

    if "capture_nodes" in tables:
        for n in reader.conn.execute("SELECT * FROM capture_nodes ORDER BY node_name"):
            known_nodes.append(n["node_name"])
            if node_name and n["node_name"] != node_name:
                continue
            for raw_ts, verb in (
                (n["capture_started_utc"], "started"),
                (n["capture_finished_utc"], "finished"),
            ):
                domain, disp = format_capture_timestamp(raw_ts)
                if not disp:
                    continue
                dom_label = f"KERN_BOOT_NS({n['node_name']})" if domain == "KERN_BOOT_NS" else domain
                raw_events.append({
                    "clock_domain": dom_label,
                    "timestamp": disp,
                    "node_name": n["node_name"],
                    "provenance": f"capture:{(n['boot_id'] or '-')[:12]}",
                    "event": (
                        f"Kernel capture {verb} (policy={n['capture_policy'] or '-'}, atomic={bool(n['atomic'])})"
                        if verb == "started"
                        else "Kernel capture finished"
                    ),
                    "_sort_key": (0 if domain == "CAPTURE_UTC" else 1, n["node_name"], str(raw_ts)),
                })

    default_node = known_nodes[0] if len(known_nodes) == 1 else "-"

    # Live Pod workload processes (ordered by boottime)
    for row in reader.conn.execute(
        "SELECT * FROM processes WHERE starttime_ticks IS NOT NULL ORDER BY starttime_ticks, host_pid"
    ):
        p = dict(row)
        p_node = p.get("node_name") or default_node
        if node_name and p_node != node_name:
            continue
        p_uid = p.get("pod_uid")
        if pod_uid and p_uid != pod_uid:
            continue
        if not show_all:
            if not p_uid:
                continue
            if p.get("comm") == "pause":
                continue
        sec = (p.get("starttime_ticks") or 0) / 100.0
        pod_disp = pod_labels.get(p_uid, p_uid[:12]) if p_uid else "host"
        rt_val = p.get("runtime_kind") or p.get("runtime_family")
        rt = f" [{rt_val}]" if rt_val else ""
        raw_events.append({
            "clock_domain": f"KERN_BOOT_NS({p_node})",
            "timestamp": f"+{sec:.2f}s",
            "node_name": p_node,
            "provenance": f"proc:{p['host_pid']}",
            "event": f"Pod proc: {pod_disp} {p['comm']}{rt} (pid={p['host_pid']})",
            "_sec": sec,
            "_burst_key": None if show_all else ("proc", p_node, pod_disp, p["comm"]),
            "_sort_key": (1, p_node, f"{sec:014.6f}"),
        })

    if "slab_dead_tasks" in tables:
        for d in reader.conn.execute("SELECT * FROM slab_dead_tasks ORDER BY node_name, start_boottime_ns, host_pid"):
            d_node = d["node_name"] or default_node
            if node_name and d_node != node_name:
                continue
            d_uid = d["pod_uid"]
            if pod_uid and d_uid != pod_uid:
                continue
            if not show_all and not d_uid and not d["spoofed_kthread"]:
                continue
            ts_ns = d["start_boottime_ns"] or 0
            sec = ts_ns / 1e9
            pod_disp = pod_labels.get(d_uid, d_uid[:12]) if d_uid else "host"
            spoof = " SPOOFED_KTHREAD" if d["spoofed_kthread"] else ""
            raw_events.append({
                "clock_domain": f"KERN_BOOT_NS({d_node})",
                "timestamp": f"+{sec:.3f}s",
                "node_name": d_node,
                "provenance": f"slab_task@{d['task_address']}",
                "event": f"Dead SLAB: {pod_disp} {d['comm']} (pid={d['host_pid']}, {d['state']}{spoof})",
                "_sec": sec,
                "_burst_key": None if show_all else ("slab", d_node, pod_disp, d["comm"], d["state"]),
                "_sort_key": (1, d_node, f"{sec:014.6f}"),
            })

    if "printk_events" in tables:
        for pk in reader.conn.execute("SELECT * FROM printk_events ORDER BY id LIMIT 200"):
            caller = pk["caller"] or ""
            ev_node = caller.split(":", 1)[0] if (":" in caller and caller.split(":", 1)[0] in known_nodes) else default_node
            if node_name and ev_node != node_name:
                continue
            ts_raw = pk["ts_nsec"] or "0"
            try:
                ts_ns = int(str(ts_raw), 0)
            except ValueError:
                ts_ns = 0
            sec = ts_ns / 1e9
            msg = str(pk["message"] or "")
            low = msg.lower()
            is_critical = any(k in low for k in ("killed process", "oom-kill", "out of memory", "kernel panic", "oops:", "segfault", "tainted"))
            is_net_or_memfd = sec >= 5.0 and any(k in low for k in ("entered promiscuous", "left promiscuous", "memfd"))
            if not show_all and not (is_critical or is_net_or_memfd):
                continue
            raw_events.append({
                "clock_domain": f"KERN_BOOT_NS({ev_node})",
                "timestamp": f"+{sec:.3f}s",
                "node_name": ev_node,
                "provenance": f"printk#{pk['seq']}",
                "event": msg[:180],
                "_sort_key": (1, ev_node, f"{sec:014.6f}"),
            })

    raw_events.sort(key=lambda e: e["_sort_key"])
    cleaned = _collapse_timeline_bursts(raw_events) if not show_all else [
        {k: v for k, v in e.items() if not k.startswith("_")} for e in raw_events
    ]
    total_cleaned = len(cleaned)
    end = offset + limit if limit is not None else None
    paged = cleaned[offset:end]
    return QueryResult(
        "timeline",
        run_status,
        tuple(paged),
        total_cleaned,
        detail_payload={
            "view": "k8s_timeline",
            "events": paged,
            "show_all": show_all,
            "raw_count": len(raw_events),
            "total_count": total_cleaned,
        },
    )
