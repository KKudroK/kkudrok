"""Cross-node Kubernetes memory correlation across Schema v2/v3/v4 bundles."""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..net import canonical_5tuple, is_non_routable_ip, normalize_ip, reverse_5tuple
from ..util import load_json


@dataclass
class NodeSummary:
    node_name: str
    run_id: str
    out_dir: str
    kernel_release: str
    boot_id: str | None = None
    capture_started_utc: str | None = None
    capture_finished_utc: str | None = None
    capture_policy: str | None = None
    atomic: bool = False
    pod_count: int = 0
    process_count: int = 0
    socket_count: int = 0
    file_count: int = 0
    dead_task_count: int = 0
    pods: list[dict[str, Any]] = field(default_factory=list)
    sockets: list[dict[str, Any]] = field(default_factory=list)
    timewait_sockets: list[dict[str, Any]] = field(default_factory=list)
    conntrack: list[dict[str, Any]] = field(default_factory=list)
    open_files: list[dict[str, Any]] = field(default_factory=list)
    vfs_residuals: list[dict[str, Any]] = field(default_factory=list)
    unlinked_files: list[dict[str, Any]] = field(default_factory=list)
    recovered_payloads: list[str] = field(default_factory=list)


@dataclass
class CrossNodeLink:
    src_node: str
    src_pod_uid: str | None
    src_pod: str
    src_ip: str
    src_port: int | None
    dst_service_or_ip: str
    dst_port: int | None
    target_node: str
    target_pod_uid: str | None
    target_pod: str
    target_ip: str
    target_port: int | None
    protocol: str
    tier: str
    confidence: str
    status: str
    observed_clock_domain: str
    evidence: str


@dataclass
class ClusterAnalysisResult:
    nodes: list[NodeSummary]
    cross_node_links: list[CrossNodeLink]
    unlinked_nodes: list[str]
    observed_flows: list[str]
    run_status: str = "complete"


def _table_set(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}


def _seq_corroborates(s_a: dict[str, Any], s_b: dict[str, Any]) -> tuple[bool, str | None]:
    pairs = []
    a_snd = s_a.get("snd_nxt") or s_a.get("write_seq")
    b_rcv = s_b.get("rcv_nxt") or s_b.get("copied_seq")
    if a_snd and b_rcv:
        pairs.append(("A.snd->B.rcv", a_snd, b_rcv))
    b_snd = s_b.get("snd_nxt") or s_b.get("write_seq")
    a_rcv = s_a.get("rcv_nxt") or s_a.get("copied_seq")
    if b_snd and a_rcv:
        pairs.append(("B.snd->A.rcv", b_snd, a_rcv))
    if not pairs:
        return False, None
    notes = []
    for label, seq1, seq2 in pairs:
        diff = abs(int(seq1) - int(seq2))
        if diff <= 1_048_576:
            notes.append(f"{label} Δseq={diff}")
    if notes:
        return True, ", ".join(notes)
    return False, None


def correlate_horizontal_relations(
    nodes: list[NodeSummary],
) -> tuple[list[CrossNodeLink], list[str], list[str]]:
    """Compute neutral 4-tier cross-node network & dead-pod TIME_WAIT correlations."""
    links: list[CrossNodeLink] = []
    seen_links: set[tuple[Any, ...]] = set()
    active_nodes: set[str] = set()

    # Map pod_uid -> (node_name, pod_name) and (node_name, ip) -> pod dict.
    ip_to_pod: dict[tuple[str, str], dict[str, Any]] = {}
    uid_to_pod: dict[str, dict[str, Any]] = {}
    for node in nodes:
        for p in node.pods:
            uid = p.get("pod_uid")
            if uid:
                uid_to_pod[uid] = {**p, "node_name": node.node_name}
            pip = normalize_ip(p.get("pod_ip"))
            if pip and not is_non_routable_ip(pip):
                ip_to_pod[(node.node_name, pip)] = {**p, "node_name": node.node_name}

    # Index inbound/listening or established sockets across all nodes by reverse 5-tuple & ip:port.
    # For each node B socket sB: reverse 5-tuple is (proto, sB.dst_ip, sB.dst_port, sB.src_ip, sB.src_port).
    sockets_by_tuple: dict[tuple[Any, ...], list[tuple[NodeSummary, dict[str, Any]]]] = defaultdict(list)
    for node in nodes:
        for sock in node.sockets:
            tup = canonical_5tuple(
                sock.get("protocol"),
                sock.get("src_ip"),
                sock.get("src_port"),
                sock.get("dst_ip"),
                sock.get("dst_port"),
            )
            if tup[1] and tup[2] and tup[3]:
                sockets_by_tuple[tup].append((node, sock))

    def _add_link(link: CrossNodeLink) -> None:
        sig = (
            link.src_node,
            link.src_ip,
            link.src_port,
            link.target_node,
            link.target_ip,
            link.target_port,
            link.protocol,
        )
        if sig in seen_links:
            return
        seen_links.add(sig)
        links.append(link)
        active_nodes.add(link.src_node)
        active_nodes.add(link.target_node)

    # Tiers 1 & 2: Conntrack DNAT (with/without TCP sequence corroboration).
    for node_a in nodes:
        sock_by_addr_a = {s.get("sock_address"): s for s in node_a.sockets if s.get("sock_address")}
        for ct in node_a.conntrack:
            proto = (ct.get("protocol") or "TCP").upper()
            orig_sip = normalize_ip(ct.get("orig_src_ip"))
            orig_sp = ct.get("orig_src_port")
            orig_dip = normalize_ip(ct.get("orig_dst_ip"))
            orig_dp = ct.get("orig_dst_port")
            rep_sip = normalize_ip(ct.get("reply_src_ip"))
            rep_sp = ct.get("reply_src_port")
            rep_dip = normalize_ip(ct.get("reply_dst_ip"))
            rep_dp = ct.get("reply_dst_port")
            if not (orig_sip and rep_sip and rep_dip):
                continue
            is_dnat = (orig_dip != rep_sip) or (orig_dp != rep_sp)
            # Peer B's socket has src=rep_sip:rep_sp, dst=rep_dip:rep_dp (or orig_sip:orig_sp).
            expected_b_tuples = [
                (proto, rep_sip, rep_sp, rep_dip, rep_dp),
                (proto, rep_sip, rep_sp, orig_sip, orig_sp),
            ]
            s_a = sock_by_addr_a.get(ct.get("sock_address"))
            src_pod = (
                ip_to_pod.get((node_a.node_name, orig_sip))
                or (uid_to_pod.get(s_a.get("pod_uid")) if s_a and s_a.get("pod_uid") else None)
                or {}
            )
            src_pod_name = (s_a.get("pod_name") if s_a else None) or src_pod.get("pod_name") or orig_sip
            src_pod_uid = (s_a.get("pod_uid") if s_a else None) or src_pod.get("pod_uid")

            for exp in expected_b_tuples:
                for node_b, s_b in sockets_by_tuple.get(exp, ()):
                    if node_b.node_name == node_a.node_name:
                        continue
                    dst_pod = ip_to_pod.get((node_b.node_name, exp[1])) or {}
                    dst_pod_name = s_b.get("pod_name") or dst_pod.get("pod_name") or exp[1]
                    dst_pod_uid = s_b.get("pod_uid") or dst_pod.get("pod_uid")
                    seq_ok, seq_note = _seq_corroborates(s_a or {}, s_b)
                    tier = "Tier 1 (conntrack_dnat_seq)" if (is_dnat and seq_ok) else "Tier 2 (conntrack_dnat)"
                    ev_parts = [f"conntrack {orig_sip}:{orig_sp}->{orig_dip}:{orig_dp} reply={rep_sip}:{rep_sp}->{rep_dip}:{rep_dp}"]
                    if seq_ok and seq_note:
                        ev_parts.append(f"TCP seq [{seq_note}]")
                    _add_link(
                        CrossNodeLink(
                            src_node=node_a.node_name,
                            src_pod_uid=src_pod_uid,
                            src_pod=src_pod_name,
                            src_ip=orig_sip,
                            src_port=orig_sp,
                            dst_service_or_ip=f"{orig_dip}",
                            dst_port=orig_dp,
                            target_node=node_b.node_name,
                            target_pod_uid=dst_pod_uid,
                            target_pod=dst_pod_name,
                            target_ip=exp[1],
                            target_port=exp[2],
                            protocol=proto,
                            tier=tier,
                            confidence="HIGH",
                            status=s_b.get("state") or "ESTABLISHED",
                            observed_clock_domain="CAPTURE_UTC",
                            evidence="; ".join(ev_parts),
                        )
                    )

    # Tier 3: Direct 5-tuple cross-node match (no NAT rewriting).
    for node_a in nodes:
        for s_a in node_a.sockets:
            sip = normalize_ip(s_a.get("src_ip"))
            dip = normalize_ip(s_a.get("dst_ip"))
            sp = s_a.get("src_port")
            dp = s_a.get("dst_port")
            proto = (s_a.get("protocol") or "TCP").upper()
            if not (sip and dip and sp and dp) or is_non_routable_ip(sip) or is_non_routable_ip(dip):
                continue
            rev = reverse_5tuple(proto, sip, sp, dip, dp)
            for node_b, s_b in sockets_by_tuple.get(rev, ()):
                if node_b.node_name == node_a.node_name:
                    continue
                # Avoid duplicating mirrored reverse edge if same unordered pair already added unless lower port initiates.
                seq_ok, seq_note = _seq_corroborates(s_a, s_b)
                src_pod = ip_to_pod.get((node_a.node_name, sip)) or {}
                dst_pod = ip_to_pod.get((node_b.node_name, dip)) or {}
                tier = "Tier 3 (direct_5tuple_seq)" if seq_ok else "Tier 3 (direct_5tuple)"
                conf = "HIGH" if seq_ok else "MEDIUM"
                ev = f"direct 5-tuple {sip}:{sp} <-> {dip}:{dp}" + (f"; TCP seq [{seq_note}]" if seq_note else "")
                _add_link(
                    CrossNodeLink(
                        src_node=node_a.node_name,
                        src_pod_uid=s_a.get("pod_uid") or src_pod.get("pod_uid"),
                        src_pod=s_a.get("pod_name") or src_pod.get("pod_name") or sip,
                        src_ip=sip,
                        src_port=sp,
                        dst_service_or_ip=dip,
                        dst_port=dp,
                        target_node=node_b.node_name,
                        target_pod_uid=s_b.get("pod_uid") or dst_pod.get("pod_uid"),
                        target_pod=s_b.get("pod_name") or dst_pod.get("pod_name") or dip,
                        target_ip=dip,
                        target_port=dp,
                        protocol=proto,
                        tier=tier,
                        confidence=conf,
                        status=s_a.get("state") or s_b.get("state") or "ESTABLISHED",
                        observed_clock_domain="CAPTURE_UTC",
                        evidence=ev,
                    )
                )

    # Tier 4: Dead-Pod / PAUSE_ATTRIBUTED / ORPHAN_NETNS TIME_WAIT tuple correlation.
    for node_a in nodes:
        ns_to_pod = {p["netns_inum"]: p for p in node_a.pods if p.get("netns_inum")}
        for tw in node_a.timewait_sockets:
            sip = normalize_ip(tw.get("src_ip"))
            dip = normalize_ip(tw.get("dst_ip"))
            sp = tw.get("src_port")
            dp = tw.get("dst_port")
            if not (sip and dip and sp and dp) or is_non_routable_ip(sip):
                continue
            pod_a = ns_to_pod.get(tw.get("netns_inum")) or ip_to_pod.get((node_a.node_name, sip)) or {}
            rev = reverse_5tuple("TCP", sip, sp, dip, dp)
            matched_b = [item for item in sockets_by_tuple.get(rev, ()) if item[0].node_name != node_a.node_name]
            if matched_b:
                for node_b, s_b in matched_b:
                    dst_pod = ip_to_pod.get((node_b.node_name, dip)) or {}
                    _add_link(
                        CrossNodeLink(
                            src_node=node_a.node_name,
                            src_pod_uid=pod_a.get("pod_uid"),
                            src_pod=pod_a.get("pod_name") or sip,
                            src_ip=sip,
                            src_port=sp,
                            dst_service_or_ip=dip,
                            dst_port=dp,
                            target_node=node_b.node_name,
                            target_pod_uid=s_b.get("pod_uid") or dst_pod.get("pod_uid"),
                            target_pod=s_b.get("pod_name") or dst_pod.get("pod_name") or dip,
                            target_ip=dip,
                            target_port=dp,
                            protocol="TCP",
                            tier="Tier 4 (timewait_tuple)",
                            confidence="PARTIAL",
                            status="TIME_WAIT",
                            observed_clock_domain="CAPTURE_UTC",
                            evidence=f"TIME_WAIT netns={tw.get('netns_inum')} matched peer {node_b.node_name}",
                        )
                    )

    unlinked = [n.node_name for n in nodes if n.node_name not in active_nodes]
    flows = []
    for link in links:
        via = f" -> (VIP {link.dst_service_or_ip}:{link.dst_port})" if link.dst_service_or_ip != link.target_ip else ""
        flows.append(
            f"[Observed Flow | {link.confidence} | {link.tier}] "
            f"{link.src_node}/{link.src_pod} ({link.src_ip}:{link.src_port}){via} -> "
            f"{link.target_node}/{link.target_pod} ({link.target_ip}:{link.target_port}) [{link.status}]"
        )
    return links, unlinked, flows


def _load_node_from_db(con: sqlite3.Connection, node_name_filter: str | None, out_dir: str) -> NodeSummary | None:
    tables = _table_set(conn := con)
    run_row = conn.execute("SELECT run_id, node_name, boot_id, overall_status FROM analysis_runs LIMIT 1").fetchone()
    if not run_row:
        return None
    node_name = node_name_filter or run_row["node_name"] or Path(out_dir).name
    cnode = None
    if "capture_nodes" in tables:
        cnode = conn.execute("SELECT * FROM capture_nodes WHERE node_name=? LIMIT 1", (node_name,)).fetchone()

    krel = (cnode["kernel_release"] if cnode and cnode["kernel_release"] else None) or "-"
    if krel == "-" and "inputs" in tables:
        for r in conn.execute("SELECT file_path FROM inputs WHERE input_kind='kernel_manifest'"):
            mp = Path(r["file_path"])
            if mp.is_file():
                try:
                    banner = (load_json(mp).get("source") or {}).get("kernel_banner") or ""
                    if banner:
                        krel = banner.split("Linux version ", 1)[-1].split(" ", 1)[0]
                except (OSError, ValueError):
                    banner = ""

    pods: list[dict[str, Any]] = []
    if "pod_inventory" in tables:
        rows = conn.execute("SELECT * FROM pod_inventory WHERE node_name=? ORDER BY pod_uid", (node_name,)).fetchall()
        pods = [dict(r) for r in rows]
    elif "processes" in tables:
        by_uid: dict[str, dict[str, Any]] = {}
        for r in conn.execute("SELECT * FROM processes"):
            uid = r["pod_uid"] or "host"
            entry = by_uid.setdefault(
                uid,
                {
                    "node_name": node_name,
                    "pod_uid": uid,
                    "pod_name": r["pod_name"],
                    "pod_namespace": r["pod_namespace"],
                    "pod_ip": None,
                    "state": "target" if r["core_input_id"] else "active",
                    "live_proc_count": 0,
                    "dead_slab_count": 0,
                    "target_dump_count": 0,
                    "confidence": "HIGH",
                    "basis_json": json.dumps(["processes table"]),
                },
            )
            entry["live_proc_count"] += 1
            if r["core_input_id"]:
                entry["target_dump_count"] += 1
                entry["state"] = "target"
        pods = list(by_uid.values())

    proc_where = "WHERE node_name=?" if "node_name" in {r[1] for r in conn.execute("PRAGMA table_info(processes)")} else ""
    proc_args = (node_name,) if proc_where else ()
    proc_rows = [dict(r) for r in conn.execute(f"SELECT * FROM processes {proc_where}", proc_args)]
    pid_info = {int(p["host_pid"]): p for p in proc_rows if p.get("host_pid")}

    # Sockets enriched with kernel_socket_states if available.
    states_by_sk: dict[str, dict[str, Any]] = {}
    if "kernel_socket_states" in tables:
        for r in conn.execute("SELECT * FROM kernel_socket_states"):
            if r["sock_address"]:
                states_by_sk[r["sock_address"]] = dict(r)

    sockets: list[dict[str, Any]] = []
    seen_sk = set()
    for s in conn.execute("SELECT * FROM kernel_sockets ORDER BY id"):
        sd = dict(s)
        key = (sd.get("sock_address"), sd.get("src_ip"), sd.get("src_port"), sd.get("dst_ip"), sd.get("dst_port"))
        if key in seen_sk:
            continue
        seen_sk.add(key)
        st = states_by_sk.get(sd.get("sock_address") or "", {})
        owners = []
        try:
            owners = json.loads(sd.get("owner_pids_json") or "[]")
        except ValueError:
            pass
        owner_proc = next((pid_info.get(int(pid)) for pid in owners if isinstance(pid, int) and pid in pid_info), None)
        merged = {
            **sd,
            "copied_seq": st.get("copied_seq"),
            "rcv_nxt": st.get("rcv_nxt"),
            "write_seq": st.get("write_seq"),
            "snd_nxt": st.get("snd_nxt"),
            "pod_uid": (owner_proc or {}).get("pod_uid"),
            "pod_name": (owner_proc or {}).get("pod_name"),
            "comm": (owner_proc or {}).get("comm"),
        }
        sockets.append(merged)

    conntrack = [dict(r) for r in conn.execute("SELECT * FROM kernel_conntrack")] if "kernel_conntrack" in tables else []
    timewait = (
        [dict(r) for r in conn.execute("SELECT * FROM kernel_timewait_sockets")]
        if "kernel_timewait_sockets" in tables
        else []
    )

    open_files = [
        dict(r)
        for r in conn.execute(
            "SELECT f.host_pid, p.comm, p.pod_name, p.pod_uid, f.fd, f.path, f.unlinked "
            "FROM kernel_fds f LEFT JOIN processes p USING(process_key) "
            "WHERE f.path IS NOT NULL AND f.path NOT LIKE 'anon_inode:%' "
            "AND f.path NOT LIKE 'socket:[%' AND f.path NOT LIKE 'pipe:[%' "
            "ORDER BY f.host_pid, f.fd LIMIT 200"
        )
    ]
    vfs_residuals = (
        [dict(r) for r in conn.execute("SELECT * FROM vfs_residual_files WHERE node_name=?", (node_name,))]
        if "vfs_residual_files" in tables
        else []
    )
    unlinked = [f for f in open_files if f.get("unlinked")] + [v for v in vfs_residuals if v.get("unlinked")]
    dead_count = (
        conn.execute("SELECT count(*) FROM slab_dead_tasks WHERE node_name=?", (node_name,)).fetchone()[0]
        if "slab_dead_tasks" in tables
        else 0
    )

    return NodeSummary(
        node_name=node_name,
        run_id=run_row["run_id"],
        out_dir=out_dir,
        kernel_release=krel,
        boot_id=(cnode["boot_id"] if cnode else run_row["boot_id"]),
        capture_started_utc=cnode["capture_started_utc"] if cnode else None,
        capture_finished_utc=cnode["capture_finished_utc"] if cnode else None,
        capture_policy=cnode["capture_policy"] if cnode else None,
        atomic=bool(cnode["atomic"]) if cnode else False,
        pod_count=len(pods),
        process_count=len(proc_rows),
        socket_count=len(sockets),
        file_count=len(open_files),
        dead_task_count=dead_count,
        pods=pods,
        sockets=sockets,
        timewait_sockets=timewait,
        conntrack=conntrack,
        open_files=open_files,
        vfs_residuals=vfs_residuals,
        unlinked_files=unlinked,
    )


def query_cluster(node_dirs: list[Path]) -> ClusterAnalysisResult:
    """Query unified root cluster DB (<out>/nodes/* + <out>/analysis.db) OR ad-hoc single-node DB list."""
    nodes: list[NodeSummary] = []
    root_horizontal: list[CrossNodeLink] = []

    resolved_dirs: list[Path] = []
    for raw in node_dirs:
        p = Path(raw)
        if len(node_dirs) == 1 and (p / "nodes").is_dir() and (p / "analysis.db").is_file():
            # Unified cluster bundle: load each sub-node dir for rich socket/conntrack detail!
            for sub in sorted((p / "nodes").iterdir()):
                if (sub / "analysis.db").is_file():
                    resolved_dirs.append(sub)
            con = sqlite3.connect(p / "analysis.db")
            con.row_factory = sqlite3.Row
            try:
                if "horizontal_relations" in _table_set(con):
                    for r in con.execute("SELECT * FROM horizontal_relations WHERE src_node != dst_node"):
                        s_ip, _, s_p = (r["src_endpoint"] or "").rpartition(":")
                        d_ip, _, d_p = (r["dst_endpoint"] or "").rpartition(":")
                        basis = json.loads(r["basis_json"] or "[]")
                        root_horizontal.append(
                            CrossNodeLink(
                                src_node=r["src_node"],
                                src_pod_uid=r["src_pod_uid"],
                                src_pod=r["src_pod_name"] or s_ip or "-",
                                src_ip=s_ip or "-",
                                src_port=int(s_p) if s_p.isdigit() else None,
                                dst_service_or_ip=r["service_vip"] or d_ip or "-",
                                dst_port=int(d_p) if d_p.isdigit() else None,
                                target_node=r["dst_node"],
                                target_pod_uid=r["dst_pod_uid"],
                                target_pod=r["dst_pod_name"] or d_ip or "-",
                                target_ip=d_ip or "-",
                                target_port=int(d_p) if d_p.isdigit() else None,
                                protocol="TCP",
                                tier=r["tier"] or r["relation_kind"],
                                confidence=r["confidence"],
                                status=r["relation_kind"],
                                observed_clock_domain=r["observed_clock_domain"] or "CAPTURE_UTC",
                                evidence="; ".join(basis) if isinstance(basis, list) else str(basis),
                            )
                        )
            finally:
                con.close()
        else:
            resolved_dirs.append(p)

    for ndir in resolved_dirs:
        db_path = ndir / "analysis.db"
        if not db_path.is_file():
            continue
        con = sqlite3.connect(db_path)
        con.row_factory = sqlite3.Row
        try:
            summary = _load_node_from_db(con, None, str(ndir))
            if summary is not None:
                nodes.append(summary)
        finally:
            con.close()

    links, unlinked_nodes, flows = correlate_horizontal_relations(nodes)
    if not links and root_horizontal:
        links = root_horizontal
        active = {lnk.src_node for lnk in links} | {lnk.target_node for lnk in links}
        unlinked_nodes = [n.node_name for n in nodes if n.node_name not in active]
        flows = [
            f"[Observed Flow | {lnk.confidence} | {lnk.tier}] {lnk.src_node}/{lnk.src_pod} -> {lnk.target_node}/{lnk.target_pod}"
            for lnk in links
        ]
    overall = "partial" if any(not n.pods and n.process_count == 0 for n in nodes) else "complete"
    return ClusterAnalysisResult(
        nodes=nodes,
        cross_node_links=links,
        unlinked_nodes=unlinked_nodes,
        observed_flows=flows,
        run_status=overall,
    )
