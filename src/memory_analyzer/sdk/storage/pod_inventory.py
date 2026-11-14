"""Build capture_nodes, pod_inventory, runtime annotations, and intra-node horizontal relations."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..net import is_non_routable_ip, normalize_ip, parse_pod_log_or_kubelet_path
from ..util import load_json

_OOM_KILLED_RE = re.compile(r"Killed process (\d+) \(([^)]+)\)")


def _safe_table_exists(conn, name: str) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def _extract_pod_name_from_uts(nodename: str | None, host_node_name: str | None = None) -> str | None:
    if not nodename:
        return None
    s = nodename.strip()
    if not s or " " in s or s in ("(none)", "localhost", "localhost.localdomain"):
        return None
    if host_node_name and s.lower() == host_node_name.strip().lower():
        return None
    return s


def populate_node_derived_tables(writer, context, core_details=None, *, sub_output_dir: str | None = None) -> None:
    """Populate v4 Kubernetes inventory, runtime columns, and intra-node horizontal relations."""
    conn = writer.conn
    if conn.execute("PRAGMA user_version").fetchone()[0] < 4:
        return

    # 1. Annotate processes.runtime_kind / runtime_version from saved runtime identity observations.
    if _safe_table_exists(conn, "target_observations"):
        rows = conn.execute(
            "SELECT o.target_id, r.path, r.byte_offset, r.byte_length, r.sha256 "
            "FROM target_observations o JOIN record_refs r USING(record_id) "
            "WHERE o.engine='runtime' AND o.section='identity'"
        ).fetchall()
        streams: dict[str, Any] = {}
        try:
            for row in rows:
                try:
                    from .records import read_record

                    payload = json.loads(read_record(writer.output_dir, row, streams))
                except (OSError, ValueError, KeyError, IndexError):
                    payload = None
                if not isinstance(payload, dict):
                    continue
                rt = payload.get("runtime") or ("go" if "go_version" in payload else None)
                ver = (
                    payload.get("go_version")
                    or payload.get("python_version")
                    or payload.get("rust_version")
                    or payload.get("version")
                    or payload.get("language_hint")
                )
                if rt:
                    conn.execute(
                        "UPDATE processes SET runtime_kind=?, runtime_version=?, node_name=coalesce(node_name, ?) "
                        "WHERE target_id=?",
                        (rt, ver, context.node_name, row["target_id"]),
                    )
        finally:
            for s in streams.values():
                s.close()

    conn.execute("UPDATE processes SET node_name=? WHERE node_name IS NULL", (context.node_name,))

    # 2. Insert capture_nodes row.
    km_path = Path(context.kernel_dump_dir) / "manifest.json"
    km = load_json(km_path) if km_path.is_file() else {}
    src = km.get("source") if isinstance(km.get("source"), dict) else {}
    pol = km.get("policy") if isinstance(km.get("policy"), dict) else {}
    policy_name = (
        pol.get("policy")
        or pol.get("name")
        or src.get("policy")
        or km.get("scope")
        or context.kernel_scope
    )
    banner = str(src.get("kernel_banner") or "")
    rel_m = re.match(r"Linux version (\S+)", banner)
    krel = rel_m.group(1) if rel_m else (banner[:80] if banner else None)
    node_id = f"{context.node_name}:{context.boot_id}"
    conn.execute("DELETE FROM capture_nodes WHERE node_id=?", (node_id,))
    conn.execute(
        "INSERT INTO capture_nodes(node_id, node_name, boot_id, kernel_release, capture_started_utc, "
        "capture_finished_utc, capture_policy, atomic, poddump_count, sub_output_dir) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            node_id,
            context.node_name,
            context.boot_id,
            krel,
            context.kernel_capture_started_at,
            context.kernel_capture_ended_at,
            policy_name,
            0,
            len(context.processes),
            sub_output_dir,
        ),
    )

    # 3. Build Pod Inventory (target / active / dead).
    slab_json_path = writer.output_dir / "details/kernel/slab.json"
    slab_report = load_json(slab_json_path) if slab_json_path.is_file() else {}
    slab_residuals = [
        r for r in (slab_report.get("slab_pod_residuals") or []) if isinstance(r, dict) and r.get("pod_uid")
    ]
    live_sandboxes = {
        sb["pod_uid"]: sb
        for sb in (slab_report.get("pod_sandboxes") or [])
        if isinstance(sb, dict) and sb.get("pod_uid")
    }

    # Mine authoritative Pod namespace/name & container names from /var/log/pods & kubelet paths
    # (kernel dcache, open FDs, and dentry/kernfs SLAB residuals) and backfill processes.
    uid_meta: dict[str, tuple[str | None, str | None]] = {}
    uid_containers: dict[str, set[str]] = defaultdict(set)
    pkey_to_container: dict[str, str] = {}

    def _record_pod_meta(uid: str | None, ns: str | None, pname: str | None, cname: str | None = None) -> None:
        if not uid:
            return
        u = uid.lower()
        old_ns, old_name = uid_meta.get(u, (None, None))
        uid_meta[u] = (old_ns or ns, old_name or pname)
        if cname:
            uid_containers[u].add(cname)

    for res in slab_residuals:
        _record_pod_meta(res.get("pod_uid"), res.get("pod_namespace"), res.get("pod_name"))
        for cn in res.get("container_names") or ():
            uid_containers[res["pod_uid"].lower()].add(cn)
        for p in res.get("paths") or ():
            _record_pod_meta(*parse_pod_log_or_kubelet_path(p))

    for drow in conn.execute(
        "SELECT path FROM kernel_files_dcache WHERE path LIKE '%/var/log/pods/%' OR path LIKE '%/var/lib/kubelet/pods/%'"
    ):
        _record_pod_meta(*parse_pod_log_or_kubelet_path(drow["path"]))

    for fdrow in conn.execute(
        "SELECT process_key, path FROM kernel_fds WHERE path LIKE '%/var/log/pods/%' OR path LIKE '%/var/lib/kubelet/pods/%'"
    ):
        uid_fd, ns_fd, name_fd, cname_fd = parse_pod_log_or_kubelet_path(fdrow["path"])
        _record_pod_meta(uid_fd, ns_fd, name_fd, cname_fd)
        if cname_fd and fdrow["process_key"] not in pkey_to_container:
            pkey_to_container[fdrow["process_key"]] = cname_fd

    for prow in conn.execute("SELECT process_key, comm, pod_uid, pod_name, pod_namespace, container_name FROM processes"):
        uid = (prow["pod_uid"] or "").lower()
        if not uid:
            continue
        ns_hint, name_hint = uid_meta.get(uid, (None, None))
        cur_name = prow["pod_name"]
        if cur_name and cur_name.strip().lower() == (context.node_name or "").strip().lower():
            cur_name = None
        new_ns = prow["pod_namespace"] or ns_hint
        new_name = cur_name or name_hint
        new_cname = prow["container_name"]
        if not new_cname and prow["comm"] != "pause":
            new_cname = pkey_to_container.get(prow["process_key"])
            if not new_cname and len(uid_containers.get(uid, ())) == 1:
                new_cname = next(iter(uid_containers[uid]))
        if new_ns != prow["pod_namespace"] or new_name != prow["pod_name"] or new_cname != prow["container_name"]:
            conn.execute(
                "UPDATE processes SET pod_namespace=?, pod_name=?, container_name=? WHERE process_key=?",
                (new_ns, new_name, new_cname, prow["process_key"]),
            )

    proc_rows = [dict(r) for r in conn.execute("SELECT * FROM processes")]
    dead_rows = [dict(r) for r in conn.execute("SELECT * FROM slab_dead_tasks")]
    ns_rows = [dict(r) for r in conn.execute("SELECT * FROM slab_namespaces")]
    printk_rows = [dict(r) for r in conn.execute("SELECT * FROM printk_events")]

    # OOM / death hints indexed by PID.
    oom_by_pid: dict[int, str] = {}
    for pk in printk_rows:
        msg = pk.get("message") or ""
        m = _OOM_KILLED_RE.search(msg)
        if m:
            oom_by_pid[int(m.group(1))] = f"OOM_KILLED (printk seq={pk.get('seq')} ts={pk.get('ts_nsec')}ns)"

    # Pod IP hints from sockets owned by Pod PIDs.
    pid_to_pod: dict[int, str] = {}
    for p in proc_rows:
        if p.get("pod_uid") and p.get("host_pid"):
            pid_to_pod[int(p["host_pid"])] = p["pod_uid"]
    for sb in live_sandboxes.values():
        for lp in sb.get("live_procs") or []:
            if lp.get("pid") and sb.get("pod_uid"):
                pid_to_pod.setdefault(int(lp["pid"]), sb["pod_uid"])

    pod_ips: dict[str, set[str]] = defaultdict(set)
    for sk in conn.execute("SELECT src_ip, owner_pids_json FROM kernel_sockets"):
        ip = normalize_ip(sk["src_ip"])
        if is_non_routable_ip(ip):
            continue
        try:
            owners = json.loads(sk["owner_pids_json"] or "[]")
        except ValueError:
            owners = []
        for pid in owners:
            uid = pid_to_pod.get(int(pid)) if isinstance(pid, int) else None
            if uid and ip:
                pod_ips[uid].add(ip)

    pods: dict[str, dict[str, Any]] = {}

    def ensure_pod(uid: str) -> dict[str, Any]:
        return pods.setdefault(
            uid,
            {
                "node_name": context.node_name,
                "pod_uid": uid,
                "pod_name": None,
                "pod_namespace": None,
                "pod_ip": None,
                "state": "active",
                "sandbox_status": None,
                "pause_pid": None,
                "netns_inum": None,
                "mntns_inum": None,
                "live_proc_count": 0,
                "dead_slab_count": 0,
                "target_dump_count": 0,
                "death_cause": None,
                "confidence": "LOW",
                "basis": [],
            },
        )

    for p in proc_rows:
        uid = p.get("pod_uid")
        if not uid:
            continue
        rec = ensure_pod(uid)
        rec["live_proc_count"] += 1
        if p.get("core_input_id") or p.get("target_id"):
            rec["target_dump_count"] += 1
            if "PodDump Core" not in rec["basis"]:
                rec["basis"].append("PodDump Core")
        if p.get("pod_name") and not rec["pod_name"]:
            rec["pod_name"] = p["pod_name"]
        if p.get("pod_namespace") and not rec["pod_namespace"]:
            rec["pod_namespace"] = p["pod_namespace"]
        if p.get("comm") == "pause" and p.get("host_pid"):
            rec["pause_pid"] = p["host_pid"]
            rec["sandbox_status"] = "PAUSE_LIVE"
        if "Kernel init_task + cgroup" not in rec["basis"]:
            rec["basis"].append("Kernel init_task + cgroup")

    for uid, sb in live_sandboxes.items():
        rec = ensure_pod(uid)
        sb_pname = _extract_pod_name_from_uts(sb.get("pod_name"), context.node_name)
        if sb_pname and not rec["pod_name"]:
            rec["pod_name"] = sb_pname
        if sb.get("pod_namespace") and not rec["pod_namespace"]:
            rec["pod_namespace"] = sb["pod_namespace"]
        if sb.get("pause_pid"):
            rec["pause_pid"] = sb["pause_pid"]
            rec["sandbox_status"] = "PAUSE_ATTRIBUTED" if not rec["sandbox_status"] else rec["sandbox_status"]
        if sb.get("netns_inum"):
            rec["netns_inum"] = sb["netns_inum"]
        if sb.get("mntns_inum"):
            rec["mntns_inum"] = sb["mntns_inum"]
        if not rec["live_proc_count"] and sb.get("live_procs"):
            rec["live_proc_count"] = len(sb["live_procs"])

    for d in dead_rows:
        uid = d.get("pod_uid")
        if not uid:
            continue
        rec = ensure_pod(uid)
        rec["dead_slab_count"] += 1
        d_pname = _extract_pod_name_from_uts(d.get("pod_name"), context.node_name)
        if d_pname and not rec["pod_name"]:
            rec["pod_name"] = d_pname
        if d.get("host_pid") in oom_by_pid and not rec["death_cause"]:
            rec["death_cause"] = oom_by_pid[d["host_pid"]]
        elif d.get("exit_code") and not rec["death_cause"]:
            sig = d["exit_code"] & 0x7F
            code = (d["exit_code"] >> 8) & 0xFF
            rec["death_cause"] = f"EXIT_SIGNAL={sig}" if sig else f"EXIT_CODE={code}"
        if "SLAB task_struct + cgroup" not in rec["basis"]:
            rec["basis"].append("SLAB task_struct + cgroup")

    for res in slab_residuals:
        uid = res["pod_uid"].lower()
        rec = ensure_pod(uid)
        if res.get("pod_namespace") and not rec["pod_namespace"]:
            rec["pod_namespace"] = res["pod_namespace"]
        if res.get("pod_name") and not rec["pod_name"]:
            rec["pod_name"] = res["pod_name"]
        for src in res.get("sources") or ():
            label = {
                "slab_dentry_pod_logs": "SLAB dentry (/var/log/pods)",
                "slab_kernfs_cgroup": "SLAB kernfs_node (cgroup)",
                "slab_dentry_cgroup": "SLAB dentry (cgroup slice)",
                "slab_dentry_kubelet": "SLAB dentry (kubelet pod dir)",
                "slab_dentry_vfs": "SLAB dentry (vfs)",
            }.get(src, src)
            if label not in rec["basis"]:
                rec["basis"].append(label)

    # Apply /var/log/pods metadata across all Pod records, clearing any leaked node hostname.
    for uid, rec in pods.items():
        if rec["pod_name"] and rec["pod_name"].strip().lower() == (context.node_name or "").strip().lower():
            rec["pod_name"] = None
        ns_hint, name_hint = uid_meta.get(uid.lower(), (None, None))
        if ns_hint and not rec["pod_namespace"]:
            rec["pod_namespace"] = ns_hint
        if name_hint and not rec["pod_name"]:
            rec["pod_name"] = name_hint
            if "Kernel dcache (/var/log/pods)" not in rec["basis"] and "SLAB dentry (/var/log/pods)" not in rec["basis"]:
                rec["basis"].append("Kernel dcache (/var/log/pods)")

    # Map UTS nodenames from SLAB nsproxy to Pods by netns or unattributed ORPHAN_NETNS (excluding host node name).
    known_netns = {rec["netns_inum"]: uid for uid, rec in pods.items() if rec.get("netns_inum")}
    for ns in ns_rows:
        netns = ns.get("netns_inum")
        nodename = _extract_pod_name_from_uts(ns.get("nodename"), context.node_name)
        if netns in known_netns:
            rec = pods[known_netns[netns]]
            if nodename and not rec["pod_name"]:
                rec["pod_name"] = nodename
                if "SLAB nsproxy -> uts_namespace" not in rec["basis"]:
                    rec["basis"].append("SLAB nsproxy -> uts_namespace")
        elif ns.get("status") == "ORPHAN_NETNS" and nodename:
            syn_uid = f"orphan-netns-{netns}" if netns else f"orphan-uts-{nodename}"
            rec = ensure_pod(syn_uid)
            rec["pod_name"] = nodename
            rec["netns_inum"] = netns
            rec["mntns_inum"] = ns.get("mntns_inum")
            rec["sandbox_status"] = "ORPHAN_NETNS"
            if "SLAB nsproxy -> uts_namespace" not in rec["basis"]:
                rec["basis"].append("SLAB nsproxy -> uts_namespace")

    conn.execute("DELETE FROM pod_inventory WHERE node_name=?", (context.node_name,))
    for rec in pods.values():
        ips = sorted(pod_ips.get(rec["pod_uid"], ()))
        if ips and not rec["pod_ip"]:
            rec["pod_ip"] = ips[0]
        if rec["target_dump_count"] > 0:
            rec["state"] = "target"
            rec["confidence"] = "HIGH"
        elif rec["live_proc_count"] > 0:
            rec["state"] = "active"
            rec["confidence"] = "HIGH" if rec["pause_pid"] or "Kernel init_task + cgroup" in rec["basis"] else "MEDIUM"
        else:
            rec["state"] = "dead"
            has_log_and_cg = any("/var/log/pods" in b for b in rec["basis"]) and any("cgroup" in b for b in rec["basis"])
            if rec["dead_slab_count"] > 0:
                rec["confidence"] = "HIGH" if rec["pod_name"] else "MEDIUM"
                if rec["sandbox_status"] is None:
                    rec["sandbox_status"] = "TERMINATED"
            elif has_log_and_cg:
                rec["confidence"] = "HIGH"
                if rec["sandbox_status"] is None:
                    rec["sandbox_status"] = "SLAB_RESIDUAL"
            else:
                rec["confidence"] = "MEDIUM" if (rec["basis"] or rec["pod_name"]) else "LOW"
                if rec["sandbox_status"] is None:
                    rec["sandbox_status"] = "SLAB_RESIDUAL"

        conn.execute(
            "INSERT INTO pod_inventory(node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, "
            "sandbox_status, pause_pid, netns_inum, mntns_inum, live_proc_count, dead_slab_count, "
            "target_dump_count, death_cause, confidence, basis_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                rec["node_name"],
                rec["pod_uid"],
                rec["pod_name"],
                rec["pod_namespace"],
                rec["pod_ip"],
                rec["state"],
                rec["sandbox_status"],
                rec["pause_pid"],
                rec["netns_inum"],
                rec["mntns_inum"],
                rec["live_proc_count"],
                rec["dead_slab_count"],
                rec["target_dump_count"],
                rec["death_cause"],
                rec["confidence"],
                json.dumps(rec["basis"], ensure_ascii=False),
            ),
        )

    # 4. Intra-node horizontal relations (shared files/sockets excluding anon_inode, plus TIME_WAIT attribution).
    conn.execute("DELETE FROM horizontal_relations WHERE src_node=? AND dst_node=?", (context.node_name, context.node_name))
    proc_by_key = {p["process_key"]: p for p in proc_rows}
    seen_rel = set()
    rel_idx = 0

    def add_rel(kind, tier, sp, dp, *, src_ep=None, dst_ep=None, confidence="MEDIUM", basis=()):
        nonlocal rel_idx
        sp_uid = (sp or {}).get("pod_uid")
        dp_uid = (dp or {}).get("pod_uid")
        sig = (kind, sp_uid, (sp or {}).get("host_pid"), src_ep, dp_uid, (dp or {}).get("host_pid"), dst_ep)
        if sig in seen_rel:
            return
        seen_rel.add(sig)
        rel_idx += 1
        conn.execute(
            "INSERT INTO horizontal_relations(relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, "
            "src_pid, src_endpoint, dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip, "
            "observed_clock_domain, observed_at, confidence, basis_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"hrel:{context.node_name}:{rel_idx}",
                kind,
                tier,
                context.node_name,
                sp_uid,
                (pods.get(sp_uid) or {}).get("pod_name") if sp_uid else None,
                (sp or {}).get("host_pid"),
                src_ep,
                context.node_name,
                dp_uid,
                (pods.get(dp_uid) or {}).get("pod_name") if dp_uid else None,
                (dp or {}).get("host_pid"),
                dst_ep,
                None,
                "CAPTURE_UTC",
                context.kernel_capture_started_at,
                confidence,
                json.dumps(list(basis), ensure_ascii=False),
            ),
        )

    if _safe_table_exists(conn, "evidence_links"):
        by_inode_procs: dict[str, set[str]] = defaultdict(set)
        for fd_r in conn.execute(
            "SELECT process_key, inode_address, path, filesystem_magic FROM kernel_fds WHERE inode_address IS NOT NULL"
        ):
            magic = fd_r["filesystem_magic"]
            fpath = (fd_r["path"] or "").strip()
            if magic == 0x09041934 or fpath.startswith(("anon_inode:", "socket:[", "pipe:[")):
                continue
            by_inode_procs[fd_r["inode_address"]].add(fd_r["process_key"])
        for inode_addr, pkeys in by_inode_procs.items():
            pods_sharing = {
                (proc_by_key[pk].get("pod_uid"), pk)
                for pk in pkeys
                if pk in proc_by_key and proc_by_key[pk].get("pod_uid")
            }
            uid_set = {u for u, _ in pods_sharing}
            if len(uid_set) > 1:
                items = sorted(pods_sharing)
                sp = proc_by_key[items[0][1]]
                for _u, pk in items[1:]:
                    dp = proc_by_key[pk]
                    if sp.get("pod_uid") != dp.get("pod_uid"):
                        add_rel(
                            "same_node_shared_inode",
                            "kernel_object",
                            sp,
                            dp,
                            src_ep=f"inode:{inode_addr}",
                            dst_ep=f"inode:{inode_addr}",
                            confidence="HIGH",
                            basis=["same kernel inode_address across distinct pods (excluding anon_inode)"],
                        )
