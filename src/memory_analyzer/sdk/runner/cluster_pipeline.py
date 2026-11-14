"""Multi-kernel cluster orchestrator writing per-node bundles plus a unified cluster DB."""

from __future__ import annotations

import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from kernel_analyzer.relations.kernel_io import choose_isf

from ..contracts import AnalysisRequest, AnalysisResult
from ..query.cluster import _load_node_from_db, correlate_horizontal_relations
from ..util import SDKError, atomic_json, load_json, now, sha256
from .pipeline import analyze


def _safe_slug(name: str, existing: set[str]) -> str:
    base = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in name).strip("._") or "node"
    cand = base
    idx = 2
    while cand in existing:
        cand = f"{base}_{idx}"
        idx += 1
    existing.add(cand)
    return cand


def analyze_cluster(
    kernel_specs: list[tuple[Path, Path]],
    poddump_manifests: list[Path],
    poddump_core_dirs: list[Path],
    output_dir: Path,
    *,
    engines: tuple[str, ...] = ("runtime", "kernel"),
    kernel_submodes: tuple[str, ...] = ("relations", "network", "files", "terminal", "printk", "forensics"),
    verify_hashes: bool = False,
    clock_ticks: int = 100,
    timeout_seconds: float | None = None,
    progress=None,
) -> AnalysisResult:
    """Analyze N>=2 KernelDumps concurrently into <out>/nodes/* and unify into <out>/analysis.db."""
    if len(kernel_specs) < 2:
        raise SDKError("invalid_cluster_request", "다중 노드 클러스터 분석에는 2개 이상의 KernelDump가 필요합니다.")
    out = Path(output_dir).resolve()
    if out.exists():
        raise SDKError("output_exists", "결과 폴더가 이미 있습니다. 새 경로를 지정하세요.")

    if progress:
        progress({
            "stage": "cluster_validating_inputs",
            "node_count": len(kernel_specs),
            "updated_at": now(),
        })

    # 1. Inspect each KernelDump's (node, boot_id) and resolve its ISF before writing anything.
    def _inspect_node(idx: int, kdir: Path, sym: Path) -> dict[str, Any]:
        p = Path(kdir).resolve(strict=True)
        directory = p.parent if p.is_file() else p
        manifest_path = directory / "manifest.json"
        if not manifest_path.is_file() or manifest_path.stat().st_size > 16 * 1024 * 1024:
            raise SDKError("invalid_kernel_capture", f"KernelDump manifest가 없거나 크기가 잘못되었습니다: {kdir}")
        km = load_json(manifest_path, 16 * 1024 * 1024)
        if not isinstance(km, dict) or km.get("schema") != 2 or km.get("tool") != "kerneldump":
            raise SDKError("invalid_kernel_capture", f"유효한 KernelDump schema 2 manifest가 아닙니다: {kdir}")
        if km.get("scope") not in ("kernel-focused", "full-ram"):
            raise SDKError("invalid_kernel_capture", f"지원하지 않는 KernelDump scope입니다: {kdir}")
        status = km.get("status")
        if status == "failed":
            raise SDKError("failed_kernel_capture", f"실패한 KernelDump 수집본입니다: {kdir}")
        if status not in ("complete_for_policy", "partial"):
            raise SDKError("invalid_kernel_capture", f"KernelDump status가 잘못되었습니다: {kdir}")
        artifact = km.get("artifact")
        if artifact not in ("memory.lime", "memory.lime.partial"):
            raise SDKError("invalid_kernel_capture", f"KernelDump artifact 이름이 잘못되었습니다: {kdir}")
        image = (directory / artifact).resolve(strict=True)
        if p.is_file() and p != image:
            raise SDKError("invalid_kernel_capture", f"요청한 파일이 manifest의 LiME artifact가 아닙니다: {kdir}")
        ledger = (directory / "ranges.jsonl").resolve(strict=True)
        if image.parent != directory or ledger.parent != directory:
            raise SDKError("invalid_kernel_capture", f"KernelDump 입력 파일은 수집 폴더 안에 있어야 합니다: {kdir}")
        src = km.get("source") or {}
        node, boot = src.get("node"), src.get("boot_id")
        if not isinstance(node, str) or not node or not isinstance(boot, str) or not boot:
            raise SDKError("missing_capture_identity", f"KernelDump의 node/boot_id가 없습니다: {kdir}")
        isf = choose_isf(Path(sym).resolve(strict=True), km)
        return {
            "index": idx,
            "node_name": node,
            "boot_id": boot,
            "kernel_dump_dir": p,
            "isf_path": isf.resolve(),
            "manifests": [],
            "started_at": km.get("start_ns"),
            "ended_at": km.get("end_ns"),
            "scope": km.get("scope") or "unknown",
        }

    inspected: list[dict[str, Any] | None] = [None] * len(kernel_specs)
    with ThreadPoolExecutor(max_workers=min(4, len(kernel_specs)), thread_name_prefix="kk_validate") as pool:
        futs = [pool.submit(_inspect_node, idx, kdir, sym) for idx, (kdir, sym) in enumerate(kernel_specs)]
        for fut in as_completed(futs):
            rec = fut.result()
            inspected[rec["index"]] = rec
            if progress:
                progress({
                    "stage": "cluster_validating_node",
                    "node_name": rec["node_name"],
                    "boot_id": rec["boot_id"],
                    "isf_name": rec["isf_path"].name,
                    "updated_at": now(),
                })

    nodes_meta: list[dict[str, Any]] = []
    slugs: set[str] = set()
    by_identity: dict[tuple[str, str], int] = {}
    for rec in inspected:
        assert rec is not None
        rec["slug"] = _safe_slug(rec["node_name"], slugs)
        by_identity[(rec["node_name"], rec["boot_id"])] = rec["index"]
        nodes_meta.append(rec)

    # 2. Match every supplied PodDump manifest strictly by (node, boot_id).
    for mp in poddump_manifests:
        raw = load_json(Path(mp).resolve(strict=True), 64 * 1024 * 1024)
        ident = (raw.get("node"), raw.get("boot_id"))
        if ident not in by_identity:
            raise SDKError(
                "unmatched_poddump_manifest",
                f"PodDump manifest의 node/boot_id ({ident[0]}, {ident[1]})와 일치하는 KernelDump가 없습니다: {mp}",
            )
        nodes_meta[by_identity[ident]]["manifests"].append(Path(mp).resolve())

    if progress:
        progress({
            "stage": "cluster_inputs_validated",
            "nodes": [
                {
                    "node_name": m["node_name"],
                    "boot_id": m["boot_id"],
                    "isf_name": m["isf_path"].name,
                    "manifest_count": len(m["manifests"]),
                }
                for m in nodes_meta
            ],
            "updated_at": now(),
        })

    out.mkdir(parents=True)
    nodes_root = out / "nodes"
    nodes_root.mkdir()
    run_id = f"cluster-{now()}"

    # 3. Execute each node's full pipeline concurrently.
    node_results: dict[int, AnalysisResult] = {}
    node_durations: dict[int, float] = {}

    def _run_node(meta: dict[str, Any]) -> tuple[int, AnalysisResult, float]:
        node_out = nodes_root / meta["slug"]
        req = AnalysisRequest(
            kernel_dump_dir=meta["kernel_dump_dir"],
            isf_path=meta["isf_path"],
            poddump_manifests=tuple(meta["manifests"]),
            poddump_core_dirs=tuple(Path(d).resolve() for d in poddump_core_dirs),
            output_dir=node_out,
            engines=engines,
            kernel_submodes=kernel_submodes,
            verify_hashes=verify_hashes,
            clock_ticks=clock_ticks,
            timeout_seconds=timeout_seconds,
            allow_empty_pods=True,
        )

        def _node_progress(ev: dict[str, Any]) -> None:
            if progress:
                progress({**ev, "node_name": meta["node_name"], "node_slug": meta["slug"]})

        t0 = time.monotonic()
        if progress:
            progress({"stage": "node_started", "node_name": meta["node_name"], "updated_at": now()})
        res = analyze(req, progress=_node_progress)
        elapsed_s = time.monotonic() - t0
        if progress:
            progress({
                "stage": "node_finished",
                "node_name": meta["node_name"],
                "status": res.status,
                "error_count": sum(len(e.errors) for e in res.engines),
                "elapsed_seconds": round(elapsed_s, 3),
                "updated_at": now(),
            })
        return meta["index"], res, elapsed_s

    max_workers = min(3, len(nodes_meta))
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="kk_node") as pool:
        futs = [pool.submit(_run_node, m) for m in nodes_meta]
        for fut in as_completed(futs):
            idx, res, elapsed_s = fut.result()
            node_results[idx] = res
            node_durations[idx] = elapsed_s

    # 4. Aggregate into unified root Schema v4 analysis.db.
    if progress:
        progress({"stage": "cluster_merging", "node_count": len(nodes_meta), "updated_at": now()})
    from importlib.resources import files

    root_db = out / "analysis.db"
    conn = sqlite3.connect(root_db, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(files("memory_analyzer.sdk.storage").joinpath("schema.sql").read_text(encoding="utf-8"))
        conn.executescript(files("memory_analyzer.sdk.storage").joinpath("schema_v2.sql").read_text(encoding="utf-8"))
        conn.executescript(files("memory_analyzer.sdk.storage").joinpath("schema_v4.sql").read_text(encoding="utf-8"))
        with conn:
            conn.execute(
                "INSERT INTO analysis_runs(run_id, started_at, overall_status, boot_id, node_name) VALUES(?,?,?,?,?)",
                (run_id, now(), "running", "multi-node", ",".join(m["node_name"] for m in nodes_meta)),
            )
            node_summaries = []
            for meta in nodes_meta:
                slug = meta["slug"]
                node_out = nodes_root / slug
                sub_con = sqlite3.connect(node_out / "analysis.db")
                sub_con.row_factory = sqlite3.Row
                try:
                    sub_tables = {
                        row[0]
                        for row in sub_con.execute("SELECT name FROM sqlite_master WHERE type='table'")
                    }
                    summary = _load_node_from_db(sub_con, meta["node_name"], str(node_out))
                    if summary is not None:
                        node_summaries.append(summary)

                    # Copy inputs, artifacts, and record_refs first to satisfy foreign keys.
                    conn.executemany(
                        "INSERT OR IGNORE INTO inputs(input_id, run_id, input_kind, file_path, sha256, "
                        "size_bytes, captured_started_at, captured_ended_at, capture_status) "
                        "VALUES(?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['input_id']}",
                                run_id,
                                r["input_kind"],
                                r["file_path"],
                                r["sha256"],
                                r["size_bytes"],
                                r["captured_started_at"],
                                r["captured_ended_at"],
                                r["capture_status"],
                            )
                            for r in sub_con.execute("SELECT * FROM inputs")
                        ],
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO artifacts(path, kind, sha256, size_bytes) VALUES(?,?,?,?)",
                        [
                            (f"nodes/{slug}/{r['path']}", r["kind"], r["sha256"], r["size_bytes"])
                            for r in sub_con.execute("SELECT * FROM artifacts")
                        ],
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO record_refs(record_id, kind, engine, target_id, input_id, "
                        "path, byte_offset, byte_length, sha256, source_file, source_pointer, schema_version) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['record_id']}",
                                r["kind"],
                                r["engine"],
                                f"{slug}:{r['target_id']}" if r["target_id"] else None,
                                f"{slug}:{r['input_id']}" if r["input_id"] else None,
                                f"nodes/{slug}/{r['path']}",
                                r["byte_offset"],
                                r["byte_length"],
                                r["sha256"],
                                r["source_file"],
                                r["source_pointer"],
                                r["schema_version"],
                            )
                            for r in sub_con.execute("SELECT * FROM record_refs")
                        ],
                    )

                    # Copy key indexed tables into cluster root with unique prefixes.
                    conn.executemany(
                        "INSERT OR REPLACE INTO capture_nodes VALUES(?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                r["node_id"],
                                r["node_name"],
                                r["boot_id"],
                                r["kernel_release"],
                                r["capture_started_utc"],
                                r["capture_finished_utc"],
                                r["capture_policy"],
                                r["atomic"],
                                r["poddump_count"],
                                f"nodes/{slug}",
                            )
                            for r in sub_con.execute("SELECT * FROM capture_nodes")
                        ],
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO pod_inventory VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [tuple(r) for r in sub_con.execute("SELECT * FROM pod_inventory")],
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO processes(process_key, target_id, host_pid, host_tgid, "
                        "task_address, ppid, comm, starttime_ticks, pod_uid, container_id, container_name, "
                        "cgroup_path, core_input_id, pod_name, pod_namespace, match_status, runtime_family, "
                        "detail_file, json_pointer, node_name, runtime_kind, runtime_version) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['process_key']}",
                                f"{slug}:{r['target_id']}" if r["target_id"] else None,
                                r["host_pid"],
                                r["host_tgid"],
                                r["task_address"],
                                r["ppid"],
                                r["comm"],
                                r["starttime_ticks"],
                                r["pod_uid"],
                                r["container_id"],
                                r["container_name"],
                                r["cgroup_path"],
                                f"{slug}:{r['core_input_id']}" if r["core_input_id"] else None,
                                r["pod_name"],
                                r["pod_namespace"],
                                r["match_status"],
                                r["runtime_family"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                                meta["node_name"],
                                r["runtime_kind"],
                                r["runtime_version"],
                            )
                            for r in sub_con.execute("SELECT * FROM processes")
                        ],
                    )
                    if "process_sections" in sub_tables:
                        conn.executemany(
                            "INSERT OR IGNORE INTO process_sections(process_key, section, engine, record_id, status) "
                            "VALUES(?,?,?,?,?)",
                            [
                                (
                                    f"{slug}:{r['process_key']}",
                                    r["section"],
                                    r["engine"],
                                    f"{slug}:{r['record_id']}",
                                    r["status"],
                                )
                                for r in sub_con.execute("SELECT * FROM process_sections")
                            ],
                        )
                    conn.executemany(
                        "INSERT INTO kernel_fds(process_key, host_pid, fd, file_address, kind, path, "
                        "inode_address, inode_number, sk_address, binding_pointer, detail_file, json_pointer, "
                        "filesystem_magic, unlinked, superblock_address, mapping_address) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['process_key']}",
                                r["host_pid"],
                                r["fd"],
                                r["file_address"],
                                r["kind"],
                                r["path"],
                                r["inode_address"],
                                r["inode_number"],
                                r["sk_address"],
                                r["binding_pointer"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                                r["filesystem_magic"],
                                r["unlinked"],
                                r["superblock_address"],
                                r["mapping_address"],
                            )
                            for r in sub_con.execute("SELECT * FROM kernel_fds")
                        ],
                    )
                    owner_rows: list[tuple[int, int]] = []
                    for r in sub_con.execute("SELECT * FROM kernel_sockets"):
                        cur = conn.execute(
                            "INSERT INTO kernel_sockets(sock_address, file_address, inode_number, netns_inum, "
                            "family, protocol, state, src_ip, src_port, dst_ip, dst_port, unix_path, "
                            "owner_pids_json, detail_file, json_pointer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                r["sock_address"],
                                r["file_address"],
                                r["inode_number"],
                                r["netns_inum"],
                                r["family"],
                                r["protocol"],
                                r["state"],
                                r["src_ip"],
                                r["src_port"],
                                r["dst_ip"],
                                r["dst_port"],
                                r["unix_path"],
                                r["owner_pids_json"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            ),
                        )
                        sock_id = cur.lastrowid
                        try:
                            owners = json.loads(r["owner_pids_json"] or "[]")
                        except (ValueError, TypeError):
                            owners = []
                        if isinstance(owners, list):
                            for pid in owners:
                                if isinstance(pid, int):
                                    owner_rows.append((sock_id, pid))
                    if owner_rows:
                        conn.executemany(
                            "INSERT OR IGNORE INTO socket_owners(socket_id, host_pid) VALUES(?,?)",
                            owner_rows,
                        )
                    conn.executemany(
                        "INSERT INTO kernel_socket_states(sock_address, file_address, protocol, state, netns_inum, "
                        "src_ip, src_port, dst_ip, dst_port, receive_unread_bytes, send_not_sent_bytes, "
                        "send_unacknowledged_bytes, peer_receive_window_bytes, queued_bytes, copied_seq, rcv_nxt, "
                        "write_seq, snd_nxt, snd_una, snd_wnd, packets_out, payload_recovered_bytes, "
                        "payload_status, payload_preview_utf8, payload_preview_hex, detail_file, json_pointer) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                r["sock_address"],
                                r["file_address"],
                                r["protocol"],
                                r["state"],
                                r["netns_inum"],
                                r["src_ip"],
                                r["src_port"],
                                r["dst_ip"],
                                r["dst_port"],
                                r["receive_unread_bytes"],
                                r["send_not_sent_bytes"],
                                r["send_unacknowledged_bytes"],
                                r["peer_receive_window_bytes"],
                                r["queued_bytes"],
                                r["copied_seq"],
                                r["rcv_nxt"],
                                r["write_seq"],
                                r["snd_nxt"],
                                r["snd_una"],
                                r["snd_wnd"],
                                r["packets_out"],
                                r["payload_recovered_bytes"],
                                r["payload_status"],
                                r["payload_preview_utf8"],
                                r["payload_preview_hex"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            )
                            for r in sub_con.execute("SELECT * FROM kernel_socket_states")
                        ],
                    )
                    conn.executemany(
                        "INSERT INTO kernel_conntrack(sock_address, file_address, ct_address, netns_address, "
                        "zone, status_bits, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, "
                        "reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, owner_pids_json, "
                        "peer_sk_addresses_json, detail_file, json_pointer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                r["sock_address"],
                                r["file_address"],
                                r["ct_address"],
                                r["netns_address"],
                                r["zone"],
                                r["status_bits"],
                                r["protocol"],
                                r["orig_src_ip"],
                                r["orig_src_port"],
                                r["orig_dst_ip"],
                                r["orig_dst_port"],
                                r["reply_src_ip"],
                                r["reply_src_port"],
                                r["reply_dst_ip"],
                                r["reply_dst_port"],
                                r["owner_pids_json"],
                                r["peer_sk_addresses_json"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            )
                            for r in sub_con.execute("SELECT * FROM kernel_conntrack")
                        ],
                    )
                    conn.executemany(
                        "INSERT INTO kernel_timewait_sockets(sk_address, family, state, src_ip, src_port, "
                        "dst_ip, dst_port, netns_address, netns_inum, tw_substate, tw_rcv_nxt, tw_snd_nxt, "
                        "detail_file, json_pointer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                r["sk_address"],
                                r["family"],
                                r["state"],
                                r["src_ip"],
                                r["src_port"],
                                r["dst_ip"],
                                r["dst_port"],
                                r["netns_address"],
                                r["netns_inum"],
                                r["tw_substate"],
                                r["tw_rcv_nxt"],
                                r["tw_snd_nxt"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            )
                            for r in sub_con.execute("SELECT * FROM kernel_timewait_sockets")
                        ],
                    )
                    conn.executemany(
                        "INSERT INTO kernel_files_dcache(file_id, path, inode_address, inode_number, "
                        "size_bytes, cached_pages, cached_bytes, status, detail_file, line_number, "
                        "byte_offset, byte_length) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['file_id']}",
                                r["path"],
                                r["inode_address"],
                                r["inode_number"],
                                r["size_bytes"],
                                r["cached_pages"],
                                r["cached_bytes"],
                                r["status"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["line_number"],
                                r["byte_offset"],
                                r["byte_length"],
                            )
                            for r in sub_con.execute("SELECT * FROM kernel_files_dcache")
                        ],
                    )
                    if "file_records" in sub_tables:
                        conn.executemany(
                            "INSERT OR IGNORE INTO file_records(file_id, record_id) VALUES(?,?)",
                            [
                                (f"{slug}:{r['file_id']}", f"{slug}:{r['record_id']}")
                                for r in sub_con.execute("SELECT * FROM file_records")
                            ],
                        )
                    conn.executemany(
                        "INSERT OR REPLACE INTO slab_dead_tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [tuple(r) for r in sub_con.execute("SELECT * FROM slab_dead_tasks")],
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO slab_namespaces VALUES(?,?,?,?,?,?,?)",
                        [tuple(r) for r in sub_con.execute("SELECT * FROM slab_namespaces")],
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO vfs_residual_files VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        [tuple(r) for r in sub_con.execute("SELECT * FROM vfs_residual_files")],
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO horizontal_relations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [tuple(r) for r in sub_con.execute("SELECT * FROM horizontal_relations")],
                    )
                    conn.executemany(
                        "INSERT INTO kernel_threads(process_key, tid, task_address, comm, rip, rsp, rbp, "
                        "source, detail_file, json_pointer) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['process_key']}",
                                r["tid"],
                                r["task_address"],
                                r["comm"],
                                r["rip"],
                                r["rsp"],
                                r["rbp"],
                                r["source"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            )
                            for r in sub_con.execute("SELECT * FROM kernel_threads")
                        ],
                    )
                    conn.executemany(
                        "INSERT INTO goroutines(target_id, goid, g_address, atomicstatus, status_label, "
                        "waitreason, top_func_name, top_pc, stack_lo, stack_hi, frame_count, detail_file, json_pointer) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['target_id']}",
                                r["goid"],
                                r["g_address"],
                                r["atomicstatus"],
                                r["status_label"],
                                r["waitreason"],
                                r["top_func_name"],
                                r["top_pc"],
                                r["stack_lo"],
                                r["stack_hi"],
                                r["frame_count"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            )
                            for r in sub_con.execute("SELECT * FROM goroutines")
                        ],
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO code_units(unit_id, engine, target_id, input_id, module_id, "
                        "name, kind, record_id) VALUES(?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['unit_id']}",
                                r["engine"],
                                f"{slug}:{r['target_id']}",
                                f"{slug}:{r['input_id']}",
                                r["module_id"],
                                r["name"],
                                r["kind"],
                                f"{slug}:{r['record_id']}" if r["record_id"] else None,
                            )
                            for r in sub_con.execute("SELECT * FROM code_units")
                        ],
                    )
                    if "code_ranges" in sub_tables:
                        conn.executemany(
                            "INSERT OR IGNORE INTO code_ranges(unit_id, ordinal, address_space, start_addr, "
                            "end_addr) VALUES(?,?,?,?,?)",
                            [
                                (
                                    f"{slug}:{r['unit_id']}",
                                    r["ordinal"],
                                    r["address_space"],
                                    r["start_addr"],
                                    r["end_addr"],
                                )
                                for r in sub_con.execute("SELECT * FROM code_ranges")
                            ],
                        )
                    conn.executemany(
                        "INSERT OR IGNORE INTO code_representations(representation_id, unit_id, kind, producer, "
                        "producer_version, status, record_id) VALUES(?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['representation_id']}",
                                f"{slug}:{r['unit_id']}",
                                r["kind"],
                                r["producer"],
                                r["producer_version"],
                                r["status"],
                                f"{slug}:{r['record_id']}",
                            )
                            for r in sub_con.execute("SELECT * FROM code_representations")
                        ],
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO runtime_objects(object_id, engine, target_id, input_id, address, "
                        "type_name, object_kind, status, record_id) VALUES(?,?,?,?,?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['object_id']}",
                                r["engine"],
                                f"{slug}:{r['target_id']}",
                                f"{slug}:{r['input_id']}",
                                r["address"],
                                r["type_name"],
                                r["object_kind"],
                                r["status"],
                                f"{slug}:{r['record_id']}",
                            )
                            for r in sub_con.execute("SELECT * FROM runtime_objects")
                        ],
                    )
                    conn.executemany(
                        "INSERT OR IGNORE INTO target_observations(target_id, section, engine, record_id, status) "
                        "VALUES(?,?,?,?,?)",
                        [
                            (
                                f"{slug}:{r['target_id']}",
                                r["section"],
                                r["engine"],
                                f"{slug}:{r['record_id']}",
                                r["status"],
                            )
                            for r in sub_con.execute("SELECT * FROM target_observations")
                        ],
                    )
                    conn.executemany(
                        "INSERT INTO diagnostics(engine_name, severity, code, target_id, address, message, detail_json) "
                        "VALUES(?,?,?,?,?,?,?)",
                        [
                            (
                                f"{meta['node_name']}:{r['engine_name']}",
                                r["severity"],
                                r["code"],
                                f"{slug}:{r['target_id']}" if r["target_id"] else None,
                                r["address"],
                                r["message"],
                                r["detail_json"],
                            )
                            for r in sub_con.execute("SELECT * FROM diagnostics")
                        ],
                    )
                    conn.executemany(
                        "INSERT INTO printk_events(seq, ts_nsec, level, facility, caller, message, detail_file, json_pointer) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        [
                            (
                                r["seq"],
                                r["ts_nsec"],
                                r["level"],
                                r["facility"],
                                f"{meta['node_name']}:{r['caller'] or ''}",
                                r["message"],
                                f"nodes/{slug}/{r['detail_file']}",
                                r["json_pointer"],
                            )
                            for r in sub_con.execute("SELECT * FROM printk_events")
                        ],
                    )
                finally:
                    sub_con.close()

            # Compute cross-node horizontal relations and save into unified root DB.
            if progress:
                progress({"stage": "cluster_correlating", "updated_at": now()})
            cross_links, _, _ = correlate_horizontal_relations(node_summaries)
            conn.executemany(
                "INSERT OR REPLACE INTO horizontal_relations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        f"xnode:{idx}",
                        "cross_node_network",
                        lnk.tier,
                        lnk.src_node,
                        lnk.src_pod_uid,
                        lnk.src_pod,
                        None,
                        f"{lnk.src_ip}:{lnk.src_port}",
                        lnk.target_node,
                        lnk.target_pod_uid,
                        lnk.target_pod,
                        None,
                        f"{lnk.target_ip}:{lnk.target_port}",
                        f"{lnk.dst_service_or_ip}:{lnk.dst_port}" if lnk.dst_service_or_ip != lnk.target_ip else None,
                        lnk.observed_clock_domain,
                        None,
                        lnk.confidence,
                        json.dumps([lnk.evidence], ensure_ascii=False),
                    )
                    for idx, lnk in enumerate(cross_links, 1)
                ],
            )

            statuses = [node_results[m["index"]].status for m in nodes_meta]
            overall = (
                "failed"
                if all(s == "failed" for s in statuses)
                else "partial"
                if any(s != "complete" for s in statuses)
                else "complete"
            )
            finished_ts = now()
            for eng_name in engines:
                eng_statuses = [
                    e["status"]
                    for m in nodes_meta
                    for e in node_results[m["index"]].engines
                    if e["engine_name"] == eng_name
                ]
                eng_status = (
                    "failed"
                    if eng_statuses and all(s == "failed" for s in eng_statuses)
                    else "partial"
                    if any(s != "complete" for s in eng_statuses)
                    else "complete"
                    if eng_statuses
                    else "not_requested"
                )
                conn.execute(
                    "INSERT OR REPLACE INTO engine_runs(engine_name, run_id, status, started_at, ended_at, "
                    "error_count, warning_count) VALUES(?,?,?,?,?,?,?)",
                    (eng_name, run_id, eng_status, finished_ts, finished_ts, 0, 0),
                )
            conn.execute(
                "UPDATE analysis_runs SET ended_at=?, overall_status=?, summary_json_path=? WHERE run_id=?",
                (finished_ts, overall, "details/result.json", run_id),
            )
    finally:
        conn.close()

    cluster_manifest_path = out / "details/cluster_manifest.json"
    atomic_json(
        cluster_manifest_path,
        {
            "run_id": run_id,
            "nodes": [
                {
                    "node_name": m["node_name"],
                    "boot_id": m["boot_id"],
                    "sub_dir": f"nodes/{m['slug']}",
                    "status": node_results[m["index"]].status,
                    "elapsed_seconds": round(node_durations.get(m["index"], 0.0), 3),
                }
                for m in nodes_meta
            ],
        },
    )
    cluster_res = AnalysisResult(
        run_id=run_id,
        status=overall,
        output_dir=out,
        engines=tuple(
            {"engine_name": f"node:{m['node_name']}", "status": node_results[m["index"]].status}
            for m in nodes_meta
        ),
        post_analysis_hash_verified=bool(verify_hashes),
    )
    result_path = out / "details/result.json"
    atomic_json(result_path, cluster_res)
    reg_con = sqlite3.connect(root_db, timeout=30)
    try:
        with reg_con:
            for rel, kind, p in (
                ("details/cluster_manifest.json", "cluster_manifest", cluster_manifest_path),
                ("details/result.json", "summary", result_path),
            ):
                reg_con.execute(
                    "INSERT OR REPLACE INTO artifacts(path, kind, sha256, size_bytes) VALUES(?,?,?,?)",
                    (rel, kind, sha256(p), p.stat().st_size),
                )
    finally:
        reg_con.close()
    if progress:
        progress({
            "stage": "finished",
            "status": overall,
            "updated_at": now(),
        })
    return cluster_res
