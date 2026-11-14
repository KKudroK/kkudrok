import os
import sys
from collections import defaultdict
from pathlib import Path

from ..contracts import EngineResult
from ..engine_contracts import EvidenceRecord, ResultBatch
from ..storage.indexer import index_kernel
from ..util import SDKError, atomic_json, load_json, now
from .process_control import spawn, wait

ANON_INODE_FS_MAGIC = 0x09041934


def _is_anon_inode(fd_row):
    magic = fd_row["filesystem_magic"]
    path = (fd_row["path"] or "").strip()
    if magic == ANON_INODE_FS_MAGIC:
        return True, f"filesystem_magic={hex(magic)}"
    if path.startswith("anon_inode:") or (path.startswith("[") and ":" not in path):
        return True, f"pseudo_path={path}"
    if path.startswith(("socket:[", "pipe:[")):
        return True, f"ipc_pseudo_path={path}"
    return False, None


class KernelAdapter:
    name = "kernel"

    def run(self, context, memory, request):
        started = now()
        out = Path(request.output_dir).resolve()
        config = out / "details/kernel_request.json"
        core_dirs = list(dict.fromkeys(str(t.core_path.parent) for t in context.processes.values()))
        submodes = tuple(dict.fromkeys((*request.kernel_submodes, "slab")))
        atomic_json(
            config,
            {
                "output_dir": str(out),
                "kernel_dump_dir": str(context.kernel_dump_dir),
                "isf_path": str(context.isf_path),
                "poddump_manifests": list(dict.fromkeys(str(t.manifest_path) for t in context.processes.values())),
                "poddump_core_dirs": core_dirs,
                "pids": [p.host_pid for p in context.processes.values()],
                "kernel_submodes": submodes,
                "verify_hashes": bool(request.verify_hashes),
            },
        )
        env = dict(os.environ)
        if not request.verify_hashes:
            env["KKUDROK_SKIP_HASH_VERIFY"] = "1"
        else:
            env.pop("KKUDROK_SKIP_HASH_VERIFY", None)
        # Derive the installed/source package root; never depend on sibling repos.
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[3])
        env["PYTHONUTF8"] = "1"
        env["KERNEL_ANALYZER_CACHE_DIR"] = str(out / "cache")
        (out / "logs").mkdir(exist_ok=True)
        with (out / "logs/kernel_worker.log").open("wb") as log:
            process = spawn(
                [sys.executable, "-m", "memory_analyzer.sdk.runner.kernel_worker", str(config)],
                stdout=log,
                stderr=log,
                env=env,
                cwd=out,
                owner_ready=out / "cache/kernel_owner_ready.json",
            )
            seen = None

            def poll():
                nonlocal seen
                path = out / "cache/kernel_progress.json"
                if path.is_file():
                    try:
                        event = load_json(path)
                    except (OSError, ValueError, SDKError):
                        return
                    if event != seen:
                        memory.report_progress(stage="engine_progress", detail=event)
                        seen = event

            code = wait(process, memory, request.timeout_seconds, poll)
            poll()
        manifest = out / "details/kernel_worker_result.json"
        if code != 0 or not manifest.is_file():
            return EngineResult(
                "kernel",
                "failed",
                started,
                now(),
                errors=(
                    {
                        "code": "kernel_worker_failed",
                        "message": f"커널 분석 작업 실패 (exit={code}). logs/kernel_worker.log를 확인하세요.",
                    },
                ),
            )
        data = load_json(manifest)
        states = [m["status"] for m in data["modules"].values()]
        status = (
            "failed"
            if not states or all(s == "failed" for s in states)
            else "partial"
            if any(s != "complete" for s in states)
            else "complete"
        )
        errors = tuple(
            {
                "code": "kernel_module_" + name,
                "message": str(m.get("error", m.get("errors", "하위 분석 일부 실패"))),
                "module": name,
                "status": m["status"],
            }
            for name, m in data["modules"].items()
            if m["status"] == "failed"
        )
        warnings = tuple(
            {"code": "kernel_module_partial", "message": f"{name}의 일부 자료만 확보했습니다.", "module": name}
            for name, m in data["modules"].items()
            if m["status"] == "partial"
        )
        records = index_kernel(out, context, data["reports"], request.clock_ticks)
        # Only completed kernel-owned roots and immutable common inputs. Runtime
        # workers may still be writing in details/runtime at this point.
        paths = [out / "details" / name for name in (
            "context.json", "core_metadata.json", "request.json", "translation.json", "kernel_worker_result.json",
        )]
        for name in ("kernel", "kernel_forensics"):
            paths.extend((out / "details" / name).rglob("*"))
        artifacts = {
            p.relative_to(out).as_posix(): p
            for p in paths
            if p.is_file() and "cache" not in p.parts and p != config and p.name != "result.json.tmp"
        }
        return EngineResult("kernel", status, started, now(), records, artifacts, errors, warnings)

    def link_results(self, context, reader, request):
        conn = reader.conn
        if reader.version < 3:
            return ()
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"kernel_conntrack", "kernel_socket_states", "kernel_thread_activities"} <= tables:
            return ()

        links = []
        excluded_anon = []
        seen_keys = set()
        record_id = "kernel:vertical_links"

        def add_link(src, dst, rel, status="confirmed"):
            key = (src, dst, rel, status)
            if key in seen_keys:
                return
            seen_keys.add(key)
            links.append(
                {
                    "link_id": f"klink:{len(links) + 1}",
                    "source_id": src,
                    "target_id": dst,
                    "relationship": rel,
                    "status": status,
                    "record_id": record_id,
                }
            )

        known_sockets = {
            r[0] for r in conn.execute("SELECT sock_address FROM kernel_sockets WHERE sock_address IS NOT NULL")
        } | {
            r[0] for r in conn.execute("SELECT sock_address FROM kernel_socket_states WHERE sock_address IS NOT NULL")
        }

        sock_owners = defaultdict(set)
        for r in conn.execute("SELECT process_key, sk_address FROM kernel_fds WHERE sk_address IS NOT NULL"):
            if r["sk_address"] in known_sockets:
                sock_owners[r["sk_address"]].add(r["process_key"])
        for sk, pkeys in sock_owners.items():
            if len(pkeys) > 1:
                for pkey in sorted(pkeys):
                    add_link(f"socket:{sk}", f"process:{pkey}", "same_socket_object", "confirmed")

        fds_by_inode = defaultdict(list)
        dcache_by_inode = {}
        for r in conn.execute("SELECT file_id, inode_address FROM kernel_files_dcache WHERE inode_address IS NOT NULL"):
            dcache_by_inode.setdefault(r["inode_address"], r["file_id"])
        for r in conn.execute("SELECT * FROM kernel_fds WHERE inode_address IS NOT NULL ORDER BY id"):
            fds_by_inode[r["inode_address"]].append(r)

        for inode_addr, rows in fds_by_inode.items():
            distinct_procs = {r["process_key"] for r in rows}
            anon_reasons = []
            for r in rows:
                is_anon, reason = _is_anon_inode(r)
                if is_anon:
                    anon_reasons.append(reason)
            if anon_reasons:
                if len(distinct_procs) > 1:
                    excluded_anon.append(
                        {
                            "inode_address": inode_addr,
                            "reasons": sorted(set(anon_reasons)),
                            "process_keys": sorted(distinct_procs),
                        }
                    )
                continue
            dcache_fid = dcache_by_inode.get(inode_addr)
            if dcache_fid:
                for r in rows:
                    add_link(f"file:{r['file_address']}", f"file:{dcache_fid}", "dcache_backing", "confirmed")
            if len(distinct_procs) > 1:
                anchor = rows[0]
                for other in rows[1:]:
                    if other["process_key"] != anchor["process_key"]:
                        add_link(
                            f"file:{anchor['file_address']}",
                            f"fd:{other['process_key']}:{other['fd']}",
                            "same_inode_object",
                            "confirmed",
                        )

        ct_rows = conn.execute("SELECT * FROM kernel_conntrack ORDER BY id").fetchall()
        ct_by_sock = defaultdict(list)
        ct_by_tuple = defaultdict(list)
        for ct in ct_rows:
            if ct["sock_address"]:
                ct_by_sock[ct["sock_address"]].append(ct["id"])
            if ct["protocol"] and ct["orig_src_ip"] and ct["orig_src_port"] and ct["orig_dst_ip"]:
                ct_by_tuple[
                    (ct["protocol"], ct["orig_src_ip"], ct["orig_src_port"], ct["orig_dst_ip"], ct["orig_dst_port"])
                ].append(ct["id"])

        for sock_addr in known_sockets:
            for ct_id in ct_by_sock.get(sock_addr, ()):
                add_link(f"socket:{sock_addr}", f"conntrack:{ct_id}", "socket_conntrack", "confirmed")

        for st in conn.execute(
            "SELECT sock_address, protocol, src_ip, src_port, dst_ip, dst_port FROM kernel_socket_states "
            "WHERE sock_address IS NOT NULL"
        ):
            tkey = (st["protocol"], st["src_ip"], st["src_port"], st["dst_ip"], st["dst_port"])
            for ct_id in ct_by_tuple.get(tkey, ()):
                if ct_id not in ct_by_sock.get(st["sock_address"], ()):
                    add_link(f"socket:{st['sock_address']}", f"conntrack:{ct_id}", "socket_conntrack", "candidate")

        fds_by_proc_fd = {}
        for r in conn.execute("SELECT process_key, fd, file_address FROM kernel_fds"):
            fds_by_proc_fd[(r["process_key"], r["fd"])] = r["file_address"]

        for act in conn.execute("SELECT * FROM kernel_thread_activities ORDER BY id"):
            add_link(f"thread_activity:{act['id']}", f"process:{act['process_key']}", "thread_activity", "confirmed")
            if act["target_fd"] is not None:
                k_file = fds_by_proc_fd.get((act["process_key"], act["target_fd"]))
                if k_file is not None:
                    if act["target_file_address"] and act["target_file_address"] != k_file:
                        add_link(
                            f"thread_activity:{act['id']}",
                            f"fd:{act['process_key']}:{act['target_fd']}",
                            "syscall_fd",
                            "rejected",
                        )
                    else:
                        add_link(
                            f"thread_activity:{act['id']}",
                            f"fd:{act['process_key']}:{act['target_fd']}",
                            "syscall_fd",
                            "confirmed",
                        )

        summary_rec = EvidenceRecord(
            record_id,
            "kernel_vertical_links",
            {
                "link_count": len(links),
                "excluded_anon_inodes": excluded_anon,
            },
        )
        if not links and not excluded_anon:
            return ()
        yield ResultBatch(records=(summary_rec,))
        for offset in range(0, len(links), 2000):
            yield ResultBatch(tables={"evidence_links": links[offset : offset + 2000]})
