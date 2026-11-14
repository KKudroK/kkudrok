"""Read only the result bundle; never import a memory reader."""

import json
import sqlite3
from pathlib import Path

from ..contracts import QueryResult
from ..util import SDKError, contained, load_json, pointer, sha256

CATEGORIES = {
    "processes": ("processes", "host_pid,process_key"),
    "fds": ("kernel_fds", "host_pid,fd,id"),
    "sockets": ("kernel_sockets", "id"),
    "files": ("kernel_files_dcache", "CAST(file_id AS INTEGER)"),
    "threads": ("kernel_threads", "process_key,tid,id"),
    "printk": ("printk_events", "id"),
    "goroutines": ("goroutines", "id"),
    "diagnostics": ("diagnostics", "id"),
    "artifacts": ("artifacts", "path"),
    "memory_reads": ("memory_reads", "id"),
}


class ResultReader:
    def __init__(self, output_dir):
        self.output_dir = Path(output_dir).resolve(strict=True)
        path = self.output_dir / "analysis.db"
        if not path.is_file():
            raise SDKError(
                "missing_result_database", "analysis.db가 없습니다. failure.json 또는 progress.json을 확인하세요."
            )
        self.conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA query_only=ON")
        self.conn.execute("PRAGMA trusted_schema=OFF")
        self.version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if self.version not in (1, 2, 3, 4):
            self.conn.close()
            raise SDKError("unsupported_schema", "지원하지 않는 결과 DB 버전입니다.")
        self.cache = {}
        self.checked = set()
        self.streams = {}

    def record(self, record_id):
        from ..storage.records import read_record

        row = self.conn.execute("SELECT * FROM record_refs WHERE record_id=?", (record_id,)).fetchone()
        if row is None:
            raise SDKError("missing_record", record_id)
        return json.loads(read_record(self.output_dir, row, self.streams))

    def blob(self, blob_id):
        from ..storage.records import read_record

        row = self.conn.execute("SELECT * FROM blob_refs WHERE blob_id=?", (blob_id,)).fetchone()
        if row is None:
            raise SDKError("missing_blob", blob_id)
        return {
            **dict(row),
            "address": hex(int.from_bytes(row["address"], "big")),
            "data": read_record(self.output_dir, row, self.streams).hex(),
        }

    def artifact(self, relative):
        row = self.conn.execute("SELECT * FROM artifacts WHERE path=?", (relative,)).fetchone()
        if row is None:
            raise SDKError("unregistered_artifact", "등록하지 않은 상세 파일입니다.")
        path = contained(self.output_dir, relative)
        if relative not in self.checked:
            if path.stat().st_size != row["size_bytes"] or sha256(path) != row["sha256"]:
                raise SDKError("detail_integrity_error", f"저장 뒤 상세 파일이 바뀌었습니다: {relative}")
            self.checked.add(relative)
        return path

    def detail(self, relative, ptr=""):
        path = self.artifact(relative)
        if relative not in self.cache:
            self.cache[relative] = load_json(path)
        try:
            return pointer(self.cache[relative], ptr)
        except (KeyError, IndexError, TypeError) as exc:
            raise SDKError("missing_detail_pointer", f"상세 자료 위치가 없습니다: {ptr}") from exc

    def summary(self):
        runs = [dict(r) for r in self.conn.execute("SELECT * FROM analysis_runs")]
        if len(runs) != 1:
            raise SDKError("invalid_run_count", "결과 DB에는 실행이 하나 있어야 합니다.")
        run = runs[0]
        payload = {
            "run": run,
            "engines": [dict(r) for r in self.conn.execute("SELECT * FROM engine_runs")],
            "inputs": [dict(r) for r in self.conn.execute("SELECT * FROM inputs")],
            "counts": {
                name: self.conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for name, (table, _) in CATEGORIES.items()
            },
        }
        from .runtime_summary import runtime_summary

        runtime = runtime_summary(self)
        if runtime is not None:
            payload["runtime"] = runtime
        if (self.output_dir / "progress.json").is_file():
            payload["progress"] = load_json(self.output_dir / "progress.json", 1024 * 1024)
        row = self.conn.execute("SELECT path FROM artifacts WHERE path LIKE '%kernel_worker_result.json'").fetchone()
        if row:
            worker = self.detail(row["path"])
            payload["kernel_modules"] = worker.get("modules", {})
            if "acceleration" in worker:
                payload["acceleration"] = worker["acceleration"]
        if (self.output_dir / "details/cluster_manifest.json").is_file():
            payload["cluster_manifest"] = load_json(self.output_dir / "details/cluster_manifest.json", 1024 * 1024)
        tables = {r[0] for r in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if self.version >= 4 and "capture_nodes" in tables:
            payload["capture_nodes"] = [dict(r) for r in self.conn.execute("SELECT * FROM capture_nodes ORDER BY node_name")]
        if self.version >= 4 and "pod_inventory" in tables:
            inv_rows = [
                dict(r)
                for r in self.conn.execute("SELECT * FROM pod_inventory ORDER BY node_name, state, pod_name, pod_uid")
            ]
            proc_rows = [
                dict(r)
                for r in self.conn.execute(
                    "SELECT node_name, pod_uid, pod_name, pod_namespace, container_id, container_name, "
                    "host_pid, ppid, comm, target_id, core_input_id, runtime_family, runtime_kind, "
                    "runtime_version, match_status "
                    "FROM processes ORDER BY node_name, pod_uid, container_id, host_pid"
                )
            ]
            # Preload per-target quick counts for analyze summary tree.
            go_counts = (
                dict(self.conn.execute("SELECT target_id, count(*) FROM goroutines GROUP BY target_id"))
                if "goroutines" in tables
                else {}
            )
            obj_counts = (
                dict(self.conn.execute("SELECT target_id, count(*) FROM runtime_objects GROUP BY target_id"))
                if "runtime_objects" in tables
                else {}
            )
            fn_counts = (
                dict(
                    self.conn.execute(
                        "SELECT target_id, count(*) FROM code_units WHERE kind='function' GROUP BY target_id"
                    )
                )
                if "code_units" in tables
                else {}
            )
            task_counts = (
                dict(
                    self.conn.execute(
                        "SELECT target_id, count(*) FROM target_observations "
                        "WHERE section='tasks' GROUP BY target_id"
                    )
                )
                if "target_observations" in tables
                else {}
            )

            # Load slab_pod_residuals container_names per (node_name, pod_uid) if slab.json exists.
            slab_containers_by_pod = {}

            def _load_slab_containers(node_key, slab_path):
                if not slab_path.is_file():
                    return
                try:
                    slab_doc = load_json(slab_path, 32 * 1024 * 1024)
                except (OSError, ValueError):
                    return
                for item in slab_doc.get("slab_pod_residuals") or ():
                    if isinstance(item, dict) and item.get("pod_uid"):
                        cnames = [str(c) for c in (item.get("container_names") or ()) if c]
                        if cnames:
                            key = (node_key, item["pod_uid"].lower())
                            bucket = slab_containers_by_pod.setdefault(key, [])
                            for cn in cnames:
                                if cn not in bucket:
                                    bucket.append(cn)

            for cnode in payload.get("capture_nodes") or ():
                sub_dir = cnode.get("sub_output_dir")
                base = (self.output_dir / sub_dir) if sub_dir else self.output_dir
                _load_slab_containers(cnode.get("node_name"), base / "details/kernel/slab.json")
            _load_slab_containers(None, self.output_dir / "details/kernel/slab.json")

            dead_by_pod = {}
            if "slab_dead_tasks" in tables:
                for dt in self.conn.execute(
                    "SELECT node_name, pod_uid, host_pid, comm, state, container_id FROM slab_dead_tasks "
                    "WHERE pod_uid IS NOT NULL ORDER BY node_name, host_pid"
                ):
                    dead_by_pod.setdefault((dt["node_name"], dt["pod_uid"].lower()), []).append(dict(dt))

            procs_by_pod = {}
            for p in proc_rows:
                uid = p.get("pod_uid")
                if uid:
                    procs_by_pod.setdefault((p.get("node_name"), uid.lower()), []).append(p)
                    procs_by_pod.setdefault((None, uid.lower()), []).append(p)

            tree = []
            for inv in inv_rows:
                uid = inv["pod_uid"]
                nname = inv["node_name"]
                pod_procs = procs_by_pod.get((nname, uid.lower())) or procs_by_pod.get((None, uid.lower()), [])
                pause_pid = inv.get("pause_pid")
                non_pause = [p for p in pod_procs if p.get("comm") != "pause"]
                if pause_pid is None:
                    for p in pod_procs:
                        if p.get("comm") == "pause" and p.get("host_pid"):
                            pause_pid = p.get("host_pid")
                            break
                work_procs = non_pause if non_pause else pod_procs

                by_cid = {}
                for p in work_procs:
                    cname = p.get("container_name") or ""
                    cid_pref = (p.get("container_id") or "-")[:12]
                    tid = p.get("target_id")
                    rk = p.get("runtime_kind") or p.get("runtime_family") or (
                        "kernel_only" if not p.get("core_input_id") else "pending"
                    )
                    by_cid.setdefault((cname, cid_pref), []).append({
                        "host_pid": p.get("host_pid"),
                        "comm": p.get("comm"),
                        "target_id": tid,
                        "has_core": bool(p.get("core_input_id")),
                        "runtime_kind": rk,
                        "runtime_version": p.get("runtime_version") or "-",
                        "goroutines": go_counts.get(tid, 0) if tid else 0,
                        "tokio_tasks": task_counts.get(tid, 0) if tid else 0,
                        "objects": obj_counts.get(tid, 0) if tid else 0,
                        "functions": fn_counts.get(tid, 0) if tid else 0,
                    })

                containers = [
                    {
                        "container_name": cname or None,
                        "container_id": cid_pref,
                        "processes": ps,
                    }
                    for (cname, cid_pref), ps in by_cid.items()
                ]
                dead_tasks = dead_by_pod.get((nname, uid.lower()), [])
                slab_cnames = (
                    slab_containers_by_pod.get((nname, uid.lower()))
                    or slab_containers_by_pod.get((None, uid.lower()))
                    or []
                )
                if inv["state"] == "dead":
                    existing_names = {c["container_name"] for c in containers if c.get("container_name")}
                    for dt in dead_tasks:
                        dt_cid = (dt.get("container_id") or "-")[:12]
                        containers.append({
                            "container_name": None,
                            "container_id": dt_cid,
                            "dead_task": True,
                            "processes": [{
                                "host_pid": dt.get("host_pid"),
                                "comm": dt.get("comm"),
                                "target_id": None,
                                "has_core": False,
                                "runtime_kind": dt.get("state") or "EXIT_DEAD",
                                "runtime_version": "-",
                                "goroutines": 0,
                                "tokio_tasks": 0,
                                "objects": 0,
                                "functions": 0,
                            }],
                        })
                    for scn in slab_cnames:
                        if scn not in existing_names:
                            containers.append({
                                "container_name": scn,
                                "container_id": "-",
                                "slab_residual": True,
                                "processes": [],
                            })

                tree.append({
                    "node_name": nname,
                    "pod_namespace": inv["pod_namespace"],
                    "pod_name": inv["pod_name"],
                    "pod_uid": uid,
                    "pod_ip": inv.get("pod_ip"),
                    "pause_pid": pause_pid,
                    "state": inv["state"],
                    "sandbox_status": inv.get("sandbox_status"),
                    "death_cause": inv.get("death_cause"),
                    "containers": containers,
                    "dead_slab_count": inv.get("dead_slab_count") or 0,
                    "slab_dead_tasks": dead_tasks,
                    "recovered_containers": slab_cnames,
                })
            payload["pod_runtime_tree"] = tree
            payload["k8s_counts"] = {
                "pods_total": len(inv_rows),
                "pods_target": sum(1 for r in inv_rows if r["state"] == "target"),
                "pods_active": sum(1 for r in inv_rows if r["state"] == "active"),
                "pods_dead": sum(1 for r in inv_rows if r["state"] == "dead"),
                "slab_dead_tasks": self.conn.execute("SELECT count(*) FROM slab_dead_tasks").fetchone()[0] if "slab_dead_tasks" in tables else 0,
                "vfs_residual_files": self.conn.execute("SELECT count(*) FROM vfs_residual_files").fetchone()[0] if "vfs_residual_files" in tables else 0,
                "horizontal_relations": self.conn.execute("SELECT count(*) FROM horizontal_relations").fetchone()[0] if "horizontal_relations" in tables else 0,
            }
        return QueryResult(
            "summary",
            run["overall_status"],
            (run,),
            1,
            detail_payload=payload,
            diagnostics=tuple(dict(r) for r in self.conn.execute("SELECT * FROM diagnostics ORDER BY id")),
        )

    def query(self, f):
        if f.category in ("overview", "process", "resource", "code", "find", "capabilities", "objects"):
            from .browse import Browser

            return Browser(self).query(f)
        if (f.engine is not None or (f.selector is not None and f.category not in ("files", "pod"))
                or (f.section is not None and f.category != "pod") or f.search_text is not None):
            raise SDKError("unsupported_filter", "Use source/selection filters with the target views")
        permitted = {
            "host_pid": {"processes", "fds", "threads", "sockets", "goroutines", "address"},
            "target_id": {"processes", "fds", "threads", "goroutines", "address"},
            "pod_uid": {"pod", "pods", "processes", "fds", "threads"},
            "container_id": {"processes", "fds", "threads"},
            "fd_number": {"fds"},
            "thread_id": {"threads"},
            "goid": {"goroutines"},
            "goroutine_status": {"goroutines"},
            "path_contains": {"files"},
            "inode_address": {"files"},
            "protocol": {"sockets"},
            "ip": {"sockets"},
            "port": {"sockets"},
            "address": {"address"},
            "json_pointer": {"raw_pointer"},
            "detail_file": {"raw_pointer"},
            "input_id": {"address", "memory_reads"},
            "address_space": {"address"},
            "mm_pgd_physical": {"address"},
        }
        for name, categories in permitted.items():
            if getattr(f, name) is not None and f.category not in categories:
                raise SDKError("unsupported_filter", f"{f.category}에는 {name} 조건을 사용할 수 없습니다.")
        for name, minimum, maximum in (
            ("fd_number", 0, 2**31 - 1),
            ("thread_id", 1, 2**31 - 1),
            ("port", 0, 65535),
            ("goid", 0, 2**64 - 1),
        ):
            value = getattr(f, name)
            if value is not None and (type(value) is not int or not minimum <= value <= maximum):
                raise SDKError("invalid_filter_value", f"{name} 조건이 잘못됐습니다.")
        if type(f.limit) is not int or not 1 <= f.limit <= 10000 or type(f.offset) is not int or f.offset < 0:
            raise SDKError("invalid_pagination", "limit는 1~10000, offset은 0 이상이어야 합니다.")
        if f.host_pid is not None and (type(f.host_pid) is not int or f.host_pid <= 0):
            raise SDKError("invalid_pid", "PID는 양의 정수여야 합니다.")
        if f.category == "summary":
            return self.summary()
        run_status = self.conn.execute("SELECT overall_status FROM analysis_runs").fetchone()[0]
        if f.category == "pod":
            from .cri import query_pod_cri

            return query_pod_cri(self, f, run_status)
        if f.category == "pods":
            from .pods import query_pods

            return query_pods(self, f, run_status)
        if f.category == "raw_pointer":
            if f.detail_file is None or f.json_pointer is None:
                raise SDKError("missing_pointer", "--detail-file과 --pointer가 필요합니다.")
            return QueryResult(
                f.category,
                run_status,
                records=({"detail_file": f.detail_file, "json_pointer": f.json_pointer},),
                total=1,
                detail_payload=self.detail(f.detail_file, f.json_pointer),
            )
        if f.category == "address":
            return self.address(f, run_status)
        if f.category not in CATEGORIES:
            raise SDKError("unknown_category", f"지원하지 않는 조회 종류: {f.category}")
        kernel_categories = {
            "fds": ("relations",),
            "sockets": ("relations", "network"),
            "files": ("files",),
            "printk": ("printk",),
        }
        if f.category in kernel_categories:
            engine = self.conn.execute("SELECT status FROM engine_runs WHERE engine_name='kernel'").fetchone()
            if engine is None:
                return QueryResult(
                    f.category,
                    "not_requested",
                    diagnostics=(
                        {
                            "code": "kernel_not_requested",
                            "message": "이번 실행에서는 커널 분석기를 요청하지 않았습니다.",
                        },
                    ),
                )
            row = self.conn.execute(
                "SELECT path FROM artifacts WHERE path LIKE '%kernel_worker_result.json'"
            ).fetchone()
            if row:
                modules = self.detail(row["path"]).get("modules", {})
                selected = [modules[n]["status"] for n in kernel_categories[f.category] if n in modules]
                if not selected:
                    return QueryResult(
                        f.category,
                        "not_requested",
                        diagnostics=(
                            {
                                "code": "kernel_module_not_requested",
                                "message": "이번 실행에서는 이 하위 분석을 요청하지 않았습니다.",
                            },
                        ),
                    )
        if f.category == "goroutines":
            engine = self.conn.execute("SELECT status FROM engine_runs WHERE engine_name='runtime'").fetchone()
            status = engine[0] if engine else "not_requested"
            if status not in ("complete", "partial"):
                return QueryResult(
                    f.category,
                    status,
                    diagnostics=(
                        {
                            "code": "runtime_" + status,
                            "message": "런타임 분석 결과가 없습니다. 고루틴이 없다는 뜻이 아닙니다.",
                        },
                    ),
                )
        table, order = CATEGORIES[f.category]
        clauses, params = [], []

        def eq(col, value):
            if value is not None:
                clauses.append(col + "=?")
                params.append(value)

        if f.category == "processes":
            for col, value in (
                ("host_pid", f.host_pid),
                ("target_id", f.target_id),
                ("pod_uid", f.pod_uid),
                ("container_id", f.container_id),
            ):
                eq(col, value)
        if f.category in ("fds", "threads"):
            sub, vals = [], []
            for k, v in (
                ("host_pid", f.host_pid),
                ("target_id", f.target_id),
                ("pod_uid", f.pod_uid),
                ("container_id", f.container_id),
            ):
                if v is not None:
                    sub.append(k + "=?")
                    vals.append(v)
            if sub:
                clauses.append("process_key IN (SELECT process_key FROM processes WHERE " + " AND ".join(sub) + ")")
                params.extend(vals)
        if f.category == "fds":
            eq("fd", f.fd_number)
        if f.category == "threads":
            eq("tid", f.thread_id)
        if f.category == "files":
            eq("file_id", f.selector)
            eq("inode_address", f.inode_address)
            if f.path_contains is not None:
                clauses.append("instr(path,?)>0")
                params.append(f.path_contains)
        if f.category == "memory_reads":
            eq("input_id", f.input_id)
        if f.category == "sockets":
            eq("protocol", f.protocol)
            for value, expression in ((f.ip, "(src_ip=? OR dst_ip=?)"), (f.port, "(src_port=? OR dst_port=?)")):
                if value is not None:
                    clauses.append(expression)
                    params.extend([value, value])
            if f.host_pid is not None:
                clauses.append(
                    "id IN (SELECT socket_id FROM socket_owners WHERE host_pid=?)"
                    if self.version >= 2
                    else "EXISTS (SELECT 1 FROM json_each(owner_pids_json) WHERE value=?)"
                )
                params.append(f.host_pid)
        if f.category == "goroutines":
            eq("target_id", f.target_id)
            eq("status_label", f.goroutine_status)
            eq("goid", str(f.goid) if f.goid is not None else None)
            if f.host_pid is not None:
                clauses.append("target_id IN (SELECT target_id FROM processes WHERE host_pid=?)")
                params.append(f.host_pid)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = self.conn.execute(f"SELECT count(*) FROM {table}" + where, params).fetchone()[0]
        rows = [
            dict(r)
            for r in self.conn.execute(
                f"SELECT * FROM {table}" + where + f" ORDER BY {order} LIMIT ? OFFSET ?", [*params, f.limit, f.offset]
            )
        ]
        for row in rows:
            if f.category == "sockets":
                from .recovery import socket_context

                row["socket_context"] = socket_context(self, row)
            if (f.include_raw_detail or f.include_contents) and "detail_file" in row:
                if "byte_offset" in row:
                    ref = (
                        self.conn.execute(
                            "SELECT record_id FROM file_records WHERE file_id=?", (row["file_id"],)
                        ).fetchone()
                        if self.version >= 2
                        else None
                    )
                    if ref:
                        row["detail_payload"] = self.record(ref[0])
                    else:
                        relative = row["detail_file"]
                        if relative not in self.streams:
                            self.streams[relative] = self.artifact(relative).open("rb")
                        stream = self.streams[relative]
                        stream.seek(row["byte_offset"])
                        row["detail_payload"] = json.loads(stream.read(row["byte_length"]))
                else:
                    row["detail_payload"] = self.detail(row["detail_file"], row["json_pointer"])
                    if f.category in ("fds", "sockets") and row["json_pointer"].startswith("/processes/"):
                        from kernel_analyzer.relations.process_output import resolve_contents, resolve_fd, resolve_file

                        data = self.detail(row["detail_file"])
                        pid = row.get("host_pid", int(row["json_pointer"].split("/")[2]))
                        row["detail_payload"] = resolve_file(data, row["detail_payload"], pid=pid)
                        if f.category == "fds":
                            row["references"] = resolve_fd(data, row["host_pid"], row["fd"])
                        if f.include_contents and f.category == "fds":
                            refs = resolve_contents(data, host_pid=row["host_pid"], fd=row["fd"])
                            row["contents"] = {p: pointer(data, p) for p in refs["resource_refs"] + refs["buffer_refs"]}
            if f.include_contents and f.category in ("files", "sockets"):
                from .recovery import file_contents, network_contents

                row["saved_content"] = (
                    file_contents(self, row["detail_file"], row["detail_payload"])
                    if f.category == "files" else network_contents(self, row)
                )
        diagnostics = ()
        if f.category in ("fds", "sockets", "files", "printk") and total == 0:
            diagnostics = (
                {
                    "code": "empty_index",
                    "message": "일치하는 저장 항목이 없습니다. 수집 범위와 하위 분석 상태를 summary에서 확인하세요.",
                },
            )
        related = None
        if f.include_related_resources:
            if f.category != "processes":
                raise SDKError("unsupported_filter", "관계 원문은 processes에서 요청하세요.")
            related = {"process_tree": True}
        return QueryResult(
            f.category,
            run_status,
            tuple(rows),
            total,
            f.offset,
            f.limit,
            detail_payload=related,
            diagnostics=diagnostics,
        )

    def address(self, f, run_status):
        if (
            type(f.address) is not int
            or type(f.size) is not int
            or not 0 <= f.address < 2**64
            or not 1 <= f.size <= 16 * 1024 * 1024
            or f.address + f.size > 2**64
        ):
            raise SDKError("invalid_address_range", "주소와 길이가 잘못됐습니다.")
        space = f.address_space if f.address_space is not None else "process_virtual"
        if space not in ("process_virtual", "physical", "kernel_virtual", "user_virtual_via_kernel"):
            raise SDKError("unknown_address_space", "지원하지 않는 주소 공간입니다.")
        if space == "user_virtual_via_kernel":
            if type(f.mm_pgd_physical) is not int or not 0 <= f.mm_pgd_physical < 2**52 or f.mm_pgd_physical & 4095:
                raise SDKError(
                    "invalid_page_table_root", "저장한 사용자 페이지 표의 물리 시작 주소(--pgd)가 필요합니다."
                )
        elif f.mm_pgd_physical is not None:
            raise SDKError("unsupported_filter", "pgd는 user_virtual_via_kernel 주소 공간에만 사용하세요.")
        payload = {
            "process": None,
            "address": hex(f.address),
            "size": f.size,
            "address_space": space,
            "input_id": f.input_id,
            "mm_pgd_physical": f.mm_pgd_physical,
            "mappings": [],
            "saved_reads": [],
        }
        if space == "process_virtual":
            process = self.address_process(f)
            if f.input_id is not None and f.input_id != process["core_input_id"]:
                raise SDKError("wrong_address_space", "선택한 프로세스의 Core 입력 ID와 다릅니다.")
            payload["process"] = process
            payload["input_id"] = process["core_input_id"]
            if process["detail_file"] != "details/core_metadata.json":
                from kernel_analyzer.relations.process_output import find_memory_regions

                data = self.detail(process["detail_file"])
                p = pointer(data, process["json_pointer"])
                for mapping in p.get("address_spaces") or []:
                    if mapping.get("mm_address"):
                        payload["mappings"].append(find_memory_regions(data, mapping["mm_address"], f.address, f.size))
        else:
            if f.host_pid is not None or f.target_id is not None:
                raise SDKError(
                    "unverified_process_association",
                    "LiME에서 읽은 주소는 PID에 자동 귀속하지 않습니다. PID/target-id 대신 입력·주소 공간·pgd를 지정하세요.",
                )
            record = self.conn.execute("SELECT input_kind FROM inputs WHERE input_id=?", (f.input_id,)).fetchone()
            if record is None or record["input_kind"] != "kernel_lime":
                raise SDKError("unknown_kernel_input", "등록된 LiME 입력 ID(--input-id)가 필요합니다.")
        if payload["input_id"]:
            for row in self.conn.execute(
                "SELECT detail_file FROM memory_reads WHERE input_id=? AND address_space=? AND address=? AND length=? ORDER BY id",
                (payload["input_id"], space, hex(f.address), f.size),
            ):
                saved = self.detail(row["detail_file"])
                if space == "user_virtual_via_kernel" and saved["request"].get("mm_pgd_physical") != f.mm_pgd_physical:
                    continue
                payload["saved_reads"].append(saved)
        diagnostics = ()
        if not payload["saved_reads"]:
            diagnostics = (
                {
                    "code": "bytes_not_saved",
                    "message": "이 주소의 바이트는 결과에 저장되지 않았습니다. 원본을 읽으려면 read-memory를 명시적으로 실행하세요.",
                },
            )
        return QueryResult(
            "address",
            run_status if payload["saved_reads"] else "partial",
            total=1,
            detail_payload=payload,
            diagnostics=diagnostics,
        )

    def address_process(self, f):
        if f.host_pid is None and f.target_id is None:
            raise SDKError("missing_process_filter", "Core 주소 조회에는 PID 또는 target-id가 필요합니다.")
        column, value = ("target_id", f.target_id) if f.target_id is not None else ("host_pid", f.host_pid)
        rows = [dict(r) for r in self.conn.execute(f"SELECT * FROM processes WHERE {column}=?", (value,))]
        if len(rows) != 1:
            raise SDKError(
                "ambiguous_process",
                "프로세스를 하나로 정할 수 없습니다. processes에서 target-id와 연결 상태를 확인하세요.",
            )
        process = rows[0]
        if f.host_pid is not None and process["host_pid"] != f.host_pid:
            raise SDKError("conflicting_process_filter", "PID와 target-id가 서로 다른 프로세스를 가리킵니다.")
        return process

    def close(self):
        for stream in self.streams.values():
            stream.close()
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def query(filters):
    with ResultReader(filters.output_dir) as reader:
        return reader.query(filters)


def get_run_status(output_dir):
    out = Path(output_dir)
    if (out / "analysis.db").is_file():
        with ResultReader(out) as reader:
            return reader.summary()
    if (out / "failure.json").is_file():
        return QueryResult("summary", "failed", detail_payload=load_json(out / "failure.json"))
    if (out / "progress.json").is_file():
        return QueryResult("summary", "running", detail_payload=load_json(out / "progress.json"))
    raise SDKError("missing_run", "저장된 실행을 찾지 못했습니다.")
