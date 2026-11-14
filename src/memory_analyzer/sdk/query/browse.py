"""Target-oriented saved evidence views, shared by schema 1 and schema 2."""

import json

from ..contracts import QueryFilter, QueryResult
from ..net import is_pseudo_fs_path
from ..storage.catalog import SECTIONS
from ..util import SDKError, pointer, pointer_part
from .runtime_views import build_view_text_map, is_boilerplate_symbol, summarize_runtime_object

STATES = {
    "available": "AVAILABLE",
    "unconnected": "NOT CONNECTED",
    "unsupported": "UNSUPPORTED",
    "not_captured": "NOT CAPTURED",
    "not_run": "NOT RUN",
    "read_error": "READ ERROR",
    "parse_error": "PARSE ERROR",
    "limit_reached": "LIMIT REACHED",
    "no_match": "NO MATCH",
    "failed": "FAILED",
}


class Browser:
    def __init__(self, reader):
        self.r, self.db = reader, reader.conn

    def rows(self, sql, args=()):
        return [dict(r) for r in self.db.execute(sql, args)]

    def query(self, f):
        if f.engine not in (None, "kernel", "runtime", "core"):
            raise SDKError("unknown_engine", "Use kernel, runtime or core")
        if type(f.limit) is not int or not 1 <= f.limit <= 10000 or type(f.offset) is not int or f.offset < 0:
            raise SDKError("invalid_pagination", "Invalid limit or offset")
        self.f = f
        if f.category != "process" and (f.host_pid is not None or f.target_id is not None):
            raise SDKError("unsupported_filter", "Use process selection for a process view")
        if f.include_contents or f.include_raw_detail or f.include_related_resources or f.size != 64:
            raise SDKError("unsupported_filter", "Select a section or use the legacy detail query")
        for name in (
            "pod_uid",
            "container_id",
            "address",
            "goroutine_status",
            "goid",
            "json_pointer",
            "detail_file",
            "path_contains",
            "inode_address",
            "protocol",
            "ip",
            "port",
            "thread_id",
            "input_id",
            "address_space",
            "mm_pgd_physical",
        ):
            if getattr(f, name) is not None:
                raise SDKError("unsupported_filter", f"{name} belongs to a legacy detailed query")
        if f.selector is not None and (not isinstance(f.selector, str) or len(f.selector) > 1024):
            raise SDKError("invalid_selector", "Use a saved ID or PID string")
        if f.fd_number is not None and (
            f.category != "process" or f.section != "fd" or type(f.fd_number) is not int or f.fd_number < 0
        ):
            raise SDKError("invalid_fd_filter", "An FD number belongs to the process fd view")
        if f.category == "process" and f.section == "fd" and f.fd_number is None:
            raise SDKError("missing_fd", "Use: show process PID fd NUMBER")
        self.status = self.db.execute("SELECT overall_status FROM analysis_runs").fetchone()[0]
        return getattr(self, f.category)()

    def result(self, title, rows=(), *, payload=None, fields=None, state="AVAILABLE", total=None):
        return QueryResult(
            self.f.category,
            self.status,
            tuple(rows),
            len(rows) if total is None else total,
            self.f.offset,
            self.f.limit,
            {
                "view": "browse",
                "title": title,
                "state": state,
                "fields": fields or [],
                "source_filter": self.f.engine or "all",
                **(payload or {}),
            },
        )

    def capabilities(self):
        if self.r.version >= 2:
            rows = self.rows("SELECT * FROM capabilities ORDER BY engine,feature,target_id")
        else:
            rows = [
                {"engine": r["engine_name"], "feature": "saved_results", "status": r["status"]}
                for r in self.rows("SELECT * FROM engine_runs")
            ]
        rows = [r for r in rows if self.f.engine is None or r["engine"] == self.f.engine]
        return self.result("Capabilities", rows, fields=["engine", "feature", "status"])

    def unavailable(self, feature):
        engine = self.f.engine or ("runtime" if feature in ("objects", "goroutines", "frames", "types") else "kernel")
        if self.r.version >= 2:
            row = self.db.execute(
                "SELECT status FROM capabilities WHERE engine=? AND feature=? AND target_id IN ('',?) "
                "ORDER BY length(target_id) DESC LIMIT 1",
                (engine, feature, getattr(self, "target", "")),
            ).fetchone()
            if row:
                return self.result(feature.title(), state=STATES[row[0]], payload={"engine": engine})
        row = self.db.execute("SELECT status FROM engine_runs WHERE engine_name=?", (engine,)).fetchone()
        state = {"unconnected": "NOT CONNECTED", "unsupported": "UNSUPPORTED", "failed": "FAILED"}.get(
            row[0] if row else None, "NOT SAVED"
        )
        return self.result(feature.title(), state=state, payload={"engine": engine})

    def _table_set(self):
        return {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def _proc_map(self):
        by_id = {}
        for p in self.rows("SELECT * FROM processes"):
            by_id[p["process_key"]] = p
            if p.get("target_id"):
                by_id[p["target_id"]] = p
        return by_id

    def overview(self):
        tables = self._table_set()
        if self.r.version >= 4 and "pod_inventory" in tables:
            nodes = self.rows("SELECT * FROM capture_nodes ORDER BY node_name") if "capture_nodes" in tables else []
            inv_rows = self.rows(
                "SELECT * FROM pod_inventory ORDER BY node_name, state, pod_name, pod_uid"
            )
            proc_rows = self.rows(
                "SELECT process_key, node_name, pod_uid, host_pid, comm, target_id, core_input_id, "
                "runtime_kind, runtime_family, runtime_version FROM processes ORDER BY node_name, host_pid"
            )
            horiz_rows = (
                self.rows("SELECT * FROM horizontal_relations ORDER BY relation_id")
                if "horizontal_relations" in tables
                else []
            )

            # Build unread socket and unlinked/memfd indicators.
            sock_state_by_addr = {}
            if "kernel_socket_states" in tables:
                for st in self.rows("SELECT sock_address, rcv_nxt, copied_seq, receive_unread_bytes, payload_preview_utf8 FROM kernel_socket_states"):
                    if st.get("sock_address"):
                        sock_state_by_addr[st["sock_address"]] = st

            unread_sock_pids = set()
            unread_sockets_total = 0
            seen_unread_addr = set()
            for sk in self.rows("SELECT sock_address, owner_pids_json FROM kernel_sockets"):
                saddr = sk.get("sock_address") or ""
                st = sock_state_by_addr.get(saddr, {})
                rcv_nxt, copied_seq = st.get("rcv_nxt"), st.get("copied_seq")
                unread = (
                    (rcv_nxt - copied_seq)
                    if (rcv_nxt is not None and copied_seq is not None and rcv_nxt >= copied_seq)
                    else (st.get("receive_unread_bytes") or 0)
                )
                if unread > 0 or st.get("payload_preview_utf8"):
                    if saddr not in seen_unread_addr:
                        seen_unread_addr.add(saddr)
                        unread_sockets_total += 1
                    try:
                        for pid in json.loads(sk.get("owner_pids_json") or "[]"):
                            if isinstance(pid, int):
                                unread_sock_pids.add(pid)
                    except (ValueError, TypeError):
                        pass

            unlinked_memfd_pkeys = set()
            unlinked_memfd_count = 0
            for fd_r in self.rows("SELECT process_key, path, unlinked FROM kernel_fds WHERE path IS NOT NULL"):
                fp = fd_r["path"] or ""
                is_unlinked = bool(fd_r.get("unlinked")) or "(deleted)" in fp
                is_memfd = fp.startswith(("memfd:", "/memfd:"))
                if (is_unlinked or is_memfd) and (is_unlinked or not is_pseudo_fs_path(fp)):
                    unlinked_memfd_count += 1
                    unlinked_memfd_pkeys.add(fd_r["process_key"])

            vfs_forensic_nodes = {}
            if "vfs_residual_files" in tables:
                for vf in self.rows("SELECT node_name, path, unlinked, nlink FROM vfs_residual_files"):
                    vp = vf.get("path") or ""
                    is_u = bool(vf.get("unlinked")) or vf.get("nlink") == 0
                    if is_u or vp.startswith(("memfd:", "/memfd:", "/dev/shm/")):
                        unlinked_memfd_count += 1
                        vfs_forensic_nodes[vf.get("node_name")] = vfs_forensic_nodes.get(vf.get("node_name"), 0) + 1

            procs_by_pod = {}
            for p in proc_rows:
                uid = p.get("pod_uid")
                if uid:
                    procs_by_pod.setdefault((p.get("node_name"), uid), []).append(p)

            pods_out = []
            for inv in inv_rows:
                uid = inv["pod_uid"]
                p_list = procs_by_pod.get((inv["node_name"], uid), [])
                work = [p for p in p_list if p.get("comm") != "pause"] or p_list
                workloads = []
                pod_unread = False
                pod_unlinked = False
                for p in work:
                    rk = p.get("runtime_kind") or p.get("runtime_family") or ""
                    rv = p.get("runtime_version") or ""
                    rt_tag = f" ({rk} {rv})".replace(" )", ")") if rk else ""
                    workloads.append(f"{p.get('comm') or '-'}{rt_tag}")
                    if p.get("host_pid") in unread_sock_pids:
                        pod_unread = True
                    if p.get("process_key") in unlinked_memfd_pkeys:
                        pod_unlinked = True
                if not workloads and inv.get("dead_slab_count"):
                    workloads.append(f"{inv['dead_slab_count']} SLAB dead task(s)")

                signals = []
                if inv.get("target_dump_count"):
                    signals.append(f"PodDump({inv['target_dump_count']})")
                if inv["state"] == "dead":
                    signals.append(inv.get("sandbox_status") or "SLAB_RESIDUAL")
                if pod_unread:
                    signals.append("unread_sock")
                if pod_unlinked or (inv["state"] == "dead" and vfs_forensic_nodes.get(inv["node_name"])):
                    signals.append("unlinked/memfd")

                ns = inv.get("pod_namespace") or ""
                pname = inv.get("pod_name") or "-"
                pod_label = f"{ns}/{pname}" if ns else pname
                pods_out.append({
                    **inv,
                    "pod": pod_label,
                    "workloads": ", ".join(workloads[:4]) if workloads else "-",
                    "memory_signals": ", ".join(signals) if signals else "-",
                })

            pod_counts = {
                "total": len(inv_rows),
                "target": sum(1 for r in inv_rows if r["state"] == "target"),
                "active": sum(1 for r in inv_rows if r["state"] == "active"),
                "dead": sum(1 for r in inv_rows if r["state"] == "dead"),
            }
            slab_dead_total = (
                self.db.execute("SELECT count(*) FROM slab_dead_tasks").fetchone()[0]
                if "slab_dead_tasks" in tables
                else 0
            )
            analyzed_targets = sum(1 for p in proc_rows if p.get("core_input_id") or p.get("target_id"))
            return QueryResult(
                "overview",
                self.status,
                tuple(pods_out[self.f.offset : self.f.offset + self.f.limit]),
                len(pods_out),
                self.f.offset,
                self.f.limit,
                {
                    "view": "k8s_overview",
                    "title": "Kubernetes & Memory Forensics Overview",
                    "state": "AVAILABLE",
                    "nodes": nodes,
                    "pod_counts": pod_counts,
                    "pods": pods_out[self.f.offset : self.f.offset + self.f.limit],
                    "horizontal_relations": horiz_rows,
                    "forensic_counts": {
                        "unread_sockets": unread_sockets_total,
                        "unlinked_or_memfd": unlinked_memfd_count,
                        "slab_dead_tasks": slab_dead_total,
                        "analyzed_targets": analyzed_targets,
                    },
                },
            )

        summary = self.r.summary().detail_payload
        rows = self.rows(
            "SELECT host_pid,comm,target_id,pod_name,pod_uid,match_status FROM processes ORDER BY host_pid,process_key"
        )
        return self.result(
            "Saved analysis",
            rows[self.f.offset : self.f.offset + self.f.limit],
            total=len(rows),
            fields=["host_pid", "comm", "pod_name", "target_id", "match_status"],
            payload={
                "counts": summary["counts"],
                "capabilities": self.capabilities().records,
                "inputs": summary["inputs"],
                "run": summary["run"],
                "engines": summary["engines"],
                **({"acceleration": summary["acceleration"]} if "acceleration" in summary else {}),
            },
        )

    def selected_process(self):
        value = self.f.selector or self.f.target_id
        if value is not None:
            if value.isdecimal():
                rows = self.rows("SELECT * FROM processes WHERE host_pid=?", (int(value),))
            else:
                rows = self.rows("SELECT * FROM processes WHERE target_id=? OR process_key=?", (value, value))
        else:
            rows = self.rows("SELECT * FROM processes WHERE host_pid=?", (self.f.host_pid,))
        if len(rows) > 1:
            candidates = ", ".join(f"{r.get('node_name') or '-'}:{r['process_key']}" for r in rows[:6])
            raise SDKError("ambiguous_process", f"Multiple processes match. Specify key/target_id: {candidates}")
        if not rows:
            raise SDKError("ambiguous_process", "Select one process using its PID, target ID or process key")
        if self.f.host_pid is not None and rows[0]["host_pid"] != self.f.host_pid:
            raise SDKError("conflicting_process_filter", "PID and selected process differ")
        return rows[0]

    def section_rows(self, process):
        if self.r.version >= 2:
            rows = self.rows(
                "SELECT * FROM process_sections WHERE process_key=? ORDER BY section,engine", (process["process_key"],)
            )
            rows += self.rows(
                "SELECT * FROM target_observations WHERE target_id=? ORDER BY section,engine,record_id",
                (process["target_id"],),
            )
        else:
            rows = []
            if process["detail_file"] == "details/core_metadata.json":
                rows.append(
                    {
                        "section": "execution",
                        "engine": "core",
                        "detail_file": process["detail_file"],
                        "pointer": process["json_pointer"],
                    }
                )
            else:
                rows += [
                    {
                        "section": s,
                        "engine": "kernel",
                        "detail_file": process["detail_file"],
                        "pointer": process["json_pointer"],
                    }
                    for s in SECTIONS
                ]
            if process["core_input_id"] and process["target_id"]:
                for name in ("memory", "execution"):
                    if name == "execution" and process["detail_file"] == "details/core_metadata.json":
                        continue
                    rows.append(
                        {
                            "section": name,
                            "engine": "core",
                            "detail_file": "details/core_metadata.json",
                            "pointer": "/processes/" + pointer_part(process["target_id"]),
                        }
                    )
            for name in ("code", "memfd", "isolation", "peek"):
                for r in self.rows(
                    "SELECT path FROM artifacts WHERE path LIKE ? ORDER BY path",
                    (f"%/forensics/pid_{process['host_pid']}/{name}.json",),
                ):
                    rows.append(
                        {
                            "section": "execution" if name == "peek" else name,
                            "engine": "kernel",
                            "detail_file": r["path"],
                            "pointer": "",
                        }
                    )
            for r in self.rows("SELECT path FROM artifacts WHERE path LIKE '%/terminal/analysis.json'"):
                rows.append({"section": "terminal", "engine": "kernel", "detail_file": r["path"], "pointer": ""})
        return [r for r in rows if self.f.engine is None or r["engine"] == self.f.engine]

    def section_payload(self, row, process):
        if "record_id" in row:
            return self.r.record(row["record_id"])
        data = self.r.detail(row["detail_file"], row["pointer"])
        if row["engine"] == "core" and row["section"] == "memory":
            return {"segments": data["segments"], "provenance": data["provenance"]}
        if row["pointer"] and row["section"] in SECTIONS:
            return {k: data[k] for k in SECTIONS[row["section"]] if k in data}
        if (
            not row["pointer"]
            and row["section"] in ("execution", "code", "memfd", "isolation")
            and data.get("task_address") != process["task_address"]
        ):
            raise SDKError("identity_mismatch", "Saved process inspection belongs to another task")
        if row["section"] == "terminal":
            return {"scope": "shared_capture_terminal_report", "report": data}
        return data

    def process_inventory(self, process, sections):
        """List stored observations and the indexed views a user can actually open."""
        inventory = {
            (r["section"], r["engine"]): {
                "section": r["section"], "engine": r["engine"],
                "availability": STATES.get(r.get("status"), "SAVED"), "items": None,
            } for r in sections
        }
        counts = {}

        def add(section, engine, count):
            if self.f.engine not in (None, engine):
                return
            if count or section in ("fds", "threads", "sockets"):
                counts[section] = counts.get(section, 0) + count
            if count:
                row = inventory.setdefault((section, engine), {
                    "section": section, "engine": engine, "availability": "SAVED",
                })
                row["items"] = count

        key = process["process_key"]
        add("fds", "kernel", self.db.execute(
            "SELECT count(*) FROM kernel_fds WHERE process_key=?", (key,),
        ).fetchone()[0])
        for row in self.db.execute(
            "SELECT source,count(*) FROM kernel_threads WHERE process_key=? GROUP BY source", (key,),
        ):
            source = {"kernel_task": "kernel", "core_nt_prstatus": "core"}.get(row[0])
            if source is not None:
                add("threads", source, row[1])
        if self.f.engine in (None, "kernel"):
            sockets = self.r.query(QueryFilter(
                self.r.output_dir, "sockets", host_pid=process["host_pid"], limit=1,
            ))
            add("sockets", "kernel", sockets.total)
        if self.r.version >= 2:
            target = process["target_id"] or key
            for name, table in (("objects", "runtime_objects"), ("code", "code_units")):
                for row in self.db.execute(
                    f"SELECT engine,count(*) FROM {table} WHERE target_id=? GROUP BY engine", (target,),
                ):
                    add(name, row[0], row[1])
            add("goroutines", "runtime", self.db.execute(
                "SELECT count(*) FROM goroutines WHERE target_id=?", (target,),
            ).fetchone()[0])
        return [inventory[key] for key in sorted(inventory)], counts

    def process(self):
        process = self.selected_process()
        self.target = process["target_id"] or ""
        section = self.f.section
        sections = self.section_rows(process)
        if section is None:
            inventory, counts = self.process_inventory(process, sections)
            return self.result(
                f"Process {process['host_pid']}",
                payload={
                    "process": process,
                    "sections": sections,
                    "capabilities": self.capabilities().records,
                    "counts": counts,
                },
                rows=inventory[self.f.offset : self.f.offset + self.f.limit],
                total=len(inventory),
                fields=["section", "engine", "availability", "items"],
                state=self.unavailable("process").detail_payload["state"]
                if self.f.engine and not inventory
                else "AVAILABLE",
            )
        if section == "goroutines" and self.r.version >= 2:
            obs = [r for r in sections if r["section"] == "goroutines"]
            if obs:
                return self.result(
                    "Goroutines",
                    payload={
                        "process": process,
                        "observations": [
                            {"engine": r["engine"], "evidence": r, "data": self.section_payload(r, process)}
                            for r in obs
                        ],
                    },
                )
        if section in ("fd", "fds", "threads", "sockets", "goroutines"):
            expected = "runtime" if section == "goroutines" else "kernel"
            if self.f.engine not in (None, expected, "core" if section == "threads" else expected):
                return self.unavailable(section)
            if section == "threads" and self.f.engine:
                source = "core_nt_prstatus" if self.f.engine == "core" else "kernel_task"
                args = (process["process_key"], source)
                total = self.db.execute(
                    "SELECT count(*) FROM kernel_threads WHERE process_key=? AND source=?", args
                ).fetchone()[0]
                rows = self.rows(
                    "SELECT * FROM kernel_threads WHERE process_key=? AND source=? ORDER BY tid,id LIMIT ? OFFSET ?",
                    (*args, self.f.limit, self.f.offset),
                )
                return self.result(
                    "Threads", rows, total=total, payload={"process": process}, fields=["tid", "source", "rip", "rsp"]
                )
            req = QueryFilter(
                self.r.output_dir,
                "fds" if section == "fd" else section,
                host_pid=process["host_pid"],
                target_id=None if section == "sockets" else process["target_id"],
                fd_number=self.f.fd_number,
                limit=self.f.limit,
                offset=self.f.offset,
                include_raw_detail=section == "fd",
                include_contents=section == "fd",
            )
            result = self.r.query(req)
            rows = list(result.records)
            fields = {
                "fds": ["host_pid", "fd", "kind", "path", "file_address"],
                "threads": ["tid", "source", "rip", "rsp"],
                "sockets": ["protocol", "state", "src_ip", "src_port", "dst_ip", "dst_port"],
                "goroutines": ["goid", "status_label", "top_func_name"],
            }
            return self.result(
                section.title(),
                rows,
                total=result.total,
                payload={"process": process},
                fields=fields.get(req.category, []),
                state=STATES.get(result.run_status, "NOT RUN" if result.run_status == "not_requested" else "AVAILABLE"),
            )
        if section == "objects":
            return self.object_list(process)
        if section == "code":
            return self.code_list(process)
        selected = [r for r in sections if r["section"] == section]
        if not selected:
            return self.unavailable(section)
        return self.result(
            section.title(),
            payload={
                "process": process,
                "observations": [
                    {"engine": r["engine"], "evidence": r, "data": self.section_payload(r, process)}
                    for r in selected[self.f.offset:self.f.offset + self.f.limit]
                ],
            },
            total=len(selected),
        )

    def resource_rows(self):
        if self.r.version >= 2:
            return self.rows("SELECT * FROM resources ORDER BY rowid")
        resources = {}
        for row in self.rows("SELECT * FROM kernel_fds ORDER BY id"):
            key = (row["detail_file"], row["file_address"])
            if key not in resources:
                resources[key] = {
                    "resource_id": "r" + str(len(resources) + 1),
                    "engine": "kernel",
                    "label": row["path"],
                    **{k: row[k] for k in ("kind", "file_address", "inode_address", "detail_file", "json_pointer")},
                }
        return list(resources.values())

    def resource(self):
        if self.f.engine not in (None, "kernel"):
            return self.unavailable("resources")
        if self.f.selector and self.f.selector.startswith("file:"):
            from .recovery import file_contents

            row = self.db.execute(
                "SELECT * FROM kernel_files_dcache WHERE file_id=?", (self.f.selector[5:],)
            ).fetchone()
            if row is None:
                raise SDKError("unknown_resource", "Unknown saved file ID")
            if self.r.version >= 2:
                data = self.r.record(self.f.selector)
            else:
                with self.r.artifact(row["detail_file"]).open("rb") as stream:
                    stream.seek(row["byte_offset"])
                    import json

                    data = json.loads(stream.read(row["byte_length"]))
            links = (
                self.rows(
                    "SELECT * FROM evidence_links WHERE source_id=? OR target_id=? ORDER BY link_id",
                    (self.f.selector, self.f.selector),
                )
                if self.r.version >= 2
                else []
            )
            return self.result(
                self.f.selector,
                payload={
                    "observations": [
                        {
                            "engine": "kernel",
                            "data": data,
                            "evidence": {"detail_file": row["detail_file"], "scope": "node_file_catalog"},
                        }
                    ],
                    "links": links,
                    "saved_content": file_contents(self.r, row["detail_file"], data),
                },
            )
        rows = self.resource_rows()
        if self.f.selector is None:
            return self.result(
                "Resources",
                rows[self.f.offset : self.f.offset + self.f.limit],
                total=len(rows),
                fields=["resource_id", "kind", "label", "file_address"],
            )
        selected = [r for r in rows if r["resource_id"] == self.f.selector]
        if len(selected) != 1:
            raise SDKError("unknown_resource", "Select a resource ID from show resource")
        resource = selected[0]
        owners = self.rows(
            "SELECT * FROM kernel_fds WHERE detail_file=? AND file_address=? ORDER BY host_pid,fd,id",
            (resource["detail_file"], resource["file_address"]),
        )
        from kernel_analyzer.relations.process_output import resolve_file

        data = self.r.detail(resource["detail_file"])
        observations = [
            {
                "engine": "kernel",
                "pid": row["host_pid"],
                "fd": row["fd"],
                "evidence": {k: row[k] for k in ("detail_file", "json_pointer", "binding_pointer")},
                "data": resolve_file(data, pointer(data, row["json_pointer"]), pid=row["host_pid"]),
            }
            for row in owners
        ]
        links = (
            self.rows(
                "SELECT * FROM evidence_links WHERE source_id=? OR target_id=? ORDER BY link_id",
                (resource["resource_id"], resource["resource_id"]),
            )
            if self.r.version >= 2
            else []
        )
        return self.result(
            resource["resource_id"],
            owners,
            fields=["host_pid", "fd", "path", "file_address"],
            payload={"resource": resource, "observations": observations, "links": links},
        )

    def units(self, process=None, *, paged=False):
        if self.r.version >= 2:
            clauses, args = [], []
            for key, value in (
                ("engine", self.f.engine),
                ("target_id", (process["target_id"] or process["process_key"]) if process else None),
                ("unit_id", self.f.selector if self.f.category == "code" else None),
            ):
                if value is not None:
                    clauses.append(key + "=?")
                    args.append(value)
            where = " WHERE " + " AND ".join(clauses) if clauses else ""
            if paged:
                self.unit_total = self.db.execute("SELECT count(*) FROM code_units" + where, args).fetchone()[0]
            sql = "SELECT * FROM code_units" + where + " ORDER BY engine,target_id,name,unit_id"
            return self.rows(
                sql + (" LIMIT ? OFFSET ?" if paged else ""), (*args, self.f.limit, self.f.offset) if paged else args
            )
        else:
            rows = []
            for proc in self.rows("SELECT * FROM processes ORDER BY host_pid,process_key"):
                for section in self.section_rows(proc):
                    if section["section"] == "code":
                        rows.append(
                            {
                                "unit_id": "k" + str(proc["host_pid"]) + ":" + proc["process_key"].split(":")[-1],
                                "engine": "kernel",
                                "target_id": proc["target_id"] or proc["process_key"],
                                "name": proc["comm"],
                                "kind": "region_inspection",
                                "legacy_section": section,
                                "process": proc,
                            }
                        )
        rows = [
            r
            for r in rows
            if (self.f.engine is None or r["engine"] == self.f.engine)
            and (process is None or r["target_id"] == (process["target_id"] or process["process_key"]))
        ]
        self.unit_total = len(rows)
        return rows[self.f.offset : self.f.offset + self.f.limit] if paged else rows

    def code_list(self, process=None):
        all_units = self.units(process, paged=False)
        if not all_units and self.f.engine == "runtime":
            return self.unavailable("code")
        pmap = self._proc_map()
        filtered = []
        hidden_boilerplate = 0
        for r in all_units:
            p = pmap.get(r.get("target_id"))
            rk = (p or {}).get("runtime_kind") or (
                "go" if ":function:0x" in str(r.get("unit_id") or "") else None
            )
            name = r.get("name")
            if not self.f.show_all:
                if r.get("kind") == "region_inspection" and self.f.engine != "kernel":
                    hidden_boilerplate += 1
                    continue
                if process is None and (p or {}).get("comm") == "pause" and str(name or "").startswith("sub_"):
                    hidden_boilerplate += 1
                    continue
                if is_boilerplate_symbol(name, rk):
                    hidden_boilerplate += 1
                    continue
            label = f"{p['comm']} (pid={p['host_pid']})" if p else (r.get("target_id") or "-")
            filtered.append({**r, "process_label": label})
        paged = filtered[self.f.offset : self.f.offset + self.f.limit]
        return self.result(
            "Code",
            paged,
            total=len(filtered),
            fields=["unit_id", "process_label", "name", "kind"],
            payload={
                **({"process": process} if process is not None else {}),
                "hidden_boilerplate": hidden_boilerplate,
                "show_all": self.f.show_all,
            },
        )

    def code(self):
        if self.f.selector is None:
            return self.code_list()
        selected = [r for r in self.units() if r["unit_id"] == self.f.selector]
        if not selected:
            raise SDKError("unknown_code_unit", "Select an ID from show code")
        unit = selected[0]
        total = 0
        if self.r.version >= 2:
            reps = self.rows(
                "SELECT * FROM code_representations WHERE unit_id=? ORDER BY representation_id", (unit["unit_id"],)
            )
            kinds = {
                "asm": "disassembly",
                "source": "captured_source",
                "pseudo": "pseudocode",
                "bytes": "machine_code",
                "bytecode": "bytecode",
                "control_flow": "control_flow",
            }
            if self.f.section not in (None, "evidence", "bytes"):
                reps = [r for r in reps if r["kind"] == kinds.get(self.f.section, self.f.section)]
            if self.f.section == "bytes":
                captured = [r for r in reps if r["kind"] in ("machine_code", "bytecode")]
                reps = captured or reps  # Older adapters attached blob IDs to other representations.
            total = len(reps)
            reps = reps[self.f.offset:self.f.offset + self.f.limit]
            observations = []
            for rep in reps:
                data = self.r.record(rep["record_id"])
                if self.f.section == "bytes":
                    if not isinstance(data, dict):
                        continue
                    if "blob_ids" in data:
                        data = {
                            "saved_blobs": [self.r.blob(b) for b in data["blob_ids"]],
                            **{k: data[k] for k in ("gaps", "unprocessed") if k in data},
                        }
                    elif "component" not in data or rep["kind"] not in ("machine_code", "bytecode"):
                        continue
                elif self.f.section == "evidence" and isinstance(data, dict):
                    data = {k: v for k, v in data.items() if k != "text"}
                evidence = self.rows("SELECT * FROM record_refs WHERE record_id=?", (rep["record_id"],))[0]
                observations.append({"representation": rep, "data": data, "evidence": evidence})
        else:
            observations = (
                [
                    {
                        "data": self.section_payload(unit["legacy_section"], unit["process"]),
                        "evidence": unit["legacy_section"],
                    }
                ]
                if self.f.section in (None, "evidence", "region_inspection")
                else []
            )
        links = (
            self.rows(
                "SELECT * FROM evidence_links WHERE source_id=? OR target_id=? ORDER BY link_id",
                (unit["unit_id"], unit["unit_id"]),
            )
            if self.r.version >= 2
            else []
        )
        ranges = (
            self.rows("SELECT * FROM code_ranges WHERE unit_id=? ORDER BY ordinal", (unit["unit_id"],))
            if self.r.version >= 2
            else []
        )
        for row in ranges:
            for field in ("start_addr", "end_addr"):
                row[field] = hex(int.from_bytes(row[field], "big"))
        return self.result(
            "Code " + unit["unit_id"],
            payload={"unit": unit, "observations": observations, "links": links, "ranges": ranges},
            state="AVAILABLE" if observations else "NOT SAVED",
            total=total if self.r.version >= 2 else len(observations),
        )

    def object_list(self, process=None):
        if self.r.version < 2 or self.f.engine not in (None, "runtime"):
            return self.unavailable("objects")
        pmap = self._proc_map()

        if self.f.selector and process is None:
            rows = self.rows(
                "SELECT * FROM runtime_objects WHERE engine='runtime' AND object_id=?",
                (self.f.selector,),
            )
            if not rows:
                raise SDKError("unknown_object", "Unknown saved object ID")
            row = rows[0]
            row["address"] = hex(int.from_bytes(row["address"], "big"))
            p = pmap.get(row.get("target_id"))
            row["process_label"] = f"{p['comm']} (pid={p['host_pid']})" if p else (row.get("target_id") or "-")
            rec = self.r.record(row["record_id"])
            view_texts = None
            if (
                isinstance(rec, dict)
                and isinstance((rec.get("fields") or {}).get("members"), list)
                and row.get("target_id")
            ):
                str_recs = []
                for sr in self.rows(
                    "SELECT record_id FROM runtime_objects "
                    "WHERE engine='runtime' AND target_id=? AND type_name IN ('string', '*string')",
                    (row["target_id"],),
                ):
                    if sr.get("record_id"):
                        try:
                            str_recs.append(self.r.record(sr["record_id"]))
                        except SDKError:
                            pass
                view_texts = build_view_text_map(str_recs)
            val_sum, _ = summarize_runtime_object(row, rec, view_texts=view_texts)
            row["value_summary"] = val_sum
            links = self.rows(
                "SELECT * FROM evidence_links WHERE source_id=? OR target_id=? ORDER BY link_id",
                (self.f.selector, self.f.selector),
            )
            return self.result(
                "Objects",
                [row],
                total=1,
                fields=["object_id", "process_label", "type_name", "value_summary", "address"],
                payload={
                    "links": links,
                    "observations": [{"engine": "runtime", "data": rec}],
                },
            )

        clauses, args = ["engine='runtime'"], []
        if process is not None:
            clauses.append("target_id=?")
            args.append(process["target_id"] or "")
        elif self.f.selector:
            clauses.append("object_id=?")
            args.append(self.f.selector)
        where = " WHERE " + " AND ".join(clauses)
        raw_total = self.db.execute("SELECT count(*) FROM runtime_objects" + where, args).fetchone()[0]
        if not raw_total:
            return self.unavailable("objects")
        raw_rows = self.rows(
            "SELECT * FROM runtime_objects" + where + " ORDER BY object_id LIMIT 5000",
            args,
        )
        loaded_recs: list[tuple[dict, dict | None]] = []
        for row in raw_rows:
            rec = None
            if row.get("record_id"):
                try:
                    rec = self.r.record(row["record_id"])
                except SDKError:
                    rec = None
            loaded_recs.append((row, rec))
        view_texts = build_view_text_map([rec for _, rec in loaded_recs])
        filtered = []
        hidden_boilerplate = 0
        for row, rec in loaded_recs:
            val_sum, is_bp = summarize_runtime_object(row, rec, view_texts=view_texts)
            if not self.f.show_all and is_bp:
                hidden_boilerplate += 1
                continue
            p = pmap.get(row.get("target_id"))
            row["address"] = hex(int.from_bytes(row["address"], "big"))
            row["process_label"] = f"{p['comm']} (pid={p['host_pid']})" if p else (row.get("target_id") or "-")
            row["value_summary"] = val_sum
            filtered.append(row)

        paged = filtered[self.f.offset : self.f.offset + self.f.limit]
        return self.result(
            "Objects",
            paged,
            total=len(filtered),
            fields=["object_id", "process_label", "type_name", "value_summary", "address"],
            payload={
                **({"process": process} if process is not None else {}),
                "hidden_boilerplate": hidden_boilerplate,
                "show_all": self.f.show_all,
            },
        )

    def objects(self):
        return self.object_list()

    def find(self):
        text = self.f.search_text
        if not isinstance(text, str) or not 1 <= len(text) <= 256:
            raise SDKError("invalid_search", "Enter 1..256 characters")
        folded = text.casefold()
        self.db.create_function("search_fold", 1, lambda value: (value or "").casefold(), deterministic=True)
        rows, total = [], 0

        def sql_group(table, columns, where, args, order, convert):
            nonlocal total
            count = self.db.execute("SELECT count(*) FROM " + table + " WHERE " + where, args).fetchone()[0]
            # Apply one window across categories. Large matches remain in SQLite;
            # only the requested page is converted to Python dictionaries.
            offset = max(0, self.f.offset - total)
            remaining = self.f.limit - len(rows)
            if offset < count and remaining > 0:
                selected = self.rows(
                    "SELECT " + columns + " FROM " + table + " WHERE " + where
                    + " ORDER BY " + order + " LIMIT ? OFFSET ?", (*args, remaining, offset),
                )
                rows.extend(convert(row) for row in selected)
            total += count

        def legacy_group(values):
            nonlocal total
            offset = max(0, self.f.offset - total)
            rows.extend(values[offset:offset + self.f.limit - len(rows)])
            total += len(values)

        if self.f.engine in (None, "kernel", "core"):
            sql_group(
                "processes", "target_id,process_key,comm,host_pid",
                "instr(search_fold(comm),?)>0 OR instr(search_fold(pod_name),?)>0 "
                "OR instr(search_fold(container_name),?)>0", (folded,) * 3, "host_pid,process_key",
                lambda r: {"kind": "process", "id": r["target_id"] or r["process_key"],
                           "label": f"{r['comm']} (PID {r['host_pid']})", "engine": "core/kernel"},
            )
        if self.f.engine in (None, "kernel"):
            if self.r.version >= 2:
                sql_group(
                    "resources", "resource_id,label", "instr(search_fold(label),?)>0", (folded,), "rowid",
                    lambda r: {"kind": "resource", "id": r["resource_id"], "label": r["label"], "engine": "kernel"},
                )
            else:
                legacy_group([
                    {"kind": "resource", "id": r["resource_id"], "label": r["label"], "engine": "kernel"}
                    for r in self.resource_rows() if folded in (r["label"] or "").casefold()
                ])
            sql_group(
                "kernel_files_dcache", "file_id,path", "instr(search_fold(path),?)>0", (folded,),
                "CAST(file_id AS INTEGER)",
                lambda r: {"kind": "file", "id": "file:" + r["file_id"], "label": r["path"], "engine": "kernel"},
            )
        if self.r.version >= 2:
            where, args = "instr(search_fold(name),?)>0", [folded]
            if self.f.engine is not None:
                where += " AND engine=?"
                args.append(self.f.engine)
            sql_group(
                "code_units", "unit_id,name,engine", where, args, "engine,target_id,name,unit_id",
                lambda r: {"kind": "code", "id": r["unit_id"], "label": r["name"], "engine": r["engine"]},
            )
        else:
            legacy_group([
                {"kind": "code", "id": r["unit_id"], "label": r["name"], "engine": r["engine"]}
                for r in self.units() if folded in (r["name"] or "").casefold()
            ])
        if self.r.version >= 2 and self.f.engine in (None, "runtime"):
            sql_group(
                "runtime_objects", "object_id,type_name",
                "instr(search_fold(type_name),?)>0 OR instr(search_fold(object_id),?)>0", (folded,) * 2,
                "object_id", lambda r: {"kind": "object", "id": r["object_id"],
                                       "label": f"{r['type_name']} ({r['object_id']})", "engine": "runtime"},
            )
        return self.result(
            "Find " + text, rows, total=total, fields=["kind", "id", "engine", "label"],
            state="AVAILABLE" if total else "NO MATCH",
        )
