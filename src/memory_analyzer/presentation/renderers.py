"""Terminal rendering preserves evidence values and escapes terminal controls."""

import json
import unicodedata
from pathlib import Path

from ..sdk.util import jsonable
from .terminal import (
    badge,
    banner,
    diagnostic_message,
    duration,
    execution_state,
    marker,
    paint,
    rule,
    safe_text,
    section_title,
)


def render_json(result):
    return json.dumps(jsonable(result), ensure_ascii=False, indent=2, allow_nan=False)


def table(rows, fields, *, color=False):
    def width(text):
        return sum(2 if unicodedata.east_asian_width(c) in ("F", "W") else 1 for c in text)

    body = [
        [
            badge(row.get(k)) if k in ("status", "match_status", "run_status") else safe_text(row.get(k))
            for k, _ in fields
        ]
        for row in rows
    ]
    # Only table previews are shortened. --detail/--json preserve stored values.
    body = [[v[:69] + "…" if len(v) > 70 else v for v in row] for row in body]
    headings = [label for _, label in fields]
    widths = [max([width(headings[i]), *(width(row[i]) for row in body)]) for i in range(len(fields))]

    def line(row, original=None):
        cells = []
        for i, value in enumerate(row):
            cell = value + " " * (widths[i] - width(value))
            if original is None:
                cell = paint(cell, "cyan", color)
            elif fields[i][0] in ("status", "match_status", "run_status"):
                cell = badge(original.get(fields[i][0]), color) + " " * (widths[i] - width(value))
            cells.append(cell)
        return "  ".join(cells).rstrip()

    rule = paint("─" * (sum(widths) + 2 * (len(fields) - 1)), "muted", color)
    return "\n".join([line(headings), rule, *[line(r, original) for r, original in zip(body, rows)]])


FIELDS = {
    "processes": [
        ("host_pid", "PID"),
        ("starttime_ticks", "START TICKS"),
        ("comm", "NAME"),
        ("target_id", "TARGET"),
        ("match_status", "IDENTITY"),
    ],
    "fds": [("host_pid", "PID"), ("fd", "FD"), ("kind", "TYPE"), ("path", "PATH"), ("file_address", "FILE ADDRESS")],
    "sockets": [
        ("protocol", "PROTOCOL"),
        ("state", "STATUS"),
        ("src_ip", "LOCAL IP"),
        ("src_port", "PORT"),
        ("dst_ip", "REMOTE IP"),
        ("dst_port", "PORT"),
        ("owner_pids_json", "PID"),
    ],
    "files": [
        ("file_id", "ID"),
        ("status", "STATUS"),
        ("size_bytes", "SIZE"),
        ("cached_bytes", "AVAILABLE"),
        ("path", "PATH"),
    ],
    "threads": [("tid", "TID"), ("source", "SOURCE"), ("rip", "INSTRUCTION POINTER"), ("rsp", "STACK POINTER")],
    "printk": [("seq", "SEQ"), ("ts_nsec", "KERNEL TIME (ns)"), ("level", "LEVEL"), ("message", "MESSAGE")],
    "goroutines": [
        ("target_id", "TARGET"),
        ("goid", "GOROUTINE"),
        ("status_label", "STATUS"),
        ("top_func_name", "TOP FUNCTION"),
    ],
    "diagnostics": [("engine_name", "ENGINE"), ("severity", "TYPE"), ("code", "CODE"), ("message", "MESSAGE")],
    "artifacts": [("kind", "TYPE"), ("size_bytes", "SIZE"), ("path", "PATH")],
    "memory_reads": [
        ("input_id", "INPUT"),
        ("address_space", "ADDRESS SPACE"),
        ("address", "ADDRESS"),
        ("length", "BYTES"),
        ("status", "STATUS"),
    ],
}


MODULE_NAMES = {
    "relations": "Process & resources",
    "network": "Network",
    "files": "File recovery",
    "terminal": "Terminal",
    "printk": "Kernel log",
    "forensics": "Process memory",
}


def engine_rows(payload):
    rows = []
    for engine in payload.get("engines", []):
        if engine["engine_name"] == "kernel" and payload.get("kernel_modules"):
            for name, module in payload["kernel_modules"].items():
                if name == "identity":
                    continue
                errors = bool(module.get("errors") or module.get("error"))
                rows.append(
                    {"engine_name": MODULE_NAMES.get(name, name), "status": execution_state(module["status"], errors)}
                )
        else:
            rows.append(
                {
                    "engine_name": engine["engine_name"].capitalize(),
                    "status": execution_state(engine["status"], engine.get("error_count", 0)),
                }
            )
    return rows


def _format_proc_runtime(proc: dict, *, dead_task: bool = False, color: bool = False) -> str:
    if dead_task:
        return paint(f"{safe_text(proc.get('runtime_kind') or 'EXIT_DEAD')} · SLAB", "red", color)
    if proc.get("has_core"):
        rk = str(proc.get("runtime_kind") or "-").lower()
        ver = proc.get("runtime_version")
        rt_head = f"{rk} ({ver})" if ver and ver != "-" else rk
        parts = [rt_head, "PodDump"]
        if proc.get("goroutines"):
            parts.append(f"{proc['goroutines']} goroutines")
        if proc.get("tokio_tasks"):
            parts.append(f"{proc['tokio_tasks']} tokio tasks")
        if proc.get("objects"):
            parts.append(f"{proc['objects']} objs")
        if proc.get("functions"):
            parts.append(f"{proc['functions']} funcs")
        tone = "bright_yellow" if rk == "unsupported" else "bright_green"
        return paint(" · ".join(safe_text(p) for p in parts), tone, color)
    return paint("kernel-only", "muted", color)


def render_analysis(data, color=False, summary=None, elapsed=None):
    payload = (summary or {}).get("detail_payload", {})
    errors = sum(e.get("error_count", 0) for e in payload.get("engines", []))
    errors += sum(e["status"] == "failed" for e in data["engines"])
    state = execution_state(data["status"], errors)
    tone = "green" if state == "FINISHED" else "red" if state == "FAILED" else "yellow"
    output = Path(data["output_dir"])
    if output.is_relative_to(Path.cwd()):
        output = output.relative_to(Path.cwd())

    lines = [
        rule(color),
        marker("+" if state == "FINISHED" else "!", tone, color)
        + " "
        + paint("ANALYSIS " + state, tone, color)
        + (paint("  " + duration(elapsed), "muted", color) if elapsed is not None else "")
        + paint("  ·  Results: ", "muted", color)
        + paint(safe_text(output), "cyan", color),
    ]

    for row in engine_rows(payload or data):
        if row["status"] not in ("FINISHED", "NOT REQUESTED"):
            lines.append("  " + safe_text(row["engine_name"]) + "  " + badge(row["status"], color))

    cnodes = payload.get("capture_nodes") or []
    cman = payload.get("cluster_manifest") or {}
    dur_by_node = {
        n.get("node_name"): n.get("elapsed_seconds")
        for n in cman.get("nodes", [])
        if isinstance(n, dict)
    }
    node_meta = {n.get("node_name"): n for n in cnodes if n.get("node_name")}
    pod_tree = payload.get("pod_runtime_tree") or []

    pods_by_node = {}
    for pod in pod_tree:
        pods_by_node.setdefault(pod.get("node_name") or "-", []).append(pod)
    for nname in node_meta:
        pods_by_node.setdefault(nname, [])

    state_rank = {"target": 0, "active": 1, "dead": 2}
    if pods_by_node:
        lines.extend(["", section_title("WORKLOAD_HIERARCHY", "", color)])
        for nname in sorted(pods_by_node):
            meta = node_meta.get(nname) or {}
            krel = meta.get("kernel_release") or "-"
            pol = meta.get("capture_policy") or "-"
            dur = dur_by_node.get(nname)
            dur_txt = f" · {dur:.1f}s" if dur is not None else ""
            node_pods = sorted(
                pods_by_node[nname],
                key=lambda p: (
                    state_rank.get(str(p.get("state") or "active"), 3),
                    str(p.get("pod_namespace") or ""),
                    str(p.get("pod_name") or ""),
                    str(p.get("pod_uid") or ""),
                ),
            )
            lines.append(
                f"  {paint('Node ' + safe_text(nname), 'bold', color)}"
                + paint(f"  kernel={safe_text(krel)} · policy={safe_text(pol)}{dur_txt}", "muted", color)
            )
            if not node_pods:
                lines.append("    └─ (no pods discovered)")
                continue
            for p_idx, pod in enumerate(node_pods):
                p_last = p_idx == len(node_pods) - 1
                p_conn = "└─ " if p_last else "├─ "
                p_indent = "       " if p_last else "    │  "
                ns = pod.get("pod_namespace") or ""
                pname = pod.get("pod_name") or "(unnamed)"
                plabel = f"{ns}/{pname}" if ns else pname
                st_badge = badge(str(pod.get("state") or "active").upper(), color)
                extras = [f"uid={safe_text(pod.get('pod_uid'))}"]
                if pod.get("pod_ip"):
                    extras.append(f"ip={safe_text(pod['pod_ip'])}")
                if pod.get("pause_pid"):
                    extras.append(f"pause_pid={pod['pause_pid']}")
                if pod.get("death_cause"):
                    extras.append(f"cause={safe_text(pod['death_cause'])}")
                lines.append(
                    f"    {p_conn}Pod {paint(safe_text(plabel), 'bright_white', color)}  [{st_badge}]  "
                    + paint(" · ".join(extras), "muted", color)
                )
                conts = pod.get("containers") or []
                for c_idx, cont in enumerate(conts):
                    c_last = c_idx == len(conts) - 1
                    c_conn = "└─ " if c_last else "├─ "
                    c_indent = "   " if c_last else "│  "
                    cname = cont.get("container_name")
                    cid = cont.get("container_id")
                    if cname and cid and cid != "-":
                        clabel = f"{cname} ({cid})"
                    else:
                        clabel = cname or (cid if cid not in (None, "-") else "sandbox")
                    if cont.get("slab_residual") and not cont.get("processes"):
                        lines.append(
                            f"{p_indent}{c_conn}Container {safe_text(clabel)}  "
                            + paint("terminated · SLAB residual", "red", color)
                        )
                        continue
                    lines.append(f"{p_indent}{c_conn}Container {safe_text(clabel)}")
                    procs = cont.get("processes") or []
                    for pr_idx, proc in enumerate(procs):
                        pr_conn = "└─ " if pr_idx == len(procs) - 1 else "├─ "
                        rt_txt = _format_proc_runtime(
                            proc, dead_task=bool(cont.get("dead_task")), color=color
                        )
                        lines.append(
                            f"{p_indent}{c_indent}{pr_conn}PID {proc.get('host_pid')}  "
                            f"{safe_text(proc.get('comm'))}  {rt_txt}"
                        )

    return "\n".join(lines)


def render_process_tree(records, *, color=False):
    if not records:
        return ["  No matching processes."]
    lines = []
    by_node = {}
    for r in records:
        by_node.setdefault(r.get("node_name") or "-", []).append(r)

    for nname in sorted(by_node):
        lines.append(paint(f"Node {safe_text(nname)}", "section_header", color))
        by_pod = {}
        for r in by_node[nname]:
            pod_key = (
                0 if r.get("pod_uid") else 1,
                r.get("pod_namespace") or "",
                r.get("pod_name") or "",
                r.get("pod_uid") or "",
            )
            by_pod.setdefault(pod_key, []).append(r)

        pod_keys = sorted(by_pod)
        for pk_idx, pkey in enumerate(pod_keys):
            is_host, ns, pname, uid = pkey
            group = sorted(by_pod[pkey], key=lambda item: (item.get("host_pid") or 0, item.get("process_key") or ""))
            if is_host:
                pod_title = paint("Host System", "muted", color)
            else:
                name_part = f"{ns}/{pname}" if ns and pname else (pname or uid[:12])
                pod_title = paint(f"Pod {safe_text(name_part)}", "bright_white", color) + paint(
                    f" ({safe_text(uid[:12])})", "muted", color
                )
            lines.append("  " + pod_title)

            pid_set = {p["host_pid"] for p in group if p.get("host_pid") is not None}
            children = {}
            roots = []
            for p in group:
                pid = p.get("host_pid")
                ppid = p.get("ppid")
                if ppid is None or ppid not in pid_set or ppid == pid:
                    roots.append(p)
                else:
                    children.setdefault(ppid, []).append(p)

            visited = set()

            def _emit(proc, prefix, is_last, seen=visited, child_map=children):
                visit_key = (proc.get("process_key"), proc.get("host_pid"))
                if visit_key in seen:
                    return
                seen.add(visit_key)
                conn = "└─ " if is_last else "├─ "
                cname = proc.get("container_name") or (
                    (proc.get("container_id") or "")[:12] if proc.get("container_id") else ""
                )
                rt = (
                    proc.get("runtime_kind")
                    or proc.get("runtime_family")
                    or ("kernel" if not proc.get("core_input_id") else "pending")
                )
                ver = proc.get("runtime_version") or ""
                rt_str = f"{rt} {ver}".strip()
                tone = (
                    "bright_green"
                    if proc.get("core_input_id")
                    else ("bright_yellow" if rt == "unsupported" else "muted")
                )
                c_part = paint(f"  [{safe_text(cname)}]", "cyan", color) if cname else ""
                lines.append(
                    f"{prefix}{conn}PID {proc.get('host_pid')}  "
                    + paint(safe_text(proc.get("comm")), "bold", color)
                    + c_part
                    + "  "
                    + paint(f"[{safe_text(rt_str)}]", tone, color)
                )
                kids = child_map.get(proc.get("host_pid"), [])
                next_prefix = prefix + ("   " if is_last else "│  ")
                for idx, kid in enumerate(kids):
                    _emit(kid, next_prefix, idx == len(kids) - 1, seen=seen, child_map=child_map)

            for r_idx, root in enumerate(roots):
                _emit(root, "    ", r_idx == len(roots) - 1)
            if pk_idx < len(pod_keys) - 1:
                lines.append("")
    return lines


def render_read(data, color=False):
    request = data["request"]

    def missing_state(extent):
        return {
            "excluded_by_poddump_coverage": "NOT CAPTURED",
            "page_table_not_collected": "NOT CAPTURED",
            "not_in_lime_ranges": "NOT CAPTURED"
            if extent.get("detail") in ("policy_excluded", "unavailable", "unprocessed")
            else "NOT IN DUMP",
            "not_in_core_pt_load": "NOT IN CORE",
            "page_not_present": "NOT MAPPED",
        }.get(extent["reason"], "READ ERROR")

    unavailable = [{**extent, "availability": missing_state(extent)} for extent in data["missing"]]
    states = {extent["availability"] for extent in unavailable}
    state = (
        "READ ERROR"
        if "READ ERROR" in states
        else "FINISHED"
        if data["extents"] or not states
        else next(iter(states))
        if len(states) == 1
        else "NOT AVAILABLE"
    )
    lines = [
        banner(color),
        "",
        "MEMORY READ  "
        + paint(state, "red" if state == "READ ERROR" else "green" if state == "FINISHED" else "yellow", color),
        f"Input     {safe_text(request['input_id'])}",
        f"Space     {safe_text(request['address_space'])}",
        f"Address   {hex(request['address'])}  |  Requested {request['length']} bytes",
        "",
    ]
    recovered = sum(e["length"] for e in data["extents"])
    lines.append(f"Recovered {recovered} bytes  |  Missing {sum(e['length'] for e in data['missing'])} bytes")
    budget = 256
    for extent in data["extents"]:
        raw = bytes.fromhex(extent["data"])[:budget]
        if not raw:
            break
        lines.append(
            paint(
                f"Source {safe_text(extent['source_input_id'])}  |  File offset {hex(extent['source_file_offset'])}",
                "muted",
                color,
            )
        )
        for offset in range(0, len(raw), 16):
            chunk = raw[offset : offset + 16]
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"  {extent['address'] + offset:016x}  {chunk.hex(' '):47}  {text}")
        budget -= len(raw)
    if recovered > 256:
        lines.append("Preview limited to 256 bytes. Use --json for the full saved read.")
    if data["missing"]:
        lines += [
            "",
            table(
                unavailable,
                [("address", "ADDRESS"), ("length", "BYTES"), ("availability", "AVAILABILITY")],
                color=color,
            ),
        ]
    return "\n".join(lines)


def render(result, *, tree=False, detail=False, color=False, summary=None, elapsed=None):
    data = jsonable(result)
    dp = data.get("detail_payload")
    if isinstance(dp, dict):
        view = dp.get("view")
        if view in ("browse", "k8s_overview"):
            from .browse import render_browse

            return render_browse(data, color=color)
        if view in ("k8s_pods", "k8s_pod_detail", "k8s_nodes", "k8s_between", "k8s_net", "k8s_files", "k8s_timeline"):
            from .pods import (
                render_between,
                render_files_k8s,
                render_net,
                render_nodes,
                render_pod_detail,
                render_pods_inventory,
                render_timeline,
            )

            if view == "k8s_pods":
                return render_pods_inventory(data, color=color)
            if view == "k8s_pod_detail":
                return render_pod_detail(data, detail=detail, color=color)
            if view == "k8s_nodes":
                return render_nodes(data, color=color)
            if view == "k8s_between":
                return render_between(data, color=color)
            if view == "k8s_net":
                return render_net(data, color=color)
            if view == "k8s_files":
                return render_files_k8s(data, color=color)
            return render_timeline(data, color=color)
    if "run_status" not in data:
        if "output_dir" in data and "engines" in data:
            return render_analysis(data, color, jsonable(summary) if summary is not None else None, elapsed)
        if "request" in data and "extents" in data:
            return render_read(data, color)
        return render_json(result)
    lines = [
        paint("KKUDROK · " + data["category"].upper().replace("_", " "), "cyan", color)
        + "  "
        + badge(data["run_status"], color),
        rule(color),
        "",
    ]
    if data["category"] == "summary" and data.get("detail_payload", {}).get("run"):
        payload = data["detail_payload"]
        lines += [
            f"Run       {safe_text(payload['run']['run_id'])}",
            "Integrity "
            + paint(
                "VERIFIED" if payload["run"]["post_analysis_hash_verified"] else "NOT VERIFIED",
                "green" if payload["run"]["post_analysis_hash_verified"] else "yellow",
                color,
            ),
            "",
            table(
                engine_rows(payload),
                [
                    ("engine_name", "ENGINE"),
                    ("status", "STATE"),
                ],
                color=color,
            ),
            "",
            paint("STORED RECORDS", "muted", color),
        ]
        metrics = [(k.upper(), f"{v:,}") for k, v in payload["counts"].items() if k not in ("diagnostics", "artifacts")]
        for i in range(0, len(metrics), 3):
            lines.append("   ".join(f"{name:<13} {value:>8}" for name, value in metrics[i : i + 3]))
    elif tree and data["category"] == "processes":
        lines.extend(render_process_tree(data["records"], color=color))
    elif data["category"] == "sockets":
        from .recovery import SOCKET_FIELDS, saved_contents, socket_rows

        lines.append(table(socket_rows(data["records"]), SOCKET_FIELDS, color=color))
        if detail:
            for row in data["records"]:
                lines += ["", f"Socket {row['id']}  {safe_text(row['sock_address'])}",
                          "Source  " + safe_text(row["detail_file"]) + "#" + safe_text(row["json_pointer"])]
                if row.get("saved_content"):
                    lines.extend(saved_contents(row["saved_content"], color))
                elif row.get("detail_payload"):
                    from .browse import preview

                    lines.extend(preview(row["detail_payload"]))
    elif data["category"] == "files" and any("saved_content" in r for r in data["records"]):
        from .recovery import file_detail

        for row in data["records"]:
            lines += ["", *file_detail(row["detail_payload"], row["saved_content"], color, selector="file:" + row["file_id"])]
    elif detail or data["category"] not in FIELDS:
        lines.append(render_json(result))
    else:
        rows = data["records"]
        if data["category"] == "diagnostics":
            rows = [{**r, "message": diagnostic_message(r)} for r in rows]
        lines.append(table(rows, FIELDS[data["category"]], color=color))
    if data["category"] not in ("summary", "raw_pointer", "address"):
        lines.append(
            paint(
                f"\nShowing {len(data['records']):,} of {data['total']:,} records  |  Offset {data['offset']}",
                "muted",
                color,
            )
        )
    return "\n".join(lines)
