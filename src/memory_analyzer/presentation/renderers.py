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

    k8s = payload.get("k8s_counts") or {}
    if k8s.get("pods_total"):
        lines.append(
            "  "
            + paint("Pods: ", "muted", color)
            + paint(f"target={k8s.get('pods_target', 0)}", "bright_cyan", color)
            + paint(" · ", "muted", color)
            + paint(f"active={k8s.get('pods_active', 0)}", "bright_green", color)
            + paint(" · ", "muted", color)
            + paint(f"dead={k8s.get('pods_dead', 0)}", "red", color)
        )

    nodes = payload.get("node_pod_overview") or []
    if nodes:
        state_colors = {
            "target": "bright_cyan",
            "active": "bright_green",
            "dead": "red",
        }
        for node in nodes:
            node_name = safe_text(node.get("node_name") or "node")
            lines.append("  " + node_name)
            for state_key, limit in (("target", None), ("active", 4), ("dead", 4)):
                items = node.get(state_key) or []
                shown = items if limit is None else items[:limit]
                tag = paint(f"[{state_key.upper()}]", state_colors[state_key], color)
                for pod in shown:
                    ns = pod.get("pod_namespace") or ""
                    name = pod.get("pod_name") or "-"
                    label = f"{ns}/{name}" if ns else name
                    lines.append(f"    {tag} {safe_text(label)}")
                if limit is not None and len(items) > limit:
                    more = len(items) - limit
                    lines.append("    " + paint(f"... (+{more} more {state_key})", "muted", color))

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
