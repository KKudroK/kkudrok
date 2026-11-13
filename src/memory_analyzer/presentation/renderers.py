"""Terminal rendering preserves evidence values and escapes terminal controls."""

import json
import unicodedata
from pathlib import Path

from ..sdk.util import jsonable
from .terminal import badge, banner, diagnostic_message, duration, execution_state, marker, paint, rule, safe_text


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
                cell = paint(cell, "bright_cyan", color)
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


def runtime_summary_lines(runtime, color=False):
    """One block per runtime that was identified (Go, Rust, native C/C++)."""
    def metric(count, label):
        return paint(f"{count:,}", "cyan", color) + " " + label

    groups = runtime.get("runtimes")
    if groups is None:
        # Bundles summarized before per-runtime groups existed hold Go counts only.
        groups = [{**runtime, "runtime": "go", "label": "Go Runtime", "threads": 0, "tasks": 0}]
    lines = []
    for group in groups:
        kind, versions = group["runtime"], group["versions"]
        prefix = {"go": "Go ", "rust": "", "native": "", "cpython": "CPython ", "unsupported": ""}.get(kind, "")
        version_labels = [
            prefix + safe_text(str(version).removeprefix("go")) + (f" ({count})" if len(versions) > 1 else "")
            for version, count in versions.items()
        ]
        total = group.get("identified_processes", runtime["input_processes"])
        targets = (metric(group["analyzed_processes"], "analyzed") + " / "
                   + metric(total if kind != "go" or "runtimes" in runtime else runtime["input_processes"],
                            "identified processes" if "runtimes" in runtime else "input processes"))
        lines += ["", "    " + paint(group["label"], "bright_cyan", color),
                  "      " + " · ".join([targets, *version_labels])]
        if not (group["analyzed_processes"] or any(group[key] for key in (
            "goroutines", "frames", "objects", "types", "functions", "disassembled", "pseudocode",
        ))):
            continue
        candidates = group["object_candidates"]
        other_objects = group["objects"] - candidates
        objects = []
        if other_objects or not candidates:
            objects.append(metric(other_objects, "object records"))
        if candidates:
            objects.append(metric(candidates, "object candidates"))
        if kind == "go":
            first = metric(group["goroutines"], "goroutines") + " · " + metric(group["frames"], "stack frames")
        else:
            first = metric(group["threads"], "threads") + " · " + metric(group["frames"], "stack frames")
            if kind == "rust":
                first += " · " + metric(group["tasks"], "tokio tasks")
        lines.extend([
            "      " + first,
            "      " + " · ".join([*objects, metric(group["types"], "type records")]),
            "      " + metric(group["functions"], "functions identified") + " · "
            + metric(group["disassembled"], "disassembled"),
            "      " + metric(group["pseudocode"], "functions with pseudocode"),
        ])
    if "runtimes" in runtime and runtime["input_processes"]:
        lines += ["", "    " + metric(runtime["analyzed_processes"], "analyzed") + " / "
                  + metric(runtime["input_processes"], "input processes")]
    lines.extend(
        f"      Not analyzed: PID {safe_text(row['host_pid'])} — {safe_text(row['reason'])}"
        for row in runtime["not_analyzed"]
    )
    return lines


def render_analysis(data, color=False, summary=None, elapsed=None):
    payload = (summary or {}).get("detail_payload", {})
    errors = sum(e.get("error_count", 0) for e in payload.get("engines", []))
    errors += sum(e["status"] == "failed" for e in data["engines"])
    state = execution_state(data["status"], errors)
    tone = "green" if state == "FINISHED" else "red" if state == "FAILED" else "yellow"
    lines = [
        rule(color),
        marker("+" if state == "FINISHED" else "!", tone, color)
        + " "
        + paint("ANALYSIS  " + state, tone, color)
        + (paint("  " + duration(elapsed), "muted", color) if elapsed is not None else ""),
    ]
    counts = payload.get("counts", {})
    if (any(e["engine_name"] == "kernel" for e in data["engines"])
            and any(key in counts for key in ("processes", "fds", "sockets", "files", "printk"))):
        lines += ["", "    " + paint("Kernel", "bright_cyan", color)]
        for metrics in (
            (("processes", "processes"), ("fds", "FDs"), ("sockets", "socket records")),
            (("files", "files"), ("printk", "kernel messages")),
        ):
            cells = [paint(f"{counts[key]:,}", "cyan", color) + " " + label for key, label in metrics if key in counts]
            if cells:
                lines.append("      " + " · ".join(cells))
    if payload.get("runtime") is not None:
        lines.extend(runtime_summary_lines(payload["runtime"], color))
    cnodes = payload.get("capture_nodes") or []
    cman = payload.get("cluster_manifest") or {}
    dur_by_node = {n.get("node_name"): n.get("elapsed_seconds") for n in cman.get("nodes", []) if isinstance(n, dict)}
    if cnodes:
        lines += ["", paint("[CAPTURE_NODES]", "bright_cyan", color)]
        node_rows = []
        for n in cnodes:
            nm = n.get("node_name")
            dur = dur_by_node.get(nm)
            node_rows.append({
                "node_name": nm,
                "boot_id": (n.get("boot_id") or "-")[:12],
                "kernel_release": n.get("kernel_release") or "-",
                "capture_policy": n.get("capture_policy") or "-",
                "poddump_count": n.get("poddump_count", 0),
                "elapsed": f"{dur:.2f}s" if dur is not None else "-",
            })
        lines.append(
            table(
                node_rows,
                [
                    ("node_name", "NODE"),
                    ("boot_id", "BOOT_ID"),
                    ("kernel_release", "KERNEL"),
                    ("capture_policy", "POLICY"),
                    ("poddump_count", "PODDUMPS"),
                    ("elapsed", "TIME"),
                ],
                color=color,
            )
        )
    pod_tree = payload.get("pod_runtime_tree") or []
    if pod_tree:
        lines += ["", paint("[POD_RUNTIME_HIERARCHY]", "bright_cyan", color)]
        for pod in pod_tree:
            st_badge = badge(str(pod.get("state") or "active").upper(), color)
            ns = pod.get("pod_namespace") or "-"
            pname = pod.get("pod_name") or "-"
            uid = pod.get("pod_uid") or "-"
            lines.append(
                f"  {paint(safe_text(pod.get('node_name')), 'bright_white', color)} / "
                f"{safe_text(ns)}/{safe_text(pname)}  ({safe_text(uid)})  [{st_badge}]"
            )
            for cont in pod.get("containers") or []:
                cid = (cont.get("container_id") or "-")[:12]
                lines.append(f"    ├─ Container {safe_text(cid)}")
                for p in cont.get("processes") or []:
                    rt = str(p.get("runtime_kind") or "-").upper()
                    ver = p.get("runtime_version") or "-"
                    core_tag = "PodDump" if p.get("has_core") else "Kernel"
                    lines.append(
                        f"    │  └─ PID {p.get('host_pid')} ({safe_text(p.get('comm'))})  "
                        f"Runtime: {paint(safe_text(rt), 'bright_green' if p.get('has_core') else 'muted', color)} "
                        f"({safe_text(ver)}) [{core_tag}]"
                    )
            if pod.get("dead_slab_count"):
                lines.append(f"    └─ {paint('SLAB dead tasks', 'red', color)}: {pod['dead_slab_count']}")
    k8s = payload.get("k8s_counts")
    if k8s:
        lines += ["", paint("[KERNEL_AND_SLAB_SUMMARY]", "bright_cyan", color)]
        lines.append(
            f"  Pods target={k8s['pods_target']} · active={k8s['pods_active']} · dead={k8s['pods_dead']} · "
            f"SLAB dead tasks={k8s['slab_dead_tasks']} · VFS residuals={k8s['vfs_residual_files']} · "
            f"Horizontal relations={k8s['horizontal_relations']}"
        )
    for row in engine_rows(payload or data):
        if row["status"] != "FINISHED":
            lines.append("    " + safe_text(row["engine_name"]) + "  " + badge(row["status"], color))
    if not data["post_analysis_hash_verified"]:
        lines.append("    " + paint("Input integrity  NOT VERIFIED", "yellow", color))
    output = Path(data["output_dir"])
    if output.is_relative_to(Path.cwd()):
        output = output.relative_to(Path.cwd())
    lines += ["", "Results  " + paint(safe_text(output), "cyan", color)]
    return "\n".join(lines)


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
        if view == "browse":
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
        from kernel_analyzer.relations.process_output import render_tree

        documents = (data.get("detail_payload") or {}).get("relation_documents", [])
        for document in documents:
            lines.append(render_tree(document["data"], document["host_pids"]))
        for p in data["records"]:
            if documents and p["detail_file"] != "details/core_metadata.json":
                continue
            lines.append(f"├─ PID {p['host_pid']}  {safe_text(p.get('comm'))}  [{p['match_status']}]")
            raw = p.get("detail_payload") or {}
            for group in ("files", "network", "ipc"):
                for item in raw.get(group) or []:
                    lines.append("│  └─ " + group + " " + safe_text(item.get("file_address")))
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
