"""Compact target views. Full saved values remain available through --json."""

from ..sdk.net import format_capture_window
from .terminal import banner, paint, rule, safe_text, section_title


def observation_tone(status):
    """Observation labels are not severity; only explicit read/support states are."""
    status = str(status).upper()
    if status in ("FAILED", "READ ERROR", "PARSE ERROR"):
        return "red"
    if status in ("NOT CAPTURED", "NOT CONNECTED", "UNSUPPORTED", "UNKNOWN", "LIMIT REACHED"):
        return "bright_yellow"
    return "bright_cyan"


def preview(value, *, depth=0, budget=None):
    budget = [70] if budget is None else budget
    lines = []
    if budget[0] <= 0:
        return []
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list):
        items = enumerate(value)
    else:
        budget[0] -= 1
        text = safe_text(value)
        return ["  " * depth + (text if len(text) <= 180 else text[:180] + " … [--json]")]
    for key, child in items:
        if budget[0] <= 0:
            break
        prefix = "  " * depth + safe_text(key)
        if isinstance(child, (dict, list)):
            lines.append(prefix + f"  ({len(child)})")
            budget[0] -= 1
            if depth < 4:
                lines.extend(preview(child, depth=depth + 1, budget=budget))
            elif child:
                lines.append("  " * (depth + 1) + "… [--json]")
        else:
            text = safe_text(child)
            lines.append(prefix + "  " + (text if len(text) <= 180 else text[:180] + " … [--json]"))
            budget[0] -= 1
    if depth == 0 and budget[0] <= 0:
        lines.append("… More saved detail: --json")
    return lines


def render_browse(data, color=False):
    from .renderers import table

    payload = data["detail_payload"]
    if payload.get("view") == "k8s_overview":
        return _render_k8s_overview(data, payload, color=color)

    title_text = safe_text(payload["title"])
    state_tone = "bright_green" if payload["state"] == "AVAILABLE" else observation_tone(payload["state"])
    lines = [
        paint("KKUDROK  " + title_text, "bright_cyan", color),
        paint(payload["state"], state_tone, color),
        "",
    ]
    pod = payload.get("pod")
    if pod:
        namespace, name = pod.get("pod_namespace"), pod.get("pod_name")
        label = f"{namespace}/{name}" if namespace and name else "-"
        lines += [f"Pod       {safe_text(label)}", f"UID       {safe_text(pod['pod_uid'])}"]
        if payload.get("observation_count") is not None:
            lines.append(f"CRI       {payload['observation_count']:,} observations")
        lines.append("")
    process = payload.get("process")
    if process:
        ident_color = "bright_green" if process.get("match_status") == "matched" else "bright_yellow"
        pid_val = paint(str(process["host_pid"]), "bright_cyan", color)
        comm_val = paint(safe_text(process.get("comm")), "bold", color)
        tgt_val = paint(safe_text(process.get("target_id") or process["process_key"]), "muted", color)
        id_val = paint(safe_text(process["match_status"]), ident_color, color)
        lines += [
            f"PID       {pid_val}  {comm_val}",
            f"Target    {tgt_val}",
            f"Identity  {id_val}",
            "",
        ]
    fields = payload.get("fields")
    if fields:
        if payload["title"] == "Sockets":
            from .recovery import SOCKET_FIELDS, socket_rows

            lines.append(table(socket_rows(data["records"]), SOCKET_FIELDS, color=color))
        else:
            rows = data["records"]
            if payload["title"] == "Saved analysis":
                rows = [{**r, "pod_name": r.get("pod_name") or (
                    "uid:" + r["pod_uid"] if r.get("pod_uid") else "UNKNOWN"
                )} for r in rows]
            if pod:
                rows = [{**r,
                         "message_type": "Request" if r["message_type"].endswith("Request") else "Response",
                         "container": r.get("container_name") or (r["container_id"][:12] if r.get("container_id") else None),
                         } for r in rows]
            labels = {
                "pod_name": "POD",
                "comm": "PROCESS",
                "match_status": "IDENTITY",
                "process_label": "PROCESS",
                "value_summary": "VALUE / SUMMARY",
                "type_name": "TYPE",
            }
            if pod:
                labels.update(display_id="ID", message_type="TYPE")
            if payload["title"] == "Pods":
                labels.update(
                    pod_namespace="NAMESPACE",
                    container_count="CONTAINER IDS",
                    process_count="PROCESSES",
                    cri_count="CRI",
                )
            elif payload["title"] == "Code":
                labels["unit_id"] = "ID"
            elif payload["title"] == "Objects":
                labels["object_id"] = "ID"
            lines.append(
                table(rows, [(key, labels.get(key, key.replace("_", " ").upper())) for key in fields], color=color)
            )
        lines.append(paint(f"\nShowing {len(data['records']):,} of {data['total']:,}", "muted", color))
        if payload.get("hidden_boilerplate"):
            lines.append(
                paint(
                    f"  ({payload['hidden_boilerplate']:,} stdlib/boilerplate hidden, use --all)",
                    "muted",
                    color,
                )
            )
    if "run" in payload:
        counts = payload.get("counts", {})
        metric_items = []
        for name in ("processes", "fds", "sockets", "threads", "files"):
            if name in counts:
                count_str = f"{counts.get(name, 0):,}"
                if color:
                    metric_items.append(
                        paint("● ", "bright_cyan", color)
                        + paint(name.upper() + " ", "muted", color)
                        + paint(count_str, "bright_white", color)
                    )
                else:
                    metric_items.append(f"{name.upper()} {count_str}")
        if metric_items:
            lines.append("\n" + ("   ".join(metric_items) if not color else "  │  ".join(metric_items)))

    capabilities = payload.get("capabilities", [])
    pending = sorted({c["engine"] for c in capabilities if c["status"] == "unconnected"})
    if pending:
        if color:
            lines.append(
                "\n"
                + paint("● ", "bright_yellow", color)
                + ", ".join(pending).capitalize()
                + "  "
                + paint("NOT CONNECTED", "bright_yellow", color)
            )
        else:
            lines.append("\n" + ", ".join(pending).capitalize() + "  NOT CONNECTED")
    for engine in payload.get("engines", []):
        if engine["status"] == "failed":
            lines.append(paint(engine["engine_name"].capitalize() + "  FAILED", "red", color))
    if payload.get("counts") and process:
        lines.append("   ".join(f"{name.upper()} {value:,}" for name, value in payload["counts"].items()))
    if payload.get("ranges"):
        lines += [
            "",
            table(
                payload["ranges"], [(k, k.upper()) for k in ("address_space", "start_addr", "end_addr")], color=color
            ),
        ]
    for observation in payload.get("observations", []):
        rep = observation.get("representation", {})
        kind = rep.get("kind", "")
        engine_label = safe_text(observation.get("engine", kind or "Saved evidence"))
        if "pid" in observation:
            engine_label += f"  ·  PID {observation['pid']}  FD {observation.get('fd', '-')}"
        lines += ["", paint(engine_label, "bright_cyan", color)]
        if kind == "pseudocode":
            lines.append("GENERATED PSEUDOCODE")
        value = observation.get("data")
        obs_title = payload.get("title", "")
        if payload.get("saved_content") is not None:
            from .recovery import file_detail

            lines.extend(file_detail(value, payload["saved_content"], color, selector=payload["title"]))
            continue
        if obs_title == "Execution":
            if observation.get("engine") == "core" and isinstance(value, dict) and "notes" in value:
                notes = value["notes"]
                prpsinfo = notes.get("prpsinfo", {})
                if prpsinfo:
                    if prpsinfo.get("psargs"):
                        lines.append(f"Captured args {safe_text(prpsinfo.get('psargs'))}")
                    if prpsinfo.get("fname"):
                        lines.append(f"Process name  {safe_text(prpsinfo.get('fname'))}")
                threads = notes.get("threads", [])
                if threads:
                    thread_rows = []
                    for t in threads:
                        regs = t.get("registers", {})
                        thread_rows.append(
                            {
                                "tid": str(t.get("tid", "-")),
                                "rip": safe_text(regs.get("rip", regs.get("ip", "-"))),
                                "rsp": safe_text(regs.get("rsp", regs.get("sp", "-"))),
                                "rbp": safe_text(regs.get("bp", regs.get("rbp", "-"))),
                            }
                        )
                    lines.append("")
                    lines.append(
                        table(
                            thread_rows[:16],
                            [("tid", "TID"), ("rip", "RIP"), ("rsp", "RSP"), ("rbp", "RBP")],
                            color=color,
                        )
                    )
                    if len(threads) > 16:
                        lines.append(f"Threads {len(threads)}   Showing {min(16, len(threads))}")
            elif observation.get("engine") == "kernel" and isinstance(value, dict) and (
                "execution_identity" in value or "thread_peeks" in value or "status" in value
            ):
                status_text = value.get("status")
                if status_text:
                    tone = observation_tone(status_text)
                    lines.append("Status        " + paint(safe_text(status_text), tone, color))
                exe = value.get("execution_identity", {}).get("exe_file", {})
                if exe:
                    lines.append(
                        f"Exe file      {safe_text(exe.get('path'))} ({safe_text(exe.get('file_address'))})"
                    )
                comm = value.get("execution_identity", {}).get("comm")
                if comm:
                    lines.append(f"Comm          {safe_text(comm)}")
                errors = value.get("errors", [])
                for err in errors:
                    lines.append(
                        paint(
                            f"Read issue    [{safe_text(err.get('stage', 'error'))}] {safe_text(err.get('error'))}",
                            "bright_yellow",
                            color,
                        )
                    )
                peeks = value.get("thread_peeks", [])
                if peeks:
                    lines.append("")
                    peek_rows = []
                    for tp in peeks:
                        regs = tp.get("saved_registers", tp.get("registers", {}))
                        peek_rows.append(
                            {
                                "tid": str(tp.get("tid", "-")),
                                "task_address": safe_text(tp.get("task_address")),
                                "rip": safe_text(tp.get("ip_peek", {}).get("saved_user_ip", regs.get("ip", regs.get("rip")))),
                                "rsp": safe_text(tp.get("stack_peek", {}).get("saved_user_sp", regs.get("sp", regs.get("rsp")))),
                                "register_source": safe_text(tp.get("register_source")),
                            }
                        )
                    lines.append(
                        table(
                            peek_rows[:16],
                            [("tid", "TID"), ("rip", "SAVED IP"), ("rsp", "SAVED SP"), ("register_source", "SOURCE")],
                            color=color,
                        )
                    )
                    if len(peeks) > 16:
                        lines.append(f"Threads {len(peeks)}   Showing 16   Details: --json")
            else:
                lines.extend(preview(value))
        elif (obs_title == "Frames" and isinstance(value, dict) and "tid" in value
              and isinstance(value.get("frames"), list)):
            head = f"Thread {safe_text(value.get('tid'))}"
            if value.get("thread_name"):
                head += f"  {safe_text(value['thread_name'])}"
            if value.get("syscall"):
                head += f"  in syscall {safe_text(value['syscall'])}"
            lines.append(head + f"   unwind {safe_text(value.get('status'))}")
            frames = value["frames"]
            lines.append(
                table(
                    [
                        {
                            "frame": str(f.get("index", i)),
                            "function": safe_text(f.get("function") or "-"),
                            "pc": safe_text(f.get("pc", "-")),
                            "method": safe_text(f.get("method", "-")),
                        }
                        for i, f in enumerate(frames[:32])
                    ],
                    [("frame", "#"), ("function", "FUNCTION"), ("pc", "PC"), ("method", "FOUND BY")],
                    color=color,
                )
            )
            if len(frames) > 32:
                lines.append(f"Frames {len(frames)}   Showing 32   Details: --json")
        elif obs_title == "Calls":
            has_rendered_calls = False
            if isinstance(value, dict) and value.get("threads"):
                for t in value.get("threads", []):
                    frames = t.get("kernel_frames", [])
                    if frames:
                        has_rendered_calls = True
                        lines.append(f"Thread {safe_text(t.get('tid'))}")
                        frame_rows = [
                            {
                                "frame": str(i),
                                "function": safe_text(f.get("function", "-")),
                                "ip": safe_text(f.get("ip", "-")),
                                "sp": safe_text(f.get("sp", "-")),
                            }
                            for i, f in enumerate(frames[:16])
                        ]
                        lines.append(
                            table(
                                frame_rows,
                                [("frame", "#"), ("function", "FUNCTION"), ("ip", "IP"), ("sp", "SP")],
                                color=color,
                            )
                        )
                        if len(frames) > 16:
                            lines.append(f"Frames {len(frames)}   Showing 16   Details: --json")
            if isinstance(value, dict) and (value.get("frames") or value.get("runtime_frames")):
                frames = value.get("runtime_frames", value.get("frames", []))
                has_rendered_calls = True
                frame_rows = [
                    {
                        "frame": str(i),
                        "function": safe_text(f.get("func", f.get("function", "-"))),
                        "file": safe_text(f.get("file", "-")),
                        "line": str(f.get("line", "-")),
                    }
                    for i, f in enumerate(frames[:16])
                ]
                lines.append(
                    table(
                        frame_rows,
                        [("frame", "#"), ("function", "FUNCTION"), ("file", "FILE"), ("line", "LINE")],
                        color=color,
                    )
                )
                if len(frames) > 16:
                    lines.append(f"Frames {len(frames)}   Showing 16   Details: --json")
            if not has_rendered_calls:
                lines.extend(preview(value))
        elif obs_title == "Memory" and observation.get("engine") == "core" and isinstance(value, dict) and "segments" in value:
            segments = value["segments"]
            lines.append(
                table(
                    segments[:24],
                    [
                        (key, title_name)
                        for key, title_name in (
                            ("address", "ADDRESS"),
                            ("memory_size", "SIZE"),
                            ("captured_size", "CAPTURED"),
                            ("permissions", "PERM"),
                            ("file_offset", "CORE OFFSET"),
                        )
                    ],
                    color=color,
                )
            )
            lines.append(f"Segments {len(segments)}   Showing {min(24, len(segments))}   Details: --json")
        elif obs_title == "Memory" and observation.get("engine") == "kernel" and isinstance(value, dict) and "address_spaces" in value:
            spaces = value["address_spaces"]
            for space in spaces[:4]:
                lines.append("Address space  " + safe_text(space.get("mm_address")))
                mappings = [
                    {
                        **row,
                        "perm": "".join(
                            letter if row.get("permissions", {}).get(name) else "-"
                            for name, letter in (("read", "r"), ("write", "w"), ("execute", "x"))
                        ),
                    }
                    for row in space.get("mappings", [])
                ]
                lines.append(
                    table(
                        mappings[:24],
                        [
                            (key, title_name)
                            for key, title_name in (
                                ("start", "START"),
                                ("end", "END"),
                                ("perm", "PERM"),
                                ("file_address", "FILE"),
                            )
                        ],
                        color=color,
                    )
                )
                lines.append(f"Mappings {len(mappings)}   Showing {min(24, len(mappings))}")
            lines.append(f"Address spaces {len(spaces)}   Mapping evidence and shared memory: --json")
        elif isinstance(value, dict) and isinstance(value.get("text"), str):
            code_lines = value["text"].splitlines()
            lines.extend(f"{i:4}  {safe_text(line)}" for i, line in enumerate(code_lines[:120], 1))
            if len(code_lines) > 120:
                lines.append("… More saved lines: --json")
            if value.get("gaps") or value.get("unprocessed"):
                lines.append(
                    f"Gaps {len(value.get('gaps', []))}   Unprocessed {len(value.get('unprocessed', []))}   Evidence: show code ID evidence"
                )
        elif isinstance(value, dict) and "saved_blobs" in value:
            for blob in value.get("saved_blobs", []):
                data_hex = blob.get("data", "")
                addr_str = safe_text(blob.get("address", "0x0"))
                raw_bytes = bytes.fromhex(data_hex) if data_hex else b""
                lines.append(f"Blob {safe_text(blob.get('blob_id'))}  Address {addr_str}  ({len(raw_bytes)} bytes)")
                for offset in range(0, min(len(raw_bytes), 256), 16):
                    chunk = raw_bytes[offset : offset + 16]
                    hex_part = " ".join(f"{b:02x}" for b in chunk)
                    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                    base_addr = int(addr_str, 16) if addr_str.startswith("0x") else 0
                    lines.append(f"  {base_addr + offset:016x}  {hex_part:<48}  {ascii_part}")
                if len(raw_bytes) > 256:
                    lines.append(f"  … [{len(raw_bytes) - 256} more bytes: --json]")
        elif obs_title == "Terminal":
            from .terminal_buffers import render_terminals

            rendered = render_terminals(value, color) if isinstance(value, dict) else []
            lines.extend(rendered or preview(value))
        elif obs_title == "Memfd":
            if isinstance(value, dict) and "memfd_objects" in value:
                status_text = value.get("status")
                if status_text:
                    tone = observation_tone(status_text)
                    lines.append("Status        " + paint(safe_text(status_text), tone, color))
                objs = value.get("memfd_objects", [])
                obj_rows = []
                for obj in objs:
                    holders = ", ".join(
                        f"{h.get('comm')} ({h.get('pid')})" for h in obj.get("open_fd_holders", [])
                    )
                    obj_rows.append(
                        {
                            "path": safe_text(obj.get("path", "-")),
                            "size": str(obj.get("file_size", "-")),
                            "holders": holders or "-",
                            "inode": safe_text(obj.get("inode_address", "-")),
                        }
                    )
                lines.append(
                    table(
                        obj_rows,
                        [("path", "PATH"), ("size", "SIZE"), ("holders", "OPEN HOLDERS"), ("inode", "INODE")],
                        color=color,
                    )
                )
                for obj in objs:
                    preview_data = obj.get("cache_preview", {})
                    data_hex = preview_data.get("data_hex")
                    if data_hex:
                        raw = bytes.fromhex(data_hex)
                        ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:64])
                        lines.append(f"Header preview [{safe_text(obj.get('path'))}]: {ascii_repr}")
            else:
                lines.extend(preview(value))
        elif obs_title == "Isolation":
            if isinstance(value, dict) and "namespace_comparisons" in value:
                status_text = value.get("status")
                if status_text:
                    tone = observation_tone(status_text)
                    lines.append("Status        " + paint(safe_text(status_text), tone, color))
                ns_rows = []
                for name, comp in value.get("namespace_comparisons", {}).items():
                    ns_rows.append(
                        {
                            "namespace": name.replace("_", " ").upper(),
                            "target_inum": str(comp.get("target_inum", "-")),
                            "host_inum": str(comp.get("host_pid1_inum", "-")),
                            "matches_host": (
                                "YES" if comp.get("matches_host") is True
                                else "NO" if comp.get("matches_host") is False else "UNKNOWN"
                            ),
                        }
                    )
                lines.append(
                    table(
                        ns_rows,
                        [
                            ("namespace", "NAMESPACE"),
                            ("target_inum", "TARGET INUM"),
                            ("host_inum", "HOST PID1 INUM"),
                            ("matches_host", "MATCHES HOST"),
                        ],
                        color=color,
                    )
                )
                creds = value.get("credentials", {})
                if creds:
                    lines.append(
                        f"Credentials   UID {creds.get('uid')}  EUID {creds.get('euid')}  GID {creds.get('gid')}  EGID {creds.get('egid')}"
                    )
                    caps = creds.get("notable_effective_capabilities", [])
                    if caps:
                        lines.append("Capabilities  " + ", ".join(caps[:8]))
                        if len(caps) > 8:
                            lines.append("              … " + ", ".join(caps[8:16]))
            else:
                lines.extend(preview(value))
        else:
            lines.extend(preview(value))
        if observation.get("evidence"):
            lines.append(
                paint(
                    "Evidence  "
                    + safe_text(
                        observation["evidence"].get("record_id") or observation["evidence"].get("detail_file", "")
                    ),
                    "muted",
                    color,
                )
            )
    rendered_obs = bool(payload.get("observations"))
    for row in data["records"]:
        if "detail_payload" in row and not (rendered_obs and len(data["records"]) == 1):
            lines += ["", *preview(row["detail_payload"])]
        if "contents" in row:
            lines += ["Contents", *preview(row["contents"])]
    if payload.get("links"):
        lines += [
            "",
            table(
                payload["links"],
                [(k, k.upper()) for k in ("source_id", "target_id", "relationship", "status")],
                color=color,
            ),
        ]
    return "\n".join(lines)


def _render_k8s_overview(data: dict, payload: dict, *, color: bool = False) -> str:
    from .renderers import table

    counts = payload.get("pod_counts") or {}
    fc = payload.get("forensic_counts") or {}
    nodes = payload.get("nodes") or []
    pods = payload.get("pods") or []
    horiz = payload.get("horizontal_relations") or []

    summary_meta = (
        f"pods={counts.get('total', 0)} ("
        + paint(f"target={counts.get('target', 0)}", "bright_cyan", color)
        + " · "
        + paint(f"active={counts.get('active', 0)}", "bright_green", color)
        + " · "
        + paint(f"dead={counts.get('dead', 0)}", "red", color)
        + ")"
    )
    lines = [
        banner(color),
        rule(color),
        "",
        section_title("CLUSTER & MEMORY OVERVIEW", meta=summary_meta, color=color),
        (
            f"  analyzed_targets={fc.get('analyzed_targets', 0)} · "
            f"unread_sockets={fc.get('unread_sockets', 0)} · "
            f"unlinked/memfd={fc.get('unlinked_or_memfd', 0)} · "
            f"slab_dead_tasks={fc.get('slab_dead_tasks', 0)}"
        ),
    ]
    if nodes:
        node_rows = [
            {
                "node_name": n.get("node_name") or "-",
                "kernel_release": n.get("kernel_release") or "-",
                "capture_policy": n.get("capture_policy") or "-",
                "window": format_capture_window(n.get("capture_started_utc"), n.get("capture_finished_utc")),
            }
            for n in nodes
        ]
        lines += [
            "",
            section_title("CAPTURE_NODES", meta=f"({len(node_rows)})", color=color),
            table(
                node_rows,
                [
                    ("node_name", "NODE"),
                    ("kernel_release", "KERNEL"),
                    ("capture_policy", "POLICY"),
                    ("window", "CAPTURE_WINDOW"),
                ],
                color=color,
            ),
        ]
    lines += ["", section_title("POD_OVERVIEW", color=color)]
    if pods:
        pod_rows = [
            {
                "node_name": p.get("node_name") or "-",
                "pod": p.get("pod") or "-",
                "pod_uid": p.get("pod_uid") or "-",
                "pod_ip": p.get("pod_ip") or "-",
                "status": str(p.get("state") or "active").upper(),
                "workloads": p.get("workloads") or "-",
                "memory_signals": p.get("memory_signals") or "-",
            }
            for p in pods
        ]
        lines.append(
            table(
                pod_rows,
                [
                    ("node_name", "NODE"),
                    ("pod", "POD"),
                    ("pod_uid", "POD_UID"),
                    ("pod_ip", "POD_IP"),
                    ("status", "STATE"),
                    ("workloads", "WORKLOADS"),
                    ("memory_signals", "MEMORY_SIGNALS"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No Pod records found.")
    if horiz:
        hrows = [
            {
                "tier": h.get("tier") or h.get("relation_kind") or "-",
                "src": (
                    f"{h.get('src_node') or '-'}/{h.get('src_pod_name') or h.get('src_pod_uid') or '-'}"
                    f" ({h.get('src_endpoint') or '-'})"
                ),
                "dst": (
                    f"{h.get('dst_node') or '-'}/{h.get('dst_pod_name') or h.get('dst_pod_uid') or '-'}"
                    f" ({h.get('dst_endpoint') or '-'})"
                ),
                "status": h.get("confidence") or "MEDIUM",
            }
            for h in horiz[:20]
        ]
        lines += [
            "",
            section_title("HORIZONTAL_RELATIONS", meta=f"({len(horiz)})", color=color),
            table(
                hrows,
                [("tier", "TIER"), ("src", "SOURCE"), ("dst", "TARGET"), ("status", "CONFIDENCE")],
                color=color,
            ),
        ]
    return "\n".join(lines)
