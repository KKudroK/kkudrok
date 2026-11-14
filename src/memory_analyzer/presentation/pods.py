"""deadpod-demo-styled Kubernetes CLI renderers (zero hardcoding, control-char safe, unmasked)."""

from __future__ import annotations

import json

from .renderers import table
from .terminal import badge, banner, paint, rule, safe_text, section_title


def render_pods_inventory(data: dict, *, color: bool = False) -> str:
    payload = data.get("detail_payload") or {}
    counts = payload.get("counts") or {}
    if payload.get("filtered"):
        active_filters = payload.get("filters") or {}
        if isinstance(active_filters, dict):
            fdesc = ", ".join(f"{k}={v}" for k, v in active_filters.items())
        else:
            fdesc = str(active_filters)
        total_n = counts.get("total", len(data.get("records") or ()))
        meta = f"matched={total_n} ({safe_text(fdesc)})" if fdesc else f"matched={total_n}"
    else:
        meta = (
            f"total={counts.get('total', len(data.get('records') or ()))} · "
            + paint(f"target={counts.get('target', 0)}", "bright_cyan", color)
            + " · "
            + paint(f"active={counts.get('active', 0)}", "bright_green", color)
            + " · "
            + paint(f"dead={counts.get('dead', 0)}", "red", color)
        )
    lines = [
        banner(color),
        rule(color),
        "",
        section_title("POD_INVENTORY", meta=meta, color=color),
    ]
    rows = []
    for r in data.get("records") or ():
        basis = r.get("basis") or []
        if not basis and r.get("basis_json"):
            try:
                basis = json.loads(r["basis_json"])
            except ValueError:
                basis = []
        pname = f"{r['pod_namespace']}/{r['pod_name']}" if r.get("pod_namespace") and r.get("pod_name") else (r.get("pod_name") or "-")
        rows.append({
            "node_name": r.get("node_name") or "-",
            "pod": pname,
            "pod_uid": r.get("pod_uid") or "-",
            "pod_ip": r.get("pod_ip") or "-",
            "status": str(r.get("state") or "active").upper(),
            "confidence": r.get("confidence") or "-",
            "basis": ", ".join(basis) if isinstance(basis, list) else str(basis),
        })
    if rows:
        lines.append(
            table(
                rows,
                [
                    ("node_name", "NODE"),
                    ("pod", "POD_NAME"),
                    ("pod_uid", "POD_UID"),
                    ("pod_ip", "POD_IP"),
                    ("status", "STATE"),
                    ("confidence", "CONFIDENCE"),
                    ("basis", "BASIS"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No Pod records found in saved kernel or PodDump scope.")
    return "\n".join(lines)


def render_pod_detail(data: dict, *, detail: bool = False, color: bool = False) -> str:
    payload = data.get("detail_payload") or {}
    ident = payload.get("identity") or {}
    vert = payload.get("vertical") or {}
    slab_surv = payload.get("slab_survival") or []
    horiz = payload.get("horizontal") or []

    ns = ident.get("pod_namespace") or "unknown"
    pname = ident.get("pod_name") or "-"
    win = ident.get("capture_window") or (
        f"{ident.get('capture_started_utc') or '-'} .. {ident.get('capture_finished_utc') or '-'}"
    )
    lines = [
        banner(color),
        rule(color),
        "",
        paint(
            f"== POD: {safe_text(ns)}/{safe_text(pname)} ({safe_text(ident.get('node_name'))})",
            "bold",
            color,
        ),
        section_title("POD_IDENTITY", color=color),
        (
            f"  pod: {safe_text(ns)}/{safe_text(pname)}   uid: {safe_text(ident.get('pod_uid'))}"
            f"   ip: {safe_text(ident.get('pod_ip') or '-')}"
        ),
        (
            f"  state: {badge(str(ident.get('state') or 'active').upper(), color)}   "
            f"sandbox: {paint(safe_text(ident.get('sandbox_status') or '-'), 'bright_cyan', color)} "
            f"(pause_pid={safe_text(ident.get('pause_pid') or '-')})   "
            f"confidence: {badge(ident.get('confidence') or 'MEDIUM', color)}"
        ),
        f"  basis: {safe_text(', '.join(ident.get('basis') or []))}",
        f"  capture_policy: {safe_text(ident.get('capture_policy'))}   capture_window: {safe_text(win)}",
    ]
    if ident.get("death_cause"):
        lines.append("  death_cause: " + paint(safe_text(ident["death_cause"]), "red", color))

    c_inst = vert.get("container_instances") or []
    if c_inst:
        lines += ["", section_title("CONTAINERS & PROCESSES", color=color)]
        lines.append(
            table(
                c_inst,
                [
                    ("state", "STATE"),
                    ("container", "CONTAINER"),
                    ("host_pid", "HOST_PID"),
                    ("comm", "COMM"),
                    ("cid_prefix", "CID_PREFIX"),
                    ("boottime_ticks", "STARTTIME"),
                    ("runtime", "RUNTIME"),
                ],
                color=color,
            )
        )

    slab_paths = vert.get("slab_residual_paths") or []
    if slab_paths:
        lines += ["", section_title("SLAB_RESIDUAL_PATHS", meta=f"({len(slab_paths)})", color=color)]
        for sp in slab_paths[:15]:
            lines.append("  " + safe_text(sp))

    if slab_surv:
        lines += ["", section_title("SLAB_TASK_STRUCT_SURVIVAL", color=color)]
        lines.append(
            table(slab_surv, [("field", "FIELD"), ("survived", "SURVIVED"), ("status", "STATUS")], color=color)
        )

    rt_list = vert.get("in_memory_runtime") or []
    has_rt_content = any(
        rt.get(k)
        for rt in rt_list
        for k in (
            "custom_env",
            "url_or_text_hints",
            "heap_summary",
            "goroutines",
            "tokio_tasks",
            "threads",
            "objects",
            "app_functions",
        )
    )
    if has_rt_content:
        lines += ["", section_title("IN_MEMORY_RUNTIME", color=color)]
        for rt in rt_list:
            if not any(
                rt.get(k)
                for k in (
                    "custom_env",
                    "url_or_text_hints",
                    "heap_summary",
                    "goroutines",
                    "tokio_tasks",
                    "threads",
                    "objects",
                    "app_functions",
                )
            ):
                continue
            rt_ver = f" {rt['runtime_version']}" if rt.get("runtime_version") else ""
            rt_label = (
                f"  PID {rt.get('host_pid')} ({safe_text(rt.get('comm'))})"
                f"  [{safe_text(rt.get('runtime_kind') or 'unknown')}{safe_text(rt_ver)}]"
            )
            lines.append(paint(rt_label, "bright_white", color))
            if rt.get("custom_env"):
                env_preview = ", ".join(f"{k}={v}" for k, v in list(rt["custom_env"].items())[:8])
                lines.append("    env: " + safe_text(env_preview))
            if rt.get("url_or_text_hints"):
                lines.append("    strings: " + safe_text(" | ".join(rt["url_or_text_hints"][:5])))
            if rt.get("heap_summary"):
                hp = rt["heap_summary"]
                lines.append(
                    f"    heap: allocator={safe_text(hp.get('allocator'))}"
                    f" live_blocks={hp.get('live_blocks')} live_bytes={hp.get('live_bytes')}"
                )
            if rt.get("goroutines"):
                lines.append(
                    table(
                        rt["goroutines"][:12],
                        [
                            ("goid", "GOID"),
                            ("status_label", "STATUS"),
                            ("waitreason", "WAIT"),
                            ("top_func_name", "TOP_FUNC"),
                            ("frame_count", "FRAMES"),
                        ],
                        color=color,
                    )
                )
            if rt.get("tokio_tasks"):
                trows = [
                    {
                        "task_id": t.get("task_id"),
                        "poll": t.get("poll") or "-",
                        "flags": ",".join(t.get("flags") or ()),
                        "future_bytes": t.get("future_bytes") if t.get("future_bytes") is not None else "-",
                        "strings": ", ".join((t.get("strings") or ())[:3]) or "-",
                    }
                    for t in rt["tokio_tasks"][:12]
                ]
                lines.append(
                    table(
                        trows,
                        [
                            ("task_id", "TASK_ID"),
                            ("poll", "POLL_FN"),
                            ("flags", "FLAGS"),
                            ("future_bytes", "BYTES"),
                            ("strings", "CAPTURED_STRINGS"),
                        ],
                        color=color,
                    )
                )
            if rt.get("threads"):
                lines.append(
                    table(
                        rt["threads"][:12],
                        [
                            ("tid", "TID"),
                            ("syscall", "SYSCALL"),
                            ("top_frame", "TOP_FRAME"),
                            ("frame_count", "FRAMES"),
                        ],
                        color=color,
                    )
                )
            if rt.get("objects"):
                lines.append(
                    table(
                        rt["objects"][:12],
                        [
                            ("object_kind", "KIND"),
                            ("type_name", "TYPE"),
                            ("address", "ADDR"),
                            ("summary", "VALUE / SUMMARY"),
                        ],
                        color=color,
                    )
                )
            if rt.get("app_functions"):
                lines.append("    app_funcs: " + safe_text(", ".join(rt["app_functions"][:10])))

    fds = vert.get("fds") or []
    vfs = vert.get("vfs_residuals") or []
    unlinked_or_memfd = [
        {
            "status": ("UNLINKED" if f.get("unlinked") else "MEMFD" if "memfd:" in (f.get("path") or "") else "OPEN"),
            "path": f.get("path"),
            "pid": f.get("host_pid"),
            "fd": f.get("fd"),
            "preview": "-",
        }
        for f in fds
        if detail or f.get("unlinked") or "memfd:" in (f.get("path") or "") or not str(f.get("path") or "").startswith(("anon_inode:", "socket:[", "pipe:["))
    ]
    for vf in vfs:
        unlinked_or_memfd.append({
            "status": vf.get("vfs_state") or "VFS_RESIDUAL",
            "path": vf.get("path"),
            "pid": vf.get("host_pid") or "-",
            "fd": "-",
            "preview": vf.get("content_preview") or vf.get("preview") or "-",
        })
    if unlinked_or_memfd or detail:
        lines += ["", section_title("RESIDUAL_BUFFERS_VFS_AND_FILES", color=color)]
        if unlinked_or_memfd:
            lines.append(
                table(
                    unlinked_or_memfd[:30],
                    [
                        ("status", "STATE"),
                        ("pid", "PID"),
                        ("fd", "FD"),
                        ("path", "PATH"),
                        ("preview", "CONTENT_PREVIEW"),
                    ],
                    color=color,
                )
            )
        else:
            lines.append("  No unlinked, memfd, or VFS residual files recorded for this Pod.")
        if detail and "full" not in str(ident.get("capture_policy") or "").lower():
            lines.append("  free_user_pages: " + badge("POLICY_EXCLUDED", color))

    socks = vert.get("sockets") or []
    tws = vert.get("timewait") or []
    if socks or tws:
        lines += ["", section_title("SOCKET_QUEUES_AND_TIMEWAIT", color=color)]
        net_rows = [
            {
                "kind": s.get("protocol") or "TCP",
                "status": s.get("state") or "-",
                "local": f"{s.get('src_ip') or '-'}:{s.get('src_port') if s.get('src_port') is not None else '-'}",
                "remote": f"{s.get('dst_ip') or '-'}:{s.get('dst_port') if s.get('dst_port') is not None else '-'}",
                "unread": s.get("unread_bytes") if s.get("unread_bytes") is not None else 0,
                "preview": s.get("payload_preview_utf8") or "-",
            }
            for s in socks
        ]
        for tw in tws:
            net_rows.append({
                "kind": "TIME_WAIT",
                "status": "ORPHAN_TIMEWAIT",
                "local": f"{tw.get('src_ip') or '-'}:{tw.get('src_port') or '-'}",
                "remote": f"{tw.get('dst_ip') or '-'}:{tw.get('dst_port') or '-'}",
                "unread": 0,
                "preview": f"rcv_nxt={tw.get('tw_rcv_nxt')} snd_nxt={tw.get('tw_snd_nxt')}",
            })
        lines.append(
            table(
                net_rows[:30],
                [
                    ("kind", "PROTO"),
                    ("status", "STATUS"),
                    ("local", "LOCAL"),
                    ("remote", "REMOTE"),
                    ("unread", "UNREAD_B"),
                    ("preview", "PAYLOAD_OR_SEQ"),
                ],
                color=color,
            )
        )

    peeks = vert.get("raw_process_peeks") or []
    if peeks:
        lines += ["", section_title("UNMASKED_PROCESS_ARGV_ENV_AND_VMA", color=color)]
        for pk in peeks[:8]:
            lines.append(
                f"  PID {pk.get('pid')} ({safe_text(pk.get('comm'))})  argv={safe_text(pk.get('argv'))}  "
                f"env_count={len(pk.get('environ') or [])}"
            )
            if detail and pk.get("environ"):
                for ev in pk["environ"][:20]:
                    lines.append("    env: " + safe_text(ev))

    if horiz:
        lines += ["", section_title("HORIZONTAL_RELATIONS", color=color)]
        hrows = [
            {
                "tier": h.get("tier") or h.get("relation_kind"),
                "src": (
                    f"{h.get('src_node')}/{h.get('src_pod_name') or h.get('src_pod_uid') or '-'}"
                    f" ({h.get('src_endpoint') or '-'})"
                ),
                "dst": (
                    f"{h.get('dst_node')}/{h.get('dst_pod_name') or h.get('dst_pod_uid') or '-'}"
                    f" ({h.get('dst_endpoint') or '-'})"
                ),
                "status": h.get("confidence") or "MEDIUM",
                "clock": h.get("observed_clock_domain") or "-",
                "basis": ", ".join(h.get("basis") or []),
            }
            for h in horiz
        ]
        lines.append(
            table(
                hrows,
                [
                    ("tier", "TIER"),
                    ("src", "SOURCE"),
                    ("dst", "TARGET"),
                    ("status", "CONFIDENCE"),
                    ("clock", "CLOCK_DOMAIN"),
                    ("basis", "BASIS"),
                ],
                color=color,
            )
        )

    return "\n".join(lines)


def render_nodes(data: dict, *, color: bool = False) -> str:
    lines = [banner(color), rule(color), "", section_title("CAPTURE_NODES", color=color)]
    rows = data.get("records") or ()
    if rows:
        lines.append(
            table(
                rows,
                [
                    ("node_name", "NODE"),
                    ("kernel_release", "KERNEL"),
                    ("capture_policy", "POLICY"),
                    ("pods_target", "TARGET"),
                    ("pods_active", "ACTIVE"),
                    ("pods_dead", "DEAD"),
                    ("process_count", "PROCS"),
                    ("capture_window", "CAPTURE_WINDOW"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No nodes recorded.")
    return "\n".join(lines)


def render_between(data: dict, *, color: bool = False) -> str:
    payload = data.get("detail_payload") or {}
    pa, pb = payload.get("pod_a") or {}, payload.get("pod_b") or {}
    rels = payload.get("relations") or []
    pair_meta = (
        f"{safe_text(pa.get('node_name'))}/{safe_text(pa.get('pod_name') or pa.get('pod_uid'))}"
        " <-> "
        f"{safe_text(pb.get('node_name'))}/{safe_text(pb.get('pod_name') or pb.get('pod_uid'))}"
    )
    lines = [
        banner(color),
        rule(color),
        "",
        section_title("POD_TO_POD_RELATIONS", meta=pair_meta, color=color),
    ]
    if rels:
        rows = [
            {
                "tier": r.get("tier") or r.get("relation_kind"),
                "src": f"{r.get('src_node')}/{r.get('src_pod_name') or '-'} ({r.get('src_endpoint') or '-'})",
                "dst": f"{r.get('dst_node')}/{r.get('dst_pod_name') or '-'} ({r.get('dst_endpoint') or '-'})",
                "vip": r.get("service_vip") or "-",
                "status": r.get("confidence") or "MEDIUM",
                "clock": r.get("observed_clock_domain") or "-",
                "basis": ", ".join(r.get("basis") or []),
            }
            for r in rels
        ]
        lines.append(
            table(
                rows,
                [
                    ("tier", "TIER"),
                    ("src", "SRC"),
                    ("dst", "DST"),
                    ("vip", "VIP"),
                    ("status", "CONF"),
                    ("clock", "CLOCK"),
                    ("basis", "BASIS"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No direct, NAT-translated, or shared kernel-object relation observed within captured scope.")
    return "\n".join(lines)


def render_net(data: dict, *, color: bool = False) -> str:
    payload = data.get("detail_payload") or {}
    socks = payload.get("sockets") or []
    conntrack = payload.get("conntrack") or []
    tws = payload.get("timewait") or []
    lines = [banner(color), rule(color), "", section_title("KUBERNETES_SOCKET_STATES", color=color)]
    if socks:
        lines.append(
            table(
                socks[:100],
                [
                    ("node_name", "NODE"),
                    ("pod_name", "POD"),
                    ("protocol", "PROTO"),
                    ("state", "STATE"),
                    ("local", "LOCAL"),
                    ("remote", "REMOTE"),
                    ("unread_bytes", "UNREAD_B"),
                    ("unsent_bytes", "UNSENT_B"),
                    ("payload_preview", "PAYLOAD_PREVIEW"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No matching socket observations.")
    if conntrack:
        lines += ["", section_title("CONNTRACK_NAT_TABLE", color=color)]
        lines.append(
            table(
                conntrack[:60],
                [("protocol", "PROTO"), ("orig", "ORIGINAL"), ("reply", "REPLY"), ("ct_address", "CT_ADDR")],
                color=color,
            )
        )
    if tws:
        lines += ["", section_title("TIME_WAIT_RESIDUALS", color=color)]
        lines.append(
            table(
                [
                    {
                        "local": f"{t.get('src_ip') or '-'}:{t.get('src_port') or '-'}",
                        "remote": f"{t.get('dst_ip') or '-'}:{t.get('dst_port') or '-'}",
                        "netns": t.get("netns_inum") or "-",
                        "rcv_nxt": t.get("tw_rcv_nxt") or "-",
                        "snd_nxt": t.get("tw_snd_nxt") or "-",
                    }
                    for t in tws[:60]
                ],
                [
                    ("local", "LOCAL"),
                    ("remote", "REMOTE"),
                    ("netns", "NETNS"),
                    ("rcv_nxt", "TW_RCV_NXT"),
                    ("snd_nxt", "TW_SND_NXT"),
                ],
                color=color,
            )
        )
    return "\n".join(lines)


def render_files_k8s(data: dict, *, color: bool = False) -> str:
    payload = data.get("detail_payload") or {}
    entries = payload.get("entries") or []
    lines = [banner(color), rule(color), "", section_title("MEMORY_FILES_AND_VFS_RESIDUALS", color=color)]
    if entries:
        lines.append(
            table(
                [
                    {
                        "source": e.get("source"),
                        "node_name": e.get("node_name"),
                        "pod_name": e.get("pod_name"),
                        "pid": e.get("pid") or "-",
                        "status": (
                            "KTHREAD_SPOOF"
                            if e.get("kthread_spoof")
                            else "UNLINKED"
                            if e.get("unlinked")
                            else "MEMFD"
                            if e.get("memfd")
                            else "OPEN"
                        ),
                        "path": e.get("path"),
                        "preview": e.get("content_preview") or "-",
                    }
                    for e in entries[:100]
                ],
                [
                    ("source", "SOURCE"),
                    ("node_name", "NODE"),
                    ("pod_name", "POD"),
                    ("pid", "PID"),
                    ("status", "FLAG"),
                    ("path", "PATH"),
                    ("preview", "PREVIEW"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No matching open, memfd, unlinked, or VFS residual files.")
    return "\n".join(lines)


def render_timeline(data: dict, *, color: bool = False) -> str:
    payload = data.get("detail_payload") or {}
    events = payload.get("events") or []
    raw_count = payload.get("raw_count", len(events))
    total_count = payload.get("total_count", len(events))
    if not payload.get("show_all", True) and len(events) < total_count:
        meta = f"showing {len(events)} of {total_count} curated ({raw_count} raw, use --all)"
    elif not payload.get("show_all", True) and raw_count > len(events):
        meta = f"curated: {len(events)} of {raw_count} raw events, use --all"
    elif events:
        meta = f"({len(events)} of {total_count} events)" if len(events) < total_count else f"({len(events)} events)"
    else:
        meta = ""
    lines = [banner(color), rule(color), "", section_title("UNIFIED_TIMELINE", meta=meta, color=color)]
    if events:
        lines.append(
            table(
                events[:150],
                [
                    ("clock_domain", "CLOCK_DOMAIN"),
                    ("timestamp", "TIMESTAMP"),
                    ("node_name", "NODE"),
                    ("provenance", "PROVENANCE"),
                    ("event", "EVENT"),
                ],
                color=color,
            )
        )
    else:
        lines.append("  No timeline events recorded.")
    return "\n".join(lines)
