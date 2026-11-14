"""Terminal and JSON renderers for multi-node cluster analysis in deadpod-demo style."""

from __future__ import annotations

import json
from dataclasses import asdict

from ..sdk.net import format_capture_window
from ..sdk.query.cluster import ClusterAnalysisResult
from .terminal import paint, safe_text, section_title


def render_cluster(res: ClusterAnalysisResult, color: bool = True) -> str:
    lines: list[str] = []
    lines.append(
        paint(
            f"KKUDROK · CLUSTER INVENTORY & CORRELATION ({len(res.nodes)} nodes)",
            "bright_cyan",
            enabled=color,
        )
    )
    lines.append("═" * 105)
    lines.append("")

    # [CLUSTER_NODES]
    lines.append(section_title("CLUSTER_NODES", color=color))
    hdr = (
        f"{'NODE':<22} {'KERNEL':<22} {'CAPTURE_POLICY':<18} "
        f"{'PODS':<6} {'PROCS':<7} {'SOCKS':<7} {'DEAD':<6} {'CORRELATIONS'}"
    )
    lines.append(paint(hdr, "cyan", enabled=color))
    lines.append("─" * 105)
    for n in res.nodes:
        corr_tag = (
            paint("NO_CROSS_LINK", "bright_yellow", enabled=color)
            if n.node_name in res.unlinked_nodes
            else paint("LINKED", "bright_green", enabled=color)
        )
        lines.append(
            f"{safe_text(n.node_name):<22} {safe_text(n.kernel_release)[:21]:<22} "
            f"{safe_text(n.capture_policy or '-'):<18} {n.pod_count:<6} {n.process_count:<7} "
            f"{n.socket_count:<7} {n.dead_task_count:<6} {corr_tag}"
        )
    lines.append("")

    # [CAPTURE_WINDOWS]
    lines.append(section_title("CAPTURE_WINDOWS", color=color))
    for n in res.nodes:
        window = format_capture_window(n.capture_started_utc, n.capture_finished_utc)
        lines.append(
            f"  {safe_text(n.node_name):<22} boot_id={safe_text(n.boot_id or '-')}  window={safe_text(window)}"
        )
    lines.append("")

    # [HORIZONTAL_NETWORK_RELATIONS]
    lines.append(section_title("HORIZONTAL_NETWORK_RELATIONS", color=color))
    if not res.cross_node_links:
        lines.append("  (No cross-node connections observed among supplied captures)")
    else:
        net_hdr = f"{'SRC_NODE/POD':<34} {'VIA_VIP':<22} {'DST_NODE/POD':<34} {'TIER':<26} {'CONF'}"
        lines.append(paint(net_hdr, "cyan", enabled=color))
        lines.append("─" * 124)
        for link in res.cross_node_links:
            src_desc = f"{safe_text(link.src_node)}/{safe_text(link.src_pod)} ({link.src_ip}:{link.src_port})"
            via_desc = (
                f"{link.dst_service_or_ip}:{link.dst_port}"
                if link.dst_service_or_ip != link.target_ip
                else "-"
            )
            dst_desc = (
                f"{safe_text(link.target_node)}/{safe_text(link.target_pod)}"
                f" ({link.target_ip}:{link.target_port})"
            )
            conf_col = paint(
                link.confidence,
                "bright_green" if link.confidence == "HIGH" else "bright_yellow",
                enabled=color,
            )
            lines.append(
                f"{src_desc:<34} {via_desc:<22} {dst_desc:<34} {safe_text(link.tier):<26} {conf_col}"
            )
            lines.append(f"   basis: {safe_text(link.evidence)}  clock={link.observed_clock_domain}")
    lines.append("")

    # [OBSERVED_FILES_AND_VFS]
    lines.append(section_title("OBSERVED_FILES_AND_VFS", color=color))
    for n in res.nodes:
        lines.append(paint(f"  [{safe_text(n.node_name)}]", "bright_white", enabled=color))
        if n.unlinked_files:
            for u in n.unlinked_files[:12]:
                lines.append(
                    f"    UNLINKED  pid={u.get('host_pid', '-')} path={safe_text(u.get('path') or '-')} "
                    f"state={safe_text(u.get('vfs_state') or 'unlinked')}"
                )
        elif n.vfs_residuals:
            for v in n.vfs_residuals[:8]:
                lines.append(
                    f"    VFS_CACHE fs={safe_text(v.get('fs_kind') or '-')} path={safe_text(v.get('path') or '-')} "
                    f"nlink={v.get('nlink')}"
                )
        else:
            lines.append(f"    (open_files={n.file_count}, no unlinked/VFS residual files flagged)")
    lines.append("")

    # [OBSERVED_FLOWS]
    lines.append(section_title("OBSERVED_FLOWS", color=color))
    if not res.observed_flows:
        lines.append("  (No cross-node flow chains formed)")
    else:
        for flow in res.observed_flows:
            lines.append(f"  {safe_text(flow)}")
    lines.append("")
    lines.append("═" * 105)
    return "\n".join(lines)


def render_cluster_json(res: ClusterAnalysisResult) -> str:
    return json.dumps(asdict(res), ensure_ascii=False, indent=2)
