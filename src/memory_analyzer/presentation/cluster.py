"""Terminal and text renderers for multi-node cluster analysis results."""

from ..sdk.query.cluster import ClusterAnalysisResult
from .terminal import paint


def render_cluster(res: ClusterAnalysisResult, color: bool = True) -> str:
    lines = []
    lines.append(paint("KKUDROK · MULTI-NODE CLUSTER FORENSICS", "bright_cyan", enabled=color))
    lines.append("═" * 105)
    lines.append("")
    
    # Section 1: Analyzed Nodes
    lines.append(paint("1. CLUSTER NODES & PODS INGESTED", "bright_white", enabled=color))
    lines.append(f"{'NODE NAME':<20} {'KERNEL':<18} {'POD NAME':<18} {'PROCESSES':<10} {'ESTABLISHED SOCKS':<18} {'CLUSTER STATUS'}")
    lines.append("─" * 105)
    for n in res.nodes:
        status_tag = paint("EXCLUDED (DECOY)", "bright_yellow", enabled=color) if n.node_name in res.excluded_nodes else paint("INVOLVED (ATTACK CHAIN)", "bright_green", enabled=color)
        pod_names = ", ".join(p["pod_name"] for p in n.pods) or "(none)"
        lines.append(
            f"{n.node_name:<20} {n.kernel_release:<18} {pod_names:<18} {n.process_count:<10} "
            f"{n.socket_count:<18} {status_tag}"
        )
    lines.append("")
    
    # Section 2: Cross-Node Attack Path
    lines.append(paint("2. CROSS-NODE NETWORK ATTACK PATH (SERVICE NAT & VXLAN OVERLAY)", "bright_white", enabled=color))
    if not res.cross_node_links:
        lines.append("  (No cross-node connections established among ingested nodes)")
    else:
        lines.append(
            f"{'SRC NODE':<18} {'SRC POD / IP':<28} {'INTERMEDIATE (SERVICE VIP)':<26} "
            f"{'DEST NODE / POD':<26} {'STATE'}"
        )
        lines.append("─" * 115)
        for link in res.cross_node_links:
            src_desc = f"{link.src_pod} ({link.src_ip}:{link.src_port})"
            via_desc = f"{link.dst_service_or_ip}:{link.dst_port}"
            dst_desc = f"{link.target_node} / {link.target_pod} ({link.target_ip}:{link.target_port})"
            state_tag = paint(link.status, "bright_green", enabled=color)
            lines.append(
                f"{link.src_node:<18} {src_desc:<28} {via_desc:<26} {dst_desc:<26} {state_tag}"
            )
            lines.append(f"   ↳ Kernel Evidence: {link.evidence}")
    lines.append("")
    
    # Section 3: Sensitive File & In-Memory Payload Artifacts
    lines.append(paint("3. CORRELATED FILE & RUNTIME MEMORY ARTIFACTS BY NODE", "bright_white", enabled=color))
    for n in res.nodes:
        node_header = f"  [{n.node_name}]"
        lines.append(paint(node_header, "bright_cyan", enabled=color))
        
        # Files
        lines.append("    • Open Files (/data/):")
        if not n.sensitive_files:
            lines.append("      (No files in /data/ observed)")
        else:
            for f in n.sensitive_files:
                fpath = paint(f['path'], "bright_yellow", enabled=color)
                lines.append(f"      - PID {f['pid']} ({f['comm']}) in {f['pod_name']}: FD {f['fd']} -> {fpath}")
                
        # Recovered Memory Payloads
        lines.append("    • Recovered Memory Payloads (Go Runtime Heap / Core):")
        if not n.recovered_payloads:
            lines.append("      (No matching exploit tokens recovered)")
        else:
            for p_str in n.recovered_payloads:
                token_paint = paint(p_str, "bright_magenta", enabled=color)
                lines.append(f"      - {token_paint}")
        lines.append("")
        
    # Section 4: Narrative Summary
    lines.append(paint("4. MULTI-NODE ATTACK CHAIN SYNTHESIS", "bright_white", enabled=color))
    for n in res.attack_narrative:
        lines.append(f"  • {n}")
        
    lines.append("")
    lines.append("═" * 105)
    return "\n".join(lines)


def render_cluster_json(res: ClusterAnalysisResult) -> str:
    import json
    from dataclasses import asdict
    return json.dumps(asdict(res), indent=2)
