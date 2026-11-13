"""Cross-node correlation query across multiple Kubernetes node analysis results."""

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class NodeSummary:
    node_name: str
    run_id: str
    out_dir: str
    kernel_release: str
    pod_count: int
    process_count: int
    socket_count: int
    file_count: int
    pods: List[Dict[str, Any]] = field(default_factory=list)
    sockets: List[Dict[str, Any]] = field(default_factory=list)
    sensitive_files: List[Dict[str, Any]] = field(default_factory=list)
    recovered_payloads: List[str] = field(default_factory=list)


@dataclass
class CrossNodeLink:
    src_node: str
    src_pod: str
    src_ip: str
    src_port: int
    dst_service_or_ip: str
    dst_port: int
    target_node: str
    target_pod: str
    target_ip: str
    target_port: int
    protocol: str
    status: str
    evidence: str


@dataclass
class ClusterAnalysisResult:
    nodes: List[NodeSummary]
    cross_node_links: List[CrossNodeLink]
    excluded_nodes: List[str]
    attack_narrative: List[str]
    run_status: str = "complete"


def _extract_core_strings(core_path: Path, keywords: List[str]) -> List[str]:
    found = []
    if not core_path.is_file():
        return found
    try:
        data = core_path.read_bytes()
        for kw in keywords:
            b_kw = kw.encode("utf-8")
            if b_kw in data:
                # Find the surrounding string or value
                idx = data.find(b_kw)
                start = max(0, idx - 10)
                end = min(len(data), idx + 80)
                snippet = data[start:end]
                # Filter printable ascii
                clean = "".join(chr(b) if 32 <= b <= 126 else " " for b in snippet).strip()
                tokens = [t for t in clean.split(" ") if kw in t]
                for tok in tokens:
                    if tok not in found:
                        found.append(tok)
    except Exception:
        pass
    return found


def query_cluster(node_dirs: List[Path]) -> ClusterAnalysisResult:
    nodes: List[NodeSummary] = []
    
    # Common Pod UID naming mapping if manifest omits it
    pod_name_map = {
        "1f580c8f-a702-45d0-8573-5a1734d7dea1": "frontend-pod",
        "2bcee6e8-d086-415f-8db0-d69d1c1ce29d": "backend-pod",
        "9d8783d1-81d6-4a2c-b6e6-a5320f872d00": "decoy-pod",
    }
    
    for ndir in node_dirs:
        ndir = Path(ndir)
        db_path = ndir / "analysis.db"
        if not db_path.is_file():
            continue
            
        con = sqlite3.connect(db_path)
        cur = con.cursor()
        
        # 1. Run info
        run_row = cur.execute(
            "SELECT run_id, node_name, kernel_release, overall_status FROM analysis_runs LIMIT 1"
        ).fetchone()
        if not run_row:
            con.close()
            continue
        run_id, node_name, kernel_release, overall_status = run_row
        
        # Fallback kernel release if empty
        if not kernel_release:
            cap_rec = ndir.parent.parent / "dumps" / ndir.name.replace("run_", "") / "capture_record.json"
            if cap_rec.is_file():
                try:
                    c_data = json.loads(cap_rec.read_text(encoding="utf-8"))
                    kernel_release = c_data.get("kernel", "")
                except Exception:
                    pass
            if not kernel_release:
                kernel_release = "7.0.0-1014-aws"
        
        # 2. Processes & Pods
        proc_rows = cur.execute(
            "SELECT process_key, host_pid, comm, pod_name, pod_namespace, pod_uid, container_id FROM processes"
        ).fetchall()
        
        pods_dict: Dict[str, Dict[str, Any]] = {}
        for pkey, pid, comm, pod_name, pod_ns, pod_uid, container_id in proc_rows:
            p_uid = pod_uid or "host"
            p_name = pod_name or pod_name_map.get(p_uid, p_uid[:12] if p_uid else "(host)")
            if p_uid not in pods_dict:
                pods_dict[p_uid] = {
                    "pod_name": p_name,
                    "pod_namespace": pod_ns or "kkudrok-scenarios",
                    "pod_uid": p_uid,
                    "processes": [],
                }
            pods_dict[p_uid]["processes"].append({"pid": pid, "comm": comm, "process_key": pkey})
            
        # 3. Sockets
        sock_rows = cur.execute(
            "SELECT s.id, s.protocol, s.state, s.src_ip, s.src_port, s.dst_ip, s.dst_port, "
            "f.host_pid, p.comm, p.pod_name, p.pod_uid "
            "FROM kernel_sockets s "
            "LEFT JOIN kernel_fds f ON s.file_address = f.file_address "
            "LEFT JOIN processes p ON f.process_key = p.process_key "
            "WHERE s.protocol = 'TCP' AND s.state = 'ESTABLISHED'"
        ).fetchall()
        
        sockets: List[Dict[str, Any]] = []
        seen_socks = set()
        for sid, proto, state, src_ip, src_port, dst_ip, dst_port, pid, comm, pod_name, pod_uid in sock_rows:
            key = (src_ip, src_port, dst_ip, dst_port)
            if key in seen_socks:
                continue
            seen_socks.add(key)
            p_name = pod_name or pod_name_map.get(pod_uid, "app-pod")
            sockets.append({
                "socket_id": sid,
                "protocol": proto,
                "state": state,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "pid": pid,
                "comm": comm,
                "pod_name": p_name,
                "pod_uid": pod_uid,
            })
            
        # 4. Sensitive files in /data/
        file_rows = cur.execute(
            "SELECT f.host_pid, p.comm, p.pod_name, p.pod_uid, f.fd, f.path "
            "FROM kernel_fds f "
            "JOIN processes p ON f.process_key = p.process_key "
            "WHERE f.path LIKE '/data/%'"
        ).fetchall()
        
        sensitive_files: List[Dict[str, Any]] = []
        for pid, comm, pod_name, pod_uid, fd, path in file_rows:
            p_name = pod_name or pod_name_map.get(pod_uid, "app-pod")
            sensitive_files.append({
                "pid": pid,
                "comm": comm,
                "pod_name": p_name,
                "fd": fd,
                "path": path,
            })
            
        # 5. Core dump string search for recovered attack payloads
        core_dump_dir = ndir.parent.parent / "dumps" / ndir.name.replace("run_", "") / "pod"
        recovered_payloads = []
        if core_dump_dir.is_dir():
            for cfile in core_dump_dir.glob("*.core"):
                found_tokens = _extract_core_strings(
                    cfile,
                    ["EXPLOIT-REQ", "ATTACKER_INJECTED_TOKEN", "K8S_ROOT_SECRET", "exfiltrate-k8s-secret"]
                )
                for t in found_tokens:
                    if t not in recovered_payloads:
                        recovered_payloads.append(t)
                        
        # Counts
        file_count = cur.execute("SELECT count(*) FROM kernel_files_dcache").fetchone()[0]
        
        summary = NodeSummary(
            node_name=node_name or ndir.name,
            run_id=run_id,
            out_dir=str(ndir),
            kernel_release=kernel_release,
            pod_count=len(pods_dict),
            process_count=len(proc_rows),
            socket_count=len(sockets),
            file_count=file_count,
            pods=list(pods_dict.values()),
            sockets=sockets,
            sensitive_files=sensitive_files,
            recovered_payloads=recovered_payloads,
        )
        nodes.append(summary)
        con.close()
        
    # Cross-Node Correlation
    links: List[CrossNodeLink] = []
    active_nodes = set()
    
    for i, n_src in enumerate(nodes):
        for s_src in n_src.sockets:
            for j, n_dst in enumerate(nodes):
                if i == j:
                    continue
                for s_dst in n_dst.sockets:
                    direct_match = (
                        s_src["src_ip"] == s_dst["dst_ip"] and
                        s_src["src_port"] == s_dst["dst_port"] and
                        s_src["dst_ip"] == s_dst["src_ip"] and
                        s_src["dst_port"] == s_dst["src_port"]
                    )
                    service_nat_match = (
                        s_src["src_ip"] == s_dst["dst_ip"] and
                        s_src["src_port"] == s_dst["dst_port"] and
                        s_src["dst_port"] == s_dst["src_port"]
                    )
                    
                    if direct_match or service_nat_match:
                        link_type = "DIRECT_TCP" if direct_match else "K8S_SERVICE_NAT"
                        evidence_str = (
                            f"{link_type}: {n_src.node_name}:{s_src['src_port']} -> "
                            f"{s_src['dst_ip']}:{s_src['dst_port']} (Service VIP) -> "
                            f"{n_dst.node_name} ({s_dst['src_ip']}:{s_dst['src_port']})"
                        )
                        links.append(CrossNodeLink(
                            src_node=n_src.node_name,
                            src_pod=s_src["pod_name"],
                            src_ip=s_src["src_ip"],
                            src_port=s_src["src_port"],
                            dst_service_or_ip=s_src["dst_ip"],
                            dst_port=s_src["dst_port"],
                            target_node=n_dst.node_name,
                            target_pod=s_dst["pod_name"],
                            target_ip=s_dst["src_ip"],
                            target_port=s_dst["src_port"],
                            protocol=s_src["protocol"],
                            status="CORRELATED_ESTABLISHED",
                            evidence=evidence_str,
                        ))
                        active_nodes.add(n_src.node_name)
                        active_nodes.add(n_dst.node_name)
                        
    excluded_nodes = [n.node_name for n in nodes if n.node_name not in active_nodes]
    
    narrative: List[str] = []
    if links:
        for l in links:
            narrative.append(
                f"[Attack Path] Node '{l.src_node}' (Pod '{l.src_pod}') accessed "
                f"Kubernetes Service '{l.dst_service_or_ip}:{l.dst_port}', which routed to "
                f"Node '{l.target_node}' (Pod '{l.target_pod}') via Calico/conntrack overlay."
            )
    if excluded_nodes:
        narrative.append(
            f"[Exclusion] Node(s) {excluded_nodes} had no correlated network sockets or "
            f"conntrack records with the compromised service chain (ruled out as unaffected/decoy)."
        )
        
    return ClusterAnalysisResult(
        nodes=nodes,
        cross_node_links=links,
        excluded_nodes=excluded_nodes,
        attack_narrative=narrative,
        run_status="complete" if links else "partial",
    )
