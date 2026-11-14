"""Project observed kernel fields into search rows; preserve source pointers and overrides."""

import json
from pathlib import Path

from ..util import load_json, pointer, pointer_part


def text(value):
    return value if isinstance(value, str) or value is None else json.dumps(value, ensure_ascii=False)


def _norm_addr(value):
    if value is None:
        return None
    if isinstance(value, int):
        return hex(value)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if s.lower().startswith("0x"):
            try:
                return hex(int(s, 16))
            except ValueError:
                return s
    return value


def _norm_pod_uid(value):
    if not isinstance(value, str):
        return value
    cleaned = value.strip().replace("_", "-").lower()
    if len(cleaned) == 32 and "-" not in cleaned:
        return f"{cleaned[:8]}-{cleaned[8:12]}-{cleaned[12:16]}-{cleaned[16:20]}-{cleaned[20:]}"
    return cleaned


def _norm_container_id(value):
    if not isinstance(value, str):
        return value
    return value.strip().lower()


def _ticks_match(a, b):
    if a is None or b is None:
        return False
    return abs(int(a) - int(b)) <= 1


def reference(out, file, ptr):
    return {"detail_file": Path(file).resolve().relative_to(out).as_posix(), "json_pointer": ptr}


def socket_row(value, ref, owners=None):
    from ..net import normalize_tcp_state

    local, remote = value.get("local") or {}, value.get("remote") or {}
    local = local if isinstance(local, dict) else {}
    remote = remote if isinstance(remote, dict) else {}
    return {
        "sock_address": _norm_addr(value.get("sk_address", value.get("sock_address"))),
        "file_address": _norm_addr(value.get("file_address")),
        "inode_number": text(value.get("inode", value.get("inode_number"))),
        "netns_inum": value.get("net_namespace_inum", value.get("netns_inum")),
        "family": text(value.get("family_name", value.get("family"))),
        "protocol": text(
            value.get("protocol_name", {6: "TCP", 17: "UDP"}.get(value.get("protocol"), value.get("protocol")))
        ),
        "state": normalize_tcp_state(value.get("state_name", value.get("state"))),
        "src_ip": value.get("local_ip", local.get("address", local.get("ip"))),
        "src_port": value.get("local_port", local.get("port")),
        "dst_ip": value.get("remote_ip", remote.get("address", remote.get("ip"))),
        "dst_port": value.get("remote_port", remote.get("port")),
        "unix_path": text(value.get("path")),
        "owner_pids_json": json.dumps(sorted(set(owners or []))),
        **ref,
    }


def _extract_socket_payload(content_rec, data_row, content_spans_fn):
    queued = (data_row or {}).get("queued_bytes")
    if isinstance(content_rec, dict) and content_rec.get("extents"):
        extents = content_rec["extents"]
        spans = content_spans_fn(content_rec)
        raw = b"".join(bytes.fromhex(s["data_hex"]) for s in spans)
        any_recovered = any(e.get("status") == "recovered" for e in extents)
        any_missing = any(e.get("status") != "recovered" for e in extents)
        status = (
            "partial"
            if (any_recovered and any_missing)
            else "recovered"
            if any_recovered
            else "unavailable"
        )
        preview = raw[:256]
        return (
            len(raw),
            status,
            preview.decode("utf-8", "replace") if preview else None,
            preview.hex() if preview else None,
        )
    return 0, ("empty" if queued == 0 else "not_captured"), None, None


def _conntrack_tuple(entry):
    if not isinstance(entry, dict):
        return None, None, None, None, None
    proto = entry.get("protocol")
    proto_name = text({6: "TCP", 17: "UDP"}.get(proto, proto))
    src = entry.get("source") or {}
    dst = entry.get("destination") or {}
    return (
        proto_name,
        src.get("address", src.get("ip")),
        src.get("port"),
        dst.get("address", dst.get("ip")),
        dst.get("port"),
    )


def index_kernel(out, context, reports, clock_ticks):
    from kernel_analyzer.relations.process_output import content_spans, resolve_file

    result = {
        k: []
        for k in (
            "processes",
            "kernel_fds",
            "kernel_sockets",
            "kernel_files_dcache",
            "kernel_threads",
            "printk_events",
            "kernel_conntrack",
            "kernel_socket_states",
            "kernel_timewait_sockets",
            "kernel_arp_neighbors",
            "kernel_thread_activities",
            "slab_dead_tasks",
            "slab_namespaces",
            "vfs_residual_files",
        )
    }
    conntrack_entries = {}
    seen_socket_states_sk = set()
    seen_process_keys = set()
    if "relations" in reports:
        path = Path(reports["relations"])
        data = load_json(path)
        if data.get("schema_version") != 7:
            raise ValueError("Expected kernel relations schema 7")
        rejected = set(data.get("coverage", {}).get("identity_rejected_pids", []))
        contents_sockets = (data.get("contents") or {}).get("sockets") or {}
        by_sk = {}
        by_file = {}
        for ckey, crec in contents_sockets.items():
            if not isinstance(crec, dict):
                continue
            by_sk.setdefault(_norm_addr(ckey), crec)
            by_file.setdefault(_norm_addr(ckey), crec)
            if crec.get("sk_address"):
                by_sk[_norm_addr(crec["sk_address"])] = crec
            for fa in crec.get("file_addresses") or ():
                by_file[_norm_addr(fa)] = crec
        seen_sock_pairs = set()
        for pid_string, p in data.get("processes", {}).items():
            pid = int(pid_string)
            ticks = p.get("start_boottime_ns")
            ticks = ticks * clock_ticks // 1_000_000_000 if ticks is not None else None
            k_pod = _norm_pod_uid(p.get("pod_uid"))
            k_cid = _norm_container_id(p.get("container_id"))
            candidates = [
                t
                for t in context.processes.values()
                if t.host_pid == pid
                and _ticks_match(t.starttime_ticks, ticks)
                and t.pod_uid
                and _norm_pod_uid(t.pod_uid) == k_pod
                and t.container_id
                and _norm_container_id(t.container_id) == k_cid
            ]
            ambiguous = pid in rejected or len(candidates) > 1
            target = candidates[0] if len(candidates) == 1 and not ambiguous else None
            key = f"kernel:{pid}:{_norm_addr(p.get('task_address')) or 'unknown'}"
            seen_process_keys.add(key)
            pref = "/processes/" + pointer_part(pid_string)
            result["processes"].append(
                {
                    "process_key": key,
                    "host_pid": pid,
                    "host_tgid": pid,
                    "task_address": _norm_addr(p.get("task_address")),
                    "ppid": p.get("host_ppid"),
                    "comm": p.get("process_name"),
                    "starttime_ticks": ticks,
                    "pod_uid": k_pod,
                    "container_id": k_cid,
                    "cgroup_path": text(p.get("cgroup")),
                    "target_id": target.target_id if target else None,
                    "core_input_id": target.core_input_id if target else None,
                    "pod_name": target.pod_name if target else None,
                    "pod_namespace": target.pod_namespace if target else None,
                    "node_name": context.node_name,
                    "match_status": "matched" if target else "ambiguous" if ambiguous else "kernel_only",
                    **reference(out, path, pref),
                }
            )
            seen_bindings = set()
            for group in ("files", "network", "ipc"):
                for index, use in enumerate(p.get(group) or []):
                    effective = resolve_file(data, use, pid=pid)
                    uref = pref + "/" + group + "/" + str(index)
                    owners = []
                    for binding_ref in use.get("fd_refs", []):
                        binding = pointer(data, binding_ref)
                        if binding.get("pid") != pid or _norm_addr(binding.get("file_address")) != _norm_addr(
                            use.get("file_address")
                        ):
                            raise ValueError("FD binding does not match process observation")
                        owners.append(pid)
                        for fd in binding["fds"]:
                            unique = (binding_ref, fd, uref)
                            if unique in seen_bindings:
                                continue
                            seen_bindings.add(unique)
                            unlinked_val = effective.get("unlinked")
                            result["kernel_fds"].append(
                                {
                                    "process_key": key,
                                    "host_pid": pid,
                                    "fd": fd,
                                    "file_address": _norm_addr(use["file_address"]),
                                    "kind": effective.get("kind", group),
                                    "path": text(effective.get("path")),
                                    "inode_address": _norm_addr(effective.get("inode_address")),
                                    "inode_number": text(effective.get("inode")),
                                    "sk_address": _norm_addr(effective.get("sk_address")),
                                    "filesystem_magic": effective.get("filesystem_magic"),
                                    "unlinked": int(bool(unlinked_val)) if unlinked_val is not None else None,
                                    "superblock_address": _norm_addr(text(effective.get("superblock_address"))),
                                    "mapping_address": _norm_addr(text(effective.get("mapping_address"))),
                                    "binding_pointer": binding_ref,
                                    **reference(out, path, uref),
                                }
                            )
                    sk_addr = _norm_addr(effective.get("sk_address"))
                    f_addr = _norm_addr(use.get("file_address"))
                    if sk_addr:
                        ref = reference(out, path, uref)
                        srow = socket_row(effective, ref, owners)
                        result["kernel_sockets"].append(srow)
                        pair_key = (sk_addr, f_addr)
                        if pair_key not in seen_sock_pairs:
                            seen_sock_pairs.add(pair_key)
                            seen_socket_states_sk.add(sk_addr)
                            data_row = effective.get("data") or use.get("data") or {}
                            content_rec = by_sk.get(sk_addr) or by_file.get(f_addr)
                            seq_row = data_row.get("sequences") or data_row.get("sequence") or {}
                            if not seq_row and isinstance(content_rec, dict):
                                seq_row = content_rec.get("sequences") or content_rec.get("sequence") or {}
                            rec_bytes, rec_status, p_utf8, p_hex = _extract_socket_payload(
                                content_rec, data_row, content_spans
                            )
                            result["kernel_socket_states"].append(
                                {
                                    "sock_address": sk_addr,
                                    "file_address": f_addr,
                                    "protocol": srow["protocol"],
                                    "state": srow["state"],
                                    "netns_inum": srow["netns_inum"],
                                    "src_ip": srow["src_ip"],
                                    "src_port": srow["src_port"],
                                    "dst_ip": srow["dst_ip"],
                                    "dst_port": srow["dst_port"],
                                    "receive_unread_bytes": data_row.get("receive_unread_bytes"),
                                    "send_not_sent_bytes": data_row.get("send_not_sent_bytes"),
                                    "send_unacknowledged_bytes": data_row.get("send_unacknowledged_bytes"),
                                    "peer_receive_window_bytes": data_row.get("peer_receive_window_bytes"),
                                    "queued_bytes": data_row.get("queued_bytes"),
                                    "copied_seq": seq_row.get("copied_seq"),
                                    "rcv_nxt": seq_row.get("rcv_nxt"),
                                    "write_seq": seq_row.get("write_seq"),
                                    "snd_nxt": seq_row.get("snd_nxt"),
                                    "snd_una": seq_row.get("snd_una"),
                                    "snd_wnd": seq_row.get("snd_wnd"),
                                    "packets_out": seq_row.get("packets_out"),
                                    "payload_recovered_bytes": rec_bytes,
                                    "payload_status": rec_status,
                                    "payload_preview_utf8": p_utf8,
                                    "payload_preview_hex": p_hex,
                                    **ref,
                                }
                            )
                        for ct_idx, ct in enumerate(effective.get("conntrack") or use.get("conntrack") or []):
                            orig_proto, o_sip, o_sp, o_dip, o_dp = _conntrack_tuple(ct.get("original"))
                            _, r_sip, r_sp, r_dip, r_dp = _conntrack_tuple(ct.get("reply"))
                            ct_addr = _norm_addr(ct.get("address"))
                            ct_key = (ct_addr, sk_addr, f_addr, orig_proto, o_sip, o_sp, o_dip, o_dp, r_sip, r_sp, r_dip, r_dp)
                            ct_owners = set(owners)
                            for pc in ct.get("peer_candidates") or []:
                                for po in pc.get("owners") or []:
                                    if isinstance(po, dict) and po.get("pid") is not None:
                                        ct_owners.add(po["pid"])
                            peer_sks = [
                                _norm_addr(pc.get("sk_address"))
                                for pc in (ct.get("peer_candidates") or [])
                                if pc.get("sk_address")
                            ]
                            if ct_key in conntrack_entries:
                                conntrack_entries[ct_key]["_owners"].update(ct_owners)
                                conntrack_entries[ct_key]["_peers"].update(peer_sks)
                            else:
                                conntrack_entries[ct_key] = {
                                    "sock_address": sk_addr,
                                    "file_address": f_addr,
                                    "ct_address": ct_addr,
                                    "netns_address": _norm_addr(ct.get("netns_address")),
                                    "zone": ct.get("zone"),
                                    "status_bits": ct.get("status_bits"),
                                    "protocol": orig_proto,
                                    "orig_src_ip": o_sip,
                                    "orig_src_port": o_sp,
                                    "orig_dst_ip": o_dip,
                                    "orig_dst_port": o_dp,
                                    "reply_src_ip": r_sip,
                                    "reply_src_port": r_sp,
                                    "reply_dst_ip": r_dip,
                                    "reply_dst_port": r_dp,
                                    "_owners": ct_owners,
                                    "_peers": set(peer_sks),
                                    **reference(out, path, uref + "/conntrack/" + str(ct_idx)),
                                }
            for i, t in enumerate(p.get("threads") or []):
                regs = t.get("saved_registers") or {}
                t_ref = reference(out, path, pref + "/threads/" + str(i))
                result["kernel_threads"].append(
                    {
                        "process_key": key,
                        "tid": t["tid"],
                        "task_address": _norm_addr(t.get("task_address")),
                        "comm": p.get("process_name"),
                        "rip": regs.get("ip"),
                        "rsp": regs.get("sp"),
                        "rbp": regs.get("bp"),
                        "source": "kernel_task",
                        **t_ref,
                    }
                )
                cur_fd = t.get("current_fd") or {}
                if t.get("syscall_name") or cur_fd.get("fd") is not None or regs.get("ip"):
                    result["kernel_thread_activities"].append(
                        {
                            "process_key": key,
                            "tid": t["tid"],
                            "task_address": _norm_addr(t.get("task_address")),
                            "syscall_name": t.get("syscall_name") or t.get("saved_syscall_name"),
                            "syscall_status": t.get("syscall_status"),
                            "saved_rip": regs.get("ip"),
                            "saved_rsp": regs.get("sp"),
                            "vma_path": None,
                            "vma_perms": None,
                            "is_anonymous_exec": None,
                            "exe_path": None,
                            "exe_unlinked": None,
                            "backing_status": None,
                            "target_fd": cur_fd.get("fd"),
                            "target_file_address": _norm_addr(cur_fd.get("file_address")),
                            "source": "kernel_relations",
                            **t_ref,
                        }
                    )
        for ckey, crec in contents_sockets.items():
            if not isinstance(crec, dict):
                continue
            sk_addr = _norm_addr(crec.get("sk_address") or ckey)
            if sk_addr in seen_socket_states_sk:
                continue
            seen_socket_states_sk.add(sk_addr)
            seq_row = crec.get("sequences") or crec.get("sequence") or {}
            rec_bytes, rec_status, p_utf8, p_hex = _extract_socket_payload(crec, None, content_spans)
            fas = crec.get("file_addresses") or []
            result["kernel_socket_states"].append(
                {
                    "sock_address": sk_addr,
                    "file_address": _norm_addr(fas[0]) if fas else None,
                    "protocol": None,
                    "state": None,
                    "netns_inum": None,
                    "src_ip": None,
                    "src_port": None,
                    "dst_ip": None,
                    "dst_port": None,
                    "receive_unread_bytes": None,
                    "send_not_sent_bytes": None,
                    "send_unacknowledged_bytes": None,
                    "peer_receive_window_bytes": None,
                    "queued_bytes": None,
                    "copied_seq": seq_row.get("copied_seq"),
                    "rcv_nxt": seq_row.get("rcv_nxt"),
                    "write_seq": seq_row.get("write_seq"),
                    "snd_nxt": seq_row.get("snd_nxt"),
                    "snd_una": seq_row.get("snd_una"),
                    "snd_wnd": seq_row.get("snd_wnd"),
                    "packets_out": seq_row.get("packets_out"),
                    "payload_recovered_bytes": rec_bytes,
                    "payload_status": rec_status,
                    "payload_preview_utf8": p_utf8,
                    "payload_preview_hex": p_hex,
                    **reference(out, path, "/contents/sockets/" + pointer_part(ckey)),
                }
            )
        net_env = data.get("network_environment") or {}
        for i, neigh in enumerate(net_env.get("arp_neighbors") or []):
            result["kernel_arp_neighbors"].append(
                {
                    "neighbour_address": _norm_addr(neigh.get("neighbour_address")),
                    "ip_address": neigh.get("ip_address"),
                    "mac_address": neigh.get("mac_address"),
                    "nud_state": text(neigh.get("nud_state")),
                    "interface": text(neigh.get("interface")),
                    "net_device_address": _norm_addr(neigh.get("net_device_address")),
                    **reference(out, path, "/network_environment/arp_neighbors/" + str(i)),
                }
            )
        for i, tw in enumerate((net_env.get("tcp_ehash") or {}).get("timewait_sockets") or []):
            from ..net import normalize_tcp_state

            local = tw.get("local") if isinstance(tw.get("local"), dict) else {}
            remote = tw.get("remote") if isinstance(tw.get("remote"), dict) else {}
            result["kernel_timewait_sockets"].append(
                {
                    "sk_address": _norm_addr(tw.get("sk_address")) or "",
                    "family": text(tw.get("family_name", tw.get("family"))),
                    "state": normalize_tcp_state(tw.get("state_name", tw.get("state"))),
                    "src_ip": tw.get("local_ip", local.get("address", local.get("ip"))),
                    "src_port": tw.get("local_port", local.get("port")),
                    "dst_ip": tw.get("remote_ip", remote.get("address", remote.get("ip"))),
                    "dst_port": tw.get("remote_port", remote.get("port")),
                    "netns_address": _norm_addr(tw.get("netns_address")),
                    "netns_inum": tw.get("net_namespace_inum", tw.get("netns_inum")),
                    "tw_substate": tw.get("tw_substate"),
                    "tw_rcv_nxt": tw.get("tw_rcv_nxt"),
                    "tw_snd_nxt": tw.get("tw_snd_nxt"),
                    **reference(out, path, "/network_environment/tcp_ehash/timewait_sockets/" + str(i)),
                }
            )
    for item in conntrack_entries.values():
        item["owner_pids_json"] = json.dumps(sorted(item.pop("_owners")))
        item["peer_sk_addresses_json"] = json.dumps(sorted(item.pop("_peers")))
        result["kernel_conntrack"].append(item)
    if "network" in reports:
        path = Path(reports["network"])
        data = load_json(path)
        for i, s in enumerate(data.get("sockets", [])):
            owners = s.get("owners", [])
            pids = [p if isinstance(p, int) else p.get("pid", p.get("host_pid")) for p in owners]
            sref = reference(out, path, "/sockets/" + str(i))
            srow = socket_row(s, sref, [p for p in pids if p is not None])
            result["kernel_sockets"].append(srow)
            sk_addr = srow["sock_address"]
            seq_row = s.get("sequences") or s.get("sequence") or {}
            if sk_addr and sk_addr not in seen_socket_states_sk and (seq_row or s.get("state_name") or s.get("state")):
                seen_socket_states_sk.add(sk_addr)
                result["kernel_socket_states"].append(
                    {
                        "sock_address": sk_addr,
                        "file_address": srow["file_address"],
                        "protocol": srow["protocol"],
                        "state": srow["state"],
                        "netns_inum": srow["netns_inum"],
                        "src_ip": srow["src_ip"],
                        "src_port": srow["src_port"],
                        "dst_ip": srow["dst_ip"],
                        "dst_port": srow["dst_port"],
                        "receive_unread_bytes": s.get("receive_unread_bytes"),
                        "send_not_sent_bytes": s.get("send_not_sent_bytes"),
                        "send_unacknowledged_bytes": s.get("send_unacknowledged_bytes"),
                        "peer_receive_window_bytes": s.get("peer_receive_window_bytes"),
                        "queued_bytes": s.get("queued_bytes"),
                        "copied_seq": seq_row.get("copied_seq"),
                        "rcv_nxt": seq_row.get("rcv_nxt"),
                        "write_seq": seq_row.get("write_seq"),
                        "snd_nxt": seq_row.get("snd_nxt"),
                        "snd_una": seq_row.get("snd_una"),
                        "snd_wnd": seq_row.get("snd_wnd"),
                        "packets_out": seq_row.get("packets_out"),
                        "payload_recovered_bytes": 0,
                        "payload_status": "not_captured",
                        "payload_preview_utf8": None,
                        "payload_preview_hex": None,
                        **sref,
                    }
                )
        if not result["kernel_timewait_sockets"]:
            from ..net import normalize_tcp_state

            tw_list = (data.get("tcp_ehash") or {}).get("timewait_sockets") or data.get("timewait_sockets") or []
            for i, tw in enumerate(tw_list):
                local = tw.get("local") if isinstance(tw.get("local"), dict) else {}
                remote = tw.get("remote") if isinstance(tw.get("remote"), dict) else {}
                result["kernel_timewait_sockets"].append(
                    {
                        "sk_address": _norm_addr(tw.get("sk_address")) or "",
                        "family": text(tw.get("family_name", tw.get("family"))),
                        "state": normalize_tcp_state(tw.get("state_name", tw.get("state"))),
                        "src_ip": tw.get("local_ip", local.get("address", local.get("ip"))),
                        "src_port": tw.get("local_port", local.get("port")),
                        "dst_ip": tw.get("remote_ip", remote.get("address", remote.get("ip"))),
                        "dst_port": tw.get("remote_port", remote.get("port")),
                        "netns_address": _norm_addr(tw.get("netns_address")),
                        "netns_inum": tw.get("net_namespace_inum", tw.get("netns_inum")),
                        "tw_substate": tw.get("tw_substate"),
                        "tw_rcv_nxt": tw.get("tw_rcv_nxt"),
                        "tw_snd_nxt": tw.get("tw_snd_nxt"),
                        **reference(out, path, "/tcp_ehash/timewait_sockets/" + str(i)),
                    }
                )
    if "files" in reports:
        path = Path(reports["files"]).parent / "files.jsonl"
        if path.is_file():
            with path.open("rb") as stream:
                number = 0
                while True:
                    offset = stream.tell()
                    raw = stream.readline(64 * 1024 * 1024 + 1)
                    if not raw:
                        break
                    number += 1
                    if len(raw) > 64 * 1024 * 1024 or not raw.endswith(b"\n"):
                        raise ValueError("Oversized or truncated file catalog row")
                    row = json.loads(raw)
                    result["kernel_files_dcache"].append(
                        {
                            "file_id": str(number),
                            "path": text(row.get("paths", row.get("path"))),
                            "inode_address": _norm_addr(row.get("inode_address")),
                            "inode_number": text(row.get("inode", row.get("inode_number"))),
                            "size_bytes": row.get("size"),
                            "cached_pages": row.get("cached_pages"),
                            "cached_bytes": row.get("available_bytes", row.get("recovered_bytes")),
                            "status": row.get("status"),
                            "detail_file": path.relative_to(out).as_posix(),
                            "line_number": number,
                            "byte_offset": offset,
                            "byte_length": len(raw),
                        }
                    )
    if "printk" in reports:
        path = Path(reports["printk"])
        for i, row in enumerate(load_json(path).get("records", [])):
            result["printk_events"].append(
                {
                    "seq": text(row.get("seq")),
                    "ts_nsec": text(row.get("ts_nsec")),
                    "level": row.get("level"),
                    "facility": row.get("facility"),
                    "caller": text(row.get("caller")),
                    "message": row.get("message", ""),
                    **reference(out, path, "/records/" + str(i)),
                }
            )
    if "slab" in reports:
        path = Path(reports["slab"])
        slab = load_json(path)
        for i, leader in enumerate(slab.get("live_leaders") or []):
            pid = leader.get("pid")
            task_addr = _norm_addr(leader.get("task_address")) or "unknown"
            key = f"kernel:{pid}:{task_addr}"
            if key in seen_process_keys:
                continue
            seen_process_keys.add(key)
            ticks = leader.get("start_boottime_ns")
            ticks = ticks * clock_ticks // 1_000_000_000 if ticks is not None else None
            result["processes"].append(
                {
                    "process_key": key,
                    "host_pid": pid,
                    "host_tgid": pid,
                    "task_address": task_addr,
                    "ppid": None,
                    "comm": leader.get("comm"),
                    "starttime_ticks": ticks,
                    "pod_uid": _norm_pod_uid(leader.get("pod_uid")),
                    "container_id": _norm_container_id(leader.get("container_id")),
                    "cgroup_path": None,
                    "target_id": None,
                    "core_input_id": None,
                    "pod_name": leader.get("pod_name"),
                    "pod_namespace": None,
                    "node_name": context.node_name,
                    "match_status": "kernel_only",
                    **reference(out, path, "/live_leaders/" + str(i)),
                }
            )
        seen_dead = set()
        for row in slab.get("dead_slab_tasks") or []:
            taddr = _norm_addr(row.get("task_address")) or f"slab:{row.get('pid')}:{len(seen_dead)}"
            if taddr in seen_dead:
                continue
            seen_dead.add(taddr)
            result["slab_dead_tasks"].append(
                {
                    "node_name": context.node_name,
                    "task_address": taddr,
                    "host_pid": row.get("pid"),
                    "host_tgid": row.get("tgid"),
                    "comm": row.get("comm"),
                    "state": row.get("state"),
                    "exit_code": row.get("exit_code"),
                    "start_boottime_ns": row.get("start_boottime_ns"),
                    "parent_comm": row.get("parent_comm"),
                    "pod_uid": _norm_pod_uid(row.get("pod_uid")),
                    "pod_name": row.get("pod_name"),
                    "container_id": _norm_container_id(row.get("container_id")),
                    "cgroup_path": row.get("cgroup"),
                    "spoofed_kthread": int(bool(row.get("spoofed_kthread"))),
                    "fields_json": json.dumps(row.get("fields") or {}, ensure_ascii=False),
                }
            )
        seen_ns = set()
        for row in slab.get("slab_pod_namespaces") or []:
            naddr = _norm_addr(row.get("nsproxy_address")) or f"ns:{len(seen_ns)}"
            if naddr in seen_ns:
                continue
            seen_ns.add(naddr)
            result["slab_namespaces"].append(
                {
                    "node_name": context.node_name,
                    "nsproxy_address": naddr,
                    "nodename": row.get("nodename"),
                    "netns_inum": row.get("netns_inum"),
                    "mntns_inum": row.get("mntns_inum"),
                    "status": row.get("status"),
                    "live_owners_json": json.dumps(row.get("live_owners") or [], ensure_ascii=False),
                }
            )
        seen_vfs = set()
        for row in slab.get("vfs_residual_files") or []:
            iaddr = _norm_addr(row.get("inode_address")) or f"ino:{len(seen_vfs)}"
            if iaddr in seen_vfs:
                continue
            seen_vfs.add(iaddr)
            result["vfs_residual_files"].append(
                {
                    "node_name": context.node_name,
                    "inode_address": iaddr,
                    "inode_number": text(row.get("inode_number")),
                    "fs_kind": row.get("fs_kind"),
                    "path": row.get("path"),
                    "nlink": row.get("nlink"),
                    "unlinked": int(bool(row.get("unlinked"))) if row.get("unlinked") is not None else None,
                    "size_bytes": row.get("size_bytes"),
                    "cached_pages": row.get("cached_pages"),
                    "is_elf": int(bool(row.get("is_elf"))),
                    "vfs_state": row.get("vfs_state"),
                    "preview": row.get("preview"),
                }
            )
        if not result["kernel_timewait_sockets"] and slab.get("timewait_sockets"):
            for i, tw in enumerate(slab.get("timewait_sockets") or []):
                src_s = tw.get("src") or ""
                dst_s = tw.get("dst") or ""
                sip, _, sp_s = src_s.rpartition(":")
                dip, _, dp_s = dst_s.rpartition(":")
                result["kernel_timewait_sockets"].append(
                    {
                        "sk_address": _norm_addr(tw.get("sk_address")) or "",
                        "family": "AF_INET",
                        "state": tw.get("state") or "TIME_WAIT",
                        "src_ip": sip or None,
                        "src_port": int(sp_s) if sp_s.isdigit() else None,
                        "dst_ip": dip or None,
                        "dst_port": int(dp_s) if dp_s.isdigit() else None,
                        "netns_address": None,
                        "netns_inum": tw.get("netns_inum"),
                        "tw_substate": None,
                        "tw_rcv_nxt": None,
                        "tw_snd_nxt": None,
                        **reference(out, path, "/timewait_sockets/" + str(i)),
                    }
                )
        if not result["kernel_arp_neighbors"] and slab.get("arp_neighbors"):
            for i, neigh in enumerate(slab.get("arp_neighbors") or []):
                result["kernel_arp_neighbors"].append(
                    {
                        "neighbour_address": _norm_addr(neigh.get("neighbour_address")),
                        "ip_address": neigh.get("ip_address"),
                        "mac_address": neigh.get("mac_address"),
                        "nud_state": text(neigh.get("nud_state")),
                        "interface": text(neigh.get("interface")),
                        "net_device_address": _norm_addr(neigh.get("net_device_address")),
                        **reference(out, path, "/arp_neighbors/" + str(i)),
                    }
                )
    return result


def index_cores(writer, context, core_details):
    records = {"processes": [], "kernel_threads": []}
    for target_id, target in context.processes.items():
        row = writer.conn.execute(
            "SELECT process_key FROM processes WHERE core_input_id=?", (target.core_input_id,)
        ).fetchone()
        key = row["process_key"] if row else "core_only:" + target_id
        prefix = "/processes/" + pointer_part(target_id)
        data = core_details["processes"][target_id]
        if row is None:
            records["processes"].append(
                {
                    "process_key": key,
                    "target_id": target_id,
                    "host_pid": target.host_pid,
                    "starttime_ticks": target.starttime_ticks,
                    "comm": (data["notes"].get("prpsinfo") or {}).get("fname"),
                    "pod_name": target.pod_name,
                    "pod_namespace": target.pod_namespace,
                    "pod_uid": _norm_pod_uid(target.pod_uid),
                    "container_id": _norm_container_id(target.container_id),
                    "core_input_id": target.core_input_id,
                    "node_name": context.node_name,
                    "match_status": "core_only",
                    "detail_file": "details/core_metadata.json",
                    "json_pointer": prefix,
                }
            )
        for i, t in enumerate(data["notes"]["threads"]):
            r = t["registers"]
            records["kernel_threads"].append(
                {
                    "process_key": key,
                    "tid": t["tid"],
                    "rip": r.get("ip"),
                    "rsp": r.get("sp"),
                    "rbp": r.get("bp"),
                    "source": "core_nt_prstatus",
                    "detail_file": "details/core_metadata.json",
                    "json_pointer": prefix + "/notes/threads/" + str(i),
                }
            )
    writer.insert_records(records)
