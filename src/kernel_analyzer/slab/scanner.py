"""SLAB dead-task, orphan netns/UTS, spoofed-comm, and VFS residual recovery."""
from __future__ import annotations

import argparse
import os
import re
import struct
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from kernel_analyzer.common.capture import DumpCase, require
from kernel_analyzer.common.isf import compile_isf
from kernel_analyzer.forensics.shared import merge_fields
from kernel_analyzer.relations.process_files import CONTENT_FIELDS

from .vfs_residuals import inspect_capture_policy, scan_vfs_unlinked_and_tmpfs

EXIT_STATES = {
    16: 'EXIT_DEAD',
    32: 'EXIT_ZOMBIE',
    48: 'EXIT_ZOMBIE|DEAD',
}
PF_KTHREAD = 0x00200000
_SPOOF_PREFIXES = ('[kworker/', '[migration/', '[ksoftirqd/', '[rcu_')
_K8S_DAEMONS = {
    'kubelet',
    'containerd',
    'containerd-shim',
    'dockerd',
    'kube-proxy',
    'calico',
    'coredns',
    'aws-node',
    'crio',
}

SLAB_FIELDS = {
    'task_struct': (
        'tasks thread_node signal pid tgid comm flags nsproxy exit_state exit_code '
        'start_boottime real_parent cgroups mm'
    ),
    'signal_struct': 'thread_head',
    'kmem_cache': 'list name object_size size oo',
    'slab': 'slab_cache',
    'nsproxy': 'net_ns mnt_ns pid_ns_for_children uts_ns',
    'net': 'ns.inum',
    'mnt_namespace': 'ns.inum',
    'pid_namespace': 'ns.inum',
    'uts_namespace': 'name.nodename',
    'super_block': 's_list s_inodes s_magic',
    'inode': 'i_sb_list i_sb i_ino i_nlink i_size i_mapping i_dentry',
    'address_space': 'host nrpages i_pages',
    'dentry': 'd_parent d_name.name d_name.len d_u.d_alias',
}
SLAB_SYMBOLS = ('init_task', 'slab_caches', 'vmemmap_base', 'init_top_pgt', 'swapper_pg_dir', 'super_blocks')


def _safe_ascii_comm(raw: bytes) -> str | None:
    head = raw.split(b'\x00', 1)[0]
    if not head or len(head) > 15:
        return None
    if not all(32 <= b < 127 for b in head):
        return None
    return head.decode('ascii')


def _classify_role(comm: str, pod_uid: str | None) -> str:
    if comm == 'pause' and pod_uid:
        return 'pod_pause_sandbox'
    if comm in ('kubelet', 'containerd', 'containerd-shim', 'dockerd', 'crio'):
        return 'node_runtime_daemon'
    if comm in ('kube-proxy', 'calico', 'coredns', 'aws-node'):
        return 'cluster_infra_daemon'
    if pod_uid:
        return 'pod_workload'
    return 'host_process'


def _scan_slab_head_pfns(
    reader,
    mem,
    *,
    vmemmap_base: int,
    slab_cache_ptr: int,
    slab_cache_off: int,
    struct_slab_size: int = 64,
) -> list[int]:
    kc_bytes = struct.pack('<Q', slab_cache_ptr)
    kc_pattern = re.compile(re.escape(kc_bytes))
    head_pfns: list[int] = []
    for start, end, _ in mem.ranges:
        pfn0 = start >> 12
        pfn1 = end >> 12
        count = pfn1 - pfn0 + 1
        step = 16384
        for base_idx in range(0, count, step):
            take = min(step, count - base_idx)
            try:
                buf = reader.read(vmemmap_base + (pfn0 + base_idx) * struct_slab_size, take * struct_slab_size)
            except Exception:
                continue
            for match in kc_pattern.finditer(buf):
                pos = match.start()
                if (pos % struct_slab_size) == slab_cache_off:
                    head_pfns.append(pfn0 + base_idx + (pos // struct_slab_size))
    return head_pfns


def scan_slab_recovery(
    dump_path: Path,
    isf_path: Path,
    *,
    manifest_path: Path | None = None,
    scan_network: bool = True,
    scan_printk: bool = True,
    scan_vfs: bool = True,
    verify_hashes: bool | None = None,
) -> dict[str, Any]:
    """Scan a KernelDump (.lime + ISF) for live/dead Pod tasks, orphan netns, VFS residuals, and TIME_WAIT attribution."""
    from kernel_analyzer.relations.kernel_io import (
        Cache,
        Layout,
        Reader,
        RelationLayout,
        SparseLime,
        bootstrap,
        file_identity,
    )
    from kernel_analyzer.relations.process_identity import CgroupReader

    started = time.perf_counter()
    dump = Path(dump_path).resolve()
    isf = Path(isf_path).resolve()
    if manifest_path is None:
        adj = dump.parent / 'manifest.json'
        if adj.is_file():
            manifest_path = adj
    policy = inspect_capture_policy(manifest_path)

    if verify_hashes is None:
        verify_hashes = os.environ.get('KKUDROK_SKIP_HASH_VERIFY', '').strip().lower() not in ('1', 'true', 'yes')

    rl = compile_isf(
        isf,
        lambda raw: RelationLayout.compile(raw, merge_fields(CONTENT_FIELDS, SLAB_FIELDS), SLAB_SYMBOLS),
    )
    cache = Cache(None)
    base_layout, _ = Layout.load(isf, cache)
    mem = SparseLime(dump)
    errors: list[dict[str, Any]] = []
    try:
        ident = {
            'dump': file_identity(dump),
            'isf': file_identity(isf),
        }
        kernel, _ = bootstrap(mem, base_layout, cache, ident)
        reader = Reader(kernel, rl)
        cg_reader = CgroupReader(kernel)

        tasks_off = rl.off('task_struct', 'tasks')
        th_head_off = rl.off('signal_struct', 'thread_head')
        th_node_off = rl.off('task_struct', 'thread_node')

        live_all_vas: set[int] = set()
        live_leaders: list[dict[str, Any]] = []
        live_netns_owners: dict[int, list[dict[str, Any]]] = defaultdict(list)
        pod_sandboxes: dict[str, dict[str, Any]] = {}

        cur = kernel.init_virtual + tasks_off
        head = cur
        seen_list: set[int] = set()
        while cur not in seen_list and len(seen_list) < 50000:
            seen_list.add(cur)
            try:
                nxt, _ = struct.unpack('<QQ', reader.read(cur, 16))
            except Exception as exc:
                errors.append({'stage': 'live_task_walk', 'error': str(exc)})
                break
            if cur != head:
                tva = cur - tasks_off
                live_all_vas.add(tva)
                try:
                    sig = reader.value(tva, 'task_struct', 'signal')
                except Exception:
                    sig = 0
                if sig >= kernel.direct_base:
                    th = sig + th_head_off
                    try:
                        tc = reader.uint(th)
                        tseen: set[int] = set()
                        while tc != th and tc not in tseen and len(tseen) < 4096:
                            tseen.add(tc)
                            live_all_vas.add(tc - th_node_off)
                            tc = reader.uint(tc)
                    except Exception:
                        pass

                try:
                    pid = reader.uint(tva + rl.off('task_struct', 'pid'), 4)
                    tgid = reader.uint(tva + rl.off('task_struct', 'tgid'), 4)
                    comm = reader.bytes_field(tva, 'task_struct', 'comm').split(b'\x00', 1)[0].decode('utf-8', 'replace')
                    ex = reader.uint(tva + rl.off('task_struct', 'exit_state'), 4)
                    flags = reader.uint(tva + rl.off('task_struct', 'flags'), 4) if rl.has('task_struct', 'flags') else None
                    sbt = reader.value(tva, 'task_struct', 'start_boottime') if rl.has('task_struct', 'start_boottime') else None
                    cg_ptr = reader.value(tva, 'task_struct', 'cgroups')
                    cg_info = cg_reader.resolve(cg_ptr) if cg_ptr >= kernel.direct_base else {}
                    pod_uid = cg_info.get('pod_uid')
                    cid = cg_info.get('container_id')
                    nsp = reader.value(tva, 'task_struct', 'nsproxy')
                    netns_inum = None
                    mntns_inum = None
                    pod_hostname = None
                    if nsp >= kernel.direct_base:
                        try:
                            net_ptr = reader.value(nsp, 'nsproxy', 'net_ns')
                            if net_ptr >= kernel.direct_base:
                                netns_inum = reader.value(net_ptr, 'net', 'ns.inum')
                        except Exception:
                            pass
                        try:
                            mnt_ptr = reader.value(nsp, 'nsproxy', 'mnt_ns')
                            if mnt_ptr >= kernel.direct_base:
                                mntns_inum = reader.value(mnt_ptr, 'mnt_namespace', 'ns.inum')
                        except Exception:
                            pass
                        try:
                            uts_ptr = reader.value(nsp, 'nsproxy', 'uts_ns')
                            if uts_ptr >= kernel.direct_base:
                                pod_hostname = reader.cstring(
                                    uts_ptr + rl.off('uts_namespace', 'name.nodename'), 65
                                ).decode('utf-8', 'replace')
                        except Exception:
                            pass
                    mm = reader.value(tva, 'task_struct', 'mm') if rl.has('task_struct', 'mm') else 0
                    spoofed_kthread = bool(
                        comm.startswith(_SPOOF_PREFIXES)
                        and flags is not None
                        and (flags & PF_KTHREAD) == 0
                        and (mm >= kernel.direct_base or pod_uid or cid)
                    )
                    role = _classify_role(comm, pod_uid)
                    if pid > 0 and pid == tgid and (pod_uid or comm in _K8S_DAEMONS or ex or spoofed_kthread):
                        rec = {
                            'task_address': hex(tva),
                            'pid': pid,
                            'comm': comm,
                            'exit_state': EXIT_STATES.get(ex, 'LIVE' if ex == 0 else str(ex)),
                            'start_boottime_ns': sbt,
                            'pod_uid': pod_uid,
                            'pod_name': pod_hostname if (pod_uid and pod_hostname) else None,
                            'container_id': cid,
                            'netns_inum': netns_inum,
                            'mntns_inum': mntns_inum,
                            'role': role,
                            'spoofed_kthread': spoofed_kthread,
                        }
                        live_leaders.append(rec)
                        if netns_inum:
                            live_netns_owners[netns_inum].append(rec)
                        if pod_uid:
                            sb = pod_sandboxes.setdefault(
                                pod_uid,
                                {
                                    'pod_uid': pod_uid,
                                    'pod_name': None,
                                    'has_pause': False,
                                    'pause_pid': None,
                                    'netns_inum': netns_inum,
                                    'mntns_inum': mntns_inum,
                                    'live_containers': set(),
                                    'live_procs': [],
                                    'dead_slab_tasks': [],
                                },
                            )
                            if pod_hostname and not sb['pod_name']:
                                sb['pod_name'] = pod_hostname
                            if comm == 'pause':
                                sb['has_pause'] = True
                                sb['pause_pid'] = pid
                            if cid:
                                sb['live_containers'].add(cid)
                            sb['live_procs'].append({'pid': pid, 'comm': comm, 'container_id': cid})
                except Exception:
                    pass
            cur = nxt
            if cur == head:
                break

        # 2. Walk slab_caches for task_struct & nsproxy.
        sc_head = reader.symbol('slab_caches')
        list_off = rl.off('kmem_cache', 'list')
        slab_caches: dict[str, int] = {}
        cur = reader.uint(sc_head)
        seen_sc: set[int] = set()
        while cur != sc_head and cur not in seen_sc and len(seen_sc) < 4096:
            seen_sc.add(cur)
            kc = cur - list_off
            try:
                cname = reader.cstring(reader.value(kc, 'kmem_cache', 'name'), 64).decode('utf-8', 'replace')
                if cname in ('task_struct', 'nsproxy'):
                    slab_caches[cname] = kc
            except Exception:
                pass
            cur = reader.uint(cur)

        vmemmap_base = reader.uint(reader.symbol('vmemmap_base'))
        slab_cache_off = rl.off('slab', 'slab_cache')
        struct_slab_sz = rl.sizes.get('slab', 64)

        dead_slab_tasks: list[dict[str, Any]] = []
        field_counters: Counter[str] = Counter()
        if 'task_struct' in slab_caches:
            task_kc = slab_caches['task_struct']
            oo = reader.value(task_kc, 'kmem_cache', 'oo') & 0xFFFFFFFF
            objs_per_slab = oo & 0xFFFF
            stride = reader.value(task_kc, 'kmem_cache', 'size')
            obj_sz = reader.value(task_kc, 'kmem_cache', 'object_size')
            heads = _scan_slab_head_pfns(
                reader,
                mem,
                vmemmap_base=vmemmap_base,
                slab_cache_ptr=task_kc,
                slab_cache_off=slab_cache_off,
                struct_slab_size=struct_slab_sz,
            )
            pid_off = rl.off('task_struct', 'pid')
            tgid_off = rl.off('task_struct', 'tgid')
            comm_off = rl.off('task_struct', 'comm')
            flags_off = rl.off('task_struct', 'flags') if rl.has('task_struct', 'flags') else None
            ex_off = rl.off('task_struct', 'exit_state')
            ec_off = rl.off('task_struct', 'exit_code')
            sbt_off = rl.off('task_struct', 'start_boottime')
            cg_off = rl.off('task_struct', 'cgroups')
            nsp_off = rl.off('task_struct', 'nsproxy')
            rp_off = rl.off('task_struct', 'real_parent')
            mm_off = rl.off('task_struct', 'mm')

            seen_va: set[int] = set()
            for hpfn in heads:
                for idx in range(objs_per_slab):
                    tva = kernel.direct_base + (hpfn << 12) + idx * stride
                    if tva in seen_va or tva in live_all_vas:
                        continue
                    seen_va.add(tva)
                    try:
                        chunk = reader.read(tva, obj_sz)
                    except Exception:
                        continue
                    pid = struct.unpack_from('<i', chunk, pid_off)[0]
                    tgid = struct.unpack_from('<i', chunk, tgid_off)[0]
                    comm = _safe_ascii_comm(chunk[comm_off : comm_off + 16])
                    if not (1 <= pid <= 4194304 and comm):
                        continue
                    ex = struct.unpack_from('<i', chunk, ex_off)[0]
                    ec = struct.unpack_from('<i', chunk, ec_off)[0]
                    flags = struct.unpack_from('<I', chunk, flags_off)[0] if flags_off is not None else None
                    sbt = struct.unpack_from('<Q', chunk, sbt_off)[0]
                    rp = struct.unpack_from('<Q', chunk, rp_off)[0]
                    nsp = struct.unpack_from('<Q', chunk, nsp_off)[0]
                    mm = struct.unpack_from('<Q', chunk, mm_off)[0]
                    cg = struct.unpack_from('<Q', chunk, cg_off)[0]

                    rp_ok = rp >= kernel.direct_base
                    nsp_ok = nsp >= kernel.direct_base
                    mm_ok = mm >= kernel.direct_base
                    cg_res = cg_reader.resolve(cg) if cg >= kernel.direct_base else {}
                    pod_uid = cg_res.get('pod_uid')
                    cid = cg_res.get('container_id')
                    cg_ok = bool(cg_res.get('cgroup'))
                    spoofed_kthread = bool(
                        comm.startswith(_SPOOF_PREFIXES)
                        and flags is not None
                        and (flags & PF_KTHREAD) == 0
                        and (mm_ok or pod_uid or cid)
                    )

                    parent_comm = None
                    if rp_ok:
                        try:
                            parent_comm = _safe_ascii_comm(reader.bytes_field(rp, 'task_struct', 'comm'))
                        except Exception:
                            rp_ok = False

                    field_counters['total'] += 1
                    field_counters['pid'] += 1
                    field_counters['comm'] += 1
                    field_counters['start_boottime'] += int(sbt > 0)
                    field_counters['real_parent'] += int(rp_ok)
                    field_counters['nsproxy'] += int(nsp_ok)
                    field_counters['mm'] += int(mm_ok)
                    field_counters['cgroups'] += int(cg_ok)
                    field_counters['pod_uid'] += int(bool(pod_uid))

                    state_label = EXIT_STATES.get(ex, 'FREED_PARTIAL' if ex == 0 else f'EXIT_{ex}')
                    sb = pod_sandboxes.get(pod_uid) if pod_uid else None
                    pod_name = sb['pod_name'] if sb else None
                    if sb is not None:
                        sb['dead_slab_tasks'].append({
                            'pid': pid,
                            'comm': comm,
                            'container_id': cid,
                            'start_boottime_ns': sbt,
                        })
                    dead_slab_tasks.append({
                        'task_address': hex(tva),
                        'pid': pid,
                        'tgid': tgid,
                        'comm': comm,
                        'state': state_label,
                        'exit_code': ec,
                        'start_boottime_ns': sbt,
                        'parent_comm': parent_comm,
                        'pod_uid': pod_uid,
                        'pod_name': pod_name,
                        'container_id': cid,
                        'cgroup': (cg_res.get('cgroup') or [None])[0],
                        'spoofed_kthread': spoofed_kthread,
                        'fields': {
                            'pid': 'INTACT',
                            'comm': 'INTACT',
                            'start_boottime': 'INTACT' if sbt > 0 else 'ZEROED',
                            'real_parent': 'INTACT' if rp_ok else 'ZEROED',
                            'nsproxy': 'INTACT' if nsp_ok else 'ZEROED',
                            'mm': 'INTACT' if mm_ok else 'ZEROED',
                            'cgroups': 'INTACT' if cg_ok else 'ZEROED',
                        },
                    })
            dead_slab_tasks.sort(key=lambda r: (r['start_boottime_ns'] or 0, r['pid']))

        # 3. Scan nsproxy SLAB cache -> uts_namespace.name.nodename for Pod names & orphan netns.
        slab_pod_namespaces: list[dict[str, Any]] = []
        if 'nsproxy' in slab_caches:
            ns_kc = slab_caches['nsproxy']
            oo = reader.value(ns_kc, 'kmem_cache', 'oo') & 0xFFFFFFFF
            objs_per_slab = oo & 0xFFFF
            stride = reader.value(ns_kc, 'kmem_cache', 'size')
            heads = _scan_slab_head_pfns(
                reader,
                mem,
                vmemmap_base=vmemmap_base,
                slab_cache_ptr=ns_kc,
                slab_cache_off=slab_cache_off,
                struct_slab_size=struct_slab_sz,
            )
            seen_ns_va: set[int] = set()
            seen_tuples: set[tuple[str, int | None, int | None]] = set()
            for hpfn in heads:
                for idx in range(objs_per_slab):
                    nva = kernel.direct_base + (hpfn << 12) + idx * stride
                    if nva in seen_ns_va:
                        continue
                    seen_ns_va.add(nva)
                    try:
                        uts_ptr = reader.value(nva, 'nsproxy', 'uts_ns')
                        net_ptr = reader.value(nva, 'nsproxy', 'net_ns')
                        mnt_ptr = reader.value(nva, 'nsproxy', 'mnt_ns')
                        if uts_ptr < kernel.direct_base:
                            continue
                        nodename = reader.cstring(uts_ptr + rl.off('uts_namespace', 'name.nodename'), 65).decode(
                            'utf-8', 'replace'
                        )
                        if not nodename or not all(32 <= ord(c) < 127 for c in nodename):
                            continue
                        net_inum = reader.value(net_ptr, 'net', 'ns.inum') if net_ptr >= kernel.direct_base else None
                        mnt_inum = reader.value(mnt_ptr, 'mnt_namespace', 'ns.inum') if mnt_ptr >= kernel.direct_base else None
                        key = (nodename, net_inum, mnt_inum)
                        if key in seen_tuples:
                            continue
                        seen_tuples.add(key)
                        live_in_net = live_netns_owners.get(net_inum, []) if net_inum else []
                        slab_pod_namespaces.append({
                            'nsproxy_address': hex(nva),
                            'nodename': nodename,
                            'netns_inum': net_inum,
                            'mntns_inum': mnt_inum,
                            'status': 'ALIVE' if live_in_net else 'ORPHAN_NETNS',
                            'live_owners': [f"{o['pid']}:{o['comm']}" for o in live_in_net[:4]],
                        })
                    except Exception:
                        continue

        # Attach recovered UTS nodenames back to dead slab tasks when netns/live match was unavailable.
        netns_to_nodename = {
            row['netns_inum']: row['nodename']
            for row in slab_pod_namespaces
            if row.get('netns_inum') and row.get('nodename')
        }
        for sb in pod_sandboxes.values():
            if not sb.get('pod_name') and sb.get('netns_inum') in netns_to_nodename:
                sb['pod_name'] = netns_to_nodename[sb['netns_inum']]
        for dead in dead_slab_tasks:
            if not dead.get('pod_name') and dead.get('pod_uid') in pod_sandboxes:
                dead['pod_name'] = pod_sandboxes[dead['pod_uid']].get('pod_name')

        # 4. Network TIME_WAIT / ARP without PodDump.
        timewait_rows: list[dict[str, Any]] = []
        arp_rows: list[dict[str, Any]] = []
        if scan_network:
            try:
                from kernel_analyzer.relations.network_topology import NetworkTopologyAnalyzer, NetworkTopologyLayout

                net_layout, _ = NetworkTopologyLayout.load(isf, cache, RelationLayout)
                net_reader = Reader(kernel, net_layout)
                topo = NetworkTopologyAnalyzer(net_reader, net_layout)
                arp_rows = topo.read_arp_neighbors()
                ehash = topo.walk_tcp_ehash(None)
                for tw in ehash.get('timewait_sockets') or []:
                    ninum = tw.get('net_namespace_inum')
                    owners = live_netns_owners.get(ninum, []) if ninum else []
                    pod_owners = [o for o in owners if o.get('pod_uid')]
                    if pod_owners:
                        p0 = pod_owners[0]
                        attr_status = (
                            'PAUSE_ATTRIBUTED'
                            if any(o['comm'] == 'pause' for o in pod_owners) and len(pod_owners) == 1
                            else 'ALIVE'
                        )
                        pod_label = p0.get('pod_name') or p0.get('pod_uid')
                    elif owners:
                        attr_status = 'HOST_NETNS'
                        pod_label = owners[0]['comm']
                    else:
                        attr_status = 'ORPHAN_NETNS'
                        pod_label = netns_to_nodename.get(ninum) or 'orphan'
                    local = tw.get('local') or {}
                    remote = tw.get('remote') or {}
                    timewait_rows.append({
                        'sk_address': tw.get('sk_address'),
                        'netns_inum': ninum,
                        'src': f"{local.get('address')}:{local.get('port')}",
                        'dst': f"{remote.get('address')}:{remote.get('port')}",
                        'state': 'TIME_WAIT',
                        'status': attr_status,
                        'pod_or_owner': pod_label,
                    })
            except Exception as exc:
                errors.append({'stage': 'network_timewait', 'error': str(exc)})

        # 5. Kernel printk lifecycle / OOM events without PodDump.
        printk_events: list[dict[str, Any]] = []
        printk_total = 0
        if scan_printk:
            try:
                from kernel_analyzer.system.printk import PrintkAnalyzer, PrintkLayout

                pk_layout, _ = PrintkLayout.load(isf, cache, RelationLayout)
                pk_reader = Reader(kernel, pk_layout)
                pk = PrintkAnalyzer(pk_reader, pk_layout)
                pk_res = pk.extract_records()
                printk_total = len(pk_res.get('records') or [])
                for r in pk_res.get('records') or []:
                    msg = str(r.get('message') or '')
                    low = msg.lower()
                    if any(
                        tok in low
                        for tok in (
                            'oom-kill',
                            'out of memory',
                            'killed process',
                            'veth',
                            'cni',
                            'entered promiscuous',
                            'left promiscuous',
                            'segfault',
                            'taint',
                        )
                    ):
                        printk_events.append({
                            'seq': r.get('sequence'),
                            'ts_ns': r.get('timestamp_ns'),
                            'message': msg,
                        })
            except Exception as exc:
                errors.append({'stage': 'printk', 'error': str(exc)})

        # 6. VFS unlinked open & tmpfs cached files + policy classification for free RAM.
        vfs_residuals: list[dict[str, Any]] = []
        if scan_vfs:
            try:
                vfs_residuals = scan_vfs_unlinked_and_tmpfs(reader, base_layout, rl, kernel.direct_base)
            except Exception as exc:
                errors.append({'stage': 'vfs_residuals', 'error': str(exc)})

        free_user_pages_status = {
            'policy_status': 'RECOVERED_OR_SCANNABLE' if policy.retains_anon_free_pages else 'POLICY_EXCLUDED',
            'reason': (
                f'{policy.policy_name} retains anonymous/free RAM pages'
                if policy.retains_anon_free_pages
                else f'{policy.policy_name} excludes BUDDY/ANON free user pages'
            ),
            'policy': policy.to_dict(),
        }

        sandbox_rows = [
            {
                **sb,
                'live_containers': sorted(sb['live_containers']),
                'dead_slab_count': len(sb['dead_slab_tasks']),
            }
            for sb in pod_sandboxes.values()
        ]

        return {
            'schema_version': 1,
            'timing_sec': round(time.perf_counter() - started, 3),
            'policy': policy.to_dict(),
            'free_user_pages': free_user_pages_status,
            'live_leaders': live_leaders,
            'pod_sandboxes': sandbox_rows,
            'dead_slab_tasks': dead_slab_tasks,
            'field_survival_summary': dict(field_counters),
            'slab_pod_namespaces': slab_pod_namespaces,
            'vfs_residual_files': vfs_residuals,
            'timewait_sockets': timewait_rows,
            'arp_neighbors': arp_rows,
            'printk_total': printk_total,
            'printk_events': printk_events,
            'errors': errors,
            'status': 'complete' if not errors else 'partial',
        }
    finally:
        mem.close()


def main(argv=None) -> int:
    import json

    parser = argparse.ArgumentParser(description='Recover SLAB dead tasks, orphan namespaces, and VFS residuals')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--case', type=Path)
    group.add_argument('-f', '--file', type=Path)
    parser.add_argument('-s', '--symbols', type=Path, required=True)
    parser.add_argument('-o', '--output', type=Path, required=True)
    parser.add_argument('--no-network', action='store_true')
    parser.add_argument('--no-printk', action='store_true')
    parser.add_argument('--no-vfs', action='store_true')
    args = parser.parse_args(argv)

    verify_hashes = os.environ.get('KKUDROK_SKIP_HASH_VERIFY', '').strip().lower() not in ('1', 'true', 'yes')
    manifest_path = None
    if args.case:
        case = DumpCase(args.case, verify_hashes=verify_hashes)
        dump_path = case.image
        adj = case.directory / 'manifest.json'
        if adj.is_file():
            manifest_path = adj
    else:
        dump_path = args.file.resolve(strict=True)
    out = args.output.resolve()
    require(not out.exists() or out.is_file() is False, 'Output path invalid')
    out.parent.mkdir(parents=True, exist_ok=True)
    report = scan_slab_recovery(
        dump_path,
        args.symbols,
        manifest_path=manifest_path,
        scan_network=not args.no_network,
        scan_printk=not args.no_printk,
        scan_vfs=not args.no_vfs,
        verify_hashes=verify_hashes,
    )
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return 0 if report.get('status') == 'complete' else 2
