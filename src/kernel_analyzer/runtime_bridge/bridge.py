"""Structured correlation interface between KernelDump analysis and user-space runtime (CPython/Native/Go) analyzers."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from kernel_analyzer.relations.process_output import (
    resolve_file,
    resolve_fd as _resolve_fd_refs,
    resolve_contents,
     resolve_pointer,
    content_spans,
    socket_streams,
    find_memory_regions,
    io_request,
)


class KernelRuntimeBridge:
    """Provides O(1) process, FD, virtual-address, thread, and ephemeral-evidence lookups for runtime analyzers."""

    def __init__(self, relations: dict, *, terminal: dict | None = None,
                 network_evidence: dict | None = None, printk: dict | None = None,
                 links: dict | None = None):
        if relations.get('schema_version') != 7:
            raise ValueError(f"Expected relations schema_version 7, got {relations.get('schema_version')}")
        self.relations = relations
        self.terminal = terminal
        self.network_evidence = network_evidence
        self.printk = printk or relations.get('printk_summary')
        self.links = links

    @classmethod
    def from_output_dir(cls, output_dir: Path | str) -> 'KernelRuntimeBridge':
        out = Path(output_dir).resolve()
        rel_path = out / 'relations.json' if (out / 'relations.json').is_file() else out
        if not rel_path.is_file():
            raise FileNotFoundError(f'relations.json not found in {out}')
        relations = json.loads(rel_path.read_text(encoding='utf-8'))
        base = rel_path.parent
        terminal = (
            json.loads((base / 'terminal/analysis.json').read_text(encoding='utf-8'))
            if (base / 'terminal/analysis.json').is_file()
            else None
        )
        network_ev = (
            json.loads((base / 'network/evidence.json').read_text(encoding='utf-8'))
            if (base / 'network/evidence.json').is_file()
            else None
        )
        printk = (
            json.loads((base / 'system/printk.json').read_text(encoding='utf-8'))
            if (base / 'system/printk.json').is_file()
            else None
        )
        links = (
            json.loads((base / 'links.json').read_text(encoding='utf-8'))
            if (base / 'links.json').is_file()
            else None
        )
        return cls(relations, terminal=terminal, network_evidence=network_ev, printk=printk, links=links)

    def match_process(self, *, host_pid: int | None = None, namespace_pid: int | None = None,
                      pid_namespace_inum: int | None = None, pod_uid: str | None = None,
                      container_id: str | None = None, process_name: str | None = None,
                      start_boottime_ns: int | None = None, tolerance_ns: int = 2_000_000_000) -> list[dict]:
        """Match a user-space Core dump or PodDump process to verified kernel process entries."""
        candidates = []
        catalog = {**self.relations.get('process_index', {}), **self.relations.get('processes', {})}
        for pid_str, proc in catalog.items():
            hpid = int(pid_str)
            if host_pid is not None and hpid != int(host_pid):
                continue
            if namespace_pid is not None and proc.get('namespace_pid') != int(namespace_pid):
                continue
            if pid_namespace_inum is not None and proc.get('pid_namespace_inum') != int(pid_namespace_inum):
                continue
            if pod_uid is not None and proc.get('pod_uid') != pod_uid:
                continue
            if container_id is not None and proc.get('container_id') and not (
                proc['container_id'].startswith(container_id) or container_id.startswith(proc['container_id'])
            ):
                continue
            if process_name is not None and proc.get('process_name') != process_name:
                continue
            boottime_diff = None
            if start_boottime_ns is not None and proc.get('start_boottime_ns') is not None:
                boottime_diff = abs(int(proc['start_boottime_ns']) - int(start_boottime_ns))
                if boottime_diff > tolerance_ns:
                    continue
            candidates.append({
                'host_pid': hpid,
                'namespace_pid': proc.get('namespace_pid'),
                'pid_namespace_inum': proc.get('pid_namespace_inum'),
                'process_name': proc.get('process_name'),
                'pod_uid': proc.get('pod_uid'),
                'container_id': proc.get('container_id'),
                'start_boottime_ns': proc.get('start_boottime_ns'),
                'boottime_diff_ns': boottime_diff,
                'detailed_analysis_available': str(hpid) in self.relations.get('processes', {}),
            })
        candidates.sort(key=lambda c: (not c['detailed_analysis_available'], c['boottime_diff_ns'] or 0, c['host_pid']))
        return candidates

    def _enrich_resource(self, host_pid: int, binding: dict, section: str) -> dict:
        resolved = resolve_file(self.relations, binding, pid=host_pid)
        file_addr = resolved.get('file_address')
        descriptors = resolved.get('descriptors', [])
        fds = sorted({fd for d in descriptors for fd in d.get('fds', []) if d.get('pid') == host_pid})
        tids = sorted({tid for d in descriptors for tid in d.get('tids', []) if d.get('pid') == host_pid})

        recovered_contents = []
        tcp_streams = None
        if 'contents' in self.relations and file_addr:
            try:
                content_refs = resolve_contents(self.relations, file_address=file_addr)
                for ref in content_refs.get('resource_refs', []):
                    raw_rec = resolve_pointer(self.relations, ref)
                    spans = content_spans(raw_rec)
                    recovered_contents.append({
                        'content_ref': ref,
                        'status': raw_rec.get('status'),
                        'recovered_bytes': raw_rec.get('recovered_bytes', 0),
                        'consumed_residual_bytes': raw_rec.get('consumed_residual_bytes', 0),
                        'spans': spans,
                    })
                    if raw_rec.get('sequences'):
                        try:
                            tcp_streams = socket_streams(raw_rec)
                        except ValueError:
                            pass
            except Exception:
                pass

        return {
            'section': section,
            'fds': fds,
            'tids': tids,
            'file_address': file_addr,
            'inode_address': resolved.get('inode_address'),
            'inode': resolved.get('inode'),
            'kind': (
                'socket' if section == 'network'
                else 'pipe' if section == 'ipc'
                else (resolved.get('data') or {}).get('kind') or 'file'
            ),
            'path': resolved.get('path'),
            'unlinked': resolved.get('unlinked', False),
            'size': resolved.get('size'),
            'position': resolved.get('position'),
            'flags': resolved.get('flags'),
            'access_mode': resolved.get('access_mode'),
            'same_open_file_owners': resolved.get('same_open_file_owners', []),
            'same_inode_owners': resolved.get('same_inode_owners', []),
            'kernel_state': resolved.get('data'),
            **({
                'socket': {
                    'sk_address': resolved.get('sk_address'),
                    'family': resolved.get('family'),
                    'socket_type': resolved.get('socket_type'),
                    'protocol': resolved.get('protocol'),
                    'state': resolved.get('state'),
                    'netns_address': resolved.get('netns_address'),
                    'net_namespace_inum': resolved.get('net_namespace_inum'),
                    'local': resolved.get('local'),
                    'remote': resolved.get('remote'),
                    'peer_sk_address': resolved.get('peer_sk_address'),
                    'peer_pid': resolved.get('peer_pid'),
                    'peer_cred': resolved.get('peer_cred'),
                    'peers': resolved.get('peers', []),
                    'peer_candidates': resolved.get('peer_candidates', []),
                    'conntrack': resolved.get('conntrack', []),
                    'tcp_streams': tcp_streams,
                }
            } if section == 'network' else {}),
            **({
                'pipe': {
                    'pipe_address': resolved.get('pipe_address'),
                    'endpoints': resolved.get('endpoints', []),
                }
            } if section == 'ipc' else {}),
            'recovered_contents': recovered_contents,
        }

    def resolve_fd(self, host_pid: int, fd: int, host_tid: int | None = None) -> dict:
        """Resolve an integer file descriptor from a user-space runtime object to its full kernel state and contents."""
        proc = self.relations.get('processes', {}).get(str(host_pid))
        if proc is None:
            raise KeyError(f'Host PID {host_pid} is not in detailed relations')
        matches = []
        for section in ('files', 'network', 'ipc'):
            for binding in proc.get(section) or []:
                enriched = self._enrich_resource(host_pid, binding, section)
                if fd in enriched['fds'] and (host_tid is None or not enriched['tids'] or host_tid in enriched['tids']):
                    matches.append(enriched)
        # Check FD-level privilege mismatch from accounting if present
        cred_mismatch = [
            m for m in (proc.get('accounting') or {}).get('privilege_mismatch_fds', [])
            if m.get('fd') == fd and (host_tid is None or m.get('tid') == host_tid)
        ]
        return {
            'host_pid': host_pid,
            'fd': fd,
            'host_tid': host_tid,
            'found': bool(matches),
            'resources': matches,
            'privilege_mismatches': cred_mismatch,
        }

    def resolve_virtual_address(self, host_pid: int, address: int | str, length: int = 1) -> dict:
        """Map a user-space virtual address (from a Core dump stack/heap/frame) to kernel VMAs, backing files, and physical sharing."""
        proc = self.relations.get('processes', {}).get(str(host_pid))
        if proc is None:
            raise KeyError(f'Host PID {host_pid} is not in detailed relations')
        va = int(address, 16) if isinstance(address, str) else int(address)
        matched_vmas = []
        for space in proc.get('address_spaces') or []:
            mm_addr = space.get('mm_address')
            hits = find_memory_regions(self.relations, mm_addr, va, length) or []
            for hit in hits:
                vma = hit['region']
                faddr = vma.get('file_address')
                fmeta = self.relations.get('files', {}).get(faddr, {}) if faddr else {}
                vma_start = int(vma['start'], 16)
                page_off = (vma.get('file_page_offset') or 0) * 4096
                file_offset = page_off + (va - vma_start) if faddr and va >= vma_start else None
                matched_vmas.append({
                    'mm_address': mm_addr,
                    'vma_pointer': hit['json_pointer'],
                    'start': vma.get('start'),
                    'end': vma.get('end'),
                    'offset_in_vma': va - vma_start,
                    'permissions': vma.get('permissions'),
                    'shared': vma.get('shared', False),
                    'file_address': faddr,
                    'backing_path': fmeta.get('path'),
                    'backing_inode': fmeta.get('inode'),
                    'backing_unlinked': fmeta.get('unlinked', False),
                    'backing_file_offset': file_offset,
                })
        return {
            'host_pid': host_pid,
            'query_address': hex(va),
            'query_length': length,
            'matched': bool(matched_vmas),
            'vmas': matched_vmas,
        }

    def resolve_thread(self, host_pid: int, *, tid: int | None = None, namespace_tid: int | None = None) -> dict | None:
        """Resolve a thread by host TID or container namespace TID to its kernel stack, registers, and active syscall."""
        proc = self.relations.get('processes', {}).get(str(host_pid))
        if proc is None:
            raise KeyError(f'Host PID {host_pid} is not in detailed relations')
        for thread in proc.get('threads') or []:
            if tid is not None and thread.get('tid') != int(tid):
                continue
            if namespace_tid is not None and thread.get('namespace_tid') != int(namespace_tid):
                continue
            t_id = thread.get('tid')
            buf_rec = (
                self.relations.get('contents', {})
                .get('user_buffers', {})
                .get(str(host_pid), {})
                .get(str(t_id))
            )
            return {
                'host_pid': host_pid,
                'tid': t_id,
                'namespace_tid': thread.get('namespace_tid'),
                'task_address': thread.get('task_address'),
                'state_bits': thread.get('state_bits'),
                'on_cpu': thread.get('on_cpu'),
                'context_status': thread.get('context_status'),
                'syscall_status': thread.get('syscall_status'),
                'syscall_number': thread.get('syscall'),
                'syscall_name': thread.get('syscall_name'),
                'syscall_arguments': thread.get('syscall_arguments'),
                'io_request': io_request(thread),
                'current_fd': thread.get('current_fd'),
                'saved_registers': thread.get('saved_registers'),
                'kernel_frames': thread.get('kernel_frames', []),
                'user_buffer_contents': content_spans(buf_rec) if buf_rec else [],
            }
        return None

    def get_process_context(self, host_pid: int) -> dict:
        """Build a unified, runtime-correlation view for one target process."""
        proc = self.relations.get('processes', {}).get(str(host_pid))
        if proc is None:
            raise KeyError(f'Host PID {host_pid} is not in detailed relations')

        fd_map = {}
        all_resources = []
        for section in ('files', 'network', 'ipc'):
            for binding in proc.get(section) or []:
                enriched = self._enrich_resource(host_pid, binding, section)
                all_resources.append(enriched)
                for fd_num in enriched['fds']:
                    fd_map.setdefault(fd_num, []).append(enriched)

        threads = {}
        threads_by_nstid = {}
        for t in proc.get('threads') or []:
            resolved_t = self.resolve_thread(host_pid, tid=t['tid'])
            if resolved_t:
                threads[str(t['tid'])] = resolved_t
                if resolved_t.get('namespace_tid') is not None:
                    threads_by_nstid[str(resolved_t['namespace_tid'])] = t['tid']

        open_file_addrs = {r['file_address'] for r in all_resources if r.get('file_address')}
        vmas = []
        retained_mapped_files = {}
        for space in proc.get('address_spaces') or []:
            for vma in space.get('mappings') or []:
                faddr = vma.get('file_address')
                fmeta = self.relations.get('files', {}).get(faddr, {}) if faddr else {}
                entry = {
                    'mm_address': space.get('mm_address'),
                    'start': vma.get('start'),
                    'end': vma.get('end'),
                    'permissions': vma.get('permissions'),
                    'shared': vma.get('shared', False),
                    'file_address': faddr,
                    'path': fmeta.get('path'),
                    'inode': fmeta.get('inode'),
                    'unlinked': fmeta.get('unlinked', False),
                }
                vmas.append(entry)
                if faddr and faddr not in open_file_addrs and faddr not in retained_mapped_files:
                    retained_mapped_files[faddr] = {
                        'file_address': faddr,
                        'path': fmeta.get('path'),
                        'inode': fmeta.get('inode'),
                        'unlinked': fmeta.get('unlinked', False),
                        'size': fmeta.get('size'),
                    }

        net_topo = proc.get('network_topology') or {}
        netns_addr = net_topo.get('netns_address')
        net_env = self.relations.get('network_environment') or {}
        ehash_tw = [
            s for s in (net_env.get('tcp_ehash') or {}).get('timewait_sockets', [])
            if not netns_addr or s.get('netns_address') == netns_addr
        ]

        term_sessions = []
        if self.terminal:
            for session in self.terminal.get('sessions', []) if isinstance(self.terminal, dict) else []:
                pids_in_session = {
                    p.get('pid') or p.get('host_pid')
                    for p in session.get('processes', [])
                    if isinstance(p, dict)
                }
                if host_pid in pids_in_session or session.get('pid') == host_pid:
                    term_sessions.append(session)

        return {
            'identity': {
                'host_pid': host_pid,
                'host_ppid': proc.get('host_ppid'),
                'namespace_pid': proc.get('namespace_pid'),
                'pid_namespace_inum': proc.get('pid_namespace_inum'),
                'process_name': proc.get('process_name'),
                'pod_uid': proc.get('pod_uid'),
                'container_id': proc.get('container_id'),
                'cgroup': proc.get('cgroup'),
                'start_boottime_ns': proc.get('start_boottime_ns'),
                'task_address': proc.get('task_address'),
                'children_host_pids': proc.get('children', []),
                'ptrace': proc.get('ptrace', []),
            },
            'accounting_and_credentials': proc.get('accounting'),
            'fd_map': {str(k): v for k, v in sorted(fd_map.items())},
            'threads': threads,
            'threads_by_namespace_tid': threads_by_nstid,
            'memory_map': {
                'vma_count': len(vmas),
                'vmas': vmas,
                'retained_mapped_files_without_fd': list(retained_mapped_files.values()),
                'physical_shared_memory': proc.get('shared_memory'),
            },
            'pending_resources': proc.get('pending_resources'),
            'ephemeral_and_closed_evidence': {
                'vfs_dcache': proc.get('vfs_dcache'),
                'network_topology': net_topo,
                'netns_timewait_sockets': ehash_tw,
                'arp_neighbors': net_env.get('arp_neighbors', []),
            },
            'terminal_sessions': term_sessions,
        }

    def export_bridge_bundle(self, host_pids: list[int] | None = None) -> dict:
        selected = host_pids or [int(p) for p in self.relations.get('processes', {})]
        return {
            'schema_version': 1,
            'format': 'kernel_runtime_bridge',
            'capture': self.relations.get('capture'),
            'target_pids': self.relations.get('target_pids', []),
            'processes': {
                str(pid): self.get_process_context(int(pid))
                for pid in selected
                if str(pid) in self.relations.get('processes', {})
            },
            'system_context': {
                'network_environment': self.relations.get('network_environment'),
                'printk_summary': self.printk,
            },
        }


def build_runtime_bridge_bundle(output_dir: Path | str, host_pids: list[int] | None = None) -> dict:
    bridge = KernelRuntimeBridge.from_output_dir(output_dir)
    return bridge.export_bridge_bundle(host_pids=host_pids)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Build a Runtime Correlation Bridge bundle from KernelDump analysis outputs.')
    parser.add_argument('-i', '--input', type=Path, required=True, help='Analysis output directory or relations.json path')
    parser.add_argument('-o', '--output', type=Path, help='Output JSON path (default stdout)')
    parser.add_argument('--pid', type=int, nargs='+', help='Optional host PID filter')
    args = parser.parse_args(argv)
    try:
        bundle = build_runtime_bridge_bundle(args.input, host_pids=args.pid)
        encoded = json.dumps(bundle, ensure_ascii=False, indent=2) + '\n'
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(encoded, encoding='utf-8')
        else:
            print(encoded, end='')
        return 0
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
