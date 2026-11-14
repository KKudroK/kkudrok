from __future__ import annotations
from kernel_analyzer.common.provenance import source_hashes, cache_directory
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from kernel_analyzer.common.capture import DumpCase, require
from kernel_analyzer.common.fd_records import FdBackend, list_process_fds
from kernel_analyzer.common.linux import _cached_sha256_file
from kernel_analyzer.network.socket_queues import FragmentInspector, export_bytes, inspect_socket
from kernel_analyzer.network.text import ENCODINGS

BASE = Path(__file__).resolve().parent


LIMITATIONS = [
    'Saved dump analysis only; no live capture and no captured code execution.',
    'Initial PID namespace process leaders and their thread FD tables; no orphan or unlisted socket objects.',
    'FD-owned IPv4/IPv6 TCP/UDP, AF_UNIX, AF_NETLINK and AF_PACKET queues plus bounded TPACKET RX rings; no eBPF maps, backlog or NIC queues in this command.',
    'Socket endpoints are not per-datagram peers; unconnected UDP may have an unset remote endpoint.',
    'Raw skb bytes can contain protocol headers or ciphertext; text-like bytes do not prove an application protocol.',
    'TCP output preserves verified sequence ranges relative to copied_seq; gaps stay separate. It is not a full connection transcript.',
    'Socket queue stage alone does not decrypt TLS; see evidence.json for TLS findings. No independent Kubernetes Pod attribution.',
    'Page fragments require x86-64 vmemmap and 4 KiB pages; NET_IOV-backed fragments are unsupported.',
    'Missing bytes are never zero-filled. A readable skb prefix is exported separately from a complete buffer.',
    'A forward pointer with a broken reverse link yields an unattributed byte candidate, never a verified socket payload.',
    'Live acquisition is non-atomic; empty or missing queues do not establish absence of past traffic.',
]


def positive(value):
    value = int(value)
    if value <= 0:
        raise argparse.ArgumentTypeError('Must be positive')
    return value


def nonnegative(value):
    value = int(value)
    if value < 0:
        raise argparse.ArgumentTypeError('Must not be negative')
    return value


def save_json(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def load_selected_isf(backend):
    return backend.isf


def discover_pids(backend, limit, task_index=None):
    result, errors = [], []
    try:
        for task in backend.iter_tasks(limit):
            try:
                pid, tgid = int(task.pid), int(task.tgid)
                if pid == tgid and pid > 0:
                    result.append(pid)
                    if task_index is not None:
                        task_index[pid] = task
            except backend.errors as exc:
                errors.append(str(exc))
    except backend.errors as exc:
        errors.append(str(exc))
    return sorted(set(result)), errors


def process_threads(backend, leader, limit):
    yield from backend.iter_threads(leader, limit)


def validate_paths(case, symbols, output, cache):
    case, symbols = case.resolve(strict=True), symbols.resolve(strict=True)
    symbol_dir = symbols if symbols.is_dir() else symbols.parent
    for path in (output, cache):
        resolved = path.resolve()
        require(not resolved.is_relative_to(case) and not resolved.is_relative_to(symbol_dir),
                'Output/cache must be outside the evidence and symbol directories')
    require(not output.exists(), 'Output already exists; choose a new directory')
    return case, symbol_dir


def plaintext_index(records, buffers, unverified_references=None):
    references = {}
    for row in records:
        for queue in row['queues']:
            for key in queue['buffers']:
                references.setdefault(key, []).append({
                    'owners': row['owners'], 'queue': queue['name'],
                    **{k: row.get(k) for k in ('protocol_name', 'local_ip', 'local_port',
                                              'remote_ip', 'remote_port')}})
    results = []
    for key, row in buffers.items():
        for payload in row.get('payload_ranges', []) or [row.get('payload', {})]:
            if 'text_file' in payload:
                results.append({'skb': key, **payload, 'skb_status': row.get('status'),
                                'socket_references': references.get(key, []),
                                'unverified_queue_references': (unverified_references or {}).get(key, []),
                                'classification': ('Decoded text candidate; socket ownership unverified'
                                                   if key not in references else
                                                   'Decoded text candidate; encoding may be ambiguous; protocol not inferred')})
    return results


def analyze_network(args, postprocess=None, console_summary=True, progress_stream=None):
    case_dir, symbol_dir = validate_paths(args.case, args.symbols, args.output, args.cache_dir)
    print('Validating dump and loading kernel symbols...', file=progress_stream or sys.stdout, flush=True)
    case = DumpCase(case_dir)
    backend = FdBackend(case, args.symbols.resolve(), args.cache_dir.resolve())
    try:
        isf = load_selected_isf(backend)
        if args.symbols.is_file():
            require(_cached_sha256_file(args.symbols) == backend.provenance().get('isf_sha256'),
                    'Translator selected an ISF different from --symbols')
        args.output.mkdir(parents=True, exist_ok=False)
        for name in ('payloads', 'streams', 'processes'):
            (args.output / name).mkdir()
        probe = FragmentInspector(backend, isf, args.output, args.max_buffer_bytes,
                                  args.max_total_bytes, args.max_buffers)
        probe.text_encoding = args.encoding
        task_index = {}
        discovered, discovery_errors = discover_pids(backend, args.max_tasks, task_index)
        pids = sorted(set(args.pid)) if args.pid else discovered
        candidates, processes = {}, []
        for index, pid in enumerate(pids):
            try:
                leader = task_index.get(pid)
                require(leader is not None, f'Process leader {pid} absent from task list')
                for thread in process_threads(backend, leader, args.max_tasks):
                    backend.issues = []
                    tid = int(thread.pid)
                    fds = list_process_fds(backend, pid, args.max_tasks, args.max_fds, task=thread)
                    path = f'processes/pid-{pid}-tid-{tid}.json'
                    save_json(args.output / path, fds)
                    processes.append({'pid': pid, 'tid': tid, 'status': fds['status'],
                                      'process': fds['process'], 'fd_report': path})
                    for fd in fds['fds']:
                        if args.fd is not None and fd['fd'] not in args.fd:
                            continue
                        file = fd.get('file') or {}
                        if file.get('type') != 'SOCKET':
                            continue
                        filp = int(file['file_address'], 16)
                        candidates.setdefault(filp, []).append({'pid': pid, 'tid': tid, 'fd': fd['fd'],
                            'comm': (fds['process'] or {}).get('comm'), 'fd_status': fd['status'],
                            'fd_slot_evidence': fd['evidence']['slot']})
            except backend.errors as exc:
                discovery_errors.append(f'PID {pid} thread/FD discovery: {exc}')
            if (index + 1) % 25 == 0:
                print(f'Examined FD tables: {index + 1}/{len(pids)}', file=progress_stream or sys.stdout, flush=True)
        records = []
        for index, (filp, owners) in enumerate(candidates.items()):
            records.append(inspect_socket(probe, filp, owners, args.queues == 'all'))
            if (index + 1) % 100 == 0:
                print(f'Examined socket files: {index + 1}/{len(candidates)}', file=progress_stream or sys.stdout, flush=True)
        for key, data in probe.payloads.items():
            if data:
                probe.buffers[key]['payload'] = export_bytes(args.output,
                    Path('payloads') / ('skb-' + key[2:] + '.bin'), data, args.encoding)
        for key, parts in probe.payload_parts.items():
            exported = []
            for part in parts:
                if part['offset'] == 0 and key in probe.payloads:
                    item = probe.buffers[key].get('payload', {})
                else:
                    item = export_bytes(args.output, Path('payloads') /
                        f"skb-{key[2:]}-offset-{part['offset']}.bin", part['data'], args.encoding)
                exported.append(dict(item, offset=part['offset']))
            probe.buffers[key]['payload_ranges'] = exported
        texts = plaintext_index(records, probe.buffers, probe.unverified_references)
        save_json(args.output / 'plaintext.json', texts)
        with (args.output / 'plaintext.txt').open('x', encoding='utf-8', newline='\n') as stream:
            stream.write('Text candidates from socket queues. Full bytes: payloads/*.bin and *.txt\n')
            stream.write('인코딩은 BOM 또는 휴리스틱으로 판단합니다. .bin은 원본, .txt는 UTF-8 디코딩 결과입니다.\n\n')
            for index, item in enumerate(texts, 1):
                stream.write(f'[{index}] {item["bytes"]} bytes | {item["text_file"]}\n')
                decoding = item['decoding']
                stream.write(f'인코딩: {decoding["encoding"]} | 판단: {decoding["confidence"]} | '
                             f'같은 내용으로 해석 가능: {", ".join(decoding["compatible_encodings"])}\n')
                if decoding['ambiguous']:
                    stream.write('다른 해석 후보도 있습니다. plaintext.json의 decoding.candidates를 확인하세요.\n')
                for ref in item['socket_references']:
                    owners = ', '.join(f'PID {o["pid"]} TID {o.get("tid", o["pid"])} FD {o["fd"]}'
                                       for o in ref['owners'])
                    if ref['protocol_name'] == 'UNIX':
                        stream.write(f'{owners} | UNIX | {ref["queue"]}\n')
                    else:
                        stream.write(f'{owners} | {ref["protocol_name"]} | '
                                     f'[{ref["local_ip"]}]:{ref["local_port"]} -> '
                                     f'[{ref["remote_ip"]}]:{ref["remote_port"]} | {ref["queue"]}\n')
                if item['unverified_queue_references'] and not item['socket_references']:
                    stream.write('큐 역방향 연결 불일치: 소켓 소유 관계 미확정\n')
                # JSON escaping prevents captured controls from affecting the index display.
                stream.write(json.dumps(item['text_preview'], ensure_ascii=False) + '\n\n')
        incomplete = bool(discovery_errors or case.manifest['status'] != 'complete_for_policy'
            or any(p['status'] not in ('ok', 'no_files_struct') for p in processes)
            or any(r['status'] == 'partial' for r in records)
            or any(r['status'] != 'complete' for r in probe.buffers.values()))
        summary = {'status': 'partial' if incomplete else 'complete_within_scope',
                   'processes_examined': len(pids), 'thread_fd_tables_examined': len(processes),
                   'socket_file_candidates': len(records),
                   'socket_status_counts': dict(Counter(r['status'] for r in records)),
                   'ip_socket_count': sum(r.get('family') in (2, 10) and 'protocol_name' in r
                                          for r in records),
                   'unix_socket_count': sum(r.get('family') == 1 and r.get('protocol_name') == 'UNIX'
                                            for r in records),
                   'netlink_socket_count': sum(r.get('family') == 16 for r in records),
                   'packet_socket_count': sum(r.get('family') == 17 for r in records),
                   'unverified_forward_skb_count': len(probe.unverified_references),
                   'unique_skb_count': len(probe.buffers),
                   'skb_status_counts': dict(Counter(r['status'] for r in probe.buffers.values())),
                   'nonempty_payload_count': sum(bool(data) for data in probe.payloads.values()),
                    'unique_skb_payload_bytes': sum(len(p['data']) for parts in probe.payload_parts.values() for p in parts),
                   'text_like_payload_count': sum('text_file' in r.get('payload', {}) for r in probe.buffers.values()),
                   'text_encoding_counts': dict(Counter(item['decoding']['encoding'] for item in texts)),
                   'hangul_text_candidates': sum(item['decoding'].get('hangul_characters', 0) > 0 for item in texts),
                   'nonempty_tcp_receive_streams': sum(r.get('receive_stream', {}).get('status') == 'complete' for r in records)}
        sources = [Path(__file__)]
        report = {'schema': 2, 'tool': 'network_info', 'created_utc': datetime.now(timezone.utc).isoformat(),
                  'input': case.provenance(), 'decoder': backend.provenance(), 'summary': summary,
                  'options': {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
                  'script_sha256': source_hashes(),
                  'discovery_errors': discovery_errors, 'processes': processes, 'sockets': records,
                  'buffers': list(probe.buffers.values()), 'vmemmap_evidence': probe.vmemmap_evidence,
                  'limits': LIMITATIONS}
        from .compatibility import inspect_layout
        report['decoder']['network_layout']=inspect_layout(isf)
        save_json(args.output / 'report.json', report)
        save_json(args.output / 'summary.json', summary)
        lines = [json.dumps(summary, ensure_ascii=False), '',
                 'PID/FD | Protocol | Local | Remote | State | Queued skb bytes | Status']
        for row in records:
            if 'protocol_name' not in row:
                continue
            owners = ','.join(f'{o["pid"]}:{o.get("tid", o["pid"])}/{o["fd"]}' for o in row['owners'])
            if row['protocol_name'] == 'UNIX':
                unix_name = json.dumps(row.get('unix_name') or row.get('unix_address') or 'unnamed',
                                       ensure_ascii=False)
                lines.append(f'{owners} | UNIX | {unix_name} | '
                             f'{row.get("peer_sock_address") or "?"} | - | '
                             f'{row.get("unique_buffer_bytes", "?")} | {row["status"]}')
            else:
                lines.append(f'{owners} | {row["protocol_name"]} | [{row.get("local_ip", "?")}]:{row.get("local_port", "?")} | '
                             f'[{row.get("remote_ip", "?")}]:{row.get("remote_port", "?")} | '
                             f'{row.get("state_name") or "-"} | {row.get("unique_buffer_bytes", "?")} | {row["status"]}')
        (args.output / 'sockets.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
        if console_summary:
            print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
            print('REPORT', args.output.resolve() / 'report.json', flush=True)
        if postprocess is not None:
            additional = postprocess(probe, report)
            incomplete = incomplete or bool(additional and additional.get('status') == 'partial')
        return 2 if incomplete else 0
    finally:
        backend.close()


def build_parser(required_inputs=True):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=required_inputs, type=Path)
    parser.add_argument('--symbols', required=required_inputs, type=Path, help='Exact local ISF file or directory')
    target = parser.add_mutually_exclusive_group()
    target.add_argument('--pid', type=positive, action='append', help='Host TGID; repeat for multiple processes')
    target.add_argument('--all', action='store_true', help='Default: scan process leaders reachable from init_task')
    parser.add_argument('--fd', type=nonnegative, action='append', help='Optional FD filter; repeatable')
    parser.add_argument('--queues', choices=('receive', 'all'), default='all')
    parser.add_argument('--encoding', choices=ENCODINGS, default='auto', help='Text encoding detection or explicit override')
    parser.add_argument('--output', required=required_inputs, type=Path, help='New result directory; no overwrite')
    parser.add_argument('--cache-dir', type=Path, default=cache_directory(), help=argparse.SUPPRESS)
    parser.add_argument('--max-tasks', type=positive, default=200000)
    parser.add_argument('--max-fds', type=positive, default=1048576)
    parser.add_argument('--max-buffer-bytes', type=positive, default=16 * 1024 * 1024)
    parser.add_argument('--max-total-bytes', type=positive, default=256 * 1024 * 1024)
    parser.add_argument('--max-buffers', type=positive, default=65536)
    return parser
