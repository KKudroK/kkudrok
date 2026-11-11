"""References held outside ordinary file descriptor tables.

UNIX SCM_RIGHTS queues and version-selected io_uring registered file tables.
Root discovery is bounded to indexed UNIX sockets and io_uring FDs; this is not
a whole-heap reconstruction or a complete in-flight io_uring request decoder."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
import gzip
import json
import lzma
import struct
import time
from kernel_analyzer.relations import kernel_io as identity
from kernel_analyzer.relations.analysis_contracts import PendingInputs, StageResult, collect_stage
from collections import defaultdict
from kernel_analyzer.relations.kernel_io import AnalysisError


# ---- process_pending ----


FIELDS = {
    'task_struct': 'thread_pid', 'pid': 'level numbers', 'upid': 'nr',
    'sock': 'sk_receive_queue', 'sk_buff_head': 'next prev qlen',
    'sk_buff': 'next prev cb len data_len data',
    'unix_sock': 'scm_stat.nr_fds.counter',
    'unix_skb_parms': 'fp pid uid.val gid.val consumed',
    'scm_fp_list': 'count max fp',
    'io_ring_ctx': 'file_table.data.nr file_table.data.nodes file_table.bitmap file_table.files nr_user_files',
    'io_rsrc_node': 'type refs file_ptr',
    'io_fixed_file': 'file_ptr',
}


class PendingLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': identity.file_identity(path), 'pending_layout': 2}
        data = cache.get('pending_isf', key)
        if data:
            return compiler(data), True
        result = compile_isf(path, lambda raw: compiler.compile(raw, FIELDS, ('io_uring_fops',)))
        cache.put('pending_isf', key, result.data)
        return result, False


def untag_registered_file(value):
    # Linux v6.18 io_uring/filetable.h: FFS_NOWAIT=1, FFS_ISREG=2.
    address = value & ~3
    if not address or address & 7:
        raise AnalysisError('Invalid tagged io_uring file reference')
    return address


class PendingResources:
    def __init__(self, inputs: PendingInputs, layout, max_nodes=4096, payload_bytes=160, paths=True):
        self.inputs, self.r, self.l = inputs, inputs.r, layout
        self.max_nodes, self.payload_bytes, self.paths = max_nodes, payload_bytes, paths
        self.files, self.messages, self.rings = {}, [], []
        self.errors, self.pid_objects = [], None
        self.seconds = 0.0
        self.reference_count = 0
        self.stats = {'unix_sockets_checked': 0, 'unix_queues_walked': 0,
                      'queued_file_references': 0, 'io_uring_rings': 0,
                      'registered_file_references': 0, 'unique_held_files': 0}

    def value(self, address, typ, name):
        field = self.l.field(typ, name)
        if not 1 <= field['size'] <= 8:
            raise AnalysisError('Not a pending-resource scalar: ' + typ + '.' + name)
        return self.r.uint(address + field['offset'], field['size'])

    def error(self, kind, address, exc):
        self.errors.append({'scope': kind, 'address': hex(address), 'error': str(exc)})

    def credential(self, pointer):
        result = {'pid_object': hex(pointer), 'source': 'queued_scm_credentials',
                  'status': 'no_current_task_pointer_match', 'processes': []}
        if not pointer:
            result['status'] = 'not_present'
            return result
        level = self.value(pointer, 'pid', 'level')
        if level > 32:
            raise AnalysisError('Invalid queued credential PID level')
        result['host_tid'] = self.value(pointer + self.l.off('pid', 'numbers'), 'upid', 'nr')
        if self.pid_objects is None:
            self.pid_objects = defaultdict(list)
            for pid, task in self.inputs.tasks.items():
                try:
                    for thread, tid in self.inputs.threads(pid, task):
                        ref = self.value(thread, 'task_struct', 'thread_pid')
                        self.pid_objects[ref].append({'pid': pid, 'tid': tid})
                except AnalysisError as exc:
                    self.error('credential_task_index', task, exc)
        result['processes'] = self.pid_objects.get(pointer, [])
        if result['processes']:
            result['status'] = 'current_task_pointer_match'
        return result

    def held_file(self, address, holder):
        if self.reference_count >= 200000:
            raise AnalysisError('Global pending-file reference budget reached')
        self.reference_count += 1
        key = hex(address)
        if key not in self.files:
            value = self.inputs.decode_file(address)
            if self.paths:
                value.update(self.inputs.path(address))
            value['current_fd_owners'] = self.inputs.owners([address], 0)
            value['fd_owner_search_status'] = 'complete_in_acquired_task_fd_scope' if self.inputs.owner_index_complete else 'partial'
            value['kernel_holders'] = []
            self.files[key] = value
            if value.get('errors'):
                self.error('held_file', address, '; '.join(value['errors']))
        self.files[key]['kernel_holders'].append(holder)
        return key

    def unix_queue(self, sk):
        self.stats['unix_sockets_checked'] += 1
        expected = self.value(sk, 'unix_sock', 'scm_stat.nr_fds.counter')
        if expected > self.max_nodes:
            raise AnalysisError('UNIX queued-file count exceeds bound or is negative')
        if not expected:
            return
        self.stats['unix_queues_walked'] += 1
        owners = self.inputs.socket_owners(sk, 0)
        peer = int(self.inputs.sockets[sk].get('peer_sk_address', '0'), 16)
        peer_owners = self.inputs.socket_owners(peer, 0) if peer else []
        head = sk + self.l.off('sock', 'sk_receive_queue')
        current, previous, seen = self.value(head, 'sk_buff_head', 'next'), head, set()
        references = 0
        while current != head:
            if not current or current in seen or len(seen) >= self.max_nodes:
                raise AnalysisError('UNIX receive queue cycle/null/limit')
            seen.add(current)
            if self.value(current, 'sk_buff', 'prev') != previous:
                raise AnalysisError('UNIX receive queue backlink mismatch')
            cb = current + self.l.off('sk_buff', 'cb')
            fp = self.value(cb, 'unix_skb_parms', 'fp')
            if fp:
                count = self.value(fp, 'scm_fp_list', 'count')
                maximum = self.value(fp, 'scm_fp_list', 'max')
                capacity = self.l.field('scm_fp_list', 'fp')['size'] // 8
                if not 0 < count <= maximum <= capacity or references + count > self.max_nodes:
                    raise AnalysisError('Invalid scm_fp_list count/capacity')
                credential = self.credential(self.value(cb, 'unix_skb_parms', 'pid'))
                message = {'message_address': hex(current), 'receiver_sk_address': hex(sk),
                    'receiver_owners': owners, 'connected_peer_owners': peer_owners,
                    'credential': credential, 'credential_uid': self.value(cb, 'unix_skb_parms', 'uid.val'),
                    'credential_gid': self.value(cb, 'unix_skb_parms', 'gid.val'), 'file_addresses': [],
                    'state': 'queued_for_receive', 'receiver_fd_installation': 'not_observed_from_this_queued_message'}
                self.messages.append(message)
                data = self.r.read(fp + self.l.off('scm_fp_list', 'fp'), count * 8)
                for position, (file,) in enumerate(struct.iter_unpack('<Q', data)):
                    if not file:
                        raise AnalysisError('Queued SCM file reference is null')
                    holder = {'kind': 'scm_rights', 'message_address': hex(current), 'receiver_sk_address': hex(sk),
                              'position': position, 'owners': owners}
                    message['file_addresses'].append(self.held_file(file, holder))
                    references += 1
                self.stats['queued_file_references'] += count
                length, fragmented = self.value(current, 'sk_buff', 'len'), self.value(current, 'sk_buff', 'data_len')
                consumed = self.value(cb, 'unix_skb_parms', 'consumed')
                if fragmented > length or consumed > length:
                    raise AnalysisError('UNIX skb length/consumed state inconsistent')
                message.update(length=length, data_len=fragmented, consumed=consumed)
                take = min(self.payload_bytes, max(0, length - fragmented - consumed))
                message['payload'] = {'total_bytes': length - consumed, 'captured_bytes': 0,
                    'status': 'disabled' if not self.payload_bytes else 'not_captured_or_unsupported',
                    'prefix_hex': '', 'complete_payload': False}
                if take:
                    try:
                        payload = self.r.read(self.value(current, 'sk_buff', 'data') + consumed, take)
                        message['payload'].update(captured_bytes=len(payload), prefix_hex=payload.hex(), status='captured_prefix',
                                                  complete_payload=len(payload) == length - consumed)
                    except AnalysisError as exc:
                        message['payload'].update(status='read_error', error=str(exc))
                        self.error('unix_payload_prefix', current, exc)
            previous, current = current, self.value(current, 'sk_buff', 'next')
        if self.value(head, 'sk_buff_head', 'prev') != previous or self.value(head, 'sk_buff_head', 'qlen') != len(seen):
            raise AnalysisError('UNIX receive queue length/tail mismatch')
        if references != expected:
            raise AnalysisError('Walked SCM file references disagree with socket scm_fds counter')

    def ring(self, file):
        self.stats['io_uring_rings'] += 1
        ctx = self.r.value(file, 'file', 'private_data')
        modern = self.l.has('io_ring_ctx', 'file_table.data.nr') and self.l.has('io_ring_ctx', 'file_table.data.nodes')
        if modern:
            count = self.value(ctx, 'io_ring_ctx', 'file_table.data.nr')
            nodes = self.value(ctx, 'io_ring_ctx', 'file_table.data.nodes')
            stride, field_offset = 8, 0
        elif self.l.has('io_ring_ctx', 'nr_user_files') and self.l.has('io_ring_ctx', 'file_table.files'):
            count = self.value(ctx, 'io_ring_ctx', 'nr_user_files')
            nodes = self.value(ctx, 'io_ring_ctx', 'file_table.files')
            stride = self.l.sizes.get('io_fixed_file', 0)
            field = self.l.field('io_fixed_file', 'file_ptr')
            field_offset = field['offset']
            if not (8 <= stride <= 256 and field['size'] == 8 and 0 <= field_offset <= stride - 8):
                raise AnalysisError('Unsupported io_fixed_file slot layout')
        else:
            raise AnalysisError('Unsupported io_uring registered file table layout')
        if count > self.max_nodes or count and not nodes:
            raise AnalysisError('io_uring registered table exceeds bound/null')
        owners = self.inputs.owners([file], 0)
        ring = {'ring_file_address': hex(file), 'context_address': hex(ctx), 'owners': owners,
                'capacity': count, 'slots': [], 'inflight_requests_status': 'not_decoded',
                'table_layout': 'resource_nodes' if modern else 'flat_tagged_files'}
        self.rings.append(ring)
        bitmap = self.value(ctx, 'io_ring_ctx', 'file_table.bitmap')
        bits = self.r.read(bitmap, (count + 7) // 8) if count and bitmap else None
        for first in range(0, count, 256):
            size = min(256, count - first)
            data = self.r.read(nodes + first * stride, size * stride)
            for offset in range(size):
                node = struct.unpack_from('<Q', data, offset * stride + field_offset)[0]
                index = first + offset
                if bits is not None and bool(bits[index // 8] & (1 << (index & 7))) != bool(node):
                    raise AnalysisError('io_uring registered bitmap/node mismatch')
                if not node:
                    continue  # Registered table can intentionally contain holes.
                if modern:
                    if self.value(node, 'io_rsrc_node', 'type') != 0:
                        raise AnalysisError('io_uring node is not a file resource')
                    refs = self.value(node, 'io_rsrc_node', 'refs')
                    if not 0 < refs < 1 << 31:
                        raise AnalysisError('Invalid io_uring resource node references')
                    tagged = self.value(node, 'io_rsrc_node', 'file_ptr')
                else:
                    tagged = node
                address = untag_registered_file(tagged)
                holder = {'kind': 'io_uring_registered_file', 'ring_file_address': hex(file),
                          'slot': index, 'owners': owners}
                key = self.held_file(address, holder)
                slot = {'slot': index, 'file_address': key, 'tag_bits': tagged & 3}
                slot.update({'node_address': hex(node)} if modern else
                            {'slot_address': hex(nodes + index * stride + field_offset)})
                ring['slots'].append(slot)
                self.stats['registered_file_references'] += 1

    def run(self, processes) -> StageResult:
        """Return pending-resource patches, file artifacts and coverage; input is read-only."""
        result = collect_stage(processes, 'pending_resources', self._populate)
        result['files'] = self.files
        return result

    def _populate(self, processes):
        started = time.perf_counter()
        for sk, data in self.inputs.sockets.items():
            if data.get('protocol') != 'unix':
                continue
            try:
                self.unix_queue(sk)
            except AnalysisError as exc:
                self.error('unix_scm_queue', sk, exc)
        if 'io_uring_fops' in self.l.symbols:
            symbol = self.l.symbols['io_uring_fops'] + self.r.base.slide
            for file in self.inputs.files:
                try:
                    if self.r.value(file, 'file', 'f_op') == symbol:
                        self.ring(file)
                except AnalysisError as exc:
                    self.error('io_uring_file', file, exc)
        else:
            self.error('io_uring_capability', 0, 'io_uring_fops symbol unavailable')
        self.stats['unique_held_files'] = len(self.files)
        for pid, process in processes.items():
            if process.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                continue
            number = int(pid)
            process['pending_resources'] = {
                'status': 'partial' if self.errors else 'read_in_indexed_sources',
                'queued_transfers': [m for m in self.messages if any(o['pid'] == number for o in m['receiver_owners'])],
                'credential_linked_transfers': [m for m in self.messages if any(p['pid'] == number for p in m['credential']['processes'])],
                'registered_rings': [r for r in self.rings if any(o['pid'] == number for o in r['owners'])]}
        self.seconds = time.perf_counter() - started
        return {'enabled': True, 'status': 'partial' if self.errors else 'complete_in_indexed_source_scope',
                'max_file_references': 200000,
                'stats': self.stats, 'errors': self.errors}


def present_pending(raw, files, owners):
    def file_view(address):
        item = files[address]
        mode = item.get('access_mode', 0) & 3
        value = {'path': item.get('path'), 'type': item.get('kind'), 'deleted': item.get('unlinked'),
                 'access': {0: 'unknown', 1: 'read', 2: 'write', 3: 'read_write'}[mode],
                 'position': item.get('position'), 'current_fd_owners': owners(item['current_fd_owners']),
                 'fd_owner_search_status': item.get('fd_owner_search_status', 'unknown'),
                 'held_by': []}
        for holder in item['kernel_holders']:
            value['held_by'].append({'kind': holder['kind'], 'owners': owners(holder['owners']),
                                    **({'slot': holder['slot']} if 'slot' in holder else {})})
        if item.get('errors'):
            value['issue'] = '보관된 파일 정보 일부를 읽지 못했습니다.'
        return value
    def message_view(message):
        credential = message['credential']
        value = {'state': message['state'], 'receiver_fd_installation': message['receiver_fd_installation'],
                 'receiver_sockets': owners(message['receiver_owners']),
                 'connected_peers': owners(message['connected_peer_owners']),
                 'credential_reference': {'host_tid': credential.get('host_tid'), 'status': credential['status'],
                    'processes': [{'pid': p['pid'], 'tid': p['tid']} for p in credential['processes']]},
                 'files': [file_view(f) for f in message['file_addresses']]}
        if 'payload' in message:
            value['payload'] = {k: v for k, v in message['payload'].items() if k != 'error'}
            if message['payload'].get('error'):
                value['payload']['issue'] = '전달 메시지의 내용 일부를 읽지 못했습니다.'
            try:
                text = bytes.fromhex(value['payload']['prefix_hex']).decode('utf-8')
                if all(c.isprintable() or c in '\r\n\t' for c in text):
                    value['payload']['preview_text'] = text
            except UnicodeDecodeError:
                pass
        return value
    return {'status': raw['status'],
            'queued_transfers': [message_view(m) for m in raw['queued_transfers']],
            'credential_linked_transfers': [message_view(m) for m in raw['credential_linked_transfers']],
            'registered_rings': [{'ring_fds': owners(r['owners']), 'capacity': r['capacity'],
                'inflight_requests_status': r['inflight_requests_status'],
                'slots': [{'slot': s['slot'], 'file': file_view(s['file_address'])} for s in r['slots']]}
                for r in raw['registered_rings']]}


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='pending'))
