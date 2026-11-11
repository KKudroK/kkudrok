from __future__ import annotations
import hashlib
import ipaddress
from pathlib import Path
import re
import struct

from kernel_analyzer.common.capture import require
from kernel_analyzer.common.socket_payload import tcp_window, udp_window, unix_window
from kernel_analyzer.network.text import decode_text
from kernel_analyzer.common.provenance import digest

class Inspector:
    def __init__(self, backend, isf, output):
        self.b = backend
        self.types = isf['user_types']
        self.bases = isf['base_types']
        self.enums = isf.get('enums', {})
        self.output = output
        self.layouts = {}
        self.buffers = {}
        self.unverified_references = {}

    def find(self, kind, member):
        cache_key = (kind, member)
        if cache_key in self.layouts:
            return self.layouts[cache_key]
        result = self.b.kernel.types.field(kind, member)
        self.layouts[cache_key] = result
        return result

    def address(self, kind, address, member):
        offset, spec = self.find(kind, member)
        return address + offset, spec

    def field(self, kind, address, member):
        at, spec = self.address(kind, address, member)
        size = self.scalar_size(kind, member, spec)
        value = int.from_bytes(self.b.layer.read(at, size, pad=False), 'little')
        if spec['kind'] == 'bitfield':
            value = (value >> spec['bit_position']) & ((1 << spec['bit_length']) - 1)
        return value

    def scalar_size(self, kind, member, spec):
        base = spec['type'] if spec['kind'] == 'bitfield' else spec
        if base['kind'] == 'pointer' and spec['kind'] != 'bitfield':
            size = 8
        elif base['kind'] == 'base':
            size = self.bases[base['name']]['size']
        elif base['kind'] == 'enum':
            size = self.enums[base['name']]['size']
        else:
            raise ValueError(f'Non-scalar {kind}.{member}: {spec}')
        if not 1 <= size <= 8:
            raise ValueError(f'Invalid scalar size for {kind}.{member}: {size}')
        if spec['kind'] == 'bitfield' and not (
                0 <= spec['bit_position'] < size * 8 and
                1 <= spec['bit_length'] <= size * 8 - spec['bit_position']):
            raise ValueError(f'Invalid bitfield bounds for {kind}.{member}: {spec}')
        return size

    def evidence(self, kind, address, member):
        at, spec = self.address(kind, address, member)
        size = self.scalar_size(kind, member, spec)
        return self.b.evidence_at(at, size)

    def buffer(self, address):
        key = hex(address)
        if key in self.buffers:
            return key
        row = {'skb_address': key, 'errors': []}
        self.buffers[key] = row
        try:
            values = {name: self.field('sk_buff', address, name)
                      for name in ('len', 'data_len', 'head', 'data', 'tail', 'end', 'sk')}
            row['fields'] = values
            row['field_evidence'] = {name: self.evidence('sk_buff', address, name)
                                     for name in values}
            require(0 <= values['data_len'] <= values['len'] <= 16 * 1024 * 1024,
                    'Invalid/unbounded skb lengths')
            headlen = values['len'] - values['data_len']
            require(values['head'] <= values['data'] <= values['head'] + values['tail']
                    <= values['head'] + values['end'], 'Invalid skb buffer bounds')
            require(values['head'] + values['tail'] - values['data'] == headlen,
                    'skb head length disagrees with tail/data pointers')
            row['linear_bytes'] = headlen
            row['nonlinear_bytes_not_decoded'] = values['data_len']
            row['linear_spans'] = []
            data = bytearray()
            at = values['data']
            left = headlen
            while left:
                count = min(left, 4096 - (at & 4095))
                row['linear_spans'].append(self.b.evidence_at(at, count))
                data.extend(self.b.layer.read(at, count, pad=False))
                at += count
                left -= count
            row['linear_read_status'] = 'complete'
            if data:
                digest = hashlib.sha256(data).hexdigest()
                relative = Path('payloads') / f'{digest}.bin'
                destination = self.output / relative
                if not destination.exists():
                    destination.write_bytes(data)
                row.update(linear_sha256=digest, payload_file=str(relative),
                           printable_fraction=sum(32 <= c <= 126 or c in (9, 10, 13)
                                                  for c in data) / len(data))
                # Protocol labels only: no URLs, headers or secrets in console.
                row['http_markers'] = [{'offset': match.start(),
                                        'kind': 'response' if match.group().startswith(b'HTTP/')
                                        else 'request'}
                                       for match in re.finditer(
                                           rb'(?:HTTP/1\.[01] [1-5][0-9]{2} |(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^\r\n ]{1,2048} HTTP/1\.[01]\r\n)',
                                           data)]
        except Exception as exc:
            row['linear_read_status'] = 'unavailable_or_invalid'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return key

    def queue(self, name, address):
        row = {'name': name, 'head_address': hex(address), 'buffers': [],
               'unverified_buffers': [], 'errors': []}
        try:
            qlen = self.field('sk_buff_head', address, 'qlen')
            first = self.field('sk_buff_head', address, 'next')
            last = self.field('sk_buff_head', address, 'prev')
            row.update(qlen=qlen, next=hex(first), prev=hex(last))
            row['head_evidence'] = self.b.evidence_at(address, 20)
            at, previous = first, address
            visited = set()
            while at != address:
                require(at != 0 and at not in visited and len(visited) < 4096,
                        'Broken/cyclic/unbounded socket queue')
                visited.add(at)
                back = self.field('sk_buff', at, 'prev')
                if back != previous:
                    # The collector is non-atomic. Keep this bounded byte
                    # candidate, but never claim that the socket owns it.
                    key = self.buffer(at)
                    row['unverified_buffers'].append(key)
                    self.unverified_references.setdefault(key, []).append({
                        'queue': name, 'head_address': hex(address),
                        'forward_pointer': hex(at), 'expected_prev': hex(previous),
                        'observed_prev': hex(back),
                        'reason': 'queue_reverse_link_mismatch',
                        'backlink_evidence': self.evidence('sk_buff', at, 'prev')})
                    require(False, 'Queue reverse link mismatch')
                row['buffers'].append(self.buffer(at))
                previous, at = at, self.field('sk_buff', at, 'next')
            require(previous == last, 'Queue tail mismatch')
            require(len(visited) == qlen, 'Queue length mismatch')
            row['status'] = 'empty' if qlen == 0 else 'traversed'
        except Exception as exc:
            row['status'] = 'partial'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return row

    def tree(self, name, address):
        row = {'name': name, 'root_address': hex(address), 'buffers': [],
               'unverified_buffers': [], 'errors': []}
        try:
            root = self.field('rb_root', address, 'rb_node')
            row['root_evidence'] = self.evidence('rb_root', address, 'rb_node')
            stack = [(root, 0)] if root else []
            visited = set()
            offset, _ = self.find('sk_buff', 'rbnode')
            while stack:
                node, parent = stack.pop()
                require(len(visited) < 4096, 'Unbounded retransmission tree')
                if node in visited:
                    row['errors'].append(f'Cyclic retransmission branch at {node:#x}')
                    continue
                visited.add(node)
                try:
                    parent_color = self.field('rb_node', node, '__rb_parent_color')
                    require(self.b.norm(parent_color & ~3) == self.b.norm(parent),
                            'Socket tree parent mismatch')
                except Exception as exc:
                    # A broken branch must not discard independent siblings.
                    # Its bytes can remain an unattributed candidate, but its
                    # children cannot be followed as verified socket members.
                    row['errors'].append(f'{node:#x}: {type(exc).__name__}: {exc}')
                    try:
                        key = self.buffer(node - offset)
                        row['unverified_buffers'].append(key)
                        self.unverified_references.setdefault(key, []).append({
                            'queue': name, 'root_address': hex(address), 'node_address': hex(node),
                            'expected_parent': hex(parent), 'reason': 'tree_parent_unverified',
                            'error': str(exc)})
                    except Exception as candidate_error:
                        row['errors'].append(f'{node:#x} byte candidate: {candidate_error}')
                    continue
                try:
                    row['buffers'].append(self.buffer(node - offset))
                except Exception as exc:
                    row['errors'].append(f'{node:#x}: {type(exc).__name__}: {exc}')
                for member in ('rb_left', 'rb_right'):
                    try:
                        child = self.field('rb_node', node, member)
                        if child:
                            stack.append((child, node))
                    except Exception as exc:
                        row['errors'].append(f'{node:#x}.{member}: {type(exc).__name__}: {exc}')
            row['status'] = 'partial' if row['errors'] else 'empty' if not visited else 'traversed'
        except Exception as exc:
            row['status'] = 'partial'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        return row


class FragmentInspector(Inspector):
    def __init__(self, backend, isf, output, max_buffer_bytes=16 * 1024 * 1024,
                 max_total_bytes=256 * 1024 * 1024, max_buffers=65536):
        super().__init__(backend, isf, output)
        self.vmemmap = None
        self.vmemmap_evidence = None
        self.page_struct_size = None
        self.max_buffer_bytes = max_buffer_bytes
        self.max_total_bytes = max_total_bytes
        self.max_buffers = max_buffers
        self.attempted_bytes = 0
        self.payloads = {}
        self.payload_parts = {}
        self.visiting = set()

    def capture_segment(self, row, pieces, start, length, offset, segment, *, physical=False):
        """Read captured pages independently; offsets preserve holes without zero filling."""
        segment = dict(segment, payload_offset=offset, bytes=length, spans=[], ranges=[])
        row['segments'].append(segment)
        done = 0
        while done < length:
            point = start + done
            count = min(length - done, 4096 - point % 4096)
            remaining = self.max_total_bytes - self.attempted_bytes
            if remaining <= 0:
                row['missing_ranges'].append({'offset': offset + done, 'bytes': length - done,
                                               'reason': 'payload_read_budget'})
                break
            count = min(count, remaining)
            try:
                if physical:
                    spans = self.b.case.spans(point, count)
                    self.attempted_bytes += count
                    data = self.b.case.read_physical(point, count)
                    direct = self.b.case.manifest['source']['page_offset_base'] + point
                    require(data == self.b.layer.read(direct, count, pad=False), 'Physical and virtual reads disagree')
                else:
                    spans = []
                    covered = 0
                    for _, span_length, address, mapped, _ in self.b.layer.mapping(point, count):
                        require(span_length == mapped, 'Unexpected mapping')
                        spans.extend(self.b.case.spans(address, span_length))
                        covered += span_length
                    require(covered == count, 'Incomplete virtual mapping')
                    self.attempted_bytes += count
                    data = self.b.layer.read(point, count, pad=False)
                require(len(data) == count, 'Short payload read')
                pieces.append({'offset': offset + done, 'data': data})
                segment['spans'].extend(spans)
                segment['ranges'].append({'offset': offset + done, 'bytes': count,
                                           'sha256': hashlib.sha256(data).hexdigest()})
            except Exception as exc:
                row['missing_ranges'].append({'offset': offset + done, 'bytes': count,
                                               'reason': str(exc)})
            done += count

    def initialize_pages(self):
        if self.vmemmap is None:
            symbol = self.b.kernel.get_symbol('vmemmap_base').address + self.b.kernel.offset
            self.vmemmap = int.from_bytes(self.b.layer.read(symbol, 8, pad=False), 'little')
            self.vmemmap_evidence = self.b.evidence_at(symbol, 8)
            self.page_struct_size = self.types['page']['size']
            require(self.page_struct_size > 0, 'Invalid struct page size')

    def buffer(self, address):
        key = hex(address)
        require(address not in self.visiting, 'Cyclic skb fragment list')
        if key in self.buffers:
            return key
        require(len(self.buffers) < self.max_buffers, 'Total skb count limit reached')
        require(len(self.visiting) < 32, 'Fragment recursion limit reached')
        self.visiting.add(address)
        row = {'skb_address': key, 'errors': [], 'segments': [], 'missing_ranges': []}
        self.buffers[key] = row
        pieces = []
        assembled = 0
        try:
            values = {name: self.field('sk_buff', address, name)
                      for name in ('len', 'data_len', 'head', 'data', 'tail', 'end')}
            row['fields'] = values
            row['field_evidence'] = {name: self.evidence('sk_buff', address, name) for name in values}
            require(0 <= values['data_len'] <= values['len'] <= self.max_buffer_bytes,
                    'Invalid skb length')
            linear = values['len'] - values['data_len']
            require(values['head'] <= values['data'] <= values['head'] + values['tail']
                    <= values['head'] + values['end'], 'Invalid skb head bounds')
            require(values['head'] + values['tail'] - values['data'] == linear,
                    'Head length does not match data/tail')
            if linear:
                self.capture_segment(row, pieces, values['data'], linear, assembled, {'kind': 'linear'})
                assembled += linear
            if values['data_len']:
                shared = values['head'] + values['end']
                number = self.field('skb_shared_info', shared, 'nr_frags')
                frag_list = self.field('skb_shared_info', shared, 'frag_list')
                frags_at, frags_type = self.address('skb_shared_info', shared, 'frags')
                require(number <= frags_type['count'], 'Fragment count exceeds exact ISF array')
                frag_type = frags_type['subtype']['name']
                frag_size = self.types[frag_type]['size']
                row.update(nr_frags=number, frag_list=hex(frag_list),
                           shared_info_evidence=self.b.evidence_at(shared, 16))
                for index in range(number):
                    self.initialize_pages()
                    frag = frags_at + index * frag_size
                    from .compatibility import fragment_fields
                    def has(member):
                        try:self.find(frag_type,member);return True
                        except KeyError:return False
                    page_field,offset_field,length_field=fragment_fields(has)
                    page=self.field(frag_type,frag,page_field)
                    require(page_field!='netmem' or page&1==0,'NET_IOV fragment is unsupported')
                    length=self.field(frag_type,frag,length_field)
                    offset=self.field(frag_type,frag,offset_field)
                    require(page >= self.vmemmap and (page - self.vmemmap) % self.page_struct_size == 0,
                            'Fragment page pointer is outside/alignment-inconsistent with vmemmap')
                    require(0 < length <= self.max_buffer_bytes and offset <= 16 * 1024 * 1024,
                            'Unbounded fragment')
                    require(assembled + length <= values['len'], 'Fragments exceed skb length')
                    pfn = (page - self.vmemmap) // self.page_struct_size
                    physical = pfn * 4096 + offset
                    segment = {'kind': 'page_fragment', 'index': index, 'bytes': length,
                               'page_address': hex(page), 'pfn': pfn, 'page_offset': offset,
                               'physical_address': hex(physical),
                               'metadata_evidence': self.b.evidence_at(frag, frag_size)}
                    self.capture_segment(row, pieces, physical, length, assembled, segment, physical=True)
                    assembled += length
                linked = []
                while frag_list:
                    require(len(linked) < 4096 and frag_list not in linked, 'Cyclic/unbounded frag_list')
                    linked.append(frag_list)
                    child_key = self.buffer(frag_list)
                    child = self.buffers[child_key]
                    child_length = child.get('fields', {}).get('len')
                    require(type(child_length) is int, 'Child skb length unavailable')
                    require(assembled + child_length <= values['len'],
                            'Fragment list exceeds skb length')
                    pieces.extend({'offset': assembled + part['offset'], 'data': part['data']}
                                  for part in self.payload_parts.get(child_key, []))
                    row['missing_ranges'].extend(dict(gap, offset=assembled + gap['offset'])
                                                 for gap in child.get('missing_ranges', []))
                    row['segments'].append({'kind': 'frag_list', 'skb': child_key,
                                             'bytes': child_length, 'payload_offset': assembled})
                    assembled += child_length
                    frag_list = self.field('sk_buff', frag_list, 'next')
            require(assembled == values['len'], 'Reconstructed skb length mismatch')
        except Exception as exc:
            row['status'] = 'partial_or_invalid'
            row['errors'].append(f'{type(exc).__name__}: {exc}')
        finally:
            self.visiting.remove(address)
        if not hasattr(self, 'payload_parts'):
            self.payload_parts = {}
        # Join only adjacent captured pieces. Keep every later island separately.
        merged = []
        for part in sorted(pieces, key=lambda p: p['offset']):
            if merged and merged[-1]['offset'] + len(merged[-1]['data']) == part['offset']:
                merged[-1]['data'].extend(part['data'])
            else:
                merged.append({'offset': part['offset'], 'data': bytearray(part['data'])})
        merged = [dict(p, data=bytes(p['data'])) for p in merged]
        self.payload_parts[key] = merged
        total = sum(len(p['data']) for p in merged)
        prefix = merged[0]['data'] if merged and merged[0]['offset'] == 0 else b''
        declared = row.get('fields', {}).get('len')
        if prefix or declared == 0:
            self.payloads[key] = prefix
        complete = declared == len(prefix) and not row['errors'] and not row['missing_ranges']
        row.update(status='complete' if complete else 'partial_prefix' if prefix else
                   'partial_ranges' if merged else 'partial_or_invalid', recovered_bytes=total,
                   contiguous_prefix_bytes=len(prefix),
                   payload_scope='complete_skb' if complete else 'separate_ranges_with_original_offsets')
        if prefix:
            row['sha256'] = hashlib.sha256(prefix).hexdigest()
        if declared is not None and assembled < declared:
            row['missing_ranges'].append({'offset': assembled, 'bytes': declared - assembled,
                                           'reason': 'unreadable_or_invalid_segment_metadata'})
        return key


TCP_STATES = {1: 'ESTABLISHED', 2: 'SYN_SENT', 3: 'SYN_RECV', 4: 'FIN_WAIT1',
              5: 'FIN_WAIT2', 6: 'TIME_WAIT', 7: 'CLOSE', 8: 'CLOSE_WAIT',
              9: 'LAST_ACK', 10: 'LISTEN', 11: 'CLOSING', 12: 'NEW_SYN_RECV'}


def export_bytes(output, relative, data, encoding='auto'):
    digest = hashlib.sha256(data).hexdigest()
    path = output / relative
    if path.exists():
        require(path.read_bytes() == data, 'Payload filename collision')
    else:
        with path.open('xb') as stream:
            stream.write(data)
    result = {'file': relative.as_posix(), 'bytes': len(data), 'sha256': digest}
    decoded = decode_text(data, encoding)
    text = decoded.pop('text')
    result['decoding'] = decoded
    if decoded['status'] == 'decoded' and text:
        text_path = relative.with_suffix('.txt')
        target = output / text_path
        encoded = text.encode('utf-8')
        if target.exists():
            require(target.read_bytes() == encoded, 'Decoded text filename collision')
        else:
            with target.open('xb') as stream:
                stream.write(encoded)
        result.update(text_file=text_path.as_posix(), text_output_encoding='utf-8',
                      decoded_text_sha256=hashlib.sha256(encoded).hexdigest(),
                      text_preview=text[:240], text_preview_truncated=len(text) > 240)
    return result


def assemble_tcp(copied, segments):
    """Reject gaps/overlap; trim bytes already consumed, handling 32-bit wrap."""
    recovered = bytearray()
    for segment in segments:
        seq, data = segment['seq'], segment['data']
        flags = segment['flags']
        controls = bool(flags & 2) + bool(flags & 1)
        require((segment['end_seq'] - seq) & 0xffffffff == len(data) + controls,
                'TCP sequence extent disagrees with skb data and SYN/FIN flags')
        seq = (seq + bool(flags & 2)) & 0xffffffff
        relative = (seq - copied) & 0xffffffff
        if relative >= 0x80000000:
            trim = (copied - seq) & 0xffffffff
            data, relative = data[min(trim, len(data)):], 0
        if data:
            require(relative == len(recovered), 'TCP queue contains a gap, overlap or reordering')
            recovered.extend(data)
    return bytes(recovered)


def tcp_ranges(copied, segments):
    """Return separate verified ranges relative to copied_seq; never fill gaps."""
    parts = []
    for item in segments:
        controls = bool(item['flags'] & 2) + bool(item['flags'] & 1)
        require((item['end_seq'] - item['seq']) & 0xffffffff == item['length'] + controls,
                'TCP sequence extent disagrees with declared skb length')
        base = (item['seq'] + bool(item['flags'] & 2) - copied) & 0xffffffff
        if base >= 0x80000000:
            base -= 1 << 32
        for part in item['parts']:
            start, data = base + part['offset'], part['data']
            require(0 <= part['offset'] <= item['length'] - len(data), 'TCP payload part outside skb')
            if start < 0:
                data, start = data[min(-start, len(data)):], 0
            if data:
                parts.append({'offset': start, 'data': data})
    ranges = []
    for part in sorted(parts, key=lambda part: part['offset']):
        if ranges:
            end = ranges[-1]['offset'] + len(ranges[-1]['data'])
            require(part['offset'] >= end, 'TCP ranges overlap; cannot establish an unambiguous stream')
            if part['offset'] == end:
                ranges[-1]['data'].extend(part['data'])
                continue
        ranges.append(dict(part, data=bytearray(part['data'])))
    return [dict(part, data=bytes(part['data'])) for part in ranges]


def receive_stream(probe, sock, queue, output, name, sequence_field='copied_seq'):
    row = {'status': 'partial', 'errors': [], 'sequence_records': [], 'payload_ranges': []}
    try:
        copied = probe.field('tcp_sock', sock, sequence_field)
        row[sequence_field] = copied
        row[sequence_field + '_evidence'] = probe.evidence('tcp_sock', sock, sequence_field)
        segments = []
        complete = queue['status'] in ('empty', 'traversed')
        for key in queue['buffers']:
            try:
                buffer = probe.buffers[key]
                if buffer['status'] != 'complete':
                    row['errors'].append(f'Incomplete skb {key}: exporting only verified sequence ranges')
                cb = probe.address('sk_buff', int(key, 16), 'cb')[0]
                item = {'skb': key, 'seq': probe.field('tcp_skb_cb', cb, 'seq'),
                        'end_seq': probe.field('tcp_skb_cb', cb, 'end_seq'),
                        'flags': probe.field('tcp_skb_cb', cb, 'tcp_flags'),
                        'length': buffer['fields']['len']}
                row['sequence_records'].append(dict(item, evidence=probe.b.evidence_at(cb, 16)))
                parts = getattr(probe, 'payload_parts', {}).get(key)
                if parts is None:
                    parts = [{'offset': 0, 'data': probe.payloads[key]}] if key in probe.payloads else []
                segments.append(dict(item, parts=parts))
                complete = complete and buffer['status'] == 'complete'
            except Exception as exc:
                complete = False
                row['errors'].append(f'{key}: {type(exc).__name__}: {exc}')
        ranges = tcp_ranges(copied, segments)
        complete = complete and (not ranges or (len(ranges) == 1 and ranges[0]['offset'] == 0))
        row['status'] = ('complete' if ranges else 'empty') if complete else 'partial'
        row['recovered_bytes'] = sum(len(part['data']) for part in ranges)
        for index, part in enumerate(ranges):
            relative = Path('streams') / (name + ('' if complete else f'.range-{index}') + '.bin')
            payload = export_bytes(output, relative, part['data'], getattr(probe, 'text_encoding', 'auto'))
            row['payload_ranges'].append({'stream_offset': part['offset'], **payload})
            if index == 0 and part['offset'] == 0:
                row['payload'] = payload
        row['payload_scope'] = ('complete_observed_receive_queue' if sequence_field == 'copied_seq' else
                                'complete_observed_transmit_queues') if complete else 'verified_ranges_with_unresolved_gaps_or_tail'
    except Exception as exc:
        row['errors'].append(f'{type(exc).__name__}: {exc}')
    return row


def queue_payload_view(probe, sock, socket, queue, key):
    """Keep raw skb bytes and separately identify this queue's useful byte window."""
    row = {'skb': key, 'queue': queue, 'status': 'partial', 'ranges': []}
    try:
        if queue == 'sk_error_queue':
            return dict(row, status='raw_only', reason='Error-queue layout is not a received application message')
        skb = int(key, 16)
        length = probe.buffers[key]['fields']['len']
        if socket['family'] == 1:
            kind = probe.field('sock', sock, 'sk_type')
            consumed = probe.field('unix_skb_parms', probe.address('sk_buff', skb, 'cb')[0], 'consumed') if kind == 1 else 0
            start, meta = unix_window(length, kind, consumed)
        elif socket['family'] in (16, 17):
            start, meta = 0, {'message_semantics': 'datagram'}
            if socket['family'] == 16:
                try:
                    cb = probe.address('sk_buff', skb, 'cb')[0]
                    meta['netlink_sender_port_id'] = probe.field('netlink_skb_parms', cb, 'portid')
                    meta['netlink_destination_group'] = probe.field('netlink_skb_parms', cb, 'dst_group')
                    meta['sender_evidence'] = probe.evidence('netlink_skb_parms', cb, 'portid')
                except Exception as exc:
                    meta['sender_status'] = 'unavailable'
                    meta['sender_error'] = str(exc)
            if socket['family'] == 17:
                try:
                    dev = probe.field('sk_buff', skb, 'dev')
                    meta['hardware_type'] = probe.field('net_device', dev, 'type') if dev else None
                    meta['packet_ifindex'] = probe.field('net_device', dev, 'ifindex') if dev else None
                    at = probe.address('sk_buff', skb, 'protocol')[0]
                    meta['ethertype'] = int.from_bytes(probe.b.layer.read(at, 2, pad=False), 'big')
                    meta['device_evidence'] = probe.evidence('sk_buff', skb, 'dev')
                except Exception as exc:
                    meta['link_layout_error'] = str(exc)
        elif socket['protocol'] == 17:
            values = probe.buffers[key]['fields']
            try:
                transport = probe.field('sk_buff', skb, 'transport_header')
            except (KeyError, ValueError):
                transport = probe.field('sk_buff', skb, 'headers.transport_header')
            header = probe.b.layer.read(values['head'] + transport, 8, pad=False)
            start, meta = udp_window(length, values['data'], values['head'], transport, header)
            meta['message_semantics'] = 'datagram'
            meta['udp_header_evidence'] = probe.b.evidence_at(values['head'] + transport, 8)
        else:
            cb = probe.address('sk_buff', skb, 'cb')[0]
            begin, finish, flags = (probe.field('tcp_skb_cb', cb, name) for name in ('seq', 'end_seq', 'tcp_flags'))
            role = {'sk_receive_queue': 'receive_unread', 'sk_write_queue': 'send_queue',
                    'tcp_rtx_queue': 'retransmit_queue'}.get(queue, 'receive_out_of_order')
            start, meta = tcp_window(length, begin, finish, flags, role,
                copied_seq=probe.field('tcp_sock', sock, 'copied_seq'),
                snd_una=probe.field('tcp_sock', sock, 'snd_una'))
            meta['message_semantics'] = 'stream'
        row.update(meta, skb_length=length, skipped_prefix_bytes=start,
                   payload_length=length - start, scope='queue_payload_window')
        (probe.output / 'queue-views').mkdir(exist_ok=True)
        for part in probe.payload_parts.get(key, []):
            lo, hi = max(start, part['offset']), min(length, part['offset'] + len(part['data']))
            if hi <= lo:
                continue
            data = part['data'][lo - part['offset']:hi - part['offset']]
            relative = Path('queue-views') / f'{sock:x}-{skb:x}-{queue}-{lo:x}.bin'
            row['ranges'].append({**export_bytes(probe.output, relative, data),
                                  'payload_offset': lo - start, 'skb_offset': lo})
        row['recovered_bytes'] = sum(part['bytes'] for part in row['ranges'])
        row['status'] = 'complete' if row['recovered_bytes'] == row['payload_length'] else 'partial'
    except Exception as exc:
        row['error'] = f'{type(exc).__name__}: {exc}'
    return row


def inspect_socket(probe, filp, owners, all_queues):
    b = probe.b
    row = {'file_address': hex(filp), 'owners': owners, 'status': 'partial',
           'queues': [], 'errors': [], 'evidence': {}}
    try:
        expected = b.kernel.get_symbol('socket_file_ops').address + b.kernel.offset
        require(b.norm(probe.field('file', filp, 'f_op')) == b.norm(expected),
                'file.f_op is not socket_file_ops')
        socket = probe.field('file', filp, 'private_data')
        require(socket != 0, 'Missing socket pointer')
        require(b.norm(probe.field('socket', socket, 'file')) == b.norm(filp),
                'socket.file back pointer mismatch')
        sock = probe.field('socket', socket, 'sk')
        require(sock != 0, 'Socket has no struct sock')
        for kind, address, field in [('file', filp, 'f_op'), ('file', filp, 'private_data'),
                                     ('socket', socket, 'file'), ('socket', socket, 'sk')]:
            row['evidence'][kind + '.' + field] = probe.evidence(kind, address, field)
        common = probe.address('sock', sock, '__sk_common')[0]
        family = probe.field('sock_common', common, 'skc_family')
        protocol = probe.field('sock', sock, 'sk_protocol')
        row.update(socket_address=hex(socket), sock_address=hex(sock), family=family, protocol=protocol)
        if family not in (1, 2, 10, 16, 17) or (family in (2, 10) and protocol not in (6, 17)):
            row['status'] = 'outside_scope'
            return row
        row['socket_type'] = probe.field('sock', sock, 'sk_type')
        if family in (16, 17):
            from .kernel_protocols import socket_metadata, NETLINK_PROTOCOLS
            label = 'netlink' if family == 16 else 'packet'
            row.update(family_name='AF_NETLINK' if family == 16 else 'AF_PACKET',
                       protocol_name='NETLINK' if family == 16 else 'PACKET')
            row[label] = socket_metadata(family,
                lambda kind, field: probe.field(kind, sock, field),
                lambda at, count: b.layer.read(at, count, pad=False),
                lambda kind, field: probe.address(kind, sock, field)[0], getattr(probe,'enums',{}))
            row['errors'].extend(row[label]['errors'])
            for field in row[label]['field_addresses']:
                try:
                    kind = 'netlink_sock' if family == 16 else 'packet_sock'
                    row['evidence'][kind+'.'+field] = probe.evidence(kind,sock,field)
                except Exception as exc:
                    row['errors'].append(f'Metadata provenance: {exc}')
            try:
                net = probe.field('sock_common', common, 'skc_net.net')
                row['netns_address'] = hex(net) if net else None
                row['net_namespace_inum'] = probe.field('net', net, 'ns.inum') if net else None
                row['evidence']['net_namespace'] = probe.evidence('sock_common', common, 'skc_net.net')
                if family == 17 and row['packet'].get('cached_dev'):
                    dev = row['packet']['cached_dev']
                    index = probe.field('net_device', dev, 'ifindex')
                    devnet = probe.field('net_device', dev, 'nd_net.net')
                    require(devnet == net and index == row['packet'].get('ifindex'), 'Packet device binding mismatch')
                    at = probe.address('net_device', dev, 'name')[0]
                    row['packet']['interface_name'] = b.layer.read(at,16,pad=False).split(b'\0',1)[0].decode('utf-8','backslashreplace')
                    row['packet']['hardware_type'] = probe.field('net_device',dev,'type')
                    row['evidence']['packet_interface'] = b.evidence_at(at,16)
            except Exception as exc:
                row['errors'].append(f'Network namespace/interface: {exc}')
            if family == 16:
                row['netlink']['subsystem'] = NETLINK_PROTOCOLS.get(protocol, str(protocol))
            else:
                from .packet_ring import inspect_rings
                row['packet_rings'] = inspect_rings(probe, sock, row['packet'], row['socket_type'])
                if any(r['status'] == 'partial' for r in row['packet_rings']):
                    row['errors'].append('Packet ring analysis incomplete; see packet_rings')
        elif family == 1:
            row.update(family_name='AF_UNIX', protocol_name='UNIX',
                       state_raw=probe.field('sock_common', common, 'skc_state'))
            for field, label in (('peer', 'peer_sock_address'), ('addr', 'unix_address')):
                try:
                    value = probe.field('unix_sock', sock, field)
                    row[label] = hex(value) if value else None
                    row['evidence']['unix_sock.' + field] = probe.evidence('unix_sock', sock, field)
                except Exception as exc:
                    row['errors'].append(f'UNIX {field}: {type(exc).__name__}: {exc}')
            if row.get('unix_address'):
                try:
                    address = int(row['unix_address'], 16)
                    length = probe.field('unix_address', address, 'len')
                    name_offset = probe.find('unix_address', 'name')[0]
                    path_offset = probe.find('sockaddr_un', 'sun_path')[0]
                    size = length - path_offset
                    require(0 <= size <= 108, 'Invalid UNIX socket name length')
                    raw = b.layer.read(address + name_offset + path_offset, size, pad=False)
                    row['unix_name_hex'] = raw.hex()
                    row['unix_name'] = ('@' + raw[1:].decode('utf-8', 'backslashreplace')
                                        if raw.startswith(b'\0') else
                                        raw.rstrip(b'\0').decode('utf-8', 'backslashreplace'))
                except Exception as exc:
                    row['errors'].append(f'UNIX name: {type(exc).__name__}: {exc}')
        else:
            row.update(family_name='IPv4' if family == 2 else 'IPv6',
                       protocol_name='TCP' if protocol == 6 else 'UDP')
            state = probe.field('sock_common', common, 'skc_state')
            row['state_raw'] = state
            row['state_name'] = TCP_STATES.get(state, 'UNKNOWN') if protocol == 6 else None
            fields = [('local_ip', 'skc_rcv_saddr', 4), ('remote_ip', 'skc_daddr', 4)] if family == 2 else [
                      ('local_ip', 'skc_v6_rcv_saddr', 16), ('remote_ip', 'skc_v6_daddr', 16)]
            for label, field, size in fields:
                address = probe.address('sock_common', common, field)[0]
                row[label] = str(ipaddress.ip_address(b.layer.read(address, size, pad=False)))
                row['evidence'][field] = b.evidence_at(address, size)
            row['local_port'] = probe.field('sock_common', common, 'skc_num')
            remote = probe.address('sock_common', common, 'skc_dport')[0]
            row['remote_port'] = int.from_bytes(b.layer.read(remote, 2, pad=False), 'big')
            for field in ('skc_num', 'skc_dport', 'skc_state', 'skc_family'):
                row['evidence'][field] = probe.evidence('sock_common', common, field)
            row['remote_endpoint_unset'] = row['remote_port'] == 0 and int(ipaddress.ip_address(row['remote_ip'])) == 0
        specs = [('sock', 'sk_receive_queue', False)]
        if family in (2, 10) and protocol == 17:
            try:
                probe.find('udp_sock', 'reader_queue')
                reader_present = True
            except KeyError:
                reader_present = 'udp_sock' not in probe.types
            if reader_present:
                specs.append(('udp_sock', 'reader_queue', False))
            else:
                row['udp_reader_queue_status']='not_in_observed_structure'
        if all_queues:
            specs += [('sock', 'sk_write_queue', False), ('sock', 'sk_error_queue', False)]
            if family in (2, 10) and protocol == 6:
                try:
                    probe.find('sock', 'tcp_rtx_queue')
                    retransmit_present = True
                except KeyError:
                    retransmit_present = 'sock' not in probe.types
                if retransmit_present:
                    specs.append(('sock','tcp_rtx_queue',True))
                else:row['tcp_retransmit_layout']='write_queue_only; no dedicated tcp_rtx_queue field'
                try:
                    _,oot=probe.find('tcp_sock','out_of_order_queue')
                    oot_tree=oot.get('name') in ('rb_root','rb_root_cached')
                except KeyError:oot_tree=True
                specs.append(('tcp_sock','out_of_order_queue',oot_tree))
        for kind, field, tree in specs:
            try:
                address = probe.address(kind, sock, field)[0]
                queue = probe.tree(field, address) if tree else probe.queue(field, address)
            except Exception as exc:
                queue = {'name': field, 'status': 'partial', 'buffers': [], 'errors': [str(exc)]}
            row['queues'].append(queue)
        row['payload_views'] = [queue_payload_view(probe, sock, row, q['name'], key)
                                for q in row['queues'] for key in q['buffers']]
        if family in (2, 10) and protocol == 6 and state != 10:
            row['receive_stream'] = receive_stream(probe, sock, row['queues'][0], probe.output,
                                                    'socket-' + format(filp, 'x'))
            send = [q for q in row['queues'] if q['name'] in ('sk_write_queue','tcp_rtx_queue')]
            if send:
                combined = {'status':'traversed' if all(q['status'] in ('empty','traversed') for q in send) else 'partial',
                            'buffers':list(dict.fromkeys(key for q in send for key in q['buffers']))}
                row['send_stream'] = receive_stream(probe, sock, combined, probe.output,
                    'socket-' + format(filp,'x') + '-tx', 'snd_una')
        keys = {key for q in row['queues'] for key in q['buffers']}
        row['unique_buffer_bytes'] = sum(len(probe.payloads[key]) for key in keys if key in probe.payloads)
        row['status'] = 'decoded'
        if (row['errors'] or any(q['status'] == 'partial' for q in row['queues'])
                or any(key not in probe.payloads or probe.buffers[key]['status'] != 'complete' for key in keys)
                or row.get('receive_stream', {}).get('status') == 'partial'
                or row.get('send_stream', {}).get('status') == 'partial'
                or any(view['status'] == 'partial' for view in row['payload_views'])):
            row['status'] = 'partial'
    except Exception as exc:
        row['errors'].append(f'{type(exc).__name__}: {exc}')
    return row


def checksum(data):
    if len(data) & 1: data += b'\0'
    n = sum(struct.unpack('>' + str(len(data) // 2) + 'H', data))
    while n >> 16: n = (n & 65535) + (n >> 16)
    return n == 65535


def parse_packet(data):
    require(len(data) >= 40 and data[0] >> 4 == 4 and data[9] == 6, 'Not IPv4 TCP')
    ihl = (data[0] & 15) * 4
    require(20 <= ihl <= 60 and int.from_bytes(data[2:4], 'big') == len(data), 'IP length')
    require(int.from_bytes(data[6:8], 'big') & 0x3fff == 0, 'IP fragmentation')
    require(checksum(data[:ihl]), 'IPv4 checksum')
    tcp = data[ihl:]
    require(len(tcp) >= 20, 'Truncated TCP header')
    thl = (tcp[12] >> 4) * 4
    require(20 <= thl <= 60 and thl <= len(tcp), 'TCP header length')
    require(checksum(data[12:20] + b'\0\6' + len(tcp).to_bytes(2, 'big') + tcp), 'TCP checksum')
    src, dst, seq, ack = struct.unpack('>HHII', tcp[:12])
    require(src and dst, 'Zero port')
    payload = tcp[thl:]
    return {'source': [str(ipaddress.ip_address(data[12:16])), src],
            'destination': [str(ipaddress.ip_address(data[16:20])), dst],
            'seq': seq, 'ack': ack, 'flags': tcp[13], 'payload_offset': ihl + thl,
            'payload_bytes': len(payload), 'payload_sha256': digest(payload)}
