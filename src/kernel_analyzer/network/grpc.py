"""Bounded, offline HPACK and gRPC/CRI interpretation of contiguous HTTP/2 bytes.

No state is shared between calls, sockets, directions, or discontinuous ranges.
Missing dynamic-table history and missing RPC paths are never guessed.
"""
import hashlib
import json
import math
from pathlib import Path
import struct
import zlib

LIMIT = 1024 * 1024
TABLES = json.loads(Path(__file__).with_name('hpack_tables.json').read_text())
SCHEMA = json.loads(Path(__file__).with_name('cri_schema.json').read_text())


class DecodeError(ValueError):
    pass


def integer(data, at, prefix):
    if at >= len(data):
        raise DecodeError('truncated HPACK integer')
    mask = (1 << prefix) - 1
    value = data[at] & mask
    at += 1
    if value < mask:
        return value, at
    for shift in range(0, 35, 7):
        if at >= len(data):
            raise DecodeError('truncated HPACK integer')
        byte = data[at]
        at += 1
        value += (byte & 127) << shift
        if not byte & 128:
            return value, at
    raise DecodeError('HPACK integer limit')


HUFFMAN = {(size, code): symbol for symbol, (code, size) in enumerate(TABLES['huffman'])}


def huffman(data):
    out, code, size = bytearray(), 0, 0
    for byte in data:
        for bit in range(7, -1, -1):
            code, size = (code << 1) | ((byte >> bit) & 1), size + 1
            symbol = HUFFMAN.get((size, code))
            if symbol is not None:
                if symbol == 256:
                    raise DecodeError('HPACK EOS in string')
                out.append(symbol)
                code = size = 0
                if len(out) > 65536:
                    raise DecodeError('HPACK expanded string limit')
            elif size > 30:
                raise DecodeError('invalid Huffman code')
    if size > 7 or (size and code != (1 << size) - 1):
        raise DecodeError('invalid Huffman padding')
    return bytes(out)


def string(data, at):
    if at >= len(data):
        raise DecodeError('truncated HPACK string')
    coded = data[at] & 128
    length, at = integer(data, at, 7)
    if length > 65536 or at + length > len(data):
        raise DecodeError('HPACK string length/truncation')
    raw = data[at:at+length]
    return (huffman(raw) if coded else raw), at+length


class HPACK:
    def __init__(self):
        self.dynamic = []
        self.capacity = 4096
        self.valid = True

    def evict(self):
        while sum(32 + len(k) + len(v) for k, v in self.dynamic) > self.capacity:
            self.dynamic.pop()

    def entry(self, index):
        if 1 <= index <= 61:
            return tuple(v.encode() for v in TABLES['static'][index-1])
        if index > 61 and index-62 < len(self.dynamic):
            return self.dynamic[index-62]
        raise DecodeError('HPACK dynamic-table history missing or invalid index')

    def decode(self, data):
        if not self.valid:
            raise DecodeError('HPACK state unavailable after earlier error')
        at, rows, total = 0, [], 0
        try:
            while at < len(data):
                byte = data[at]
                if byte & 128:
                    index, at = integer(data, at, 7)
                    name, value = self.entry(index)
                elif byte & 32 and not byte & 64:
                    capacity, at = integer(data, at, 5)
                    if rows or capacity > 4096:
                        raise DecodeError('unverified HPACK table-size update')
                    self.capacity = capacity
                    self.evict()
                    continue
                else:
                    indexed = bool(byte & 64)
                    index, at = integer(data, at, 6 if indexed else 4)
                    if index:
                        name = self.entry(index)[0]
                    else:
                        name, at = string(data, at)
                    value, at = string(data, at)
                    if indexed:
                        self.dynamic.insert(0, (name, value))
                        self.evict()
                total += len(name) + len(value) + 32
                if total > 65536 or len(rows) >= 256:
                    raise DecodeError('HPACK header-list limit')
                rows.append([name.decode('ascii'), value.decode('utf-8', 'backslashreplace')])
            return rows
        except (DecodeError, UnicodeError):
            self.valid = False
            raise


def varint(data, at):
    result = 0
    for shift in range(0, 70, 7):
        if at >= len(data):
            raise DecodeError('truncated Protobuf varint')
        byte = data[at]
        at += 1
        if shift == 63 and byte > 1:
            raise DecodeError('Protobuf varint overflow')
        result |= (byte & 127) << shift
        if not byte & 128:
            return result, at
    raise DecodeError('Protobuf varint overflow')


def protobuf_scalar(data, at, typ, wire):
    if wire == 0:
        value, at = varint(data, at)
        if typ in ('sint32', 'sint64'):
            if typ == 'sint32': value &= 0xffffffff
            value = (value >> 1) ^ -(value & 1)
        elif typ in ('int32', 'int64') or typ in SCHEMA.get('enums', {}):
            bits = 64 if typ == 'int64' else 32
            value &= (1 << bits) - 1
            if value & (1 << (bits - 1)): value -= 1 << bits
        elif typ == 'uint32': value &= 0xffffffff
        elif typ == 'bool': value = bool(value)
        return value, at
    size = 8 if wire == 1 else 4
    if at + size > len(data): raise DecodeError('truncated Protobuf fixed value')
    raw = data[at:at+size]
    formats = {'fixed64':'<Q','sfixed64':'<q','double':'<d',
               'fixed32':'<I','sfixed32':'<i','float':'<f'}
    value = struct.unpack(formats[typ], raw)[0] if typ in formats else raw.hex()
    if isinstance(value, float) and not math.isfinite(value):
        value = {'nonfinite': 'NaN' if math.isnan(value) else 'Infinity' if value > 0 else '-Infinity', 'raw_hex': raw.hex()}
    return value, at + size


def protobuf_defaults(message, rows):
    """Schema-derived values are separate from bytes actually observed on wire."""
    present = {row['field'] for row in rows}
    defaults = []
    for number, spec in SCHEMA['messages'].get(message, {}).items():
        if int(number) in present: continue
        typ = spec['type']
        if spec.get('repeated'): value = []
        elif typ.startswith('map<'): value = {}
        elif typ in SCHEMA['messages']: continue  # Message presence is explicit.
        elif typ == 'string': value = ''
        elif typ == 'bytes': value = {'hex': '', 'bytes': 0}
        elif typ == 'bool': value = False
        else: value = 0
        row = {'field': int(number), 'name': spec['name'], 'type': typ,
               'value': value, 'basis': 'proto3_default_not_observed_on_wire', 'wire_present': False}
        if typ in SCHEMA.get('enums', {}): row['enum_names'] = SCHEMA['enums'][typ].get('0', [])
        defaults.append(row)
    return defaults


def protobuf(data, message, depth=0, budget=None):
    if depth > 12 or len(data) > LIMIT:
        raise DecodeError('Protobuf depth/byte limit')
    budget = [4096] if budget is None else budget
    fields = SCHEMA['messages'].get(message, {})
    if message.startswith('map<'):
        key, value = message[4:-1].split(',')
        fields = {'1': {'name': 'key', 'type': key}, '2': {'name': 'value', 'type': value}}
    at, rows = 0, []
    while at < len(data):
        budget[0] -= 1
        if budget[0] < 0:
            raise DecodeError('Protobuf field limit')
        start = at
        tag, at = varint(data, at)
        number, wire = tag >> 3, tag & 7
        if not 1 <= number < (1 << 29):
            raise DecodeError('invalid Protobuf field number')
        spec = fields.get(str(number), {})
        typ = spec.get('type', '')
        expected = (2 if typ in ('string', 'bytes') or typ in SCHEMA['messages'] or typ.startswith('map<') else
                    1 if typ in ('fixed64', 'sfixed64', 'double') else
                    5 if typ in ('fixed32', 'sfixed32', 'float') else 0)
        if typ and wire != expected and not (spec.get('repeated') and wire == 2 and expected != 2):
            raise DecodeError('Protobuf wire type disagrees with CRI schema')
        packed = False
        if wire in (0, 1, 5):
            value, at = protobuf_scalar(data, at, typ, wire)
        elif wire == 2:
            length, at = varint(data, at)
            if at + length > len(data):
                raise DecodeError('truncated Protobuf bytes')
            raw = data[at:at+length]
            at += length
            if spec.get('repeated') and expected != 2:
                packed, value, cursor = True, [], 0
                while cursor < len(raw):
                    budget[0] -= 1
                    if budget[0] < 0: raise DecodeError('Protobuf packed element limit')
                    element, cursor = protobuf_scalar(raw, cursor, typ, expected)
                    value.append(element)
            elif typ in SCHEMA['messages'] or typ.startswith('map<'):
                value = protobuf(raw, typ, depth+1, budget)
            elif typ == 'string':
                value = raw.decode('utf-8')
            else:
                value = {'hex': raw[:4096].hex(), 'bytes': len(raw),
                         'sha256': hashlib.sha256(raw).hexdigest()}
        else:
            raise DecodeError('unsupported Protobuf wire type')
        row = {'field': number, 'name': spec.get('name'), 'type': typ or None,
               'wire_type': wire, 'offset': start, 'bytes': at-start, 'value': value,
               'wire_present': True, 'raw_hex': data[start:at][:4096].hex(),
               'raw_sha256': hashlib.sha256(data[start:at]).hexdigest()}
        if packed: row['packed'] = True
        if typ in SCHEMA.get('enums', {}):
            enum = SCHEMA['enums'][typ]
            row['enum_names'] = [enum.get(str(v), []) for v in value] if packed else enum.get(str(value), [])
        if typ in SCHEMA['messages']: row['schema_defaults'] = protobuf_defaults(typ, value)
        rows.append(row)
    return rows


def grpc_messages(data, headers, response_method=None):
    result = {'protocol': 'gRPC', 'status': 'decoded', 'messages': [],
              'path': headers.get(':path'), 'grpc_status': headers.get('grpc-status'),
              'interpretation': 'Observed message bytes; not proof of execution or delivery.'}
    path = (headers.get(':path') or '').split('/')
    method = SCHEMA['methods'].get(path[2]) if len(path) == 3 and path[1] in (
        'runtime.v1.RuntimeService', 'runtime.v1.ImageService') else None
    if method and method.get('service') != path[1]:
        method = None
    # A response without the request path remains generic Protobuf. Never infer
    # the method from a stream ID on another socket or a process name.
    message = method['request'] if method and headers.get(':method') == 'POST' else None
    if response_method in SCHEMA['methods'] and ':status' in headers and ':method' not in headers:
        message = SCHEMA['methods'][response_method]['response']
    if message:
        result.update(cri_method=response_method or path[2], cri_message_type=message,
                      cri_schema_source=SCHEMA['cri_source'])
    at = 0
    try:
        while at < len(data):
            if len(result['messages']) >= 128 or at + 5 > len(data):
                raise DecodeError('gRPC envelope truncated or message limit')
            compressed, length = data[at], int.from_bytes(data[at+1:at+5], 'big')
            if compressed not in (0, 1) or length > LIMIT or at+5+length > len(data):
                raise DecodeError('gRPC message length/flag/truncation')
            raw = data[at+5:at+5+length]
            row = {'offset': at, 'bytes': length, 'compressed': bool(compressed),
                   'sha256': hashlib.sha256(raw).hexdigest(), 'status': 'decoded'}
            result['messages'].append(row)
            at += 5 + length
            if compressed:
                if headers.get('grpc-encoding') != 'gzip':
                    row.update(status='unsupported_compression')
                    result['status'] = 'partial'
                    continue
                decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                raw = decoder.decompress(raw, LIMIT + 1)
                if len(raw) > LIMIT or not decoder.eof or decoder.unused_data:
                    raise DecodeError('gRPC gzip limit/incomplete/multiple members')
            if headers.get('content-type', '').split(';')[0] in ('application/grpc', 'application/grpc+proto'):
                row['protobuf'] = protobuf(raw, message or '')
                if message: row['schema_defaults'] = protobuf_defaults(message, row['protobuf'])
            else:
                row.update(status='unsupported_message_encoding', body_hex=raw[:4096].hex())
                result['status'] = 'partial'
        result['parsed_bytes'] = at
    except (ValueError, UnicodeError, zlib.error) as exc:
        result.update(status='partial', error=str(exc), parsed_bytes=at)
    return result


def decode_streams(data, frames, *, response_methods=None):
    """Decode only per-direction ordered frames; HPACK starts with no old entries."""
    decoder, streams, pending = HPACK(), {}, None
    for frame in frames:
        kind, sid, flags = frame['type'], frame['stream_id'], frame['flags']
        payload = data[frame['payload_offset']:frame['payload_offset']+frame['payload_bytes']]
        if not sid:
            if pending:
                decoder.valid = False
                streams[pending[0]]['errors'].append('interrupted CONTINUATION sequence')
                pending = None
            continue
        row = streams.setdefault(sid, {'stream_id': sid, 'header_blocks': [], 'errors': [],
                                      'data_spans': [], '_data': bytearray(), '_headers': {}})
        try:
            if kind == 'PUSH_PROMISE':
                decoder.valid = False
                raise DecodeError('PUSH_PROMISE HPACK state not decoded')
            if row.get('end_stream_observed') and kind in ('DATA', 'HEADERS'):
                raise DecodeError('frame after observed END_STREAM')
            if pending and (kind != 'CONTINUATION' or sid != pending[0]):
                decoder.valid = False
                streams[pending[0]]['errors'].append('interrupted CONTINUATION sequence')
                pending = None
            base = frame['payload_offset']
            if kind in ('HEADERS', 'DATA') and flags & 8:
                if not payload or payload[0] >= len(payload):
                    raise DecodeError('invalid HTTP/2 padding')
                padding = payload[0]
                payload = payload[1:len(payload)-padding]
                base += 1
            if kind == 'HEADERS':
                if flags & 32:
                    if len(payload) < 5:
                        raise DecodeError('truncated HEADERS priority')
                    payload = payload[5:]
                pending = (sid, bytearray(payload), [frame['offset']])
            elif kind == 'CONTINUATION':
                if not pending or sid != pending[0]:
                    raise DecodeError('CONTINUATION without observed HEADERS')
                pending[1].extend(payload)
                pending[2].append(frame['offset'])
            if kind in ('HEADERS', 'CONTINUATION'):
                if len(pending[1]) > 65536:
                    raise DecodeError('HPACK block byte limit')
                if flags & 4:
                    headers = decoder.decode(bytes(pending[1]))
                    row['header_blocks'].append({'headers': headers, 'frame_offsets': pending[2]})
                    for name, value in headers:
                        if name != name.lower() or not name:
                            raise DecodeError('invalid HTTP/2 header name')
                        if name in row['_headers'] and (name.startswith(':') or name in ('content-type','grpc-encoding','grpc-status')):
                            raise DecodeError('duplicate framing/pseudo-header')
                        row['_headers'][name] = value
                    pending = None
            elif kind == 'DATA':
                if not row['header_blocks']:
                    raise DecodeError('DATA without observed stream headers; message alignment unknown')
                if len(row['_data']) + len(payload) > LIMIT:
                    raise DecodeError('gRPC stream byte limit')
                row['data_spans'].append({'stream_offset': len(row['_data']),
                                          'input_offset': base, 'bytes': len(payload)})
                row['_data'].extend(payload)
            if kind in ('HEADERS', 'DATA') and flags & 1:
                row['end_stream_observed'] = True
        except (ValueError, UnicodeError) as exc:
            row['errors'].append(str(exc))
            if kind in ('HEADERS', 'CONTINUATION'):
                decoder.valid = False
                pending = None
    if pending:
        streams[pending[0]]['errors'].append('incomplete CONTINUATION sequence')
    for row in streams.values():
        headers, body = row.pop('_headers'), bytes(row.pop('_data'))
        content_type = headers.get('content-type', '').split(';')[0]
        if content_type in ('application/grpc', 'application/grpc+proto', 'application/grpc+json') and not row['errors']:
            row['grpc'] = grpc_messages(body, headers, (response_methods or {}).get(row['stream_id']))
        row['status'] = 'partial' if row['errors'] or row.get('grpc', {}).get('status') == 'partial' else 'observed_frames_decoded'
    return list(streams.values())
