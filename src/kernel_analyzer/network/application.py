from __future__ import annotations
from collections import defaultdict
import hashlib
import ipaddress
import re

from kernel_analyzer.network.text import decode_text

HTTP_START = re.compile(rb'(?:HTTP/1\.[01] [0-9]{3}(?: [^\r\n]*)?|[A-Z]{1,24} [^\x00-\x20]+ HTTP/1\.[01])\r\n')


TOKEN = re.compile(rb"[!#$%&'*+.^_|~0-9A-Za-z-]+")


def text_view(data, limit=8192):
    # Decode a bounded prefix, preserving multibyte characters at its edge.
    sample = data[:limit]
    decoded = decode_text(sample)
    if decoded['status'] != 'decoded' and len(data) > limit:
        for trim in range(1, 5):
            decoded = decode_text(sample[:-trim])
            if decoded['status'] == 'decoded':
                break
    text = decoded.get('text') if decoded['status'] == 'decoded' else None
    if text is not None:
        text = ''.join(c if c in '\r\n\t' or (ord(c) >= 32 and ord(c) != 127)
                       else '\\u' + format(ord(c), '04x') for c in text)
    return {'text': text, 'encoding': decoded.get('encoding'),
            'encoding_confidence': decoded.get('confidence'), 'preview_truncated': len(data) > limit,
            'bytes': len(data), 'hex_preview': sample[:128].hex(' ')}


def http_messages(data, maximum=200):
    """Conservative HTTP/1 framing, without searching for fake messages in bodies.

    Only a start at offset zero or an established next-message boundary is parsed.
    Chunked, close-delimited and ambiguous framing remain explicitly incomplete.
    Responses are never called complete HTTP transactions without request context.
    """
    messages, at = [], 0
    while at < len(data) and len(messages) < maximum:
        match = HTTP_START.match(data, at)
        if not match:
            break
        row = {'offset': at, 'start_line': data[at:match.end()-2].decode('latin-1'),
               'status': 'header_partial', 'headers': [], 'framing_complete': False}
        end = data.find(b'\r\n\r\n', match.end()-2, min(len(data), at + 65536))
        if end < 0:
            messages.append(row)
            break
        fields = defaultdict(list)
        valid = True
        for line in data[match.end():end].split(b'\r\n'):
            if not line:
                continue
            name, separator, value = line.partition(b':')
            if not separator or not TOKEN.fullmatch(name) or any(x < 32 and x != 9 for x in value) or b'\x7f' in value:
                valid = False
                break
            key, val = name.decode('ascii'), value.strip().decode('latin-1')
            row['headers'].append([key, val])
            fields[key.lower()].append(val)
        begin = end + 4
        row['header_bytes'] = begin - at
        response = row['start_line'].startswith('HTTP/')
        status_code = int(row['start_line'].split(' ')[1]) if response else None
        row.update(kind='response' if response else 'request',
                   request_context='not_correlated' if response else 'request_line_present')
        length = None
        if not valid:
            row['status'] = 'invalid_headers'
        elif response and (status_code in (204, 304) or 100 <= status_code < 200):
            # These statuses end at the header boundary. A 304 Content-Length
            # describes the selected representation, not a captured response body.
            length = 0
        elif 'transfer-encoding' in fields:
            row['status'] = 'ambiguous_framing' if 'content-length' in fields else 'transfer_encoding_not_decoded'
        elif 'content-length' in fields:
            values = [v.strip() for field in fields['content-length'] for v in field.split(',')]
            if not values or any(not re.fullmatch('[0-9]{1,16}', v) for v in values) or len({int(v) for v in values}) != 1:
                row['status'] = 'ambiguous_framing'
            else:
                length = int(values[0])
        elif not response:
            length = 0
        else:
            row['status'] = 'body_length_unknown'
        # HEAD, CONNECT and protocol upgrades require request context. Do not
        # silently apply their response framing from this one direction alone.
        if response and status_code == 101:
            length, row['status'] = None, 'protocol_upgrade_not_decoded'
        if length is not None:
            available = min(length, len(data) - begin)
            row.update(expected_body_bytes=length, recovered_body_bytes=available,
                       framing_complete=available == length,
                       status='declared_body_complete' if available == length else 'body_partial')
            body = data[begin:begin+available]
        else:
            body = data[begin:]
            row['recovered_body_bytes'] = len(body)
        row['body'] = text_view(body)
        row['content_encoding'] = ', '.join(fields.get('content-encoding', [])) or 'identity'
        messages.append(row)
        if not row['framing_complete'] or length is None:
            break
        at = begin + length
        if response and (status_code == 101 or row['start_line'].startswith('HTTP/1.0')):
            break
    return messages


def _dns_name(message, offset):
    labels, seen = [], set()
    next_offset = None
    total = 0
    for _ in range(64):
        if offset >= len(message) or offset in seen:
            raise ValueError('Truncated or cyclic DNS name')
        seen.add(offset)
        length = message[offset]
        if length & 0xc0 == 0xc0:
            if offset + 1 >= len(message):
                raise ValueError('Truncated DNS compression pointer')
            target = ((length & 0x3f) << 8) | message[offset + 1]
            if target >= offset:
                raise ValueError('Forward DNS compression pointer')
            if next_offset is None:
                next_offset = offset + 2
            offset = target
            continue
        if length & 0xc0:
            raise ValueError('Invalid DNS label kind')
        offset += 1
        if length == 0:
            return '.'.join(labels) + '.', next_offset if next_offset is not None else offset
        if length > 63 or offset + length > len(message):
            raise ValueError('Invalid DNS label length')
        total += length + 1
        if total > 255:
            raise ValueError('DNS name too long')
        label = message[offset:offset + length]
        labels.append(label.decode('ascii', 'backslashreplace'))
        offset += length
    raise ValueError('DNS name recursion limit')


def _dns_header(message, transport, payload_offset, declared_bytes=None):
    if len(message) < 12:
        return None
    flags = int.from_bytes(message[2:4], 'big')
    questions = int.from_bytes(message[4:6], 'big')
    answers = int.from_bytes(message[6:8], 'big')
    authority = int.from_bytes(message[8:10], 'big')
    additional = int.from_bytes(message[10:12], 'big')
    if not 1 <= questions <= 16 or flags & 0x0040 or flags >> 11 & 0xf > 5:
        return None
    if answers + authority + additional > 4096:
        return None
    position, decoded = 12, []
    try:
        for _ in range(questions):
            name, position = _dns_name(message, position)
            if position + 4 > len(message):
                return None
            qtype = int.from_bytes(message[position:position + 2], 'big')
            qclass = int.from_bytes(message[position + 2:position + 4], 'big')
            if qtype == 0 or qclass == 0:
                return None
            decoded.append({'name': name, 'type': qtype, 'class': qclass})
            position += 4
    except ValueError:
        return None
    decoded_answers = []
    record_status = 'record_boundaries_decoded'
    for section, count in (('answer', answers), ('authority', authority), ('additional', additional)):
        for _ in range(count):
            if len(decoded_answers) >= 64:
                record_status = 'record_limit_reached'
                break
            try:
                name, position = _dns_name(message, position)
                if position + 10 > len(message):
                    raise ValueError('Truncated DNS record header')
                kind = int.from_bytes(message[position:position + 2], 'big')
                klass = int.from_bytes(message[position + 2:position + 4], 'big')
                ttl = int.from_bytes(message[position + 4:position + 8], 'big')
                size = int.from_bytes(message[position + 8:position + 10], 'big')
                position += 10
                if position + size > len(message):
                    raise ValueError('Truncated DNS record data')
                value = None
                if kind == 1 and size == 4:
                    value = str(ipaddress.IPv4Address(message[position:position + 4]))
                elif kind == 28 and size == 16:
                    value = str(ipaddress.IPv6Address(message[position:position + 16]))
                elif kind in (2, 5, 12):
                    value, end = _dns_name(message, position)
                    if end != position + size:
                        raise ValueError('DNS name record length mismatch')
                elif kind == 33 and size >= 7:
                    target, end = _dns_name(message, position + 6)
                    if end != position + size:
                        raise ValueError('DNS SRV record length mismatch')
                    value = {'priority': int.from_bytes(message[position:position + 2], 'big'),
                             'weight': int.from_bytes(message[position + 2:position + 4], 'big'),
                             'port': int.from_bytes(message[position + 4:position + 6], 'big'),
                             'target': target}
                decoded_answers.append({'section': section, 'name': name, 'type': kind,
                                        'class': klass, 'ttl': ttl, 'data_bytes': size,
                                        'value': value})
                position += size
            except ValueError:
                record_status = 'records_partial'
                break
        if record_status != 'record_boundaries_decoded':
            break
    return {'protocol': 'DNS', 'transport': transport, 'payload_offset': payload_offset,
            'transaction_id': int.from_bytes(message[:2], 'big'),
            'kind': 'response' if flags & 0x8000 else 'query',
            'response_code': flags & 0xf, 'truncated_flag': bool(flags & 0x0200),
            'questions': decoded, 'answer_count': answers,
            'authority_count': authority, 'additional_count': additional,
            'records': decoded_answers, 'status': record_status,
            'declared_message_bytes': declared_bytes,
            'available_message_bytes': len(message)}


def dns_message(data, transport=None, *, udp_payload_only=False):
    """Recognize a DNS question at a datagram or stream boundary only."""
    if transport not in ('UDP', 'TCP'):
        return None
    if transport == 'TCP':
        if len(data) < 14:
            return None
        declared = int.from_bytes(data[:2], 'big')
        if not 12 <= declared <= 65535:
            return None
        row = _dns_header(data[2:2 + declared], 'TCP', 2, declared)
        if row:
            if len(data) < 2 + declared:
                row['status'] = 'partial_message'
        return row
    candidates = [(data, 0)]
    if not udp_payload_only and len(data) >= 20:
        source = int.from_bytes(data[:2], 'big')
        destination = int.from_bytes(data[2:4], 'big')
        udp_length = int.from_bytes(data[4:6], 'big')
        if source and destination and 8 <= udp_length <= len(data):
            candidates.append((data[8:udp_length], 8))
    for payload, offset in candidates:
        row = _dns_header(payload, 'UDP', offset)
        if row:
            return row
    return None


HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
HTTP2_TYPES = ('DATA', 'HEADERS', 'PRIORITY', 'RST_STREAM', 'SETTINGS',
               'PUSH_PROMISE', 'PING', 'GOAWAY', 'WINDOW_UPDATE', 'CONTINUATION')


def http2_frames(data, maximum=64, *, response_methods=None):
    """Decode bounded frames and HPACK/gRPC inside this contiguous byte range."""
    preface = data.startswith(HTTP2_PREFACE)
    at = len(HTTP2_PREFACE) if preface else 0
    frames = []
    while at + 9 <= len(data) and len(frames) < maximum:
        length = int.from_bytes(data[at:at + 3], 'big')
        kind = data[at + 3]
        stream = int.from_bytes(data[at + 5:at + 9], 'big')
        if kind >= len(HTTP2_TYPES) or stream & 0x80000000 or length > 1024 * 1024:
            break
        stream &= 0x7fffffff
        if not frames and not preface and not ((kind == 4 and stream == 0) or (kind == 1 and stream != 0)):
            return None
        if ((kind in (4, 6, 7) and stream != 0) or
            (kind in (0, 1, 2, 3, 5, 9) and stream == 0) or
            (kind == 4 and length % 6) or (kind == 6 and length != 8) or
            (kind == 2 and length != 5) or (kind in (3, 8) and length != 4) or
            (kind == 7 and length < 8) or (kind == 5 and length < 4)):
            break
        if at + 9 + length > len(data):
            break
        frame = {'offset': at, 'type': HTTP2_TYPES[kind], 'stream_id': stream,
                 'flags': data[at + 4], 'payload_offset': at + 9, 'payload_bytes': length}
        if kind == 0 and length:
            payload = data[at + 9:at + 9 + length]
            frame['payload_sha256'] = hashlib.sha256(payload).hexdigest()
            frame['text_preview'] = text_view(payload, limit=256)['text']
        frames.append(frame)
        at += 9 + length
    if not preface and not frames:
        return None
    from .grpc import decode_streams
    streams = decode_streams(data, frames, response_methods=response_methods)
    return {'protocol': 'HTTP/2', 'status': 'frame_headers_partial' if at != len(data)
            else 'captured_frames_complete', 'preface_present': preface,
            'frames': frames, 'parsed_bytes': at, 'streams': streams,
            'limits': 'One contiguous direction only; missing HPACK history or RPC path is not inferred.'}


def application_observations(data, transport=None, *, udp_payload_only=False):
    result = []
    if http_messages(data):
        result.append({'protocol': 'HTTP/1', 'status': 'framing_observed'})
    dns = dns_message(data, transport, udp_payload_only=udp_payload_only)
    if dns:
        result.append(dns)
    if transport != 'UDP':
        http2 = http2_frames(data)
        if http2:
            result.append(http2)
    return result


def application_runs(records):
    """Never join gaps, conflicting sequences or non-application TLS records."""
    groups = defaultdict(list)
    for record in records:
        groups[record['key_id']].append(record)
    for key, rows in groups.items():
        counts = defaultdict(int)
        for row in rows:
            counts[row['sequence']] += 1
        current = []
        for row in sorted(rows, key=lambda r: r['sequence']):
            if row['content_type'] != 23 or counts[row['sequence']] != 1:
                if current:
                    yield key, current
                    current = []
                continue
            if current and row['sequence'] != current[-1]['sequence'] + 1:
                yield key, current
                current = []
            current.append(row)
        if current:
            yield key, current
