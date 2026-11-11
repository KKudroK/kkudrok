"""Protocol-specific byte windows, shared by relations and network analysis."""
import struct


class PayloadLayoutError(ValueError):
    pass


def tcp_window(length, begin, finish, flags, role, *, copied_seq=None, snd_una=None):
    syn, fin = bool(flags & 2), bool(flags & 1)
    if length < 0 or ((finish - begin) & 0xffffffff) != length + syn + fin:
        raise PayloadLayoutError('TCP control sequence differs from skb payload length')
    data_seq, start = (begin + syn) & 0xffffffff, 0
    boundary = copied_seq if role == 'receive_unread' else snd_una if role in ('send_queue', 'retransmit_queue') else None
    if boundary is not None:
        distance = (boundary - data_seq) & 0xffffffff
        start = min(length, distance) if distance < 1 << 31 else 0
    return start, {'seq': begin, 'end_seq': finish, 'data_seq': data_seq,
                   'tcp_flags': flags, 'payload_seq': (data_seq + start) & 0xffffffff}


def unix_window(length, socket_type, consumed=0):
    if socket_type not in (1, 2, 5):
        raise PayloadLayoutError('Unsupported UNIX socket type')
    start = consumed if socket_type == 1 else 0
    if not 0 <= start <= length:
        raise PayloadLayoutError('UNIX consumed count exceeds skb length')
    return start, {'socket_type': socket_type,
                   'message_semantics': {1: 'stream', 2: 'datagram', 5: 'seqpacket'}[socket_type]}


def udp_window(length, data, head, transport, header):
    if len(header) != 8:
        raise PayloadLayoutError('Truncated UDP header')
    src, dst, udp_length, checksum = struct.unpack('!4H', header)
    address = head + transport
    if udp_length < 8 or data < address or data > address + 8:
        raise PayloadLayoutError('Unsupported UDP header/data placement')
    start = max(0, address + 8 - data)
    if length - start != udp_length - 8:
        raise PayloadLayoutError('UDP aggregate/length mismatch; no single datagram asserted')
    return start, {'source_port': src, 'destination_port': dst, 'udp_length': udp_length}
