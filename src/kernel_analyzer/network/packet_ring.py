"""TPACKET V1/V2/V3 RX and TX recovery, Linux x86-64 UAPI.

TX fixed slots use tp_len and PACKET_TX_HAS_OFF, never RX block/snaplen rules.
Available-slot bytes are residual candidates, not evidence of transmission.
"""
import struct
import hashlib
from pathlib import Path
from .kernel_protocols import packet_observation


def provenance(probe, address, data):
    spans, covered = [], 0
    for _, length, physical, mapped, _ in probe.b.layer.mapping(address, len(data)):
        if length != mapped:
            raise ValueError('Nonlinear ring provenance mapping')
        spans.extend(probe.b.case.spans(physical, length))
        covered += length
    if covered != len(data):
        raise ValueError('Incomplete ring provenance mapping')
    return {'kernel_address': hex(address), 'bytes': len(data),
            'physical_spans': spans, 'sha256': hashlib.sha256(data).hexdigest()}


def rx_packets(data, version, frame_size=0, frames_per_block=0):
    packets = []
    if version in (0, 1):
        minimum = 52  # aligned header plus sockaddr_ll, both x86-64 versions
        if frame_size < minimum or frame_size % 16 or not 0 < frames_per_block <= 4096:
            raise ValueError('invalid TPACKET frame geometry')
        if frame_size * frames_per_block > len(data):
            raise ValueError('TPACKET frames exceed block')
        for i in range(frames_per_block):
            at = i * frame_size
            if version == 0:
                status, length, snap, mac, net, sec, fraction = struct.unpack_from('<QIIHHII', data, at)
            else:
                status, length, snap, mac, net, sec, fraction = struct.unpack_from('<IIIHHII', data, at)
            if not status & 1:
                continue
            if not minimum <= mac <= frame_size or snap > length or mac+snap > frame_size:
                raise ValueError('invalid TPACKET captured packet bounds')
            packets.append({'offset': at+mac, 'bytes': snap, 'original_bytes': length,
                            'frame_offset': at, 'status_raw': status, 'seconds': sec,
                            'fraction': fraction, 'fraction_unit': 'us' if version == 0 else 'ns',
                            'sockaddr_offset': at+32})
    elif version == 2:
        if len(data) < 48:
            raise ValueError('truncated TPACKET_V3 block header')
        block_version, private = struct.unpack_from('<II', data)
        status, count, at, length = struct.unpack_from('<IIII', data, 8)
        if block_version != 2 or not 48 <= length <= len(data) or count > 4096:
            raise ValueError('invalid TPACKET_V3 block')
        if not status & 1:
            return []
        if count and (at < 48 or at % 8):
            raise ValueError('invalid TPACKET_V3 first packet offset')
        for i in range(count):
            if at+48 > length:
                raise ValueError('truncated TPACKET_V3 packet header')
            following, sec, ns, snap, original, packet_status, mac, net = struct.unpack_from('<IIIIIIHH', data, at)
            end = at+following if following else length
            if (i+1 < count and (following < 48 or following % 8)) or not at < end <= length:
                raise ValueError('invalid TPACKET_V3 next offset')
            if mac < 68 or snap > original or at+mac+snap > end:
                raise ValueError('invalid TPACKET_V3 packet bounds')
            packets.append({'offset': at+mac, 'bytes': snap, 'original_bytes': original,
                            'frame_offset': at, 'status_raw': packet_status, 'seconds': sec,
                            'fraction': ns, 'fraction_unit': 'ns', 'sockaddr_offset': at+48})
            at = end
    else:
        raise ValueError('unsupported TPACKET version')
    return packets


def tx_slots(data, version, frame_size, frames_per_block, socket_type,
             *, tx_has_off=None, header_length=None, vnet_header_size=None):
    if version not in (0, 1, 2) or socket_type not in (2, 3):
        raise ValueError('unknown TX version/socket type')
    expected_header = 68 if version == 2 else 52
    if frame_size < expected_header or frame_size % 16 or not 0 < frames_per_block <= 4096:
        raise ValueError('invalid TX frame geometry')
    if frames_per_block*frame_size > len(data):
        raise ValueError('TX slots exceed captured block')
    rows = []
    for i in range(frames_per_block):
        at = i*frame_size
        row = {'frame_offset':at, 'slot_bytes':frame_size, 'direction':'tx',
               'delivery_proven':False}
        rows.append(row)
        try:
            if version == 0:
                status,length,snap,mac,net,sec,fraction = struct.unpack_from('<QIIHHII',data,at)
            elif version == 1:
                status,length,snap,mac,net,sec,fraction = struct.unpack_from('<IIIHHII',data,at)
            else:
                following,sec,fraction,snap,length,status,mac,net = struct.unpack_from('<IIIIIIHH',data,at)
                if following:
                    raise ValueError('TX V3 variable-sized slots are rejected by Linux')
            base_status = status & ~((1<<29)|(1<<30)|(1<<31))
            row.update(status_raw=status, original_bytes=length, snaplen_observed_not_used=snap,
                       tx_state={0:'available_residual',1:'send_request',2:'sending',4:'wrong_format'}.get(base_status,'unknown'),
                       timestamp_flags=status & ((1<<29)|(1<<30)|(1<<31)),
                       seconds=sec,fraction=fraction,fraction_unit='us' if version == 0 else 'ns')
            if base_status not in (0,1,2,4):
                raise ValueError('unknown/contradictory TX status bits')
            if not length and base_status == 0:
                row['status'] = 'empty_available_slot'
                continue
            if header_length != expected_header or tx_has_off not in (True,False):
                raise ValueError('TX header length/offset configuration unavailable')
            minimum = header_length-20
            off = (net if socket_type == 2 else mac) if tx_has_off else minimum
            if not minimum <= off <= frame_size or length > frame_size-off:
                raise ValueError('TX payload length/offset escapes slot')
            row.update(offset=at+off, bytes=length, status='bounded_tx_bytes',
                       interpretation=('Available slot contents may be stale or being prepared; no prior send is inferred.'
                                       if base_status == 0 else 'Observed TX state; does not prove wire delivery.'))
            if vnet_header_size is None:
                row['packet_layout_status'] = 'vnet_configuration_unavailable'
            elif vnet_header_size not in (0,10,12) or vnet_header_size > length:
                row['packet_layout_status'] = 'invalid_or_unknown_vnet_header'
            else:
                row.update(packet_layout_status='known',packet_offset=at+off+vnet_header_size,
                           packet_bytes=length-vnet_header_size,
                           virtio_header_hex=data[at+off:at+off+vnet_header_size].hex())
        except (ValueError,struct.error) as exc:
            row.update(status='unresolved_slot',error=str(exc))
    return rows


def inspect_rings(probe, sock, metadata, socket_type):
    from .socket_queues import export_bytes
    results = []
    for name in ('rx_ring', 'tx_ring'):
        ring = metadata.get(name, {})
        row = {'name': name, 'configuration': ring, 'status': 'partial', 'blocks': [], 'errors': [],
               'scope': ('TX fixed slots, including explicitly labelled residual candidates; no delivery inference'
                         if name == 'tx_ring' else 'USER-owned RX slots only; no historical order or delivery inference')}
        results.append(row)
        if ring.get('status') == 'not_configured':
            row['status'] = 'not_configured'
            continue
        if ring.get('status') != 'configured':
            row['errors'].append('Ring layout unavailable in ISF or dump')
            continue
        try:
            count, pages = ring['pg_vec_len'], ring['pg_vec_pages']
            if not 0 < count <= 4096 or not 0 < pages <= 4096:
                raise ValueError('packet ring block count/size limit')
            block_size = pages * 4096
            if block_size > probe.max_buffer_bytes:
                raise ValueError('packet ring block exceeds buffer byte limit')
            stride = probe.types['pgv']['size']
            if not 8 <= stride <= 256:
                raise ValueError('invalid pgv layout size')
            for index in range(count):
                if index >= min(probe.max_buffers, 64):
                    raise ValueError('packet ring block traversal limit')
                if probe.attempted_bytes + block_size > probe.max_total_bytes:
                    raise ValueError('shared network payload read budget exhausted')
                block = {'index': index, 'status': 'partial', 'packets': []}
                row['blocks'].append(block)
                try:
                    pointer_at = ring['pg_vec'] + index*stride
                    pointer = probe.field('pgv', pointer_at, 'buffer')
                    if not pointer:
                        raise ValueError('null packet ring block')
                    block.update(address=hex(pointer), pointer_evidence=probe.evidence('pgv',pointer_at,'buffer'))
                    probe.attempted_bytes += block_size
                    data = probe.b.layer.read(pointer, block_size, pad=False)
                    if len(data) != block_size:
                        raise ValueError('short packet ring block read')
                    block['evidence'] = provenance(probe, pointer, data)
                    is_tx = name == 'tx_ring'
                    packets = (tx_slots(data,metadata.get('tp_version'),ring['frame_size'],ring['frames_per_block'],socket_type,
                        tx_has_off=metadata.get('tx_has_off'),header_length=metadata.get('tp_hdrlen'),
                        vnet_header_size=metadata.get('vnet_header_size')) if is_tx else
                        rx_packets(data, metadata.get('tp_version'), ring['frame_size'], ring['frames_per_block']))
                    block['slots'] = packets if is_tx else []
                    for packet_index, packet in enumerate(packets):
                        used = getattr(probe, 'packet_ring_packets', 0)
                        if used + len(getattr(probe, 'buffers', {})) >= probe.max_buffers:
                            raise ValueError('shared network packet count limit')
                        probe.packet_ring_packets = used + 1
                        if is_tx and packet['status'] == 'empty_available_slot':
                            continue
                        if is_tx and packet['status'] == 'unresolved_slot':
                            relative = Path('packet-rings') / f'{sock:x}-{name}-{index}-{packet_index}-slot.bin'
                            (probe.output / relative.parent).mkdir(exist_ok=True)
                            slot = data[packet['frame_offset']:packet['frame_offset']+packet['slot_bytes']]
                            packet['raw_slot'] = {**export_bytes(probe.output,relative,slot),
                                'evidence':provenance(probe,pointer+packet['frame_offset'],slot)}
                            continue
                        raw = data[packet['offset']:packet['offset']+packet['bytes']]
                        if is_tx:
                            # TX does not contain a receive sockaddr_ll. sendto()
                            # may override the current binding, so label it only
                            # as the observed socket binding, not packet target.
                            protocol,ifindex,hardware = metadata.get('ethertype'),metadata.get('ifindex'),metadata.get('hardware_type')
                            packet['destination_status'] = 'per_send_destination_not_observed'
                            packet['binding_ifindex'] = ifindex
                            packet['observation'] = {'protocol':'AF_PACKET','status':'raw_tx_bytes',
                                'tx_state':packet['tx_state'],'delivery_proven':False}
                            if packet.get('packet_layout_status') == 'known':
                                start = packet['packet_offset']
                                view = data[start:start+packet['packet_bytes']]
                                packet['observation'].update(packet_observation(view,socket_type,
                                    None,hardware))
                        else:
                            sll = packet['sockaddr_offset']
                            if sll+20 > len(data) or struct.unpack_from('<H',data,sll)[0] != 17:
                                raise ValueError('invalid packet sockaddr_ll')
                            protocol = int.from_bytes(data[sll+2:sll+4], 'big')
                            ifindex = struct.unpack_from('<i',data,sll+4)[0]
                            packet['packet_type'] = data[sll+10]
                            packet['observation'] = packet_observation(raw,socket_type,protocol,struct.unpack_from('<H',data,sll+8)[0])
                        relative = Path('packet-rings') / f'{sock:x}-{name}-{index}-{packet_index}.bin'
                        (probe.output / relative.parent).mkdir(exist_ok=True)
                        packet.update(export_bytes(probe.output, relative, raw),
                                      evidence=provenance(probe, pointer+packet['offset'],raw) if raw else None)
                        if not is_tx:
                            packet['ifindex'] = ifindex
                        block['packets'].append(packet)
                    block['status'] = ('partial' if any(p.get('status') == 'unresolved_slot' or
                        p.get('packet_layout_status') in ('vnet_configuration_unavailable','invalid_or_unknown_vnet_header') for p in packets)
                        else 'decoded_tx_slots' if is_tx else 'decoded_user_slots')
                except Exception as exc:
                    block['error'] = str(exc)
            row['status'] = 'partial' if any(b['status'] == 'partial' for b in row['blocks']) else ('decoded_tx_slots' if name == 'tx_ring' else 'decoded_user_slots')
        except Exception as exc:
            row['errors'].append(str(exc))
    return results
