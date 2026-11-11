"""Linux x86-64 Netlink UAPI and AF_PACKET observations from retained bytes."""
import hashlib
import ipaddress
import struct

NETLINK_PROTOCOLS = {0: 'NETLINK_ROUTE', 2: 'NETLINK_USERSOCK', 4: 'NETLINK_SOCK_DIAG',
                     9: 'NETLINK_AUDIT', 12: 'NETLINK_NETFILTER', 15: 'NETLINK_KOBJECT_UEVENT',
                     16: 'NETLINK_GENERIC'}
RTM = {16: 'RTM_NEWLINK', 17: 'RTM_DELLINK', 18: 'RTM_GETLINK', 19: 'RTM_SETLINK',
       20: 'RTM_NEWADDR', 21: 'RTM_DELADDR', 22: 'RTM_GETADDR',
       24: 'RTM_NEWROUTE', 25: 'RTM_DELROUTE', 26: 'RTM_GETROUTE',
       28: 'RTM_NEWNEIGH', 29: 'RTM_DELNEIGH', 30: 'RTM_GETNEIGH'}


def attributes(data, offset, maximum=128):
    from .netlink_details import decode_attributes
    return decode_attributes(data,offset,maximum=maximum)


def route_message(kind, payload):
    if kind in (16, 17, 18, 19):
        if len(payload) < 16:
            raise ValueError('truncated ifinfomsg')
        family, _, hardware, index, flags, change = struct.unpack_from('<BBHiII', payload)
        row = {'family': family, 'hardware_type': hardware, 'ifindex': index,
               'flags': flags, 'change': change}
        offset, names = 16, {1: 'address', 2: 'broadcast', 3: 'ifname', 4: 'mtu', 5: 'link', 10: 'master'}
    elif kind in (20, 21, 22):
        if len(payload) < 8:
            raise ValueError('truncated ifaddrmsg')
        family, prefix, flags, scope, index = struct.unpack_from('<BBBBI', payload)
        row = {'family': family, 'prefix_length': prefix, 'flags': flags, 'scope': scope, 'ifindex': index}
        offset, names = 8, {1: 'address', 2: 'local', 3: 'label', 4: 'broadcast', 8: 'flags'}
    elif kind in (24, 25, 26):
        if len(payload) < 12:
            raise ValueError('truncated rtmsg')
        values = struct.unpack_from('<BBBBBBBBI', payload)
        row = dict(zip(('family', 'dst_prefix_length', 'src_prefix_length', 'tos', 'table',
                        'route_protocol', 'scope', 'route_type', 'flags'), values))
        offset, names = 12, {1: 'destination', 2: 'source', 3: 'input_ifindex', 4: 'output_ifindex',
                             5: 'gateway', 6: 'priority', 7: 'preferred_source', 15: 'table'}
    elif kind in (28, 29, 30):
        if len(payload) < 12:
            raise ValueError('truncated ndmsg')
        family, _, _, index, state, flags, typ = struct.unpack_from('<BBHiHBB', payload)
        row = {'family': family, 'ifindex': index, 'state': state, 'flags': flags, 'type': typ}
        offset, names = 12, {1: 'destination', 2: 'link_address'}
    else:
        return {'status': 'unsupported_route_message', 'body_hex': payload[:4096].hex()}
    attrs = attributes(payload, offset)
    for attr in attrs:
        name = names.get(attr['type'])
        attr['name'] = name
        raw = bytes.fromhex(attr['value_hex'])
        if attr['nested']:
            continue
        if name in ('ifname', 'label'):
            attr['value'] = raw.rstrip(b'\0').decode('utf-8', 'backslashreplace')
        elif name in ('mtu', 'link', 'master', 'flags', 'input_ifindex', 'output_ifindex', 'priority', 'table') and len(raw) == 4:
            attr['value'] = int.from_bytes(raw, 'big' if attr['network_byte_order'] else 'little')
        elif name in ('address', 'local', 'broadcast', 'destination', 'source', 'gateway', 'preferred_source') and kind not in (16,17,18,19):
            if (row['family'] == 2 and len(raw) == 4) or (row['family'] == 10 and len(raw) == 16):
                attr['value'] = str(ipaddress.ip_address(raw))
    return {**row, 'attributes': attrs}


def netlink_messages(data, protocol, registry=None):
    from .netlink_details import extended_ack, generic_message, audit_message, netfilter_message, schema_message, TABLE
    out = {'protocol': 'Netlink', 'netlink_protocol': protocol,
           'subsystem': NETLINK_PROTOCOLS.get(protocol, str(protocol)),
           'status': 'decoded', 'messages': [],
           'interpretation': 'Header port IDs are not process IDs. Requests and notifications do not prove completed changes.'}
    at = 0
    try:
        while at < len(data):
            if len(out['messages']) >= 128 or at+16 > len(data):
                raise ValueError('Netlink message limit/truncated header')
            length, kind, flags, sequence, portid = struct.unpack_from('<IHHII', data, at)
            if length < 16 or at+length > len(data):
                raise ValueError('Netlink message length/truncation')
            payload = data[at+16:at+length]
            row = {'offset': at, 'bytes': length, 'type': kind, 'flags': flags,
                   'sequence': sequence, 'header_port_id': portid,
                   'request_flag': bool(flags & 1), 'multipart_flag': bool(flags & 2),
                   'name': {1:'NLMSG_NOOP',2:'NLMSG_ERROR',3:'NLMSG_DONE',4:'NLMSG_OVERRUN'}.get(kind)}
            out['messages'].append(row)
            if kind in (2,3):
                row.update(extended_ack(payload,kind,flags))
            elif kind >= 16 and protocol == 0:
                row['name'] = RTM.get(kind, f'RTM_{kind}')
                row['route'] = route_message(kind, payload)
                schemas=[f for f in TABLE['families'].values() if f.get('protocol')=='netlink-raw' and
                    f.get('protonum')==0 and str(kind) in f['operations']['request' if flags&1 else 'reply']]
                if len(schemas)==1:
                    row['route_schema']=schema_message(schemas[0],kind,payload,bool(flags&1))
            elif kind >= 16 and protocol == 16:
                row['generic'] = generic_message(kind,payload,flags,registry)
            elif kind >= 16 and protocol == 12:
                row['netfilter']=netfilter_message(kind,payload)
            elif kind >= 16 and protocol == 9:
                row['audit']=audit_message(kind,payload)
            else:
                row['body_hex'] = payload[:4096].hex()
            end = at+length
            at = (end+3) & ~3
            if end == len(data):
                at = end
            elif at > len(data):
                raise ValueError('truncated Netlink message padding')
        out['parsed_bytes'] = at
        def incomplete(value):
            if isinstance(value,dict):
                return value.get('status') in ('partial','family_identity_unavailable','family_schema_unavailable',
                    'unknown_schema_command','unknown_submessage_selector','subsystem_schema_unavailable') or any(incomplete(v) for v in value.values())
            if isinstance(value,list):return any(incomplete(v) for v in value)
            return False
        if incomplete(out['messages']):out['status']='partial'
    except (ValueError, struct.error) as exc:
        out.update(status='partial', error=str(exc), parsed_bytes=at)
    return out


def packet_observation(data, socket_type, ethertype=None, hardware_type=None):
    row = {'protocol': 'AF_PACKET', 'status': 'raw_bytes', 'bytes': len(data),
           'sha256': hashlib.sha256(data).hexdigest(),
           'interpretation': 'Retained packet bytes; socket ownership does not establish packet sender or delivery.'}
    try:
        at = 0
        if socket_type == 3:
            if hardware_type not in (1, 772):
                return dict(row, status='unverified_link_layout', hardware_type=hardware_type)
            if len(data) < 14:
                raise ValueError('truncated Ethernet header')
            row.update(destination_mac=data[:6].hex(':'), source_mac=data[6:12].hex(':'))
            ethertype, at = int.from_bytes(data[12:14], 'big'), 14
            tags = []
            while ethertype in (0x8100, 0x88a8) and len(tags) < 2:
                if at+4 > len(data):
                    raise ValueError('truncated VLAN header')
                tags.append(int.from_bytes(data[at:at+2], 'big'))
                ethertype = int.from_bytes(data[at+2:at+4], 'big')
                at += 4
            row['vlan_tci'] = tags
        elif socket_type != 2:
            return dict(row, status='unsupported_link_layout')
        row.update(ethertype=ethertype, network_offset=at)
        if ethertype == 0x800:
            ip = data[at:]
            if len(ip) < 20 or ip[0] >> 4 != 4 or (ip[0] & 15)*4 < 20:
                raise ValueError('invalid/truncated IPv4 header')
            size = int.from_bytes(ip[2:4], 'big')
            ihl = (ip[0] & 15)*4
            if size < ihl or len(ip) < ihl:
                raise ValueError('invalid IPv4 length')
            row.update(source_ip=str(ipaddress.ip_address(ip[12:16])),
                       destination_ip=str(ipaddress.ip_address(ip[16:20])), ip_protocol=ip[9],
                       declared_ip_bytes=size, captured_ip_bytes=min(size,len(ip)),
                       status='decoded' if size <= len(ip) else 'partial')
            if not int.from_bytes(ip[6:8], 'big') & 0x1fff and ip[9] in (6,17) and min(size,len(ip)) >= ihl+4:
                row['source_port'], row['destination_port'] = struct.unpack_from('>HH',ip,ihl)
        elif ethertype == 0x86dd:
            ip = data[at:]
            if len(ip) < 40 or ip[0] >> 4 != 6:
                raise ValueError('invalid/truncated IPv6 header')
            size = 40+int.from_bytes(ip[4:6], 'big')
            row.update(source_ip=str(ipaddress.ip_address(ip[8:24])),
                       destination_ip=str(ipaddress.ip_address(ip[24:40])), next_header=ip[6],
                       declared_ip_bytes=size, status='decoded' if size <= len(ip) else 'partial')
        else:
            row['status'] = 'link_header_decoded' if socket_type == 3 else 'raw_bytes'
    except (ValueError, struct.error) as exc:
        row.update(status='partial', error=str(exc))
    return row


def socket_metadata(family, value, read, address, enums=None):
    """Shared adapter: callers supply ISF-backed scalar/read/address accessors."""
    row = {'errors': [], 'field_addresses': {}}
    kind = 'netlink_sock' if family == 16 else 'packet_sock'
    fields = ('portid', 'dst_portid', 'dst_group', 'subscriptions', 'ngroups', 'groups') if family == 16 else (
        'ifindex', 'num', 'tp_version', 'tp_hdrlen', 'tp_reserve', 'cached_dev')
    for field in fields:
        try:
            row[field] = value(kind, field)
            row['field_addresses'][field] = hex(address(kind, field))
        except Exception as exc:
            row['errors'].append(f'{kind}.{field}: {exc}')
    if family == 16:
        row['destination_kind'] = ('kernel_port' if row.get('dst_portid') == 0 else
                                   'userspace_port' if 'dst_portid' in row else 'unknown')
        row['port_id_is_pid'] = False
        if row.get('ngroups') and row.get('groups'):
            try:
                if row['ngroups'] > 4096:
                    raise ValueError('Netlink group bitmap limit')
                size = ((row['ngroups']+63)//64)*8
                bits = int.from_bytes(read(row['groups'], size), 'little')
                row['subscribed_groups'] = [i+1 for i in range(row['ngroups']) if bits & (1 << i)]
            except Exception as exc:
                row['errors'].append(str(exc))
    else:
        row['tx_configuration_errors'] = []
        try:
            row['tx_has_off'] = bool(value(kind,'tp_tx_has_off'))
            row['tx_offset_configuration_source'] = 'packet_sock.tp_tx_has_off'
        except Exception:
            try:
                bit = (enums or {})['packet_sock_flags']['constants']['PACKET_SOCK_TX_HAS_OFF']
                if not isinstance(bit,int) or not 0 <= bit < 64:
                    raise ValueError('invalid packet_sock flag enum')
                row['tx_has_off'] = bool(value(kind,'flags') & (1<<bit))
                row['tx_offset_configuration_source'] = 'ISF packet_sock_flags.PACKET_SOCK_TX_HAS_OFF'
            except Exception as exc:
                row['tx_has_off'] = None
                row['tx_configuration_errors'].append(str(exc))
        try:
            row['vnet_header_size'] = value(kind,'vnet_hdr_sz')
        except Exception:
            try:
                # Legacy has_vnet_hdr selects sizeof(struct virtio_net_hdr),
                # the fixed 10-byte UAPI header, not the RX sockaddr_ll.
                row['vnet_header_size'] = 10 if value(kind,'has_vnet_hdr') else 0
            except Exception:
                try:
                    bit=(enums or {})['packet_sock_flags']['constants']['PACKET_SOCK_HAS_VNET_HDR']
                    if type(bit) is not int or not 0<=bit<64:raise ValueError('invalid vnet flag enum')
                    row['vnet_header_size']=10 if value(kind,'flags')&(1<<bit) else 0
                    row['vnet_configuration_source']='ISF packet_sock_flags.PACKET_SOCK_HAS_VNET_HDR'
                except Exception as exc:
                    row['vnet_header_size'] = None
                    row['tx_configuration_errors'].append(str(exc))
        if 'num' in row:
            row['ethertype'] = int.from_bytes(row['num'].to_bytes(2, 'little'), 'big')
        row['interface_scope'] = ('unknown' if 'ifindex' not in row else
                                  'all_interfaces_in_netns' if row['ifindex'] == 0 else 'bound_interface')
        for ring in ('rx_ring', 'tx_ring'):
            item = {'errors': []}
            for field in ('pg_vec', 'pg_vec_len', 'pg_vec_pages', 'frame_size', 'frames_per_block', 'frame_max'):
                try:
                    item[field] = value(kind, ring+'.'+field)
                except Exception as exc:
                    item['errors'].append(str(exc))
            item['status'] = 'partial' if item['errors'] else 'configured' if item['pg_vec'] else 'not_configured'
            row[ring] = item
    return row
