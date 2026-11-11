"""Network endpoints, sockets, communication peers and NAT."""
from __future__ import annotations
import ipaddress
import struct
from kernel_analyzer.common.socket_payload import PayloadLayoutError, tcp_window, udp_window, unix_window
from collections import defaultdict
from kernel_analyzer.relations.kernel_io import (AnalysisError, FieldAccess, ContentCapture, content_layout,
                       page_physical)


CONTENT_FIELDS = {
    'sock': 'sk_receive_queue sk_write_queue tcp_rtx_queue.rb_node',
    'udp_sock': 'reader_queue', 'sk_buff_head': 'next prev qlen',
    'sk_buff': 'next prev rbnode len data_len data head tail end cb transport_header headers.transport_header',
    'skb_shared_info': 'nr_frags frags frag_list',
    'skb_frag_t': 'netmem bv_page offset len bv_offset bv_len page.p page page_offset size',
    'skb_frag_struct': 'netmem bv_page offset len bv_offset bv_len page.p page page_offset size',
    'bio_vec': 'bv_page bv_offset bv_len', 'page': '',
    'tcp_sock': 'copied_seq rcv_nxt snd_una snd_nxt write_seq out_of_order_queue.rb_node out_of_order_queue.next out_of_order_queue',
    'tcp_skb_cb': 'seq end_seq tcp_flags', 'unix_skb_parms': 'consumed',
    'rb_node': 'rb_left rb_right __rb_parent_color',
}


class SocketContents:
    """Recover referenced socket queues, keeping skb boundaries and TCP sequence.

    Payload buffers are not a historical packet capture. Send queues and user
    requests never prove peer delivery. Sequence gaps/overlap remain explicit.
    """
    def __init__(self, reader, layout, budget):
        self.r, self.l, self.budget = reader, layout, budget
        self.a = FieldAccess(reader, layout)

    @staticmethod
    def layout(path, cache):
        return content_layout(path, cache, CONTENT_FIELDS, ('vmemmap_base',), 'socket_content_isf')

    def queue(self, head):
        a = self.a
        node, prev, seen = a.value(head, 'sk_buff_head', 'next'), head, set()
        while node != head:
            if not node or node in seen or len(seen) >= self.budget.nodes:
                raise AnalysisError('Socket queue cycle/null/node limit')
            seen.add(node)
            if a.value(node, 'sk_buff', 'prev') != prev:
                raise AnalysisError('Socket queue backlink mismatch')
            yield node
            prev, node = node, a.value(node, 'sk_buff', 'next')
        if a.value(head, 'sk_buff_head', 'prev') != prev or a.value(head, 'sk_buff_head', 'qlen') != len(seen):
            raise AnalysisError('Socket queue tail/length mismatch')

    def tree(self, root, errors=None):
        todo, seen = [(root, 0)], set()
        while todo:
            node, parent = todo.pop()
            if not node:
                continue
            if len(seen) >= self.budget.nodes:
                raise AnalysisError('Socket skb tree node limit')
            try:
                if node in seen:
                    raise AnalysisError('Socket skb tree cycle')
                seen.add(node)
                if self.a.value(node, 'rb_node', '__rb_parent_color') & ~3 != parent:
                    raise AnalysisError('Socket skb tree parent mismatch')
                yield node - self.l.off('sk_buff', 'rbnode')
            except AnalysisError as exc:
                if errors is None:
                    raise
                errors.append(f'Socket skb branch at {node:#x}: {exc}')
                continue
            for field in ('rb_right', 'rb_left'):
                try:
                    todo.append((self.a.value(node, 'rb_node', field), node))
                except AnalysisError as exc:
                    if errors is None:
                        raise
                    errors.append(f'Socket skb child at {node:#x}.{field}: {exc}')

    def pieces(self, skb, seen=None, depth=0):
        """skb_copy_bits layout, with separate physical provenance for fragments."""
        seen = set() if seen is None else seen
        if skb in seen or len(seen) >= self.budget.nodes or depth > 32:
            raise AnalysisError('skb frag_list cycle/depth/node limit')
        seen.add(skb)
        a, l = self.a, self.l
        length, nonlinear, data, head, tail, end = (a.value(skb, 'sk_buff', f)
            for f in ('len', 'data_len', 'data', 'head', 'tail', 'end'))
        linear = length - nonlinear
        if not 0 <= nonlinear <= length <= 16 * 1024 * 1024 or not head <= data <= head + tail <= head + end or data + linear != head + tail:
            raise AnalysisError('Invalid skb linear/nonlinear allocation bounds')
        if linear:
            yield 0, linear, data, False, {'skb_address': hex(skb), 'storage': 'linear'}
        if not nonlinear:
            return
        info = head + end
        from kernel_analyzer.network.compatibility import fragment_fields
        fragment_type = l.field('skb_shared_info','frags').get('element_type') or 'skb_frag_t'
        count, frag_size = a.value(info, 'skb_shared_info', 'nr_frags'), l.sizes.get(fragment_type, 0)
        if not frag_size or count > l.field('skb_shared_info', 'frags')['size'] // frag_size:
            raise AnalysisError('Invalid skb fragment count')
        position = linear
        for i in range(count):
            frag = info + l.off('skb_shared_info', 'frags') + i * frag_size
            try:field, offset_field, length_field = fragment_fields(lambda f:l.has(fragment_type,f))
            except ValueError as exc:raise AnalysisError(str(exc)) from exc
            page = a.value(frag, fragment_type, field)
            offset = a.value(frag, fragment_type, offset_field)
            size = a.value(frag, fragment_type, length_field)
            if position + size > length or offset + size > 16 * 1024 * 1024:
                raise AnalysisError('Fragment exceeds skb data bounds')
            if field == 'netmem' and page & 1:
                raise AnalysisError('Device net_iov fragment is not a RAM page')
            yield position, size, page_physical(self.r, a, page) + offset, True, {
                'skb_address': hex(skb), 'fragment_address': hex(frag), 'page_address': hex(page), 'storage': 'page_fragment'}
            position += size
        child = a.value(info, 'skb_shared_info', 'frag_list')
        while child:
            child_len = a.value(child, 'sk_buff', 'len')
            if position + child_len > length:
                raise AnalysisError('frag_list exceeds parent skb length')
            for off, n, address, physical, source in self.pieces(child, seen, depth + 1):
                yield position + off, n, address, physical, source
            position += child_len
            child = a.value(child, 'sk_buff', 'next')
        if position != length:
            raise AnalysisError('skb nonlinear length not fully represented')

    def packet(self, skb, role, socket, capture, seq):
        a, l = self.a, self.l
        out = {'skb_address': hex(skb), 'queue': role, 'extent_indices': []}
        first = len(capture.extents)
        try:
            length = a.value(skb, 'sk_buff', 'len')
            start, end = 0, length
            if socket.get('protocol') == 'tcp':
                cb = skb + l.off('sk_buff', 'cb')
                begin, finish, flags = (a.value(cb, 'tcp_skb_cb', f) for f in ('seq', 'end_seq', 'tcp_flags'))
                start, meta = tcp_window(length, begin, finish, flags, role,
                    copied_seq=seq['copied_seq'], snd_una=seq['snd_una'])
                out.update(meta)
            elif socket.get('family') == 1 and socket.get('socket_type') == 1:
                start, meta = unix_window(length, socket['socket_type'],
                    a.value(skb + l.off('sk_buff', 'cb'), 'unix_skb_parms', 'consumed'))
                out.update(meta)
            elif socket.get('protocol') == 'udp':
                data, head = (a.value(skb, 'sk_buff', f) for f in ('data', 'head'))
                transport = a.value(skb, 'sk_buff', 'transport_header' if l.has('sk_buff', 'transport_header') else 'headers.transport_header')
                header = head + transport
                start, meta = udp_window(length, data, head, transport, self.r.read(header, 8))
                out.update(meta)
            out.update(skb_length=length, consumed_prefix_bytes=start, payload_length=end - start)
            for off, n, address, physical, source in self.pieces(skb):
                if start > 0:
                    clo, chi = max(0, off), min(start, off + n)
                    if chi > clo:
                        capture.read(address + clo - off, chi - clo, clo, physical=physical,
                                     queue=role + '_consumed_prefix', packet_address=hex(skb), **source)
                lo, hi = max(start, off), min(end, off + n)
                if hi > lo:
                    capture.read(address + lo - off, hi - lo, lo - start, physical=physical,
                                 queue=role, packet_address=hex(skb), **source)
            out['layout_complete'] = True
        except (AnalysisError, PayloadLayoutError) as exc:
            out.update(layout_complete=False, error=str(exc))
        out['extent_indices'] = list(range(first, len(capture.extents)))
        return out

    def recover(self, sk, socket, file_addresses):
        capture = ContentCapture(self.r, self.budget)
        out = {'sk_address': hex(sk), 'file_addresses': sorted(file_addresses),
               'family': socket.get('family'), 'protocol': socket.get('protocol'),
               'local': socket.get('local'), 'remote': socket.get('remote'),
               'queues': [], 'packets': [], 'sequences': None}
        if socket.get('state') == 'LISTEN':
            return {**out, **capture.result(), 'status': 'listening_socket_not_data_queue'}
        tcp = socket.get('protocol') == 'tcp' and socket.get('socket_protocol') != 'mptcp'
        udp = socket.get('protocol') == 'udp'
        unix = socket.get('family') == 1 and socket.get('socket_type') in (1, 2, 5)
        if not (tcp or udp or unix or socket.get('family') in (16, 17)):
            return {**out, **capture.result(), 'status': 'unsupported_socket_layout'}
        try:
            queues = [('receive_unread', sk + self.l.off('sock', 'sk_receive_queue'), False)]
            if unix and self.l.has('sock', 'sk_write_queue'):
                queues.append(('send_queue', sk + self.l.off('sock', 'sk_write_queue'), False))
            if tcp:
                out['sequences'] = {f: self.a.value(sk, 'tcp_sock', f)
                    for f in ('copied_seq', 'rcv_nxt', 'snd_una', 'snd_nxt', 'write_seq')}
                queues.append(('send_queue', sk + self.l.off('sock', 'sk_write_queue'), False))
                if self.l.has('sock','tcp_rtx_queue.rb_node'):
                    queues.append(('retransmit_queue', self.a.value(sk,'sock','tcp_rtx_queue.rb_node'),True))
                if self.l.has('tcp_sock','out_of_order_queue.rb_node'):
                    queues.append(('receive_out_of_order',self.a.value(sk,'tcp_sock','out_of_order_queue.rb_node'),True))
                elif self.l.has('tcp_sock','out_of_order_queue.next'):
                    queues.append(('receive_out_of_order',sk+self.l.off('tcp_sock','out_of_order_queue'),False))
                else:raise AnalysisError('TCP out-of-order queue layout unavailable')
            if udp and self.l.has('udp_sock','reader_queue'):
                queues.append(('udp_reader_queue', sk + self.l.off('udp_sock', 'reader_queue'), False))
            for role, root, tree in queues:
                q = {'role': role, 'address': hex(root), 'complete': False, 'packet_count': 0, 'errors': []}
                out['queues'].append(q)
                try:
                    for skb in (self.tree(root, q['errors']) if tree else self.queue(root)):
                        out['packets'].append(self.packet(skb, role, socket, capture, out['sequences']))
                        q['packet_count'] += 1
                    q['complete'] = not q['errors']
                except AnalysisError as exc:
                    q['error'] = str(exc)
        except AnalysisError as exc:
            capture.errors.append(str(exc))
        out.update(capture.result())
        out['status'] = 'partial' if (capture.errors or capture.limit_reached or
            any(not q['complete'] for q in out['queues']) or any(not p['layout_complete'] for p in out['packets']) or
            any(e['status'] != 'recovered' for e in capture.extents)) else 'read_in_queue_scope'
        return out


# ---- Endpoints and connection keys ----

TCP_STATES = {1: 'ESTABLISHED', 2: 'SYN_SENT', 3: 'SYN_RECV', 4: 'FIN_WAIT1',
              5: 'FIN_WAIT2', 6: 'TIME_WAIT', 7: 'CLOSE', 8: 'CLOSE_WAIT',
              9: 'LAST_ACK', 10: 'LISTEN', 11: 'CLOSING', 12: 'NEW_SYN_RECV'}

def normalize_ip(raw):
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def tuple_key(proto, local, remote):
    return proto, local['address'], local['port'], remote['address'], remote['port']


def reverse_key(key):
    return key[0], key[3], key[4], key[1], key[2]


def endpoint(address, port):
    return {'address': address, 'port': port}


def namespace_compatible(a, b):
    """Loopback/link-local tuples are meaningful only in a known equal netns."""
    local_addresses = [ipaddress.ip_address(x) for x in (a['local']['address'], a['remote']['address'])]
    scoped = any(x.is_loopback or x.is_link_local for x in local_addresses)
    if scoped:
        return a.get('netns_address') is not None and a.get('netns_address') == b.get('netns_address')
    # Ordinary addresses can cross namespaces on this node. Multiple matches stay ambiguous.
    return True


# ---- NAT connections ----


class ConntrackIndex:
    def __init__(self, reader):
        self.r, self.l = reader, reader.layout
        self.ct_index = defaultdict(list)
        self.conntrack = {'status': 'not_analyzed', 'errors': [], 'entries': 0}

    def module_symbols(self, wanted):
        r, l = self.r, self.l
        found = {name: r.symbol(name) for name in wanted if l.symbols.get(name)}
        if len(found) == len(wanted):
            return found
        head = r.symbol('modules')
        current, seen, previous = r.uint(head), set(), head
        while current != head:
            if not current or current in seen or len(seen) >= 4096:
                raise AnalysisError('Module list cycle/limit/null')
            seen.add(current)
            following, backward = struct.unpack('<QQ', r.read(current, 16))
            if backward != previous:
                raise AnalysisError('Module list backlink mismatch')
            module = current - l.off('module', 'list')
            name = r.bytes_field(module, 'module', 'name').split(b'\0')[0]
            if name == b'nf_conntrack':
                kallsyms = r.value(module, 'module', 'kallsyms')
                count = r.value(kallsyms, 'mod_kallsyms', 'num_symtab')
                table = r.value(kallsyms, 'mod_kallsyms', 'symtab')
                strings = r.value(kallsyms, 'mod_kallsyms', 'strtab')
                if not 0 < count <= 200000:
                    raise AnalysisError('Module symbol count outside bound')
                size = l.sizes['Elf64_Sym']
                for i in range(count):
                    symbol = table + i * size
                    offset = r.value(symbol, 'Elf64_Sym', 'st_name')
                    value = r.value(symbol, 'Elf64_Sym', 'st_value')
                    if offset > 16 * 1024 * 1024:
                        raise AnalysisError('Module symbol name offset outside bound')
                    if value:
                        text = r.cstring(strings + offset).decode('ascii', 'replace')
                        if text in wanted:
                            found[text] = value
                break
            previous, current = current, following
        return found

    def ct_tuple(self, address):
        r = self.r
        family = r.value(address, 'nf_conntrack_tuple', 'src.l3num')
        if family not in (2, 10):
            return None
        proto = r.value(address, 'nf_conntrack_tuple', 'dst.protonum')
        if proto not in (6, 17):
            return None
        size = 4 if family == 2 else 16
        source = normalize_ip(r.bytes_field(address, 'nf_conntrack_tuple', 'src.u3', size))
        dest = normalize_ip(r.bytes_field(address, 'nf_conntrack_tuple', 'dst.u3', size))
        sport = int.from_bytes(r.bytes_field(address, 'nf_conntrack_tuple', 'src.u.all'), 'big')
        dport = int.from_bytes(r.bytes_field(address, 'nf_conntrack_tuple', 'dst.u.all'), 'big')
        return ('tcp' if proto == 6 else 'udp', source, sport, dest, dport)

    def index_conntrack(self, max_entries=1_000_000, max_buckets=1_048_576):
        r, l = self.r, self.l
        errors, count, seen_connections = [], 0, set()
        buckets_read = 0
        try:
            symbols = self.module_symbols(('nf_conntrack_hash', 'nf_conntrack_htable_size'))
            if len(symbols) != 2:
                self.conntrack = {'status': 'unavailable_symbols', 'entries': 0, 'errors': [],
                                  'reason': 'Kernel/module symbols absent in acquired bytes'}
                return
            base = r.uint(symbols['nf_conntrack_hash'])
            buckets = r.uint(symbols['nf_conntrack_htable_size'], 4)
            if not base or not 0 < buckets <= max_buckets:
                raise AnalysisError(f'Conntrack hash invalid or exceeds bucket limit: {buckets}')
            hash_size = l.sizes['nf_conntrack_tuple_hash']
            for first in range(0, buckets, 512):
                try:
                    data = r.read(base + first * 8, min(512, buckets - first) * 8)
                except AnalysisError as exc:
                    errors.append({'bucket_start': first, 'error': str(exc)})
                    continue
                buckets_read += len(data) // 8
                for index, (pointer,) in enumerate(struct.iter_unpack('<Q', data)):
                    bucket = first + index
                    visited = set()
                    while pointer and not pointer & 1:
                        try:
                            if pointer in visited or count >= max_entries * 2:
                                raise AnalysisError('Conntrack chain cycle/entry limit')
                            visited.add(pointer)
                            count += 1
                            th = pointer - l.off('nf_conntrack_tuple_hash', 'hnnode')
                            tup = th + l.off('nf_conntrack_tuple_hash', 'tuple')
                            direction = r.value(tup, 'nf_conntrack_tuple', 'dst.dir')
                            if direction not in (0, 1):
                                raise AnalysisError('Invalid conntrack tuple direction')
                            ct = th - l.off('nf_conn', 'tuplehash') - direction * hash_size
                            following = r.uint(pointer)
                            if ct not in seen_connections:
                                seen_connections.add(ct)
                                original = self.ct_tuple(ct + l.off('nf_conn', 'tuplehash') + l.off('nf_conntrack_tuple_hash', 'tuple'))
                                reply = self.ct_tuple(ct + l.off('nf_conn', 'tuplehash') + hash_size + l.off('nf_conntrack_tuple_hash', 'tuple'))
                                if original and reply:
                                    net = r.value(ct, 'nf_conn', 'ct_net.net')
                                    item = {'address': hex(ct), 'original': original, 'reply': reply,
                                            'netns_address': hex(net), 'zone': r.value(ct, 'nf_conn', 'zone.id'),
                                            'status_bits': r.value(ct, 'nf_conn', 'status'),
                                            'translated': original != reverse_key(reply)}
                                    # Both socket-visible orientations, before and after NAT.
                                    for key in set((original, reply, reverse_key(original), reverse_key(reply))):
                                        self.ct_index[key].append(item)
                            pointer = following
                        except AnalysisError as exc:
                            errors.append({'bucket': bucket, 'error': str(exc)})
                            break
                    if pointer & 1 and pointer >> 1 != bucket:
                        errors.append({'bucket': bucket, 'error': 'nulls marker changed during acquisition'})
            self.conntrack = {'status': 'partial' if errors else 'complete_in_hash',
                              'entries': len(seen_connections), 'buckets': buckets,
                              'buckets_read': buckets_read, 'errors': errors}
        except AnalysisError as exc:
            self.conntrack = {'status': 'unavailable' if not count else 'partial',
                              'entries': len(seen_connections), 'errors': errors + [{'error': str(exc)}]}


# ---- Sockets and peers ----


class SocketRelations:
    def __init__(self, reader, files, owners, conntrack):
        self.r, self.l, self.files, self.owners = reader, reader.layout, files, owners
        self.ct_index = conntrack
        self.sockets = {}
        self.socket_files, self.subflow_parents = defaultdict(set), defaultdict(set)
        self.socket_index, self.bound_index = defaultdict(list), defaultdict(list)

    def index_sockets(self):
        for address, file in self.files.items():
            if file.get('kind') == 'socket' and file.get('sk_address'):
                self.socket_files[int(file['sk_address'], 16)].add(address)
        for sk in list(self.socket_files):
            self.sockets[sk] = self.decode_socket(sk)
        for sk, value in list(self.sockets.items()):
            if value.get('socket_protocol') == 'mptcp':
                self.index_mptcp(sk, value)
        for sk, value in self.sockets.items():
            if value.get('protocol') in ('tcp', 'udp') and all(
                    isinstance(value.get(side), dict) and {'address', 'port'} <= value[side].keys()
                    for side in ('local', 'remote')):
                if not value.get('subflow_sk_addresses'):
                    self.socket_index[tuple_key(value['protocol'], value['local'], value['remote'])].append(sk)
                self.bound_index[(value['protocol'], value['local']['port'])].append(sk)

    def decode_socket(self, sk):
        r, l = self.r, self.l
        result = {'sk_address': hex(sk), 'errors': []}
        try:
            common = sk + l.off('sock', '__sk_common')
            family = r.value(common, 'sock_common', 'skc_family')
            state = r.value(common, 'sock_common', 'skc_state')
            result.update(family=family, socket_type=r.value(sk, 'sock', 'sk_type'), state_number=state)
            net = r.value(common, 'sock_common', 'skc_net.net')
            result['netns_address'] = hex(net) if net else None
            result['net_namespace_inum'] = r.value(net, 'net', 'ns.inum') if net else None
            result['receive_queue_packets'] = r.value(sk, 'sock', 'sk_receive_queue.qlen')
            result['write_queue_packets'] = r.value(sk, 'sock', 'sk_write_queue.qlen')
            if family in (2, 10):
                proto = r.value(sk, 'sock', 'sk_protocol')
                result['socket_protocol_number'] = proto
                result['socket_protocol'] = {6: 'tcp', 17: 'udp', 262: 'mptcp'}.get(proto, str(proto))
                result['protocol'] = {6: 'tcp', 17: 'udp', 262: 'tcp'}.get(proto, f'ip_protocol_{proto}')
                result['state'] = TCP_STATES.get(state, str(state)) if proto in (6, 262) else str(state)
                result['bound_device_index'] = r.value(common, 'sock_common', 'skc_bound_dev_if')
                if family == 2:
                    local = normalize_ip(r.bytes_field(common, 'sock_common', 'skc_rcv_saddr'))
                    remote = normalize_ip(r.bytes_field(common, 'sock_common', 'skc_daddr'))
                    if local == '0.0.0.0':
                        # A wildcard bound UDP socket may have a selected source address.
                        selected = normalize_ip(r.bytes_field(sk, 'inet_sock', 'inet_saddr'))
                        result['selected_source_address'] = selected
                else:
                    raw_local = r.bytes_field(common, 'sock_common', 'skc_v6_rcv_saddr', 16)
                    raw_remote = r.bytes_field(common, 'sock_common', 'skc_v6_daddr', 16)
                    local, remote = normalize_ip(raw_local), normalize_ip(raw_remote)
                    result['raw_ipv6_addresses'] = {'local': str(ipaddress.IPv6Address(raw_local)),
                                                     'remote': str(ipaddress.IPv6Address(raw_remote))}
                    result['ipv6_only'] = bool(r.value(common, 'sock_common', 'skc_ipv6only'))
                lport = r.value(common, 'sock_common', 'skc_num')
                dport = int.from_bytes(r.bytes_field(common, 'sock_common', 'skc_dport'), 'big')
                result['local'], result['remote'] = endpoint(local, lport), endpoint(remote, dport)
                result['connected'] = bool(dport and not ipaddress.ip_address(remote).is_unspecified and state != 10)
            elif family == 1:
                result['protocol'], result['state'] = 'unix', str(state)
                result['peer_sk_address'] = hex(r.value(sk, 'unix_sock', 'peer'))
                if l.has('sock', 'sk_peer_pid') and l.has('pid', 'numbers') and l.has('upid', 'nr'):
                    try:
                        pid_ptr = r.value(sk, 'sock', 'sk_peer_pid')
                        result['peer_pid'] = r.value(pid_ptr + l.off('pid', 'numbers'), 'upid', 'nr') if pid_ptr else None
                    except AnalysisError:
                        result['peer_pid'] = None
                if l.has('sock', 'sk_peer_cred') and l.has('cred', 'uid.val'):
                    try:
                        cred_ptr = r.value(sk, 'sock', 'sk_peer_cred')
                        if cred_ptr:
                            result['peer_cred'] = {
                                'cred_address': hex(cred_ptr),
                                'uid': r.value(cred_ptr, 'cred', 'uid.val'),
                                'gid': r.value(cred_ptr, 'cred', 'gid.val') if l.has('cred', 'gid.val') else None,
                                'euid': r.value(cred_ptr, 'cred', 'euid.val') if l.has('cred', 'euid.val') else None,
                                'egid': r.value(cred_ptr, 'cred', 'egid.val') if l.has('cred', 'egid.val') else None,
                            }
                    except AnalysisError:
                        pass
                address = r.value(sk, 'unix_sock', 'addr')
                if address:
                    length = r.value(address, 'unix_address', 'len')
                    path_offset = l.off('unix_address', 'name') + l.off('sockaddr_un', 'sun_path')
                    size = length - l.off('sockaddr_un', 'sun_path')
                    if not 0 <= size <= 108:
                        raise AnalysisError('Invalid UNIX address length')
                    raw = r.read(address + path_offset, size)
                    result['name_bytes_hex'] = raw.hex()
                    result['name'] = ('@' + raw[1:].decode('utf-8', 'backslashreplace') if raw.startswith(b'\0')
                                      else raw.rstrip(b'\0').decode('utf-8', 'backslashreplace'))
            elif family in (16, 17):
                from kernel_analyzer.network.kernel_protocols import socket_metadata, NETLINK_PROTOCOLS
                label = 'netlink' if family == 16 else 'packet'
                proto = r.value(sk, 'sock', 'sk_protocol')
                result.update(protocol=label, socket_protocol_number=proto,
                              family_name='AF_NETLINK' if family == 16 else 'AF_PACKET')
                result[label] = socket_metadata(family,
                    lambda kind, field: r.value(sk, kind, field), r.read,
                    lambda kind, field: sk + l.off(kind, field), enums=l.data.get('enums',{}))
                result['errors'].extend(result[label]['errors'])
                if family == 16:
                    result[label]['subsystem'] = NETLINK_PROTOCOLS.get(proto, str(proto))
            else:
                result['protocol'] = f'address_family_{family}'
                result['peer_status'] = 'unsupported_family'
        except AnalysisError as exc:
            result['errors'].append(str(exc))
        result['status'] = 'partial' if result['errors'] else 'read'
        return result

    def index_mptcp(self, sk, value):
        r, l = self.r, self.l
        flows = set()
        try:
            first = r.value(sk, 'mptcp_sock', 'first')
            if first:
                flows.add(first)
            head = sk + l.off('mptcp_sock', 'conn_list')
            current, previous, seen = r.uint(head), head, set()
            while current != head:
                if not current or current in seen or len(seen) >= 4096:
                    raise AnalysisError('MPTCP subflow cycle/limit/null')
                seen.add(current)
                following, backward = struct.unpack('<QQ', r.read(current, 16))
                if backward != previous:
                    raise AnalysisError('MPTCP subflow list backlink mismatch')
                context = current - l.off('mptcp_subflow_context', 'node')
                if r.value(context, 'mptcp_subflow_context', 'conn') != sk:
                    raise AnalysisError('MPTCP subflow owner mismatch')
                flow = r.value(context, 'mptcp_subflow_context', 'tcp_sock')
                if flow:
                    flows.add(flow)
                previous, current = current, following
            if r.uint(head + 8) != previous:
                raise AnalysisError('MPTCP subflow list tail mismatch')
            value['subflow_status'] = 'read'
        except AnalysisError as exc:
            value['errors'].append(str(exc))
            value['status'], value['subflow_status'] = 'partial', 'partial'
        value['subflow_sk_addresses'] = [hex(f) for f in sorted(flows) if f != sk]
        for flow in flows - {sk}:
            self.subflow_parents[flow].add(sk)
            self.socket_files[flow].update(self.socket_files[sk])
            if flow not in self.sockets:
                self.sockets[flow] = self.decode_socket(flow)

    def socket_owners(self, sk, pid):
        owners = self.owners(self.socket_files.get(sk, ()), pid)
        if sk in self.subflow_parents:
            for owner in owners:
                owner['ownership'] = 'mptcp_parent_fd'
                owner['parent_sk_addresses'] = [hex(p) for p in sorted(self.subflow_parents[sk])]
        return owners

    def peers(self, sk, pid):
        socket = self.sockets[sk]
        result = {'peers': [], 'conntrack': [], 'bound_endpoint_candidates': [], 'resolution': 'unresolved'}
        if socket.get('protocol') == 'unix':
            peer = int(socket.get('peer_sk_address', '0'), 16)
            if peer:
                result['peers'].append({'method': 'unix_peer_pointer', 'confidence': 'kernel_pointer',
                                        'sk_address': hex(peer), 'owners': self.socket_owners(peer, pid),
                                        'reciprocal': self.sockets.get(peer, {}).get('peer_sk_address') == hex(sk)})
                result['resolution'] = 'peer_object_read' if self.socket_files.get(peer) else 'peer_without_indexed_fd_owner'
            else:
                result['resolution'] = 'no_current_peer_pointer'
            return result
        if socket.get('protocol') in ('netlink', 'packet'):
            result['resolution'] = 'kernel_control_endpoint' if socket['protocol'] == 'netlink' else 'packet_interface_binding'
            result['endpoint'] = socket.get(socket['protocol'], {})
            return result
        if socket.get('protocol') not in ('tcp', 'udp'):
            result['resolution'] = 'unsupported_family_or_protocol'
            return result
        if 'local' not in socket or 'remote' not in socket or 'connected' not in socket:
            result['resolution'] = 'socket_metadata_unavailable'
            return result
        if not socket.get('connected'):
            result['resolution'] = 'listening_or_unconnected'
            return result
        key = tuple_key(socket['protocol'], socket['local'], socket['remote'])
        candidates = [other for other in self.socket_index.get(reverse_key(key), []) if
                      other != sk and namespace_compatible(socket, self.sockets[other]) and
                      self.sockets[other].get('connected')]
        for other in candidates:
            result['peers'].append({'method': 'reciprocal_socket_tuple',
                                    'confidence': 'unique_tuple_candidate' if len(candidates) == 1 else 'ambiguous_tuple_candidate',
                                    'sk_address': hex(other), 'owners': self.socket_owners(other, pid),
                                    'net_namespace_inum': self.sockets[other].get('net_namespace_inum')})
        for ct in self.ct_index.get(key, []):
            original, reply = tuple(ct['original']), tuple(ct['reply'])
            # Reverse translated leg is the peer socket; never equate listeners with connected peers.
            if key in (original, reverse_key(reply)):
                opposite_keys = {reply, reverse_key(original)}
            else:
                opposite_keys = {original, reverse_key(reply)}
            ct_peers = sorted({other for k in opposite_keys for other in self.socket_index.get(k, [])
                               if other != sk and self.sockets[other].get('connected') and
                               namespace_compatible(socket, self.sockets[other])})
            result['conntrack'].append({**ct, 'peer_candidates': [
                {'sk_address': hex(other), 'owners': self.socket_owners(other, pid)} for other in ct_peers],
                'confidence': 'conntrack_mapping_candidate',
                'namespace_note': 'Conntrack may belong to a forwarding namespace; zones and namespaces retained'})
        # A UDP server normally has no connected tuple; a listener is never the
        # established peer. Expose possible local endpoint owners in a separate
        # list, explicitly without claiming delivery, accept(), or packet history.
        destinations = {(key[3], key[4])}
        for ct in result['conntrack']:
            original, reply = tuple(ct['original']), tuple(ct['reply'])
            destinations.add((reply[1], reply[2]) if key in (original, reverse_key(reply)) else (original[1], original[2]))
        for host, port in sorted(destinations):
            for other in self.bound_index.get((socket['protocol'], port), []):
                value = self.sockets[other]
                if other == sk or value.get('connected'):
                    continue
                bound = value['local']['address']
                address = ipaddress.ip_address(host)
                wildcard = ipaddress.ip_address(bound).is_unspecified
                same_family = value['family'] == (2 if address.version == 4 else 10)
                dualstack = value['family'] == 10 and not value.get('ipv6_only', True)
                if bound != host and not (wildcard and (same_family or dualstack)):
                    continue
                if not namespace_compatible(socket, value):
                    continue
                result['bound_endpoint_candidates'].append({
                    'sk_address': hex(other), 'owners': self.socket_owners(other, pid),
                    'destination': endpoint(host, port), 'method': 'bound_address_port',
                    'confidence': 'possible_endpoint_only'})
        if result['peers']:
            result['resolution'] = 'tuple_candidates'
        elif any(c['peer_candidates'] for c in result['conntrack']):
            result['resolution'] = 'conntrack_candidates'
        else:
            result['resolution'] = 'no_peer_owner_in_acquired_scope'
        result['history'] = 'current_kernel_state_only'
        return result

    def network_relations(self, sk, pid):
        result = self.peers(sk, pid)
        remote = []
        for peer in result['peers']:
            for owner in peer['owners']:
                remote.append({**owner, 'peer_sk_address': peer['sk_address'],
                               'method': peer['method'], 'confidence': peer['confidence']})
        for ct in result['conntrack']:
            for peer in ct['peer_candidates']:
                for owner in peer['owners']:
                    remote.append({**owner, 'peer_sk_address': peer['sk_address'],
                                   'method': 'conntrack_original_reply',
                                   'confidence': 'conntrack_mapping_candidate',
                                   'conntrack_address': ct.get('address'), 'zone': ct['zone']})
        result['remote_processes'] = remote
        return result


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='network'))
