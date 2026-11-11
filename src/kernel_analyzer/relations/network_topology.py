"""Network namespace interface topology, promiscuity, ARP neighbor cache, and global TCP ehash (including TIME_WAIT)."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
import gzip
import ipaddress
import json
import lzma
import socket
import time
from typing import Any

from kernel_analyzer.relations.analysis_contracts import StageResult, collect_stage
from kernel_analyzer.relations.kernel_io import AnalysisError, FieldAccess, file_identity

LAYOUT_VERSION = 2

IFF_FLAGS = (
    (0x1, 'UP'),
    (0x2, 'BROADCAST'),
    (0x8, 'LOOPBACK'),
    (0x10, 'POINTOPOINT'),
    (0x40, 'RUNNING'),
    (0x80, 'NOARP'),
    (0x100, 'PROMISC'),
    (0x200, 'ALLMULTI'),
    (0x1000, 'MULTICAST'),
    (0x10000, 'LOWER_UP'),
)

NUD_STATES = (
    (0x01, 'INCOMPLETE'),
    (0x02, 'REACHABLE'),
    (0x04, 'STALE'),
    (0x08, 'DELAY'),
    (0x10, 'PROBE'),
    (0x20, 'FAILED'),
    (0x40, 'NOARP'),
    (0x80, 'PERMANENT'),
)

TCP_STATE_NAMES = {
    1: 'ESTABLISHED',
    2: 'SYN_SENT',
    3: 'SYN_RECV',
    4: 'FIN_WAIT1',
    5: 'FIN_WAIT2',
    6: 'TIME_WAIT',
    7: 'CLOSE',
    8: 'CLOSE_WAIT',
    9: 'LAST_ACK',
    10: 'LISTEN',
    11: 'CLOSING',
    12: 'NEW_SYN_RECV',
}

FIELDS = {
    'task_struct': 'nsproxy',
    'nsproxy': 'net_ns',
    'net': 'dev_base_head.next ns.inum',
    'net_device': (
        'dev_list.next name ifindex flags mtu promiscuity dev_addr addr_len ip_ptr '
        'stats.rx_packets stats.tx_packets stats.rx_bytes stats.tx_bytes '
        'stats.rx_errors stats.tx_errors stats.rx_dropped stats.tx_dropped'
    ),
    'in_device': 'ifa_list',
    'in_ifaddr': 'ifa_next ifa_local ifa_address ifa_mask ifa_prefixlen ifa_label',
    'neigh_table': 'nht',
    'neigh_hash_table': 'hash_shift hash_heads hash_buckets',
    'neighbour': 'hash.next next nud_state ha primary_key dev',
    'inet_hashinfo': 'ehash ehash_mask',
    'inet_ehash_bucket': 'chain.first',
    'sock_common': (
        'skc_nulls_node.next skc_nulls_node.pprev skc_family skc_state '
        'skc_daddr skc_rcv_saddr skc_dport skc_num skc_v6_daddr skc_v6_rcv_saddr skc_net.net'
    ),
    'inet_timewait_sock': 'tw_substate tw_rcv_nxt tw_snd_nxt',
}

SYMBOLS = ('init_net', 'arp_tbl', 'tcp_hashinfo')


def _is_kvaddr(addr: int | None) -> bool:
    return bool(addr and addr >= 0xFFFF000000000000 and addr != 0xFFFFFFFFFFFFFFFF)


def _hex_or_none(addr: int | None) -> str | None:
    return hex(addr) if _is_kvaddr(addr) else None


class NetworkTopologyLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': file_identity(path), 'net_topology_layout': LAYOUT_VERSION}
        data = cache.get('net_topology_isf', key) if cache else None
        if data:
            return compiler(data), True
        result = compile_isf(path, lambda raw: compiler.compile(raw, FIELDS, SYMBOLS))
        if cache:
            cache.put('net_topology_isf', key, result.data)
        return result, False


class NetworkTopologyAnalyzer:
    """Extracts per-netns interfaces, promiscuity, ARP neighbors, and global TCP ehash sockets."""

    def __init__(self, reader, layout, max_interfaces=64, max_ehash_buckets=524288):
        self.r = reader
        self.l = layout
        self.a = FieldAccess(reader, layout)
        self.max_interfaces = max_interfaces
        self.max_ehash_buckets = max_ehash_buckets
        self._netns_cache: dict[int, dict[str, Any]] = {}
        self._arp_cache: list[dict[str, Any]] | None = None
        self._ehash_cache: dict[str, Any] | None = None
        self.errors: list[dict[str, Any]] = []
        self.seconds = 0.0

    def _read_mac(self, dev: int, addr_len: int) -> str | None:
        if not self.l.has('net_device', 'dev_addr') or addr_len <= 0 or addr_len > 32:
            return None
        try:
            spec = self.l.field('net_device', 'dev_addr')
            if spec['kind'] == 'pointer':
                ptr = self.a.value(dev, 'net_device', 'dev_addr')
                if not _is_kvaddr(ptr):
                    return None
                raw = self.r.read(ptr, min(addr_len, 6))
            else:
                raw = self.r.read(dev + spec['offset'], min(addr_len, 6))
            return ':'.join(f'{b:02x}' for b in raw)
        except AnalysisError:
            return None

    def _read_ipv4_addrs(self, dev: int) -> list[dict]:
        if not (self.l.has('net_device', 'ip_ptr') and self.l.has('in_device', 'ifa_list')):
            return []
        try:
            ip_ptr = self.a.value(dev, 'net_device', 'ip_ptr')
            if not _is_kvaddr(ip_ptr):
                return []
            ifa = self.a.value(ip_ptr, 'in_device', 'ifa_list')
        except AnalysisError:
            return []
        addrs = []
        seen = set()
        while _is_kvaddr(ifa) and ifa not in seen and len(seen) < 32:
            seen.add(ifa)
            try:
                local_raw = self.a.value(ifa, 'in_ifaddr', 'ifa_local')
                addr_raw = self.a.value(ifa, 'in_ifaddr', 'ifa_address')
                mask_raw = self.a.value(ifa, 'in_ifaddr', 'ifa_mask')
                prefixlen = self.a.value(ifa, 'in_ifaddr', 'ifa_prefixlen') if self.l.has('in_ifaddr', 'ifa_prefixlen') else None
                label = (
                    self.r.cstring(ifa + self.l.off('in_ifaddr', 'ifa_label'), 16).decode('utf-8', errors='replace')
                    if self.l.has('in_ifaddr', 'ifa_label')
                    else None
                )
                addrs.append({
                    'in_ifaddr_address': hex(ifa),
                    'local': str(ipaddress.IPv4Address(socket.ntohl(local_raw))),
                    'address': str(ipaddress.IPv4Address(socket.ntohl(addr_raw))),
                    'netmask': str(ipaddress.IPv4Address(socket.ntohl(mask_raw))),
                    'prefixlen': prefixlen,
                    'label': label,
                })
                ifa = self.a.value(ifa, 'in_ifaddr', 'ifa_next')
            except AnalysisError:
                break
        return addrs

    def decode_netns_interfaces(self, net_addr: int) -> dict[str, Any]:
        if not _is_kvaddr(net_addr):
            return {'status': 'unavailable', 'errors': ['invalid net_ns address']}
        if net_addr in self._netns_cache:
            return self._netns_cache[net_addr]

        errors = []
        try:
            ns_inum = self.a.value(net_addr, 'net', 'ns.inum') if self.l.has('net', 'ns.inum') else None
            head = net_addr + self.l.off('net', 'dev_base_head.next')
            cur = self.r.uint(head, 8)
        except AnalysisError as exc:
            return {'status': 'unavailable', 'errors': [f'net_ns read failed: {exc}']}

        dev_list_off = self.l.off('net_device', 'dev_list.next')
        interfaces = []
        seen = set()
        while _is_kvaddr(cur) and cur != head and cur not in seen and len(seen) < self.max_interfaces:
            seen.add(cur)
            dev = cur - dev_list_off
            try:
                name = self.r.cstring(dev + self.l.off('net_device', 'name'), 16).decode('utf-8', errors='replace')
                ifindex = self.a.value(dev, 'net_device', 'ifindex')
                flags = self.a.value(dev, 'net_device', 'flags')
                promiscuity = self.a.value(dev, 'net_device', 'promiscuity') if self.l.has('net_device', 'promiscuity') else 0
                mtu = self.a.value(dev, 'net_device', 'mtu')
                addr_len = self.a.value(dev, 'net_device', 'addr_len') if self.l.has('net_device', 'addr_len') else 6
                stats = {}
                for sname in ('rx_packets', 'tx_packets', 'rx_bytes', 'tx_bytes', 'rx_errors', 'tx_errors', 'rx_dropped', 'tx_dropped'):
                    key = f'stats.{sname}'
                    if self.l.has('net_device', key):
                        stats[sname] = self.a.value(dev, 'net_device', key)
                interfaces.append({
                    'net_device_address': hex(dev),
                    'name': name,
                    'ifindex': ifindex,
                    'mtu': mtu,
                    'flags': hex(flags),
                    'flag_names': [fname for bit, fname in IFF_FLAGS if flags & bit],
                    'promiscuity': promiscuity,
                    'promiscuous_alert': bool((flags & 0x100) or (promiscuity and promiscuity > 0)),
                    'mac_address': self._read_mac(dev, addr_len),
                    'ipv4_addresses': self._read_ipv4_addrs(dev),
                    'stats': stats,
                })
            except AnalysisError as exc:
                errors.append(f'net_device {hex(dev)} read failed: {exc}')
            try:
                cur = self.r.uint(cur, 8)
            except AnalysisError:
                break

        result = {
            'status': 'partial' if errors else 'analyzed',
            'netns_address': hex(net_addr),
            'net_namespace_inum': ns_inum,
            'interface_count': len(interfaces),
            'promiscuous_interfaces': [i['name'] for i in interfaces if i.get('promiscuous_alert')],
            'interfaces': interfaces,
            **({'errors': errors} if errors else {}),
        }
        self._netns_cache[net_addr] = result
        return result

    def read_arp_neighbors(self) -> list[dict]:
        if self._arp_cache is not None:
            return self._arp_cache
        if 'arp_tbl' not in self.l.symbols or not self.l.has('neigh_table', 'nht'):
            self._arp_cache = []
            return []
        try:
            arp_tbl = self.a.symbol('arp_tbl')
            nht = self.a.value(arp_tbl, 'neigh_table', 'nht')
            if not _is_kvaddr(nht):
                self._arp_cache = []
                return []
            hash_shift = self.a.value(nht, 'neigh_hash_table', 'hash_shift')
        except AnalysisError:
            self._arp_cache = []
            return []

        if hash_shift > 20:
            self._arp_cache = []
            return []
        num_buckets = 1 << hash_shift
        neighbors = []
        seen = set()

        has_hlist = (
            self.l.has('neigh_hash_table', 'hash_heads') and
            self.l.has('neighbour', 'hash.next')
        )
        has_buckets = (
            self.l.has('neigh_hash_table', 'hash_buckets') and
            self.l.has('neighbour', 'next')
        )
        if not (has_hlist or has_buckets):
            self._arp_cache = []
            return []

        try:
            table_ptr = self.a.value(nht, 'neigh_hash_table', 'hash_heads' if has_hlist else 'hash_buckets')
        except AnalysisError:
            self._arp_cache = []
            return []
        if not _is_kvaddr(table_ptr):
            self._arp_cache = []
            return []

        hash_off = self.l.off('neighbour', 'hash.next') if has_hlist else 0
        for b in range(min(num_buckets, 4096)):
            try:
                node = self.r.uint(table_ptr + b * 8, 8)
            except AnalysisError:
                continue
            while _is_kvaddr(node) and node not in seen and len(seen) < 1024:
                seen.add(node)
                neigh = (node - hash_off) if has_hlist else node
                try:
                    nud = self.a.value(neigh, 'neighbour', 'nud_state')
                    dev = self.a.value(neigh, 'neighbour', 'dev')
                    dev_name = (
                        self.r.cstring(dev + self.l.off('net_device', 'name'), 16).decode('utf-8', errors='replace')
                        if _is_kvaddr(dev)
                        else None
                    )
                    ip_raw = self.r.read(neigh + self.l.off('neighbour', 'primary_key'), 4)
                    mac_raw = self.r.read(neigh + self.l.off('neighbour', 'ha'), 6)
                    ip_str = str(ipaddress.IPv4Address(ip_raw))
                    mac_str = ':'.join(f'{x:02x}' for x in mac_raw)
                    neighbors.append({
                        'neighbour_address': hex(neigh),
                        'ip_address': ip_str,
                        'mac_address': mac_str,
                        'nud_state': hex(nud),
                        'nud_state_names': [name for bit, name in NUD_STATES if nud & bit],
                        'interface': dev_name,
                        'net_device_address': _hex_or_none(dev),
                    })
                    node = self.r.uint(node, 8) if has_hlist else self.a.value(neigh, 'neighbour', 'next')
                except AnalysisError:
                    break
        self._arp_cache = neighbors
        return neighbors

    def _decode_endpoints(self, sk: int, family: int) -> tuple[dict, dict] | None:
        try:
            sport = self.a.value(sk, 'sock_common', 'skc_num')
            dport = socket.ntohs(self.a.value(sk, 'sock_common', 'skc_dport'))
            if family == 2:
                saddr = str(ipaddress.IPv4Address(socket.ntohl(self.a.value(sk, 'sock_common', 'skc_rcv_saddr'))))
                daddr = str(ipaddress.IPv4Address(socket.ntohl(self.a.value(sk, 'sock_common', 'skc_daddr'))))
                return {'address': saddr, 'port': sport}, {'address': daddr, 'port': dport}
            if family == 10 and self.l.has('sock_common', 'skc_v6_rcv_saddr'):
                sraw = self.r.read(sk + self.l.off('sock_common', 'skc_v6_rcv_saddr'), 16)
                draw = self.r.read(sk + self.l.off('sock_common', 'skc_v6_daddr'), 16)
                return (
                    {'address': str(ipaddress.IPv6Address(sraw)), 'port': sport},
                    {'address': str(ipaddress.IPv6Address(draw)), 'port': dport},
                )
        except AnalysisError:
            return None
        return None

    def walk_tcp_ehash(self, known_sk_owners: dict[int, list] | None = None) -> dict[str, Any]:
        if self._ehash_cache is not None:
            return self._ehash_cache
        if 'tcp_hashinfo' not in self.l.symbols or not (
            self.l.has('inet_hashinfo', 'ehash') and
            self.l.has('inet_hashinfo', 'ehash_mask') and
            self.l.has('sock_common', 'skc_nulls_node.next')
        ):
            return {'status': 'unsupported', 'active_sockets': [], 'timewait_sockets': []}

        try:
            tcp_hashinfo = self.a.symbol('tcp_hashinfo')
            ehash = self.a.value(tcp_hashinfo, 'inet_hashinfo', 'ehash')
            ehash_mask = self.a.value(tcp_hashinfo, 'inet_hashinfo', 'ehash_mask')
        except AnalysisError as exc:
            return {'status': 'unavailable', 'errors': [f'tcp_hashinfo read failed: {exc}'], 'active_sockets': [], 'timewait_sockets': []}

        if not _is_kvaddr(ehash):
            return {'status': 'unavailable', 'errors': ['invalid ehash pointer'], 'active_sockets': [], 'timewait_sockets': []}

        num_buckets = min(ehash_mask + 1, self.max_ehash_buckets)
        nulls_off = self.l.off('sock_common', 'skc_nulls_node.next')
        has_pprev = self.l.has('sock_common', 'skc_nulls_node.pprev')
        active_sockets = []
        timewait_sockets = []
        seen = set()

        for chunk_start in range(0, num_buckets, 8192):
            chunk_count = min(8192, num_buckets - chunk_start)
            try:
                raw_chunk = self.r.read(ehash + chunk_start * 8, chunk_count * 8)
            except AnalysisError:
                continue
            for offset_idx in range(chunk_count):
                node = int.from_bytes(raw_chunk[offset_idx * 8:(offset_idx + 1) * 8], 'little')
                if not node or (node & 1):
                    continue
                b = chunk_start + offset_idx
                bucket_addr = ehash + b * 8
                expected_pprev = bucket_addr
                chain_steps = 0
                while _is_kvaddr(node) and not (node & 1) and node not in seen and chain_steps < 64:
                    seen.add(node)
                    chain_steps += 1
                    sk = node - nulls_off
                    try:
                        if has_pprev:
                            pprev = self.a.value(sk, 'sock_common', 'skc_nulls_node.pprev')
                            if pprev != expected_pprev:
                                break
                        family = self.a.value(sk, 'sock_common', 'skc_family')
                        state = self.a.value(sk, 'sock_common', 'skc_state')
                        nxt = self.a.value(sk, 'sock_common', 'skc_nulls_node.next')
                    except AnalysisError:
                        break

                    if family in (2, 10) and 1 <= state <= 12:
                        endpoints = self._decode_endpoints(sk, family)
                        if endpoints:
                            local, remote = endpoints
                            net_ptr = (
                                self.a.value(sk, 'sock_common', 'skc_net.net')
                                if self.l.has('sock_common', 'skc_net.net')
                                else None
                            )
                            net_inum = None
                            if _is_kvaddr(net_ptr) and self.l.has('net', 'ns.inum'):
                                try:
                                    net_inum = self.a.value(net_ptr, 'net', 'ns.inum')
                                except AnalysisError:
                                    pass
                            entry = {
                                'sk_address': hex(sk),
                                'bucket': b,
                                'family': family,
                                'state': state,
                                'state_name': TCP_STATE_NAMES.get(state, f'STATE_{state}'),
                                'local': local,
                                'remote': remote,
                                'netns_address': _hex_or_none(net_ptr),
                                'net_namespace_inum': net_inum,
                            }
                            if state == 6:  # TCP_TIME_WAIT (inet_timewait_sock)
                                if self.l.has('inet_timewait_sock', 'tw_substate'):
                                    try:
                                        entry['tw_substate'] = self.a.value(sk, 'inet_timewait_sock', 'tw_substate')
                                        entry['tw_rcv_nxt'] = self.a.value(sk, 'inet_timewait_sock', 'tw_rcv_nxt')
                                        entry['tw_snd_nxt'] = self.a.value(sk, 'inet_timewait_sock', 'tw_snd_nxt')
                                    except AnalysisError:
                                        pass
                                timewait_sockets.append(entry)
                            else:
                                if known_sk_owners is not None:
                                    entry['owners'] = known_sk_owners(sk, 0) if callable(known_sk_owners) else known_sk_owners.get(sk, [])
                                active_sockets.append(entry)
                    expected_pprev = node
                    node = nxt

        result = {
            'status': 'analyzed',
            'ehash_buckets_total': ehash_mask + 1,
            'ehash_buckets_scanned': num_buckets,
            'active_sockets_count': len(active_sockets),
            'timewait_sockets_count': len(timewait_sockets),
            'active_sockets': active_sockets,
            'timewait_sockets': timewait_sockets,
        }
        self._ehash_cache = result
        return result

    def analyze_process(self, task_addr: int) -> dict[str, Any]:
        if not _is_kvaddr(task_addr):
            return {'status': 'unavailable', 'errors': ['invalid task_struct address']}
        try:
            nsproxy = self.a.value(task_addr, 'task_struct', 'nsproxy')
            net_ns = self.a.value(nsproxy, 'nsproxy', 'net_ns') if _is_kvaddr(nsproxy) else 0
        except AnalysisError as exc:
            return {'status': 'unavailable', 'errors': [f'nsproxy/net_ns read failed: {exc}']}
        if not _is_kvaddr(net_ns):
            return {'status': 'unavailable', 'errors': ['null net_ns']}
        return self.decode_netns_interfaces(net_ns)

    def run(self, processes: dict, tasks: dict, known_sk_owners: dict[int, list] | None = None) -> tuple[StageResult, dict]:
        arp = self.read_arp_neighbors()
        ehash = self.walk_tcp_ehash(known_sk_owners)

        def _populate(procs):
            started = time.perf_counter()
            for pid_str, proc in procs.items():
                if proc.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                    continue
                pid = int(pid_str)
                task = tasks.get(pid)
                if not task:
                    continue
                topo = self.analyze_process(task)
                proc['network_topology'] = topo
                if topo.get('errors'):
                    self.errors.extend({'pid': pid, 'error': e} for e in topo['errors'])
            self.seconds = time.perf_counter() - started
            return {
                'enabled': True,
                'status': 'partial' if self.errors else 'complete_in_netns_and_ehash_scope',
                'arp_neighbors_count': len(arp),
                'tcp_ehash_active_count': ehash.get('active_sockets_count', 0),
                'tcp_ehash_timewait_count': ehash.get('timewait_sockets_count', 0),
                'errors': self.errors,
                'seconds': self.seconds,
            }

        stage = collect_stage(processes, 'network_topology', _populate)
        return stage, {'arp_neighbors': arp, 'tcp_ehash': ehash}
