"""Shared dump, symbol and kernel address reading."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
from memory_analyzer.sdk.memory.physical_io import AnalysisError, MissingBytes, SparseLime
import struct
import re
import bisect
import hashlib
import json
import mmap
import os
import tempfile
import base64
import gzip
import lzma
from pathlib import Path
from typing import Any


# ---- Kernel constants ----

SCHEMA = 2
CACHE_VERSION = 5
KERNEL_IMAGE_BASE = 0xFFFFFFFF80000000
U32 = struct.Struct('<I')
I32 = struct.Struct('<i')
U64 = struct.Struct('<Q')
I64 = struct.Struct('<q')
PAIR = struct.Struct('<QQ')
LIME_HEADER = struct.Struct('<IIQQQ')
COLUMNS = ('process_name', 'host_pid', 'host_ppid', 'namespace_pid',
           'pid_namespace_inum', 'container_id', 'pod_uid', 'cgroup')
POD_PATTERN = re.compile(
    r'(?:^|[-_:/])pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}'
    r'[-_][0-9a-f]{4}[-_][0-9a-f]{12}|[0-9a-f]{32})(?:\.slice)?$', re.I)
CONTAINER_PATTERN = re.compile(
    r'^(?:(?:cri-containerd|containerd|crio|docker|libpod)[-: ])?([0-9a-f]{64})(?:\.scope)?$', re.I)


# ---- Dump input and cache ----




def file_identity(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {'path': str(path.resolve()), 'size': stat.st_size,
            'mtime_ns': stat.st_mtime_ns, 'ctime_ns': stat.st_ctime_ns}

class Cache:
    """Small JSON metadata only; never pickle, dump bytes, or process results."""

    def __init__(self, directory: Path | None):
        self.directory = directory
        self.warnings: list[str] = []

    def path(self, kind: str, identity: dict[str, Any]) -> Path | None:
        if self.directory is None:
            return None
        key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        return self.directory / f'{kind}_{key}.json'

    def get(self, kind: str, identity: dict[str, Any], max_bytes: int = 128 * 1024) -> dict | None:
        path = self.path(kind, identity)
        if path is None or not path.is_file():
            return None
        try:
            if path.stat().st_size > max_bytes:
                raise ValueError('oversized metadata cache')
            data = json.loads(path.read_bytes())
            if data['version'] == CACHE_VERSION and data['identity'] == identity:
                return data['value']
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.warnings.append(f'Ignoring invalid {kind} cache: {exc}')
        return None

    def put(self, kind: str, identity: dict[str, Any], value: dict) -> None:
        path = self.path(kind, identity)
        if path is None:
            return
        temporary = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                                             dir=path.parent, suffix='.tmp', delete=False) as out:
                temporary = Path(out.name)
                json.dump({'version': CACHE_VERSION, 'identity': identity, 'value': value}, out)
            os.replace(temporary, path)
        except OSError as exc:
            self.warnings.append(f'Could not save {kind} cache: {exc}')
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()



# ---- Identity symbol layout ----


class Layout:
    """Compile a large ISF once to the few offsets used by this reader."""

    REQUIRED = {
        'task_struct': ('tasks', 'pid', 'tgid', 'real_parent', 'thread_pid', 'comm', 'cgroups'),
        'list_head': ('next', 'prev'), 'pid': ('level', 'numbers'),
        'upid': ('nr', 'ns'), 'pid_namespace': ('level', 'ns'),
        'ns_common': ('inum',),
        'cgroup': ('kn',), 'kernfs_node': ('name', 'parent'),
    }
    OPTIONAL = {
        'task_struct': ('start_boottime', 'real_start_time'),
        'css_set': ('dfl_cgrp', 'cgrp_links'),
        'cgrp_cset_link': ('cgrp_link', 'cgrp', 'cset'),
    }

    def __init__(self, data: dict):
        self.data = data
        self.fields = data['fields']
        self.symbols = data['symbols']
        self.banner = base64.b64decode(data['banner'], validate=True)
        if not self.banner.startswith(b'Linux version ') or len(self.banner) > 4096:
            raise AnalysisError('Invalid ISF linux_banner')
        for typ, names in self.REQUIRED.items():
            for name in names:
                item = self.fields[f'{typ}.{name}']
                if not isinstance(item['offset'], int) or not 0 <= item['offset'] < 65536:
                    raise AnalysisError(f'Invalid ISF offset: {typ}.{name}')
        if data['sizes']['upid'] < 12 or data['sizes']['upid'] > 256:
            raise AnalysisError('Unsupported upid size')
        if self.fields['list_head.next']['offset'] != 0 or self.fields['list_head.prev']['offset'] != 8:
            raise AnalysisError('Unsupported list_head layout')
        if not any(f'css_set.{name}' in self.fields for name in ('dfl_cgrp', 'cgrp_links')):
            raise AnalysisError('ISF has neither css_set.dfl_cgrp nor cgrp_links')

    def off(self, typ: str, name: str) -> int:
        return self.fields[f'{typ}.{name}']['offset']

    def has(self, typ: str, name: str) -> bool:
        return f'{typ}.{name}' in self.fields

    @classmethod
    def load(cls, path: Path, cache: Cache) -> tuple[Layout, bool]:
        identity = file_identity(path)
        cached = cache.get('isf', identity)
        if cached is not None:
            try:
                return cls(cached), True
            except (AnalysisError, KeyError, ValueError, TypeError):
                cache.warnings.append('Recompiling unusable ISF metadata cache')
        result = compile_isf(path, cls.compile)
        cache.put('isf', identity, result.data)
        return result, False

    @classmethod
    def compile(cls, raw: dict) -> Layout:
        """Apply the same layout validation to an already decoded ISF."""
        bases = raw['base_types']
        if bases.get('pointer', {}).get('size') != 8:
            raise AnalysisError('Only 64-bit Linux ISF files are supported')
        if bases.get('int', {}).get('size') != 4 or bases['int'].get('endian') != 'little':
            raise AnalysisError('Only little-endian x86-64 ISF files are supported')
        types = raw['user_types']

        def field(typ: str, name: str, visited: tuple = ()) -> dict:
            if typ in visited:
                raise KeyError(name)
            fields = types[typ]['fields']
            if name in fields:
                return fields[name]
            # New kernels renamed this member; its pointer semantics are the same.
            if typ == 'kernfs_node' and name == 'parent' and '__parent' in fields:
                return fields['__parent']
            matches = []
            for item in fields.values():
                desc = item['type']
                if item.get('anonymous') and desc['kind'] in ('struct', 'union'):
                    try:
                        found = dict(field(desc['name'], name, visited + (typ,)))
                    except KeyError:
                        continue
                    found['offset'] += item['offset']
                    matches.append(found)
            if len(matches) != 1:
                raise KeyError(f'{typ}.{name}: {len(matches)} matches')
            return matches[0]

        fields = {}
        for required, mapping in ((True, cls.REQUIRED), (False, cls.OPTIONAL)):
            for typ, names in mapping.items():
                for name in names:
                    try:
                        fields[f'{typ}.{name}'] = field(typ, name)
                    except KeyError as exc:
                        if required:
                            raise AnalysisError(f'Required ISF field missing: {typ}.{name}') from exc
        symbols = {}
        for name in ('init_task', 'linux_banner', 'phys_base', 'page_offset_base', '_stext'):
            if name not in raw['symbols']:
                raise AnalysisError(f'Required x86-64 ISF symbol missing: {name}')
            symbols[name] = raw['symbols'][name]['address']
        encoded = raw['symbols']['linux_banner'].get('constant_data')
        if not encoded:
            raise AnalysisError('ISF linux_banner.constant_data is required for identity validation')
        data = {'fields': fields, 'symbols': symbols, 'banner': encoded,
                'sizes': {name: types[name]['size'] for name in ('task_struct', 'upid')}}
        return cls(data)

def choose_isf(source: Path, manifest: dict | None) -> Path:
    if source.is_file():
        return source
    if not source.is_dir():
        raise AnalysisError(f'Symbol path does not exist: {source}')
    candidates = sorted(p for p in source.rglob('*') if p.is_file() and
                        (p.name.endswith(('.json', '.json.xz', '.json.gz'))) and
                        p.name not in {'verification.json', 'schema_validation.json'})
    named = [p for p in candidates if p.name in ('isf.json', 'isf.json.xz', 'isf.json.gz')]
    if named:
        candidates = named
    if len(candidates) == 1:
        return candidates[0]
    banner = (manifest or {}).get('source', {}).get('kernel_banner', '').strip()
    matched = []
    if banner:
        for p in candidates:
            hint = p.parent / 'kernel_banner.txt'
            if hint.is_file() and hint.read_text(encoding='utf-8').strip() == banner:
                matched.append(p)
    if len(matched) == 1:
        return matched[0]
    raise AnalysisError('Cannot choose exactly one ISF. Pass an ISF file with -s. '
                        f'Candidates: {[str(p) for p in candidates]}')


# ---- Kernel bootstrap ----


class KernelReader:
    def __init__(self, memory: SparseLime, layout: Layout, init_physical: int):
        self.memory, self.layout = memory, layout
        delta = lambda name: layout.symbols[name] - layout.symbols['init_task']
        self.init_physical = init_physical
        # Linux adds phys_base to (VA - __START_KERNEL_map) in unsigned
        # 64-bit arithmetic. Independent physical/virtual KASLR can make this
        # displacement negative (represented as a wrapped unsigned long).
        self.phys_base = memory.unpack(init_physical + delta('phys_base'), I64)[0]
        self.direct_base = memory.unpack(init_physical + delta('page_offset_base'), U64)[0]
        if not (-(1 << 31) < self.phys_base < 1 << 52 and self.phys_base % 0x200000 == 0):
            raise AnalysisError('Invalid x86-64 phys_base')
        self.init_virtual = (KERNEL_IMAGE_BASE + init_physical - self.phys_base) & 0xFFFFFFFFFFFFFFFF
        self.slide = self.init_virtual - layout.symbols['init_task']
        if self.slide < 0 or self.slide >= 1 << 31 or self.slide % 0x200000:
            raise AnalysisError('Invalid x86-64 kernel virtual slide')
        if not (0xFF00000000000000 <= self.direct_base < KERNEL_IMAGE_BASE):
            raise AnalysisError('Invalid x86-64 direct mapping base')
        self.direct_span = 1 << (46 if self.direct_base >= 0xFFFF000000000000 else 55)
        banner = memory.read(init_physical + delta('linux_banner'), len(layout.banner))
        if banner != layout.banner:
            raise AnalysisError('Kernel banner does not match the ISF')
        comm_offset = layout.off('task_struct', 'comm')
        if memory.read(init_physical + comm_offset, 16).split(b'\0', 1)[0] != b'swapper/0':
            raise AnalysisError('Bootstrap candidate is not init_task')
        if self.i32(self.init_virtual + layout.off('task_struct', 'pid')) != 0:
            raise AnalysisError('init_task PID is not zero')
        if self.i32(self.init_virtual + layout.off('task_struct', 'tgid')) != 0:
            raise AnalysisError('init_task TGID is not zero')
        self.head = self.init_virtual + layout.off('task_struct', 'tasks')
        forward, backward = self.unpack(self.head, PAIR)
        validated = 0
        for pointer, member_offset in ((forward, 8), (backward, 0)):
            try:
                validated += self.u64(pointer + member_offset) == self.head
            except AnalysisError:
                # The other direction can bootstrap a damaged acquisition.
                # ProcessAnalyzer reports the broken traversal as partial.
                continue
        if not validated:
            raise AnalysisError('init_task list backlinks do not match')

    def physical(self, address: int) -> int:
        if KERNEL_IMAGE_BASE <= address < (1 << 64):
            return (address - KERNEL_IMAGE_BASE + self.phys_base) & 0xFFFFFFFFFFFFFFFF
        if self.direct_base <= address < self.direct_base + self.direct_span:
            return address - self.direct_base
        raise MissingBytes(f'Unsupported virtual mapping {address:#x}; no page-table fallback')

    def translate_kernel(self, address: int) -> int:
        return self.physical(address)

    @property
    def la57(self) -> bool:
        return self.direct_base < 0xFFFF000000000000

    def comm(self, task_addr: int) -> str:
        raw = self.read(task_addr + self.layout.off('task_struct', 'comm'), 16)
        return raw.split(b'\0', 1)[0].decode('utf-8', 'replace')

    def read(self, address: int, size: int) -> bytes:
        return self.memory.read(self.physical(address), size)

    def unpack(self, address: int, compiled: struct.Struct) -> tuple:
        return self.memory.unpack(self.physical(address), compiled)

    def u64(self, address: int) -> int:
        return self.unpack(address, U64)[0]

    def u32(self, address: int) -> int:
        return self.unpack(address, U32)[0]

    def i32(self, address: int) -> int:
        return self.unpack(address, I32)[0]

    def field_pointer(self, address: int, typ: str, field: str) -> int:
        return self.u64(address + self.layout.off(typ, field))

    def cstring(self, address: int, limit: int = 256) -> str:
        # Search bounded captured extents directly, without byte-at-a-time reads.
        physical = self.physical(address)
        chunks = []
        while limit:
            start, end, offset = self.memory.locate(physical)
            take = min(limit, end - physical)
            position = offset + physical - start
            nul = self.memory.mem.find(b'\0', position, position + take)
            self.memory.stats['string_search_bytes'] += nul - position + 1 if nul >= 0 else take
            if nul >= 0:
                chunks.append(self.memory.mem[position:nul])
                try:
                    return b''.join(chunks).decode('utf-8')
                except UnicodeDecodeError as exc:
                    raise AnalysisError(f'Invalid UTF-8 cgroup name at {address:#x}') from exc
            chunks.append(self.memory.mem[position:position + take])
            physical += take
            limit -= take
        raise AnalysisError(f'Unterminated cgroup name at {address:#x}')

def bootstrap(memory: SparseLime, layout: Layout, cache: Cache,
              identity: dict) -> tuple[KernelReader, bool]:
    cached = cache.get('bootstrap', identity)
    if cached is not None:
        try:
            return KernelReader(memory, layout, int(cached['init_physical'])), True
        except (AnalysisError, KeyError, ValueError, TypeError):
            cache.warnings.append('Cached bootstrap did not validate; searching acquired bytes')
    # x86-64 kernel physical relocation and virtual KASLR use 2 MiB alignment.
    # Therefore init_task.comm has a known residue modulo 2 MiB even before
    # either slide is known. Probe only those positions in captured extents,
    # rather than scanning a gigabyte for a string or scanning page tables.
    alignment = 0x200000
    comm_offset = layout.off('task_struct', 'comm')
    residue = (layout.symbols['init_task'] - KERNEL_IMAGE_BASE + comm_offset) % alignment
    marker = b'swapper/0\0'
    rejected, rejection_samples = 0, []
    for start, end, offset in memory.ranges:
        position = start + (residue - start) % alignment
        while position < end:
            memory.stats['bootstrap_candidates_checked'] += 1
            if position + len(marker) <= end:
                found = memory.mem[offset + position - start:offset + position - start + len(marker)]
            else:
                try:
                    found = memory.read(position, len(marker))
                except MissingBytes:
                    position += alignment
                    continue
            if found == marker:
                try:
                    physical = position - comm_offset
                    reader = KernelReader(memory, layout, physical)
                except (AnalysisError, struct.error) as exc:
                    rejected += 1
                    if len(rejection_samples) < 8:
                        rejection_samples.append(f'{position - comm_offset:#x}: {exc}')
                    position += alignment
                    continue
                cache.put('bootstrap', identity, {'init_physical': physical})
                return reader, False
            position += alignment
    detail = '; '.join(rejection_samples) if rejected else 'no matching init_task.comm at expected alignment'
    raise AnalysisError('Cannot find a validated init_task. The image may omit bootstrap '
                        'pages, use different symbols, or use an unsupported architecture. '
                        f'Rejected matching candidates: {rejected}. {detail}')


# ---- Resource symbol layout ----


LAYOUT_VERSION = 8
FIELDS = {
    'task_struct': 'files signal thread_node nsproxy',
    'signal_struct': 'thread_head',
    'files_struct': 'fdt',
    'fdtable': 'max_fds fd open_fds',
    'file': 'f_inode f_path f_pos f_flags f_mode private_data f_op f_mapping',
    'path': 'mnt dentry',
    'dentry': 'd_parent d_name.name d_name.len d_inode d_flags d_hash.pprev',
    'inode': 'i_ino i_mode i_sb i_nlink i_pipe i_mapping i_size',
    'super_block': 's_dev s_magic',
    'mount': 'mnt mnt_parent mnt_mountpoint',
    'vfsmount': 'mnt_root',
    'socket': 'sk file type state',
    'socket_alloc': 'socket vfs_inode',
    'sock': '__sk_common sk_protocol sk_type sk_socket sk_receive_queue.qlen sk_write_queue.qlen sk_peer_pid sk_peer_cred',
    'sock_common': 'skc_family skc_state skc_net.net skc_rcv_saddr skc_daddr skc_num skc_dport skc_v6_rcv_saddr skc_v6_daddr skc_bound_dev_if skc_ipv6only skc_nulls_node.next skc_nulls_node.pprev',
    'inet_sock': 'inet_saddr',
    'mptcp_sock': 'first conn_list',
    'mptcp_subflow_context': 'node tcp_sock conn',
    'unix_sock': 'sk peer addr',
    'netlink_sock': 'sk portid dst_portid dst_group subscriptions ngroups groups',
    'packet_sock': 'sk ifindex num tp_version tp_hdrlen tp_reserve cached_dev flags tp_tx_has_off vnet_hdr_sz has_vnet_hdr rx_ring.pg_vec rx_ring.pg_vec_len rx_ring.pg_vec_pages rx_ring.frame_size rx_ring.frames_per_block rx_ring.frame_max tx_ring.pg_vec tx_ring.pg_vec_len tx_ring.pg_vec_pages tx_ring.frame_size tx_ring.frames_per_block tx_ring.frame_max',
    'unix_address': 'len name',
    'sockaddr_un': 'sun_path',
    'pid': 'level numbers',
    'upid': 'nr ns',
    'cred': 'uid.val gid.val euid.val egid.val',
    'net': 'ns.inum',
    'nsproxy': 'net_ns mnt_ns ipc_ns uts_ns user_ns',
    'mnt_namespace': 'ns.inum',
    'ipc_namespace': 'ns.inum',
    'uts_namespace': 'ns.inum',
    'pipe_inode_info': 'readers writers',
    'nf_conn': 'tuplehash ct_net.net status zone.id zone.dir',
    'nf_conntrack_tuple_hash': 'hnnode tuple',
    'nf_conntrack_tuple': 'src.u3 src.u.all src.l3num dst.u3 dst.u.all dst.protonum dst.dir',
    'module': 'list name kallsyms',
    'mod_kallsyms': 'num_symtab symtab strtab',
    'Elf64_Sym': 'st_name st_value st_info st_shndx',
}
SYMBOLS = ('init_top_pgt', 'init_level4_pgt', 'swapper_pg_dir', 'pgtable_l5_enabled',
           '__pgtable_l5_enabled', 'modules', 'nf_conntrack_hash',
           'nf_conntrack_htable_size', 'socket_file_ops', 'pipefifo_fops', '_end')

class RelationLayout:
    """Compile only named fields; anonymous unions and bitfields use ISF data."""
    def __init__(self, data):
        self.data = data
        self.fields = data['fields']
        self.symbols = data['symbols']
        self.sizes = data['sizes']

    def has(self, typ, field):
        return typ + '.' + field in self.fields

    def field(self, typ, field):
        try:
            return self.fields[typ + '.' + field]
        except KeyError as exc:
            raise AnalysisError('Unsupported ISF field: ' + typ + '.' + field) from exc

    def off(self, typ, field):
        return self.field(typ, field)['offset']

    @classmethod
    def load(cls, path, cache):
        key = {'source': file_identity(path), 'relation_layout': LAYOUT_VERSION}
        cached = cache.get('relations_isf', key)
        if cached:
            return cls(cached), True
        result = compile_isf(path, lambda raw: cls.compile(raw, FIELDS, SYMBOLS))
        for typ, names in {'task_struct': 'files signal thread_node', 'signal_struct': 'thread_head',
                           'files_struct': 'fdt', 'fdtable': 'max_fds fd open_fds',
                           'file': 'f_inode f_mode f_path private_data',
                           'inode': 'i_mode i_ino i_sb'}.items():
            for name in names.split():
                result.field(typ, name)
        cache.put('relations_isf', key, result.data)
        return result, False

    @classmethod
    def compile(cls, raw, field_names, symbol_names):
        """Compile a capability's requested fields without guessed offsets."""
        types, bases = raw['user_types'], raw['base_types']

        def find(typ, name, visited=()):
            if typ in visited or typ not in types:
                raise KeyError(name)
            fields = types[typ]['fields']
            if name in fields:
                return fields[name]
            matches = []
            for value in fields.values():
                desc = value['type']
                # Some ISFs omit anonymous=true but retain unnamed_field_*.
                if desc['kind'] in ('struct', 'union') and (
                        value.get('anonymous') or desc['name'].startswith('unnamed_')):
                    try:
                        sub = dict(find(desc['name'], name, visited + (typ,)))
                        sub['offset'] += value['offset']
                        matches.append(sub)
                    except KeyError:
                        pass
            if len(matches) != 1:
                offsets = {m['offset'] for m in matches}
                kinds = {m['type']['kind'] for m in matches}
                if len(offsets) != 1 or len(kinds) != 1:
                    raise KeyError(name)
            return matches[0]

        def size(desc):
            kind = desc['kind']
            if kind == 'pointer':
                return 8
            if kind == 'base':
                return bases[desc['name']]['size']
            if kind == 'enum':
                return raw['enums'][desc['name']]['size']
            if kind == 'bitfield':
                return size(desc['type'])
            if kind == 'array':
                return desc['count'] * size(desc['subtype'])
            return types[desc['name']]['size']

        fields = {}
        for typ, names in field_names.items():
            for name in names.split():
                current, offset = typ, 0
                try:
                    for part in name.split('.'):
                        item = find(current, part)
                        offset += item['offset']
                        desc = item['type']
                        current = desc.get('name')
                    fields[typ + '.' + name] = {'offset': offset, 'size': size(desc),
                                                'kind': desc['kind']}
                    if desc['kind'] == 'array':
                        fields[typ + '.' + name]['element_type'] = desc['subtype'].get('name')
                    if desc['kind'] == 'bitfield':
                        fields[typ + '.' + name].update(
                            bit_position=desc['bit_position'], bit_length=desc['bit_length'])
                except KeyError:
                    # Optional capabilities report unsupported at use, never guessed offsets.
                    continue
        result = cls({'fields': fields, 'enums': raw.get('enums', {}),
                      'symbols': {s: raw['symbols'][s]['address'] for s in symbol_names if s in raw['symbols']},
                      'sizes': {t: types[t]['size'] for t in field_names if t in types}})
        return result


# ---- Shared address reader ----


class Reader:
    """Direct-map arithmetic first; cached page-table translation for vmalloc/modules."""
    def __init__(self, kernel, layout):
        self.base, self.layout, self.memory = kernel, layout, kernel.memory
        self.page_cache = {}
        self.table_cache = {}
        self.pt_walks = 0
        self.root = None
        self.levels = 4
        self.image_end = self.symbol('_end') if '_end' in layout.symbols else kernel.init_virtual + 64 * 1024 * 1024
        self.direct_end = kernel.direct_base + max(end for _, end, _ in self.memory.ranges)
        for name in ('__pgtable_l5_enabled', 'pgtable_l5_enabled'):
            if name in layout.symbols:
                self.levels = 5 if int.from_bytes(kernel.read(self.symbol(name), 4), 'little') else 4
                break
        for name in ('init_top_pgt', 'init_level4_pgt', 'swapper_pg_dir'):
            if name in layout.symbols:
                self.root = kernel.physical(self.symbol(name))
                break

    def symbol(self, name):
        if name not in self.layout.symbols:
            raise AnalysisError('ISF symbol unavailable: ' + name)
        return self.layout.symbols[name] + self.base.slide

    def linear(self, address):
        if self.base.direct_base <= address < self.direct_end:
            return address - self.base.direct_base
        if KERNEL_IMAGE_BASE <= address < self.image_end:
            return address - KERNEL_IMAGE_BASE + self.base.phys_base
        return None

    def physical(self, address):
        direct = self.linear(address)
        if direct is not None:
            return direct
        if address < 0xFF00000000000000 or address >= 1 << 64 or not self.root:
            raise MissingBytes(f'Unsupported kernel VA {address:#x}')
        page, offset = address & ~4095, address & 4095
        if page in self.page_cache:
            return self.page_cache[page] + offset
        table = self.root
        self.pt_walks += 1
        for shift in ([48] if self.levels == 5 else []) + [39, 30, 21, 12]:
            if table not in self.table_cache:
                self.table_cache[table] = self.memory.read(table, 4096)
            entry = struct.unpack_from('<Q', self.table_cache[table], ((address >> shift) & 511) * 8)[0]
            if not entry & 1:
                raise MissingBytes(f'Non-present page-table entry for {address:#x}, level {shift}')
            validate_page_entry(entry, shift)
            if shift in (30, 21) and entry & 128:
                result = (entry & 0x000FFFFFFFFFF000 & ~((1 << shift) - 1)) + (address & ((1 << shift) - 1))
                self.page_cache[page] = result - offset
                return result
            table = entry & 0x000FFFFFFFFFF000
        self.page_cache[page] = table
        return table + offset

    def read(self, address, size):
        if not 0 <= size <= 16 * 1024 * 1024:
            raise AnalysisError('Read size outside bound')
        direct = self.linear(address)
        if direct is not None:
            return b''.join(self.memory.read(direct + offset, min(65536, size - offset))
                            for offset in range(0, size, 65536))
        parts = []
        while size:
            take = min(size, 4096 - (address & 4095))
            parts.append(self.memory.read(self.physical(address), take))
            address += take
            size -= take
        return b''.join(parts)

    def uint(self, address, size=8):
        return int.from_bytes(self.read(address, size), 'little')

    def value(self, address, typ, name):
        field = self.layout.field(typ, name)
        size = field['size']
        if not 1 <= size <= 8:
            raise AnalysisError(f'Not a scalar: {typ}.{name}')
        value = self.uint(address + field['offset'], size)
        if field['kind'] == 'bitfield':
            value = (value >> field['bit_position']) & ((1 << field['bit_length']) - 1)
        return value

    def bytes_field(self, address, typ, name, size=None):
        field = self.layout.field(typ, name)
        return self.read(address + field['offset'], field['size'] if size is None else size)

    def cstring(self, address, bound=256):
        parts = []
        while bound:
            # Small chunks avoid requiring an unneeded next page/extent.
            physical = self.physical(address)
            start, end, _ = self.memory.locate(physical)
            take = min(bound, end - physical, 4096 - (address & 4095), 128)
            data = self.memory.read(physical, take)
            if b'\0' in data:
                return b''.join(parts + [data.split(b'\0', 1)[0]])
            parts.append(data)
            address += take
            bound -= take
        raise AnalysisError('Unterminated string within bound')


# ---- Field access ----
class FieldAccess:
    def __init__(self, reader, layout):
        self.r, self.l = reader, layout

    def value(self, address, typ, field):
        # Reuse the relation reader's page translations, with this capability's layout.
        desc = self.l.field(typ, field)
        if not 1 <= desc['size'] <= 8:
            raise AnalysisError('Not scalar: ' + typ + '.' + field)
        value = self.r.uint(address + desc['offset'], desc['size'])
        if desc['kind'] == 'bitfield':
            value = (value >> desc['bit_position']) & ((1 << desc['bit_length']) - 1)
        return value

    def symbol(self, name):
        if name not in self.l.symbols:
            raise AnalysisError('Activity ISF symbol unavailable: ' + name)
        return self.l.symbols[name] + self.r.base.slide


# ---- Bounded content recovery shared by files, sockets and current IO ----

def content_layout(path, cache, fields, symbols, kind):
    key = {'source': file_identity(path), 'content_layout': 6,
           'fields': fields, 'symbols': list(symbols)}
    data = cache.get(kind, key, max_bytes=1024 * 1024)
    if data:
        return RelationLayout(data)
    def compile_layout(raw):
        result = RelationLayout.compile(raw, fields, symbols)
        result.data['pageflags'] = raw.get('enums', {}).get('pageflags', {}).get('constants', {})
        return result
    result = compile_isf(path, compile_layout)
    cache.put(kind, key, result.data)
    return result


class ContentBudget:
    def __init__(self, per_resource, total, nodes):
        self.per_resource, self.total, self.nodes = per_resource, total, nodes
        self.attempted = self.recovered = self.not_collected = 0


class ContentCapture:
    """Sparse byte extents. Every recovered byte refers to the input LiME file.

    Missing pages are never zero-filled, and later bytes retain their offsets.
    Attempts, including failed reads, consume the shared byte budget.
    """
    def __init__(self, reader, budget):
        self.r, self.budget = reader, budget
        self.extents, self.errors = [], []
        self.attempted = self.recovered = self.not_collected = 0
        self.limit_reached = False

    @property
    def remaining(self):
        return max(0, min(self.budget.per_resource - self.attempted,
                          self.budget.total - self.budget.attempted))

    def issue(self, offset, length, status, **source):
        self.extents.append({'offset': offset, 'length': length, 'status': status, **source})

    def read(self, address, length, offset=0, *, physical=False, translate=None, **source):
        if length < 0 or length > (1 << 63) or offset < 0:
            raise AnalysisError('Invalid content interval')
        while length:
            step = min(length, 4096 - (address & 4095))
            pa, translation_error = None, None
            try:
                pa = address if physical else (translate(address) if translate else self.r.physical(address))
            except AnalysisError as exc:
                translation_error = exc
            # A LiME header already proves these physical bytes absent. No data
            # read is attempted, so preserve the hole without spending IO budget.
            if pa is not None and hasattr(self.r.memory, 'availability'):
                present, span = self.r.memory.availability(pa, length if physical else step)
                if not present:
                    location = {'physical_address': hex(pa), **source}
                    if not physical:
                        location['virtual_address'] = hex(address)
                    self.issue(offset, span, 'not_collected', **location)
                    self.not_collected += span
                    self.budget.not_collected += span
                    address += span
                    offset += span
                    length -= span
                    continue
            take = min(step, self.remaining)
            if not take:
                self.limit_reached = True
                self.issue(offset, length, 'byte_limit', **source)
                break
            self.attempted += take
            self.budget.attempted += take
            row = {'offset': offset, 'length': take, **source}
            if not physical:
                row['virtual_address'] = hex(address)
            try:
                if translation_error is not None:
                    raise translation_error
                row['physical_address'] = hex(pa)
                start, end, file_offset = self.r.memory.locate(pa)
                # Keep each source extent within one LiME physical range.
                if take > end - pa:
                    excess = take - (end - pa)
                    take -= excess
                    row['length'] = take
                    self.attempted -= excess
                    self.budget.attempted -= excess
                row['dump_offset'] = file_offset + pa - start
                data = self.r.memory.read(pa, take)
                if len(data) != take:
                    raise MissingBytes('Short content read')
                row.update(status='recovered', data_hex=data.hex(), sha256=hashlib.sha256(data).hexdigest())
                self.recovered += take
                self.budget.recovered += take
            except AnalysisError as exc:
                row.update(status='unavailable', error=str(exc))
            self.extents.append(row)
            address += take
            offset += take
            length -= take

    def result(self):
        return {'extents': self.extents, 'recovered_bytes': self.recovered,
                'attempted_bytes': self.attempted, 'byte_limit_reached': self.limit_reached,
                'not_collected_bytes': self.not_collected,
                'errors': self.errors}


def page_physical(reader, access, page):
    base = reader.uint(access.symbol('vmemmap_base'))
    size = access.l.sizes.get('page', 0)
    if not size or page < base or (page - base) % size:
        raise AnalysisError('Invalid vmemmap page reference')
    return (page - base) // size * 4096


def validate_page_entry(entry, shift):
    """Reject reserved page-size/address bits before deriving a physical page."""
    if shift >= 39 and entry & 128:
        raise AnalysisError('Reserved upper-level large-page bit')
    if shift in (30, 21) and entry & 128 and entry & (((1 << shift) - 1) & ~0x1fff):
        raise AnalysisError('Reserved physical address bits in a large page')


def user_physical(reader, access, mm, address):
    """Translate only this requested user page, including 2MiB/1GiB leaves."""
    if not mm or not 0 <= address < (1 << (56 if reader.levels == 5 else 47)):
        raise AnalysisError('Invalid user address or mm')
    table = reader.physical(access.value(mm, 'mm_struct', 'pgd'))
    if not 0 < table < 1 << 52 or table % 4096:
        raise AnalysisError('Invalid user page-table root')
    for shift in ([48] if reader.levels == 5 else []) + [39, 30, 21, 12]:
        entry = int.from_bytes(reader.memory.read(table + ((address >> shift) & 511) * 8, 8), 'little')
        if not entry & 1:
            raise MissingBytes(f'User page not present: {address:#x}, level {shift}')
        if not entry & 4:
            raise AnalysisError('Supervisor page in user buffer')
        validate_page_entry(entry, shift)
        if shift == 12 or (shift in (30, 21) and entry & 128):
            return (entry & 0x000FFFFFFFFFF000 & ~((1 << shift) - 1)) + (address & ((1 << shift) - 1))
        table = entry & 0x000FFFFFFFFFF000
    raise AnalysisError('Invalid user page table')
