"""x86-64 address translation with optional PyO3 acceleration and ISF decoding."""
from __future__ import annotations
import base64
import collections
from dataclasses import dataclass
import gzip
from itertools import islice
import json
import lzma
from pathlib import Path
import re
import struct
from types import SimpleNamespace
from kernel_analyzer.common.capture import DumpCase, EvidenceError, require, sha256_file

def file_mode_profile(banner: str) -> dict:
    """Select reviewed upstream f_mode constants using the captured kernel banner.

    FMODE_BACKING moved from bit 25 to bit 24 in Linux 6.14 and was
    backported to stable Linux 6.12.105. Bit 25
    subsequently means FMODE_NONOTIFY, so testing both bits is not valid.
    ISF structure layouts do not normally include these preprocessor macros.
    Vendor backports of the flag assignment require a separately reviewed profile.
    """
    match = re.match(r"Linux version ((\d+)\.(\d+)\S*)", banner)
    if match is None:
        return {"kernel_release": None, "fmode_backing": None,
                "basis": "unreviewed_banner", "reference": None}
    release = match.group(1)
    version = (int(match.group(2)), int(match.group(3)))
    # Exact vendor builds: RHEL-family backports cannot be inferred from the
    # upstream major/minor version. These fs.h files all define bit 25.
    vendor_headers = {
        '4.18.0-553.184.1.el8_10.x86_64': '533e1de139abcc4d694387a3fb0d3262f3defa4f82bf140afb2f55588f7b6b0e',
        '5.14.0-687.65.1.el9_8.x86_64': 'e2ecf668f6dd6ed91afeeacdb44b146faedfca8738b4e7952b04cb5f90f4a671',
        '5.14.0-687.66.1.el9_8.x86_64': 'e2ecf668f6dd6ed91afeeacdb44b146faedfca8738b4e7952b04cb5f90f4a671',
        '6.12.0-211.73.1.el10_2.x86_64': '3aa2f05ddfb4530cf150fc2f7ac66171a376fd59edf5242e3ce63a5b826597d9',
        '6.12.0-211.74.1.el10_2.x86_64': '3aa2f05ddfb4530cf150fc2f7ac66171a376fd59edf5242e3ce63a5b826597d9',
    }
    if release in vendor_headers:
        return {'kernel_release': release, 'fmode_backing': 1 << 25,
                'basis': 'exact_vendor_header_review',
                'reference': 'kernel-devel-' + release + '/include/linux/fs.h; sha256 '
                             + vendor_headers[release]}
    if release == '6.1.189-236.400.amzn2023.x86_64':
        return {'kernel_release': release, 'fmode_backing': 0,
                'basis': 'exact_vendor_header_review_flag_absent',
                'reference': 'kernel-devel-6.1.189-236.400.amzn2023/include/linux/fs.h; '
                             'sha256 fc168a76ac63d6c26729a416b2f71a6cb7f2bf7fc62440176b427c1bf445a9f5'}
    if release == "7.0.0-1014-aws":
        return {"kernel_release": release, "fmode_backing": 1 << 24,
                "basis": "exact_vendor_header_review",
                "reference": "linux-aws-7.0-headers-7.0.0-1014/include/linux/fs.h:171; "
                             "sha256 2eba02bd3e49190bb2d52f26635a42a3173a454f8910512965b28d8cbb114746"}
    if release == '6.8.0-1067-aws':
        return {'kernel_release': release, 'fmode_backing': 1 << 25,
                'basis': 'exact_vendor_header_review',
                'reference': 'linux-aws-headers-6.8.0-1067/include/linux/fs.h; '
                             'sha256 bdf81b9765434413f89eb75de7cf7eb3a56a746dff01de2073c7062bfc058ac7'}
    if release in ("7.0.0-38-generic", "7.0.0-42-generic"):
        # Reviewed against the exact Ubuntu build's installed fs.h header.
        # This is an exact vendor build rule, not unreviewed Linux 7.x support.
        return {"kernel_release": release, "fmode_backing": 1 << 24,
                "basis": "exact_vendor_header_review",
                "reference": ("/usr/src/linux-headers-7.0.0-38/include/linux/fs.h:171"
                              if release == "7.0.0-38-generic" else
                              "linux-headers-7.0.0-42-generic/include/linux/fs.h:171; "
                              "sha256 28f5cf132c9e1cee6e229e731f5a5192da60d1c66764189fbf72fbb1b33cc6a8")}
    if not (6, 5) <= version <= (6, 18):
        return {"kernel_release": release, "fmode_backing": None,
                "basis": "unreviewed_release", "reference": None}
    patch = re.match(r'6\.12\.(\d+)(?:\D|$)', release)
    stable_backport = version == (6, 12) and patch is not None and int(patch.group(1)) >= 105
    modern = version >= (6, 14) or stable_backport
    return {"kernel_release": release, "fmode_backing": 1 << (24 if modern else 25),
            "basis": "upstream_stable_backport_rule" if stable_backport else "upstream_version_rule",
            "reference": ("https://github.com/gregkh/linux/blob/v6.12.105/include/linux/fs.h"
                          if stable_backport else "https://github.com/torvalds/linux/blob/"
                          + ("v6.14" if modern else "v6.13") + "/include/linux/fs.h")}



def physical_chunks(case, max_bytes):
    tail, previous_end, scanned = b'', None, 0
    with case.image.open('rb') as stream:
        for r in case.ranges:
            if r.status != 'selected':
                tail, previous_end = b'', None
                continue
            if scanned >= max_bytes:
                break
            if previous_end != r.start:
                tail = b''
            amount = min(r.end - r.start, max_bytes - scanned)
            stream.seek(r.header_offset + 32)
            fresh = stream.read(amount)
            require(len(fresh) == amount, 'Dump truncated after validation')
            data = tail + fresh
            yield r.start - len(tail), data, len(tail), len(fresh)
            tail = data[-4095:]
            previous_end = r.start + amount
            scanned += amount

class X64Memory:
    """Read retained physical pages through an x86-64 four-level page table.

    Only present entries are followed. Missing pages never become zero bytes.
    Physical addresses use the architectural 52-bit address field. Encrypted
    page tables, LA57 and nonstandard address-bit encodings are not supported.
    """
    address_mask = (1 << 48) - 1
    bits_per_register = 64
    page_size = 4096
    physical_mask = ((1 << 52) - 1) & ~4095

    def __init__(self, case, root):
        require(type(root) is int and 0 < root < 1 << 52 and root % 4096 == 0,
                'Invalid page-table root')
        self.case, self.root = case, root
        self.config = {'page_map_offset': root}
        self.pages, self.translations = collections.OrderedDict(), collections.OrderedDict()
        self.native = None
        if hasattr(case, 'native_capture'):
            capture = case.native_capture()
            if capture is not None:
                from memory_analyzer._native import X64Reader, NativeError
                self.native = X64Reader(capture, root)
                self._native_error = NativeError

    def physical_page(self, address):
        if self.native is not None and type(address) is int and 0 <= address < 2**64 - 4096:
            try:
                return self.native.physical_page(address)
            except self._native_error as exc:
                raise EvidenceError(str(exc)) from exc
        if address not in self.pages:
            data = self.case.read_physical(address, 4096)
            require(len(data) == 4096, 'Truncated physical page')
            self.pages[address] = data
            if len(self.pages) > 2048:
                self.pages.popitem(last=False)
        self.pages.move_to_end(address)
        return self.pages[address]

    def translate(self, address):
        require(type(address) is int and 0 <= address < 1 << 64, 'Invalid virtual address')
        if self.native is not None:
            try:
                return self.native.translate(address)
            except self._native_error as exc:
                raise EvidenceError(str(exc)) from exc
        # Internal objects use normalized low 48 bits, as do evidence addresses.
        require(address <= self.address_mask or address >= 0xffff800000000000,
                'Non-canonical/unsupported virtual address')
        va = address & self.address_mask
        vpn = va >> 12
        if vpn in self.translations:
            self.translations.move_to_end(vpn)
            return self.translations[vpn] + (va & 4095)
        table = self.root
        for shift in (39, 30, 21, 12):
            entry = struct.unpack_from('<Q', self.physical_page(table), ((va >> shift) & 511) * 8)[0]
            require(entry & 1, f'Page-table entry not present at virtual {hex(address)} level {shift}')
            # Software flags above bit 51 (including Linux saved-dirty and
            # NOPTISHADOW), NX and protection keys are not physical address bits.
            large = shift in (30, 21) and bool(entry & 128)
            require(not (shift == 39 and entry & 128), 'Invalid PML4 large-page flag')
            if large or shift == 12:
                if large:
                    require(entry & (((1 << shift) - 1) & ~8191) == 0,
                            'Reserved bits set in large-page address')
                mask = ((1 << 52) - 1) & ~((1 << shift) - 1)
                physical = (entry & mask) + (va & ((1 << shift) - 1))
                self.translations[vpn] = physical & ~4095
                if len(self.translations) > 16384:
                    self.translations.popitem(last=False)
                return physical
            table = entry & self.physical_mask
        raise EvidenceError('Incomplete page-table walk')

    def mapping(self, address, size):
        require(type(size) is int and 0 <= size <= 256 * 1024**2, 'Unbounded virtual read')
        require(0 <= address < 1 << 64 and address + size <= 1 << 64, 'Virtual read overflow')
        left = size
        while left:
            count = min(left, 4096 - (address & 4095))
            physical = self.translate(address)
            yield address, count, physical, count, 'physical'
            address += count
            left -= count

    def read(self, address, size, pad=False):
        require(not pad, 'Zero padding is prohibited')
        if self.native is not None:
            require(type(size) is int and 0 <= size <= 256 * 1024**2, 'Unbounded virtual read')
            require(0 <= address < 1 << 64 and address + size <= 1 << 64, 'Virtual read overflow')
            if size == 0:
                return b''
            if size:
                require(type(address) is int, 'Invalid virtual address')
            try:
                return self.native.read(address, size)
            except self._native_error as exc:
                raise EvidenceError(str(exc)) from exc
        return b''.join(self.physical_page(pa & ~4095)[pa & 4095:(pa & 4095) + length]
                        for _, length, pa, _, _ in self.mapping(address, size))

    def close(self):
        self.pages.clear()
        self.translations.clear()
        self.native = None


class ISFTypes:
    """Small explicit ISF reader; no executable type extensions or plugins."""
    def __init__(self, data):
        require(all(isinstance(data.get(k), dict) for k in ('base_types', 'user_types', 'symbols')),
                'ISF is missing type/symbol dictionaries')
        pointer = data['base_types'].get('pointer', {})
        require(pointer.get('size') == 8 and pointer.get('endian') == 'little',
                'Only little-endian x86-64 ISF is supported')
        self.data, self.fields = data, {}

    def size(self, spec, depth=0):
        require(depth < 32, 'Recursive/unbounded ISF type')
        kind = spec['kind']
        if kind == 'pointer':
            return 8
        if kind == 'base':
            value = self.data['base_types'][spec['name']]['size']
        elif kind in ('struct', 'union'):
            value = self.data['user_types'][spec['name']]['size']
        elif kind == 'enum':
            value = self.data['enums'][spec['name']]['size']
        elif kind == 'array':
            require(type(spec['count']) is int and spec['count'] >= 0, 'Invalid ISF array count')
            value = spec['count'] * self.size(spec['subtype'], depth + 1)
        elif kind == 'bitfield':
            value = self.size(spec['type'], depth + 1)
        else:
            raise EvidenceError('Unsupported ISF type: ' + str(kind))
        require(type(value) is int and 0 <= value <= 256 * 1024**2, 'Invalid ISF type size')
        return value

    def field(self, name, member, trail=()):
        key = name, member
        if key in self.fields:
            return self.fields[key]
        require(name not in trail and len(trail) < 32, 'Cyclic anonymous ISF type')
        fields = self.data['user_types'][name]['fields']
        if member in fields:
            field = fields[member]
            result = field['offset'], field['type']
        elif '.' in member:
            first,rest=member.split('.',1)
            offset,spec=self.field(name,first,trail)
            if spec['kind'] not in ('struct','union'):
                raise KeyError('Dotted ISF access cannot cross a pointer: '+name+'.'+member)
            inner,desc=self.field(spec['name'],rest,trail+(name,))
            result=offset+inner,desc
        else:
            matches = []
            for field_name, field in fields.items():
                if (field.get('anonymous') or field_name.startswith('unnamed_field_')) and field['type']['kind'] in ('struct', 'union'):
                    try:
                        offset, spec = self.field(field['type']['name'], member, trail + (name,))
                        matches.append((field['offset'] + offset, spec))
                    except KeyError:
                        pass
            if not matches:
                raise KeyError(name + '.' + member)
            require(len(matches) == 1, 'Ambiguous anonymous ISF field: ' + name + '.' + member)
            result = matches[0]
        require(type(result[0]) is int and result[0] >= 0, 'Invalid ISF member offset')
        require(result[0] + self.size(result[1]) <= self.data['user_types'][name]['size'],
                'ISF member exceeds its containing structure: ' + name + '.' + member)
        self.fields[key] = result
        return result


@dataclass(frozen=True)
class ObjectLocation:
    offset: int
    size: int


class KernelObject:
    def __init__(self, kernel, spec, address):
        require(type(address) is int and 0 <= address < 1 << 64 and
                (address <= X64Memory.address_mask or address >= 0xffff800000000000),
                'Non-canonical or overflowing kernel object address')
        self.kernel, self.spec = kernel, spec
        self.location = ObjectLocation(address & X64Memory.address_mask, kernel.types.size(spec))
        self.vol = self.location  # Location metadata used by the existing artifact readers.

    def member(self, name):
        require(self.spec['kind'] in ('struct', 'union'), 'Member read on a non-structure')
        offset, spec = self.kernel.types.field(self.spec['name'], name)
        return KernelObject(self.kernel, spec, self.location.offset + offset)

    def __getattr__(self, name):
        if name.startswith('__'):
            raise AttributeError(name)
        try:
            return self.member(name)
        except KeyError as exc:
            raise AttributeError(name) from exc

    def has_member(self, name):
        try:
            self.kernel.types.field(self.spec['name'], name)
            return True
        except KeyError:
            return False

    def dereference(self):
        require(self.spec['kind'] == 'pointer', 'Dereference requires a pointer type')
        address = int(self)
        require(address != 0, 'NULL pointer dereference')
        return KernelObject(self.kernel, self.spec['subtype'], address)

    def __len__(self):
        require(self.spec['kind'] == 'array', 'Length requires an array type')
        return self.spec['count']

    def __getitem__(self, index):
        require(type(index) is int and 0 <= index < len(self), 'Array index out of bounds')
        subtype = self.spec['subtype']
        return KernelObject(self.kernel, subtype, self.location.offset + index * self.kernel.types.size(subtype))

    def __iter__(self):
        for index in range(len(self)):
            yield self[index]

    def __int__(self):
        spec = self.spec
        kind = spec['kind']
        if kind == 'bitfield':
            raw = int(KernelObject(self.kernel, spec['type'], self.location.offset))
            shift, width = spec['bit_position'], spec['bit_length']
            require(type(shift) is int and type(width) is int and
                    0 <= shift < shift + width <= self.location.size * 8, 'Invalid ISF bitfield')
            value = (raw >> shift) & ((1 << width) - 1)
            base = self.kernel.types.data['base_types'].get(spec['type'].get('name'), {})
            return value - (1 << width) if base.get('signed') and value & (1 << (width - 1)) else value
        if kind == 'pointer':
            base = {'endian': 'little', 'signed': False, 'kind': 'int'}
        elif kind == 'base':
            base = self.kernel.types.data['base_types'][spec['name']]
        elif kind == 'enum':
            enum = self.kernel.types.data['enums'][spec['name']]
            base = self.kernel.types.data['base_types'][enum['base']]
        else:
            raise EvidenceError('Non-scalar ISF value: ' + kind)
        require(base.get('kind') in ('int', 'bool', 'char') and 0 < self.location.size <= 16,
                'Unsupported scalar ISF value')
        return int.from_bytes(self.kernel.layer.read(self.location.offset, self.location.size),
                              base.get('endian', 'little'), signed=base.get('signed', False))


class KernelType:
    def __init__(self, types, name):
        self.types, self.name = types, name

    @property
    def size(self):
        return self.types.data['user_types'][self.name]['size']

    @property
    def members(self):
        def names(kind, trail=()):
            require(kind not in trail and len(trail) < 32, 'Recursive anonymous ISF members')
            result = set()
            for name, field in self.types.data['user_types'][kind]['fields'].items():
                result.add(name)
                if field.get('anonymous') and field['type']['kind'] in ('struct', 'union'):
                    result.update(names(field['type']['name'], trail + (kind,)))
            return result
        return {name: self.types.field(self.name, name) for name in names(self.name)}

    def relative_child_offset(self, name):
        return self.types.field(self.name, name)[0]


class KernelSymbols:
    def __init__(self, types, layer, relocation):
        self.types, self.layer, self.offset = types, layer, relocation

    def get_symbol(self, name):
        value = self.types.data['symbols'][name]['address']
        require(type(value) is int and 0 <= value < 1 << 64, 'Invalid ISF symbol address')
        return SimpleNamespace(address=value)

    def get_type(self, name):
        require(name in self.types.data['user_types'], 'Missing ISF structure: ' + name)
        return KernelType(self.types, name)

    def object_from_symbol(self, name):
        symbol = self.types.data['symbols'][name]
        require('type' in symbol, 'ISF symbol type missing: ' + name)
        return KernelObject(self, symbol['type'], symbol['address'] + self.offset)

    def object(self, kind, offset, absolute=True):
        require(absolute, 'Kernel object requires an absolute address')
        spec = {'kind': self.types.data['user_types'][kind]['kind'], 'name': kind}
        return KernelObject(self, spec, offset)


def read_isf(path):
    opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rb') as stream:
        raw = stream.read(256 * 1024**2 + 1)
    require(len(raw) <= 256 * 1024**2, 'ISF exceeds 256 MiB')
    return json.loads(raw)


def select_isf(symbols, banner):
    symbols = symbols.resolve(strict=True)
    if symbols.is_file():
        data = read_isf(symbols)
        candidates = [(symbols, data)]
    else:
        paths = list(islice((p for p in sorted(symbols.rglob('*')) if p.is_file() and
                            (p.name.endswith('.json') or p.name.endswith('.json.gz') or p.name.endswith('.json.xz'))), 257))
        require(len(paths) <= 256, 'ISF directory exceeds 256 candidates; specify one file')
        candidates = []
        for path in paths:
            data = read_isf(path)
            encoded = data.get('symbols', {}).get('linux_banner', {}).get('constant_data')
            if encoded and base64.b64decode(encoded, validate=True).rstrip(b'\0') == banner:
                candidates.append((path, data))
    require(len(candidates) == 1, 'Need one matching ISF; specify the exact file explicitly')
    path, data = candidates[0]
    encoded = data.get('symbols', {}).get('linux_banner', {}).get('constant_data')
    if encoded:
        require(base64.b64decode(encoded, validate=True).rstrip(b'\0') == banner, 'ISF banner mismatch')
    return path, data


def find_kernel_roots(case, types, relocation, banner):
    """Derive candidate physical roots from retained kernel-image banner copies.

    Link-time symbol differences locate init_top_pgt relative to linux_banner.
    A copy is accepted only when its page tables independently map the banner,
    root symbol, init_task identity, and captured direct-map base correctly.
    """
    symbols = types.data['symbols']
    root_name = next((n for n in ('init_top_pgt', 'init_level4_pgt', 'swapper_pg_dir') if n in symbols), None)
    require(root_name is not None, 'ISF has no supported kernel page-table symbol')
    banner_symbol = symbols['linux_banner']['address']
    root_symbol = symbols[root_name]['address']
    needle = banner + b'\0'
    seen, accepted, attempted = set(), [], 0
    for base, data, overlap, fresh in physical_chunks(case, case.manifest['payload_bytes']):
        start = 0
        while (at := data.find(needle, start)) >= 0:
            start = at + 1
            if at + len(needle) <= overlap:
                continue
            physical = base + at
            root = physical + root_symbol - banner_symbol
            if root in seen or root <= 0 or root % 4096:
                continue
            seen.add(root)
            attempted += 1
            require(attempted <= 128, 'Too many page-table candidates; evidence is ambiguous')
            layer = None
            try:
                layer = X64Memory(case, root)
                kernel = KernelSymbols(types, layer, relocation)
                banner_va = banner_symbol + relocation
                require(layer.translate(banner_va) == physical, 'Banner physical mapping mismatch')
                require(layer.read(banner_va, len(needle)) == needle, 'Kernel banner bytes mismatch')
                require(layer.translate(root_symbol + relocation) == root, 'Page-table self mapping mismatch')
                task = kernel.object('task_struct', symbols['init_task']['address'] + relocation)
                require(int(task.pid) == int(task.tgid) == 0, 'init_task identity mismatch')
                comm = layer.read(task.comm.location.offset, task.comm.location.size).split(b'\0', 1)[0]
                require(comm in (b'swapper', b'swapper/0'), 'init_task comm mismatch')
                direct = case.manifest['source'].get('page_offset_base')
                require(type(direct) is int and direct >= 0xffff800000000000, 'Missing captured direct-map base')
                actual = int.from_bytes(layer.read(symbols['page_offset_base']['address'] + relocation, 8), 'little')
                require(actual == direct, 'Direct-map base mismatch')
                require(layer.translate(direct + root) == root, 'Direct-map page-table mismatch')
                for mode_symbol in ('pgtable_l5_enabled', '__pgtable_l5_enabled'):
                    if mode_symbol in symbols:
                        require(layer.read(symbols[mode_symbol]['address'] + relocation, 4) == b'\0'*4,
                                'Five-level page tables are unsupported')
                accepted.append((root, physical, root_name))
            except (EvidenceError, KeyError, AttributeError, ValueError):
                pass
            finally:
                if layer is not None:
                    layer.close()
    require(len(accepted) == 1, 'Cannot uniquely validate a four-level kernel page table: '
            + str(len(accepted)) + ' matches. Required kernel-image pages may be absent.')
    return accepted[0], attempted


class LinuxBackend:
    def __init__(self, case: DumpCase, symbols: Path, cache: Path):
        self.case, self.issues = case, []
        self.errors = (EvidenceError, AttributeError, KeyError, TypeError, ValueError)
        source = case.manifest.get('source', {})
        banner = source.get('kernel_banner')
        require(isinstance(banner, str) and 0 < len(banner.encode()) <= 4096, 'Missing/invalid kernel banner')
        self.file_mode_profile = file_mode_profile(banner)
        self.isf_path, self.isf = select_isf(symbols, banner.encode())
        types = ISFTypes(self.isf)
        captured = source.get('symbols', {})
        required = ('linux_banner', 'init_task')
        require(all(type(captured.get(name)) is int and captured[name] > 0 and
                    name in self.isf['symbols'] for name in required),
                'Native decoder needs captured linux_banner and init_task addresses in manifest.source.symbols')
        offsets = {captured[name] - self.isf['symbols'][name]['address'] for name in required}
        require(len(offsets) == 1, 'Captured symbols disagree with ISF relocation')
        relocation = offsets.pop()
        require(relocation % 4096 == 0, 'Unaligned kernel relocation')
        for name, address in captured.items():
            if name in self.isf['symbols'] and address:
                require(address - self.isf['symbols'][name]['address'] == relocation,
                        'Captured symbol disagrees with ISF: ' + name)
        (root, physical, root_name), attempted = find_kernel_roots(case, types, relocation, banner.encode())
        self.layer = X64Memory(case, root)
        self.kernel = KernelSymbols(types, self.layer, relocation)
        self.root_evidence = {'root_symbol': root_name, 'banner_physical_address': hex(physical),
                             'candidate_roots_examined': attempted,
                             'checks': ['relocated_manifest_symbols', 'banner_bytes_and_mapping',
                                        'root_self_mapping', 'init_task_pid_tgid_comm', 'direct_map_base_and_mapping']}
        self.check_identity()


    def check_identity(self) -> None:
        source = self.case.manifest.get("source", {})
        banner = source.get("kernel_banner")
        require(isinstance(banner, str) and bool(banner), "Missing captured kernel banner")
        address = self.kernel.get_symbol("linux_banner").address + self.kernel.offset
        actual = self.layer.read(address, len(banner.encode()) + 1, pad=False)
        require(actual == banner.encode() + b"\0", "Kernel banner mismatch")
        init = self.init_task()
        captured = source.get("symbols", {}).get("init_task")
        if captured:
            require(self.norm(init.vol.offset) == self.norm(captured), "Captured init_task address mismatch")

    def norm(self, address: int) -> int:
        return int(address) & self.layer.address_mask

    def obj(self, kind: str, address: int):
        return self.kernel.object(kind, offset=address, absolute=True)

    def init_task(self):
        return self.obj("task_struct", self.kernel.get_symbol("init_task").address + self.kernel.offset)

    def issue(self, stage: str, error, address: int | None = None) -> None:
        item = {"stage": stage, "detail": str(error)}
        if address is not None:
            item["kernel_address"] = hex(address)
        if hasattr(error, "invalid_address"):
            item["unreadable_address"] = hex(error.invalid_address)
            item["layer"] = error.layer_name
        self.issues.append(item)

    def bytes_at(self, address: int, size: int) -> bytes:
        require(0 <= size <= 4096, "String/field read exceeds bound")
        return self.layer.read(address, size, pad=False)

    def evidence(self, field) -> dict:
        return self.evidence_at(field.vol.offset, field.vol.size)

    def evidence_at(self, address: int, size: int) -> dict:
        require(0 <= size <= 4096, "Evidence read exceeds bound")
        if self.layer.native is not None and type(address) is int and 0 <= address < 2**64 and type(size) is int:
            return self.layer.native.evidence(address, size)
        result = {"kernel_address": hex(address), "bytes": size}
        try:
            result["raw_hex"] = self.layer.read(address, size, pad=False).hex()
            spans = []
            for _, length, physical, mapped_length, _ in self.layer.mapping(address, size):
                require(length == mapped_length, "Unexpected non-linear Intel mapping")
                spans.extend(self.case.spans(physical, length))
            result["physical_spans"] = spans
        except self.errors as exc:
            result["error"] = str(exc)
        return result

    def iter_tasks(self, limit: int):
        """Follow task_struct.tasks with forward/backward link agreement."""
        init = self.init_task()
        member_offset = self.kernel.get_type("task_struct").relative_child_offset("tasks")
        head = self.norm(init.vol.offset + member_offset)
        seen = set()
        for forward, backward in (('next', 'prev'), ('prev', 'next')):
            previous, local = head, set()
            try:
                link = int(getattr(init.tasks, forward))
                while self.norm(link) != head:
                    require(link != 0 and self.norm(link) not in local, "Broken/cyclic task list")
                    local.add(self.norm(link))
                    require(self.norm(link) in seen or len(seen) < limit, "Task traversal limit reached")
                    task = self.obj("task_struct", link - member_offset)
                    require(self.norm(int(getattr(task.tasks, backward))) == previous,
                            "Task list backlink mismatch")
                    if self.norm(link) not in seen:
                        seen.add(self.norm(link))
                        yield task
                    previous = self.norm(link)
                    link = int(getattr(task.tasks, forward))
                require(self.norm(int(getattr(init.tasks, backward))) == previous,
                        "Task list tail backlink mismatch")
                return
            except self.errors as exc:
                self.issue('task_list_' + forward, exc, previous)

    def iter_threads(self, leader, limit):
        """Follow the same signal.thread_head route as Pod-scoped collection."""
        yield leader
        signal = int(leader.signal)
        require(signal != 0, 'Process leader has no signal_struct')
        head = self.norm(signal + self.kernel.get_type('signal_struct').relative_child_offset('thread_head'))
        offset = self.kernel.get_type('task_struct').relative_child_offset('thread_node')
        current = int(self.obj('list_head', head).next)
        previous, seen = head, set()
        while self.norm(current) != head:
            require(current != 0 and self.norm(current) not in seen and len(seen) < limit,
                    'Thread list cycle, null link or limit')
            seen.add(self.norm(current))
            link = self.obj('list_head', current)
            require(self.norm(int(link.prev)) == previous, 'Thread list backlink mismatch')
            thread = self.obj('task_struct', current - offset)
            require(int(thread.tgid) == int(leader.pid) and int(thread.pid) > 0,
                    'Thread PID/TGID mismatch')
            if self.norm(thread.vol.offset) != self.norm(leader.vol.offset):
                yield thread
            previous, current = self.norm(current), int(link.next)
        require(self.norm(int(self.obj('list_head', head).prev)) == previous,
                'Thread list closing backlink mismatch')

    def find_process(self, host_pid: int, limit: int):
        """Find a leader, retaining the checked prefix scope of the task list."""
        for task in self.iter_tasks(limit):
            try:
                if int(task.tgid) == host_pid and int(task.pid) == host_pid:
                    return task
            except self.errors as exc:
                self.issue("task_identity", exc, task.vol.offset)
        return None

    def iter_vmas(self, mm, limit: int):
        if mm.has_member("mmap"):
            current = int(mm.mmap)
            seen = set()
            while current:
                require(self.norm(current) not in seen, "Cyclic VMA linked list")
                require(len(seen) < limit, "VMA traversal limit reached")
                seen.add(self.norm(current))
                vma = self.obj("vm_area_struct", current)
                yield vma
                current = int(vma.vm_next)
            return
        require(mm.has_member("mm_mt"), "Unsupported mm_struct VMA index")
        # Only ma_root uses bit 1 to distinguish a node from a direct entry.
        # Internal slots of a non-leaf node are encoded nodes even without that
        # bit. Bit 2 is the subtree gap flag, not part of the type/address.
        root = int(mm.mm_mt.ma_root)
        pending = [(root, 0, root & 3 == 2, (1 << 64) - 1)]
        visited_nodes, visited_vmas = set(), set()
        while pending:
            entry, depth, is_node, maximum = pending.pop()
            if entry == 0:
                continue
            require(depth <= 64, "Maple Tree depth limit reached")
            require(entry >= 4096, "Reserved/non-pointer Maple Tree entry")
            if not is_node:
                require(entry & 3 == 0, "Unsupported tagged Maple Tree value")
                require(self.norm(entry) not in visited_vmas, "Duplicate VMA pointer")
                require(len(visited_vmas) < limit, "VMA traversal limit reached")
                visited_vmas.add(self.norm(entry))
                yield self.obj("vm_area_struct", entry)
                continue
            require(entry & 1 == 0, "Invalid encoded Maple node")
            address, kind = entry & ~0xFF, (entry >> 3) & 0xF
            require(address not in visited_nodes, "Cyclic/duplicate Maple Tree node")
            require(len(visited_nodes) < 4 * limit + 1024, "Maple node limit reached")
            visited_nodes.add(address)
            try:
                node = self.obj("maple_node", address)
                require(self.norm(int(node.parent)) != self.norm(address), "Dead Maple node")
                values = []
                for slot, child_maximum in self.maple_slots(node, kind, maximum):
                    try:
                        value = int(slot)
                        if value:
                            require(value >= 4096, "Reserved/non-pointer Maple slot")
                            require(value & (1 if kind in (2, 3) else 3) == 0,
                                    "Invalid Maple node/leaf pointer")
                            values.append((value, depth + 1, kind in (2, 3), child_maximum))
                    except self.errors as exc:
                        self.issue("maple_slot", exc, slot.vol.offset)
                pending.extend(reversed(values))
            except self.errors as exc:
                self.issue("maple_node", exc, address)

    def maple_slots(self, node, kind: int, maximum: int):
        """Use ma_data_end semantics; unused slots can overlap node metadata.

        See Linux lib/maple_tree.c ma_data_end and include/linux/maple_tree.h.
        Carry the parent pivot maximum down to distinguish a full last slot
        from the slot overlaid by maple_metadata.
        """
        if kind == 0:
            for slot in node.slot:
                yield slot, maximum
            return
        require(kind in (1, 2, 3), f"Unsupported Maple node type {kind}")
        view = node.ma64 if kind == 3 else node.mr64
        slots, pivots = view.slot, view.pivot
        if kind == 3 or int(pivots[len(pivots) - 1]) == 0:
            last = int(view.meta.end)
        elif int(pivots[len(pivots) - 1]) == maximum:
            last = len(pivots) - 1
        else:
            last = len(pivots)
        require(0 <= last < len(slots), "Invalid Maple metadata end")
        previous = -1
        for index in range(last + 1):
            upper = int(pivots[index]) if index < last else maximum
            require(previous < upper <= maximum, "Maple pivots are not ordered within the parent range")
            yield slots[index], upper
            previous = upper

    def mapped_path(self, file):
        """Mirror file_user_path for FMODE_BACKING (notably overlayfs mappings)."""
        require(self.file_mode_profile["fmode_backing"] is not None,
                "File-backed VMA path requires a reviewed FMODE_BACKING profile for this kernel")
        if int(file.f_mode) & self.file_mode_profile["fmode_backing"]:
            offset = self.kernel.get_type("backing_file").relative_child_offset("file")
            backing = self.obj("backing_file", file.vol.offset - offset)
            return backing.user_path, "backing_file.user_path"
        return file.f_path, "file.f_path"

    def resolve_special_path(self, file_path) -> dict | None:
        """Emulate a recognized d_dname formatter; never execute kernel code.

        Match fs/d_path.c: a callback on a mounted root is bypassed. For
        simple_dname, '/' and ' (deleted)' are formatting literals, not
        evidence of a filesystem path or a historical deletion event.
        """
        dentry = self.obj("dentry", int(file_path.dentry))
        if not dentry.has_member("d_op") or not int(dentry.d_op):
            return None
        operations = self.obj("dentry_operations", int(dentry.d_op))
        if not operations.has_member("d_dname") or not int(operations.d_dname):
            return None
        parent = int(dentry.d_parent)
        mount = self.obj("vfsmount", int(file_path.mnt))
        mount_root = int(mount.mnt_root)
        if self.norm(parent) == self.norm(dentry.vol.offset) == self.norm(mount_root):
            return None

        callback = int(operations.d_dname)
        result = {"path": None, "status": "special_path_unrendered", "kind": "synthetic",
                  "basis": "dentry_operations.d_dname", "callback_address": hex(callback),
                  "dentry_address": hex(dentry.vol.offset), "components_leaf_first": []}
        try:
            result["evidence"] = {"dentry": self.evidence(file_path.dentry),
                                  "mount": self.evidence(file_path.mnt),
                                  "d_op": self.evidence(dentry.d_op),
                                  "d_dname": self.evidence(operations.d_dname),
                                  "d_parent": self.evidence(dentry.d_parent),
                                  "mnt_root": self.evidence(mount.mnt_root)}
            formatter, expected = None, None
            for symbol in ('simple_dname', 'sockfs_dname'):
                try:
                    candidate = self.kernel.get_symbol(symbol).address + self.kernel.offset
                except KeyError:
                    continue
                if self.norm(callback) == self.norm(candidate):
                    formatter, expected = symbol, candidate
                    break
            require(formatter is not None, "Unsupported d_dname callback")
            result["expected_callback_address"] = hex(self.norm(expected))
            result.update(callback_symbol=formatter, basis=formatter)
            if formatter == 'sockfs_dname':
                # net/socket.c sockfs_dname: socket:[d_inode(dentry)->i_ino].
                # This is a synthetic socket label, never a recovered disk path.
                inode_pointer = int(dentry.d_inode)
                require(inode_pointer != 0, 'Socket dentry has no inode')
                inode = self.obj('inode', inode_pointer)
                mode, number = int(inode.i_mode), int(inode.i_ino)
                require(mode & 0o170000 == 0o140000, 'Socket dentry inode is not a socket')
                require(number > 0, 'Invalid socket inode number')
                result['evidence'].update(d_inode=self.evidence(dentry.d_inode),
                                          inode_mode=self.evidence(inode.i_mode),
                                          inode_number=self.evidence(inode.i_ino))
                result.update(path=f'socket:[{number}]', status='resolved', inode=number)
                return result
            length, address = int(dentry.d_name.len), int(dentry.d_name.name)
            result["evidence"].update(name_length=self.evidence(dentry.d_name.len),
                                      name_pointer=self.evidence(dentry.d_name.name))
            require(0 < length <= 4096, "Invalid synthetic name length")
            name_evidence = self.evidence_at(address, length)
            result["evidence"]["name_bytes"] = name_evidence
            require("error" not in name_evidence,
                    "Cannot read synthetic name: " + name_evidence.get("error", ""))
            raw = bytes.fromhex(name_evidence["raw_hex"])
            require(b"\0" not in raw, "Embedded NUL in synthetic name")
            name = raw.decode("utf-8", errors="backslashreplace")
            result.update(path="/" + name + " (deleted)", status="resolved", name=name,
                          name_raw_hex=raw.hex(), deleted_suffix_basis="simple_dname formatting rule")
        except self.errors as exc:
            result["error"] = str(exc)
        return result

    def resolve_path(self, task, file_path) -> dict:
        """Render a known synthetic label or walk a filesystem path to task.fs.root."""
        result = {"path": None, "status": "unavailable", "basis": "task.fs.root", "kind": "filesystem",
                  "components_leaf_first": []}
        try:
            special = self.resolve_special_path(file_path)
            if special is not None:
                return special
            root = self.obj("fs_struct", int(task.fs)).root
            target = (self.norm(int(root.dentry)), self.norm(int(root.mnt)))
            dentry_address, mnt_address = int(file_path.dentry), int(file_path.mnt)
            mount_offset = self.kernel.get_type("mount").relative_child_offset("mnt")
            seen, components = set(), []
            for _ in range(1024):
                pair = (self.norm(dentry_address), self.norm(mnt_address))
                if pair == target:
                    result.update(path="/" + "/".join(reversed(components)), status="resolved")
                    return result
                require(all(pair) and pair not in seen, "Broken/cyclic path")
                seen.add(pair)
                dentry = self.obj("dentry", dentry_address)
                mnt = self.obj("vfsmount", mnt_address)
                parent = int(dentry.d_parent)
                if pair[0] == self.norm(int(mnt.mnt_root)):
                    mount = self.obj("mount", mnt_address - mount_offset)
                    parent_mount = int(mount.mnt_parent)
                    if self.norm(parent_mount) == self.norm(mount.vol.offset):
                        result.update(path="/" + "/".join(reversed(components)), status="outside_task_root")
                        return result
                    dentry_address = int(mount.mnt_mountpoint)
                    mnt_address = parent_mount + mount_offset
                    continue
                require(self.norm(parent) != pair[0], "Disconnected dentry")
                length = int(dentry.d_name.len)
                require(0 < length <= 4096, "Invalid dentry name length")
                name_address = int(dentry.d_name.name)
                raw = self.bytes_at(name_address, length)
                require(b"/" not in raw and b"\0" not in raw, "Invalid dentry component")
                name = raw.decode("utf-8", errors="backslashreplace")
                components.append(name)
                result["components_leaf_first"].append({"dentry_address": hex(dentry_address),
                    "name_address": hex(name_address), "raw_hex": raw.hex()})
                dentry_address = parent
            raise EvidenceError("Path component limit reached")
        except self.errors as exc:
            result["error"] = str(exc)
            if result["components_leaf_first"]:
                result["status"] = "partial"
            return result

    def enum_choices(self, name):
        choices = self.isf['enums'][name]['constants']
        require(all(isinstance(k, str) and type(v) is int for k, v in choices.items()), 'Invalid enum constants')
        return dict(choices)

    def provenance(self) -> dict:
        return {'engine': 'stdlib_x86_64_isf', 'version': '1', 'offline': True,
                'external_runtime_dependencies': [], 'isf_url': self.isf_path.as_uri(),
                'isf_sha256': sha256_file(self.isf_path),
                'kernel_virtual_offset': hex(self.kernel.offset),
                'page_table_root_physical': hex(self.layer.root),
                'identity_check': 'captured_symbols_banner_init_task_and_page_table_mapping',
                'translation_evidence': self.root_evidence,
                'synthetic_path_renderers': ['simple_dname', 'sockfs_dname'],
                'file_mode_profile': {**self.file_mode_profile,
                                      'fmode_backing': (hex(self.file_mode_profile['fmode_backing'])
                                                        if self.file_mode_profile['fmode_backing'] is not None else None)}}

    def close(self):
        self.layer.close()
