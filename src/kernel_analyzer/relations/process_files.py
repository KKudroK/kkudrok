"""Files, paths, file-descriptor owners and file mappings."""
from __future__ import annotations
import struct
import copy
import time
from collections import defaultdict
from kernel_analyzer.relations.kernel_io import (AnalysisError, FieldAccess, ContentCapture, content_layout,
                       page_physical)
from kernel_analyzer.relations.analysis_contracts import FileInputs
from kernel_analyzer.relations.memory_context import mapping_permissions


# ---- Referenced files: resident page-cache contents, independent of FD position ----

CONTENT_FIELDS = {
    'address_space': 'host i_pages nrpages', 'xarray': 'xa_head',
    'xa_node': 'shift slots parent array',
    'folio': 'mapping index _nr_pages _folio_nr_pages flags flags.f',
    'page': 'mapping index flags flags.f',
}


def cache_page_type(layout):
    """Choose the page-cache object actually described by this kernel's ISF."""
    if layout.has('folio', 'mapping') and layout.has('folio', 'index'):
        return 'folio'
    if layout.has('page', 'mapping') and layout.has('page', 'index'):
        return 'page'
    raise AnalysisError('ISF has neither folio nor legacy page-cache mapping/index fields')


class FileContents:
    def __init__(self, reader, layout, budget):
        self.r, self.l, self.budget = reader, layout, budget
        self.a = FieldAccess(reader, layout)

    @staticmethod
    def layout(path, cache):
        return content_layout(path, cache, CONTENT_FIELDS, ('vmemmap_base',), 'file_content_isf')

    def entries(self, mapping, errors=None):
        """Yield (page index, span pages, page pointer, exact XArray slot).

        Value entries (swap/shadow) and retry/zero markers are not RAM pointers.
        Multi-index folios are represented by a pointer and sibling entries.
        """
        a, l = self.a, self.l
        array = mapping + l.off('address_space', 'i_pages')
        todo = [(a.value(array, 'xarray', 'xa_head'), 0, None, 0,
                 array + l.off('xarray', 'xa_head'))]
        seen, count = set(), 0
        while todo:
            entry, index, parent_shift, parent, source = todo.pop()
            if not entry:
                continue
            count += 1
            if count > self.budget.nodes:
                raise AnalysisError('File XArray entry limit')
            try:
                if entry & 1:
                    yield index, 1 << (parent_shift or 0), None, source
                    continue
                if entry & 3 == 2:
                    if entry < 4096:
                        raise AnalysisError(f'XArray retry/zero/internal marker: {entry:#x}')
                    node = entry - 2
                    if node in seen:
                        raise AnalysisError('File XArray cycle')
                    seen.add(node)
                    shift = a.value(node, 'xa_node', 'shift')
                    slots = l.field('xa_node', 'slots')['size'] // 8
                    if slots != 64 or shift > 60 or shift % 6 or (parent_shift is not None and shift >= parent_shift):
                        raise AnalysisError('Unsupported/inconsistent XArray node')
                    if a.value(node, 'xa_node', 'array') != array or a.value(node, 'xa_node', 'parent') != parent:
                        raise AnalysisError('File XArray parent/array backlink mismatch')
                    base = node + l.off('xa_node', 'slots')
                    values = struct.unpack('<64Q', self.r.read(base, 512))
                    children = []
                    for slot, value in enumerate(values):
                        if not value:
                            continue
                        if value & 3 == 2 and value < 256:
                            sibling = value >> 2
                            # Value entries use bit 0 and may also have bit 1 set.
                            # Only the low-bit pattern 10 denotes an internal entry.
                            if sibling >= slot or not values[sibling] or (values[sibling] & 3) == 2:
                                if errors is None:
                                    raise AnalysisError('Invalid XArray sibling')
                                errors.append(f'Invalid XArray sibling at {base + slot * 8:#x}, slot {slot}')
                                continue
                            value = values[sibling]
                        children.append((value, index + (slot << shift), shift, node, base + slot * 8))
                    todo.extend(reversed(children))
                else:
                    if entry & 3:
                        raise AnalysisError('Tagged file page pointer')
                    yield index, 1 << (parent_shift or 0), entry, source
            except AnalysisError as exc:
                if errors is None:
                    raise
                errors.append(f'File XArray branch at {source:#x}, index {index}: {exc}')

    def recover(self, mapping, inode, size, file_addresses):
        capture = ContentCapture(self.r, self.budget)
        out = {'mapping_address': hex(mapping), 'inode_address': hex(inode),
               'file_addresses': sorted(file_addresses), 'file_size': size,
               'source': 'resident_page_cache', 'tree_complete': False,
               'pages': [], 'unrecovered_ranges': []}
        try:
            if size is None or not 0 <= size < (1 << 63):
                raise AnalysisError('Unavailable/invalid inode size')
            if not mapping or self.a.value(mapping, 'address_space', 'host') != inode:
                raise AnalysisError('File mapping host backlink mismatch')
            entries = []
            try:
                errors_before = len(capture.errors)
                for item in self.entries(mapping, capture.errors):
                    entries.append(item)
                out['tree_complete'] = len(capture.errors) == errors_before
            except AnalysisError as exc:
                capture.errors.append(str(exc))
            # Merge adjacent sibling spans of the same folio before validating index.
            grouped = []
            for index, pages, page, slot in entries:
                if grouped and page and grouped[-1][2] == page and grouped[-1][0] + grouped[-1][1] == index:
                    grouped[-1][1] += pages
                    grouped[-1][3].append(hex(slot))
                else:
                    grouped.append([index, pages, page, [hex(slot)]])
            covered = []
            for index, pages, page, slots in grouped:
                offset = index * 4096
                if offset >= size:
                    continue
                length = min(pages * 4096, size - offset)
                meta = {'offset': offset, 'length': length, 'xa_slot_addresses': slots}
                if page is None:
                    out['unrecovered_ranges'].append({**meta, 'status': 'xarray_value_not_resident'})
                    continue
                page_type = cache_page_type(self.l)
                address_key = 'folio_address' if page_type == 'folio' else 'page_address'
                meta[address_key] = hex(page)
                if page_type == 'page':
                    meta['memory_object_type'] = 'page'
                out['pages'].append(meta)
                try:
                    if self.a.value(page, page_type, 'mapping') != mapping or self.a.value(page, page_type, 'index') != index:
                        raise AnalysisError('File page mapping/index mismatch')
                    flags = self.a.value(page, page_type, 'flags.f' if self.l.has(page_type, 'flags.f') else 'flags')
                    meta['flags'] = flags
                    flag_bits = self.l.data.get('pageflags', {})
                    for name in ('PG_uptodate', 'PG_dirty', 'PG_writeback', 'PG_locked'):
                        meta[name] = bool(flags & (1 << flag_bits[name])) if name in flag_bits else None
                    # Preserve observed memory bytes; validity as file contents
                    # remains separate when the kernel has not marked it uptodate.
                    if pages > 1:
                        if page_type == 'page':
                            raise AnalysisError('Legacy compound page-cache spans are not supported')
                        size_field = '_nr_pages' if self.l.has('folio', '_nr_pages') else '_folio_nr_pages'
                        if self.a.value(page, 'folio', size_field) != pages:
                            raise AnalysisError('Folio size differs from XArray span')
                    first = len(capture.extents)
                    capture.read(page_physical(self.r, self.a, page), length, offset,
                                 physical=True, **{address_key: hex(page)})
                    absent = [e for e in capture.extents[first:] if e['status'] == 'not_collected']
                    if absent:
                        # The page row already stores file offset/length/folio.
                        # Keep missing provenance there instead of duplicating it
                        # as hundreds of failed byte-read records.
                        if len(absent) == 1 and absent[0]['offset'] == offset and absent[0]['length'] == length:
                            meta.update(content_status='not_collected', physical_address=absent[0]['physical_address'])
                        else:
                            meta['not_collected_ranges'] = [{k: e[k] for k in ('offset', 'length', 'physical_address')} for e in absent]
                        capture.extents[first:] = [e for e in capture.extents[first:] if e['status'] != 'not_collected']
                    covered.append((offset, offset + length))
                except AnalysisError as exc:
                    out['unrecovered_ranges'].append({**meta, 'status': 'unavailable', 'error': str(exc)})
            # Unobserved ranges are unknown, not sparse-file zeroes.
            cursor = 0
            gap_status = 'not_in_resident_cache' if out['tree_complete'] else 'not_examined_tree_incomplete'
            for lo, hi in sorted(covered + [(r['offset'], r['offset'] + r['length']) for r in out['unrecovered_ranges']]):
                if lo > cursor:
                    out['unrecovered_ranges'].append({'offset': cursor, 'length': lo - cursor,
                                                      'status': gap_status})
                cursor = max(cursor, hi)
            if cursor < size:
                out['unrecovered_ranges'].append({'offset': cursor, 'length': size - cursor,
                                                  'status': gap_status})
        except AnalysisError as exc:
            capture.errors.append(str(exc))
        out.update(capture.result())
        out['complete_observed_bytes'] = bool(out['tree_complete'] and size is not None and
            capture.recovered == size and not capture.errors and not out['unrecovered_ranges'])
        out['all_pages_uptodate'] = (all(p.get('PG_uptodate') is True for p in out['pages'])
                                   if out['tree_complete'] and out['pages'] else None)
        out['complete_file_bytes'] = out['complete_observed_bytes'] and out['all_pages_uptodate'] is True
        return out


# ---- Files and paths ----

class FileResources:
    def __init__(self, reader):
        self.r, self.l = reader, reader.layout
        self.files, self.path_cache = {}, {}
        self.inode_files = defaultdict(set)

    def register(self, address):
        if address not in self.files:
            self.files[address] = self.decode_file(address)
            if self.files[address].get('inode_address'):
                self.inode_files[self.files[address]['inode_address']].add(address)
        return self.files[address]

    def decode_file(self, address):
        r = self.r
        result = {'file_address': hex(address), 'errors': []}
        try:
            inode = r.value(address, 'file', 'f_inode')
            if not inode:
                raise AnalysisError('file has null inode')
            mode = r.value(inode, 'inode', 'i_mode')
            kind = {0o140000: 'socket', 0o100000: 'regular', 0o010000: 'pipe',
                    0o040000: 'directory', 0o020000: 'character', 0o060000: 'block',
                    0o120000: 'symlink'}.get(mode & 0o170000, 'other')
            result.update(inode_address=hex(inode), inode=r.value(inode, 'inode', 'i_ino'),
                          superblock_address=hex(r.value(inode, 'inode', 'i_sb')), kind=kind,
                          mode=oct(mode), access_mode=r.value(address, 'file', 'f_mode'))
            sb = int(result['superblock_address'], 16)
            device = r.value(sb, 'super_block', 's_dev')
            result['device'] = {'major': device >> 20, 'minor': device & ((1 << 20) - 1)}
            result['filesystem_magic'] = hex(r.value(sb, 'super_block', 's_magic'))
            result['inode_relation_semantics'] = ('shared_anonymous_metadata_not_same_resource'
                if result['filesystem_magic'] == '0x9041934' else 'same_vfs_inode')
            for output, name in [('flags', 'f_flags'), ('position', 'f_pos')]:
                try:
                    result[output] = r.value(address, 'file', name)
                except AnalysisError as exc:
                    result['errors'].append(f'{name}: {exc}')
            try:
                result['link_count'] = r.value(inode, 'inode', 'i_nlink')
                result['unlinked'] = result['link_count'] == 0
            except AnalysisError as exc:
                result['errors'].append(f'i_nlink: {exc}')
            # Preserve both references: a special file's mapping can differ
            # from its inode's mapping. Missing metadata never becomes zero.
            for output, at, typ, name in (
                    ('mapping_address', address, 'file', 'f_mapping'),
                    ('inode_mapping_address', inode, 'inode', 'i_mapping'),
                    ('size', inode, 'inode', 'i_size')):
                result[output] = None
                try:
                    value = r.value(at, typ, name)
                    result[output] = value if output == 'size' else hex(value)
                except AnalysisError as exc:
                    result['errors'].append(f'{typ}.{name}: {exc}')
            if kind == 'socket':
                socket = r.value(address, 'file', 'private_data')
                if not socket or r.value(socket, 'socket', 'file') != address:
                    raise AnalysisError('socket.file backlink mismatch')
                result['socket_address'] = hex(socket)
                sk = r.value(socket, 'socket', 'sk')
                if sk and r.value(sk, 'sock', 'sk_socket') != socket:
                    raise AnalysisError('sock.sk_socket backlink mismatch')
                result['sk_address'] = hex(sk)
            if kind == 'pipe':
                # inode.i_pipe may have changed names; identity still comes from inode.
                if self.l.has('inode', 'i_pipe'):
                    pipe = r.value(inode, 'inode', 'i_pipe')
                    result['pipe_address'] = hex(pipe)
        except AnalysisError as exc:
            result['errors'].append(str(exc))
        result['status'] = 'partial' if result['errors'] else 'read'
        return result

    def path(self, file):
        """Display-only VFS path, never used to decide resource identity."""
        if file in self.path_cache:
            return self.path_cache[file]
        r, l = self.r, self.l
        components, seen = [], set()
        try:
            path = file + l.off('file', 'f_path')
            mnt = r.value(path, 'path', 'mnt')
            dentry = r.value(path, 'path', 'dentry')
            for _ in range(256):
                if (mnt, dentry) in seen:
                    raise AnalysisError('VFS path cycle')
                seen.add((mnt, dentry))
                root = r.value(mnt, 'vfsmount', 'mnt_root')
                parent = r.value(dentry, 'dentry', 'd_parent')
                if dentry == root or parent == dentry:
                    if not components and parent == dentry:
                        length = r.value(dentry, 'dentry', 'd_name.len')
                        if not 0 <= length <= 255:
                            raise AnalysisError('Invalid root dentry length')
                        name = r.read(r.value(dentry, 'dentry', 'd_name.name'), length)
                        if name != b'/':
                            result = {'path': name.decode('utf-8', 'backslashreplace'),
                                      'path_status': 'read_pseudo_name'}
                            self.path_cache[file] = result
                            return result
                    mount = mnt - l.off('mount', 'mnt')
                    parent_mount = r.value(mount, 'mount', 'mnt_parent')
                    if parent_mount == mount:
                        break
                    if not parent_mount:
                        raise AnalysisError('VFS null parent mount')
                    dentry = r.value(mount, 'mount', 'mnt_mountpoint')
                    mnt = parent_mount + l.off('mount', 'mnt')
                    continue
                length = r.value(dentry, 'dentry', 'd_name.len')
                if length > 255:
                    raise AnalysisError('Invalid dentry name length')
                name = r.read(r.value(dentry, 'dentry', 'd_name.name'), length)
                components.append(name.decode('utf-8', 'backslashreplace'))
                dentry = parent
            else:
                raise AnalysisError('VFS path depth limit')
            result = {'path': '/' + '/'.join(reversed(components)), 'path_status': 'read'}
        except AnalysisError as exc:
            result = {'path': None, 'path_status': 'read_error', 'path_error': str(exc)}
        self.path_cache[file] = result
        return result


# ---- File descriptor owners ----

class FdOwnership:
    def __init__(self, reader, catalog, resources, max_fds=1_048_576):
        self.r, self.resources = reader, resources
        self.tasks, self.threads, self.identities = catalog.tasks, catalog.threads, catalog.identities
        self.max_fds = max_fds
        self.tables, self.table_users, self.process_tables = {}, defaultdict(list), defaultdict(set)
        self.file_owners, self.process_errors = defaultdict(list), defaultdict(list)
        self.errors, self.thread_count = [], 0
        self.owner_index_complete = catalog.complete

    def error(self, scope, exc, pid=None):
        entry = {'scope': scope, 'error': str(exc)}
        (self.errors if pid is None else self.process_errors[pid]).append(entry)

    def table(self, address):
        r = self.r
        table = r.value(address, 'files_struct', 'fdt')
        maximum = r.value(table, 'fdtable', 'max_fds')
        if not 0 < maximum <= self.max_fds:
            raise AnalysisError(f'FD table size {maximum} outside limit {self.max_fds}')
        pointers = r.value(table, 'fdtable', 'fd')
        bits = r.value(table, 'fdtable', 'open_fds')
        found, errors = [], []
        # Bitmap pages, not max_fds pointer reads. Large mostly-empty FD tables stay cheap.
        for first in range(0, maximum, 32768):
            nbits = min(32768, maximum - first)
            try:
                bitmap = r.read(bits + first // 8, (nbits + 7) // 8)
            except AnalysisError as exc:
                errors.append(str(exc))
                continue
            # Only pointer pages with at least one allocated bit are read.
            for block in range(0, nbits, 512):
                word = int.from_bytes(bitmap[block // 8:(min(nbits, block + 512) + 7) // 8], 'little')
                if not word:
                    continue
                count = min(512, nbits - block)
                valid_bits = (1 << count) - 1
                if word & ~valid_bits:
                    errors.append('FD allocation bitmap has set bits beyond table capacity')
                    word &= valid_bits
                try:
                    data = r.read(pointers + (first + block) * 8, count * 8)
                except AnalysisError as exc:
                    errors.append(str(exc))
                    continue
                while word:
                    low = word & -word
                    bit = low.bit_length() - 1
                    word ^= low
                    ptr = struct.unpack_from('<Q', data, bit * 8)[0]
                    fd = first + block + bit
                    if ptr:
                        found.append((fd, ptr))
                    else:
                        errors.append(f'Allocated FD {fd} has a null file (acquisition race)')
        return {'address': address, 'fdtable': table, 'entries': found, 'errors': errors}

    def index_owners(self):
        for pid, task in self.tasks.items():
            try:
                for thread, tid in self.threads(pid, task):
                    self.thread_count += 1
                    try:
                        table = self.r.value(thread, 'task_struct', 'files')
                        if not table:
                            continue
                        self.process_tables[pid].add(table)
                        self.table_users[table].append((pid, tid))
                        if table not in self.tables:
                            try:
                                self.tables[table] = self.table(table)
                            except AnalysisError as exc:
                                self.tables[table] = {'address': table, 'entries': [], 'errors': [str(exc)]}
                            if self.tables[table]['errors']:
                                self.owner_index_complete = False
                    except AnalysisError as exc:
                        self.owner_index_complete = False
                        self.error('thread_files', exc, pid)
            except AnalysisError as exc:
                self.owner_index_complete = False
                self.error('thread_walk', exc, pid)
        for table, users in self.table_users.items():
            by_pid = defaultdict(list)
            for pid, tid in users:
                by_pid[pid].append(tid)
            for pid in by_pid:
                for message in self.tables[table]['errors']:
                    self.error('fdtable', message, pid)
            for fd, file in self.tables[table]['entries']:
                for pid, tids in by_pid.items():
                    self.file_owners[file].append({'pid': pid, 'fd': fd,
                                                   'tids': sorted(set(tids)), 'files_struct': hex(table)})
        for address in self.file_owners:
            self.resources.register(address)


    def owners(self, addresses, source_pid, exclude_file=None):
        result, grouped = [], {}
        for address in sorted(addresses):
            for owner in self.file_owners.get(address, []):
                key = owner['pid'], owner['files_struct'], address
                if key in grouped:
                    grouped[key]['fds'].append(owner['fd'])
                    continue
                pid = owner['pid']
                process = self.identities[pid]
                source = self.identities.get(source_pid, {})
                pod, source_pod = process.get('pod_uid'), source.get('pod_uid')
                value = {'pid': pid, 'process_ref': str(pid), 'fds': [owner['fd']],
                               'tids': owner['tids'], 'files_struct': owner['files_struct'],
                               'file_address': hex(address), 'process_name': process['process_name'],
                               'pod_relation': 'same_pod' if pod and pod == source_pod else
                                               'different_pod' if pod and source_pod else 'unknown',
                               'same_process': pid == source_pid}
                grouped[key] = value
                result.append(value)
        return result


# ---- File mappings ----


FILE_FIELDS = ('file_address', 'inode_address', 'inode', 'superblock_address', 'kind', 'device',
    'filesystem_magic', 'inode_relation_semantics', 'unlinked', 'link_count', 'mode',
    'access_mode', 'flags', 'position', 'socket_address', 'sk_address', 'pipe_address',
    'mapping_address', 'inode_mapping_address', 'size', 'errors', 'path', 'path_status', 'path_error')


def build_file_mappings(inputs: FileInputs, mappings, processes, extra_files=(), node_scope=False,
                        max_entries=200000):
    started = time.perf_counter()
    index = {'files': {}, 'mappings': []}
    known, target_files, target_inodes = {}, set(), set()
    for process in processes.values():
        for group in ('files', 'network', 'ipc'):
            for file in process.get(group, []):
                if file.get('file_address'):
                    known[int(file['file_address'], 16)] = file
    for group in extra_files:
        for address, file in group.items():
            known.setdefault(int(address, 16), file)
    users = defaultdict(lambda: defaultdict(set))
    referenced = set()
    pending = [p.get(name, []) for p in processes.values()
        for name in ('files', 'network', 'ipc', 'pending_resources')]
    pending.extend(extra_files)
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            if value.get('file_address'):
                referenced.add(int(value['file_address'], 16))
            pending.extend(v for v in value.values() if isinstance(v, (dict, list)))
        elif isinstance(value, list):
            pending.extend(value)
    if node_scope:
        for mm, owners in mappings.mm_users.items():
            for pid, tids in owners.items():
                users[mm][pid].update(tids)
    for key, process in processes.items():
        for group in ('memory', 'execution'):
            for space in process.get(group, {}).get('address_spaces', []):
                mm = int(space['mm_address'], 16)
                users[mm][int(key)].update(space['thread_ids'])
                referenced.update(v['file'] for v in mappings.mms.get(mm, {}).get('vmas', []) if v['file'])
        for region in process.get('memory', {}).get('shared_regions', []):
            referenced.update(int(v['file_address'], 16) for v in [region, *region.get('peers', [])]
                if v.get('file_address'))
    # Keep actual file metadata for every reported VMA, including mappings
    # retained after close(). The machine contract must have resolvable joins.
    for address in referenced - known.keys():
        known[address] = inputs.files.get(address) or inputs.decode_file(address)
        if mappings.paths and known[address].get('kind') not in ('socket', 'pipe'):
            known[address] = {**known[address], **inputs.path(address)}
    inode_targets = defaultdict(set)
    for address, file in known.items():
        target_files.add(address)
        if file.get('inode_relation_semantics') == 'same_vfs_inode' and file.get('inode_address'):
            inode = int(file['inode_address'], 16)
            target_inodes.add(inode)
            inode_targets[inode].add(address)
    errors, error_count, limited, incomplete_mms = [], 0, False, set()
    inodes = {address: int(file['inode_address'], 16) for address, file in known.items() if file.get('inode_address')}
    def error(scope, exc, **location):
        nonlocal error_count
        error_count += 1
        if len(errors) < 128:
            errors.append({'scope': scope, 'error': str(exc), **location})
    for address, file in known.items():
        key = hex(address)
        index['files'][key] = {k: v for k, v in file.items() if k in FILE_FIELDS}
        if file.get('errors'):
            error('mapping_file', '; '.join(map(str, file['errors'])), file_address=key)
    for mm, meta in mappings.mms.items():
        if meta.get('vma_status') != 'read':
            incomplete_mms.add(mm)
        if not users[mm]:
            error('mapping_owners', 'No indexed task references this address space', mm_address=hex(mm))
        if not node_scope:
            index.setdefault('address_spaces', {})[hex(mm)] = {'status': meta.get('vma_status', 'unavailable'),
                'owners': [{'pid': pid, 'thread_ids': sorted(tids)} for pid, tids in sorted(users[mm].items())],
                'virtual_regions': [{'start': hex(v['start']), 'end': hex(v['end']),
                    'vma_address': hex(v['address']), 'flags': v['flags'],
                    'file_address': hex(v['file']) if v['file'] else None, 'file_page_offset': v['file_page_offset'],
                    'permissions': mapping_permissions(v['flags']),
                    'mapping_mode': 'shared' if v['flags'] & 8 else 'private',
                    'backing': 'file' if v['file'] else 'anonymous'} for v in meta['vmas']]}
        for vma in meta['vmas']:
            address = vma['file']
            if not address:
                continue
            try:
                if address not in inodes:
                    inodes[address] = inputs.r.value(address, 'file', 'f_inode')
                inode = inodes[address]
                if address not in target_files and inode not in target_inodes:
                    continue
                if len(index['mappings']) >= max_entries:
                    limited = True
                    break
                key = hex(address)
                if key not in index['files']:
                    entry = copy.deepcopy(known.get(address) or inputs.files.get(address) or inputs.decode_file(address))
                    if mappings.paths:
                        entry.update(inputs.path(address))
                    index['files'][key] = {k: v for k, v in entry.items() if k in FILE_FIELDS}
                    if entry.get('errors'):
                        error('mapping_file', '; '.join(map(str, entry['errors'])), file_address=key)
                index['mappings'].append({'mm_address': hex(mm), 'vma_address': hex(vma['address']),
                    'target_file_addresses': [hex(a) for a in sorted(inode_targets.get(inode, set()) |
                                              ({address} if address in target_files else set()))],
                    'flags': vma['flags'],
                    'start': hex(vma['start']), 'end': hex(vma['end']), 'file_address': key,
                    'file_page_offset': vma['file_page_offset'],
                    'mapping_mode': 'shared' if vma['flags'] & 8 else 'private',
                    'permissions': mapping_permissions(vma['flags']),
                    'owners': [{'pid': pid, 'thread_ids': sorted(tids)} for pid, tids in sorted(users[mm].items())]})
            except AnalysisError as exc:
                error('vma_file_identity', exc, mm_address=hex(mm), vma_address=hex(vma['address']))
        if limited:
            break
    # A target can retain a file only through mmap after close(). Find its FD
    # users too, rather than limiting ownership links to target open FDs.
    for key, entry in list(index['files'].items()):
        addresses = {int(key, 16)}
        if entry.get('inode_relation_semantics') == 'same_vfs_inode':
            addresses.update(inputs.inode_files.get(entry.get('inode_address'), ()))
        references = inputs.owners(addresses, 0)
        entry['current_fd_references'] = references
        for reference in references:
            address = int(reference['file_address'], 16)
            if reference['file_address'] not in index['files']:
                opened = inputs.files.get(address) or inputs.decode_file(address)
                index['files'][reference['file_address']] = {k: v for k, v in opened.items() if k in FILE_FIELDS}
                if opened.get('errors'):
                    error('mapped_fd_file', '; '.join(map(str, opened['errors'])), file_address=hex(address))
    missing = set(users) - set(mappings.mms)
    incomplete_mms.update(missing)
    index_errors = [e for e in mappings.errors if e.get('scope') == 'thread_mm_index'] if node_scope else []
    partial = bool(error_count or incomplete_mms or limited or index_errors)
    scope = {'enabled': True, 'status': 'partial' if partial else 'read_in_walked_vma_scope',
        'owner_scope': 'node_observed_address_spaces' if node_scope else 'detailed_process_address_spaces_only',

        'address_spaces_walked': len(mappings.mms), 'target_file_references': len(target_files),
        'retained_mappings': len(index['mappings']), 'max_entries': max_entries, 'limit_reached': limited,
        'incomplete_owner_pids': sorted({pid for mm in incomplete_mms for pid in users[mm]}),
        'owner_index_errors': index_errors, 'errors': errors, 'error_count': error_count,
        'seconds': time.perf_counter() - started}
    return index, scope


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='files'))
