"""Downward VFS dentry cache (dcache) and mount namespace traversal across Linux 4.18 ~ 7.0."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
from collections import deque
import gzip
import json
import lzma
import time
from typing import Any

from kernel_analyzer.relations.analysis_contracts import StageResult, collect_stage
from kernel_analyzer.relations.kernel_io import AnalysisError, ContentBudget, FieldAccess, file_identity
from kernel_analyzer.relations.process_files import FileContents

LAYOUT_VERSION = 2

S_IFMT = 0o170000
S_IFREG = 0o100000
S_IFDIR = 0o040000
S_IFLNK = 0o120000
S_IFIFO = 0o010000
S_IFSOCK = 0o140000
S_IFCHR = 0o020000
S_IFBLK = 0o060000

MODE_KINDS = {
    S_IFREG: 'regular',
    S_IFDIR: 'directory',
    S_IFLNK: 'symlink',
    S_IFIFO: 'pipe',
    S_IFSOCK: 'socket',
    S_IFCHR: 'char_device',
    S_IFBLK: 'block_device',
}

FIELDS = {
    'task_struct': 'nsproxy',
    'nsproxy': 'mnt_ns',
    'mnt_namespace': 'root ns.inum',
    'mount': 'mnt mnt_mountpoint mnt_parent mnt_mp mnt_mounts.next mnt_child.next mnt_list.next mnt_devname',
    'vfsmount': 'mnt_root',
    'dentry': 'd_parent d_name.name d_name.len d_inode d_children.first d_sib.next d_subdirs.next d_child.next',
    'inode': 'i_ino i_mode i_size i_nlink i_mapping i_uid.val i_gid.val i_mtime.tv_sec i_ctime.tv_sec __i_mtime.tv_sec __i_ctime.tv_sec',
}


def _is_kvaddr(addr: int | None) -> bool:
    return bool(addr and addr >= 0xFFFF000000000000 and addr != 0xFFFFFFFFFFFFFFFF)


def _hex_or_none(addr: int | None) -> str | None:
    return hex(addr) if _is_kvaddr(addr) else None


class VfsDcacheLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': file_identity(path), 'vfs_dcache_layout': LAYOUT_VERSION}
        data = cache.get('vfs_dcache_isf', key) if cache else None
        if data:
            return compiler(data), True
        result = compile_isf(path, lambda raw: compiler.compile(raw, FIELDS, ()))
        if cache:
            cache.put('vfs_dcache_isf', key, result.data)
        return result, False


class VfsDcacheAnalyzer:
    """Walks mount namespaces and downward VFS dentry trees to discover closed cached files and negative dentries."""

    def __init__(self, reader, layout, isf_path=None, cache=None,
                 max_mounts=64, max_dentries_per_mount=4096, max_closed_files=256,
                 recover_closed_contents=True, max_content_bytes=65536):
        self.r = reader
        self.l = layout
        self.a = FieldAccess(reader, layout)
        self.isf_path = isf_path
        self.cache = cache
        self.max_mounts = max_mounts
        self.max_dentries_per_mount = max_dentries_per_mount
        self.max_closed_files = max_closed_files
        self.recover_closed_contents = recover_closed_contents
        self.max_content_bytes = max_content_bytes
        self._has_hlist_children = (
            self.l.has('dentry', 'd_children.first') and
            self.l.has('dentry', 'd_sib.next')
        )
        self._has_list_subdirs = (
            self.l.has('dentry', 'd_subdirs.next') and
            self.l.has('dentry', 'd_child.next')
        )
        self._mnt_ns_cache: dict[tuple[int, frozenset[int]], dict[str, Any]] = {}
        self.errors: list[dict[str, Any]] = []
        self.seconds = 0.0

    def _dentry_name(self, dentry: int) -> str:
        if not _is_kvaddr(dentry):
            return ''
        try:
            name_ptr = self.a.value(dentry, 'dentry', 'd_name.name')
            length = min(self.a.value(dentry, 'dentry', 'd_name.len'), 255)
            if not _is_kvaddr(name_ptr) or length == 0:
                return ''
            return self.r.read(name_ptr, length).decode('utf-8', errors='replace')
        except AnalysisError:
            return ''

    def _iter_child_dentries(self, parent_dentry: int, max_siblings: int = 512):
        """Yield child dentry addresses across both Linux >= 6.8 (hlist) and < 6.8 (list_head)."""
        seen = set()
        if self._has_hlist_children:
            sib_off = self.l.off('dentry', 'd_sib.next')
            try:
                node = self.a.value(parent_dentry, 'dentry', 'd_children.first')
            except AnalysisError:
                return
            while _is_kvaddr(node) and node not in seen and len(seen) < max_siblings:
                seen.add(node)
                yield node - sib_off
                try:
                    node = self.r.uint(node, 8)
                except AnalysisError:
                    break
        elif self._has_list_subdirs:
            head = parent_dentry + self.l.off('dentry', 'd_subdirs.next')
            child_off = self.l.off('dentry', 'd_child.next')
            try:
                node = self.r.uint(head, 8)
            except AnalysisError:
                return
            while _is_kvaddr(node) and node != head and node not in seen and len(seen) < max_siblings:
                seen.add(node)
                yield node - child_off
                try:
                    node = self.r.uint(node, 8)
                except AnalysisError:
                    break

    def _mount_prefix(self, mnt_addr: int, root_mnt: int) -> str:
        parts = []
        seen = set()
        cur = mnt_addr
        mnt_off = self.l.off('mount', 'mnt')
        while _is_kvaddr(cur) and cur != root_mnt and cur not in seen and len(seen) < 64:
            seen.add(cur)
            try:
                mp_dentry = self.a.value(cur, 'mount', 'mnt_mountpoint')
                parent_mnt = self.a.value(cur, 'mount', 'mnt_parent')
                parent_root_dentry = self.a.value(parent_mnt + mnt_off, 'vfsmount', 'mnt_root') if _is_kvaddr(parent_mnt) else 0
            except AnalysisError:
                break
            d_cur = mp_dentry
            d_seen = set()
            seg = []
            while _is_kvaddr(d_cur) and d_cur != parent_root_dentry and d_cur not in d_seen and len(d_seen) < 64:
                d_seen.add(d_cur)
                name = self._dentry_name(d_cur)
                if name and name != '/':
                    seg.append(name)
                try:
                    parent = self.a.value(d_cur, 'dentry', 'd_parent')
                except AnalysisError:
                    break
                if parent == d_cur:
                    break
                d_cur = parent
            parts.extend(seg)
            if parent_mnt == cur:
                break
            cur = parent_mnt
        if not parts:
            return '/'
        return '/' + '/'.join(reversed(parts))

    def _collect_mounts(self, root_mnt: int) -> list[int]:
        if not _is_kvaddr(root_mnt):
            return []
        mounts = []
        seen = set()
        if self.l.has('mount', 'mnt_mounts.next') and self.l.has('mount', 'mnt_child.next'):
            mounts_off = self.l.off('mount', 'mnt_mounts.next')
            child_off = self.l.off('mount', 'mnt_child.next')
            queue = deque([root_mnt])
            while queue and len(mounts) < self.max_mounts:
                cur = queue.popleft()
                if not _is_kvaddr(cur) or cur in seen:
                    continue
                seen.add(cur)
                mounts.append(cur)
                head = cur + mounts_off
                try:
                    node = self.r.uint(head, 8)
                except AnalysisError:
                    continue
                c_seen = set()
                while _is_kvaddr(node) and node != head and node not in c_seen and len(c_seen) < 128:
                    c_seen.add(node)
                    child_mnt = node - child_off
                    if child_mnt not in seen:
                        queue.append(child_mnt)
                    try:
                        node = self.r.uint(node, 8)
                    except AnalysisError:
                        break
        elif self.l.has('mount', 'mnt_list.next'):
            list_off = self.l.off('mount', 'mnt_list.next')
            head = root_mnt + list_off
            mounts.append(root_mnt)
            seen.add(root_mnt)
            try:
                node = self.r.uint(head, 8)
            except AnalysisError:
                node = 0
            while _is_kvaddr(node) and node != head and len(mounts) < self.max_mounts:
                mnt = node - list_off
                if mnt in seen:
                    break
                seen.add(mnt)
                mounts.append(mnt)
                try:
                    node = self.r.uint(node, 8)
                except AnalysisError:
                    break
        else:
            mounts.append(root_mnt)
        return mounts

    def walk_mnt_namespace(self, mnt_ns: int, open_inodes: set[int]) -> dict[str, Any]:
        if not _is_kvaddr(mnt_ns):
            return {'status': 'unavailable', 'errors': ['invalid mnt_ns']}
        if not (self._has_hlist_children or self._has_list_subdirs):
            return {'status': 'unsupported', 'errors': ['dentry child list fields absent in ISF']}

        errors = []
        try:
            root_mnt = self.a.value(mnt_ns, 'mnt_namespace', 'root')
            ns_inum = self.a.value(mnt_ns, 'mnt_namespace', 'ns.inum') if self.l.has('mnt_namespace', 'ns.inum') else None
        except AnalysisError as exc:
            return {'status': 'unavailable', 'errors': [f'mnt_namespace read failed: {exc}']}

        mounts = self._collect_mounts(root_mnt)
        closed_files = []
        unlinked_dentries = []
        negative_dentries = []
        total_dentries = 0
        seen_inodes = set()

        file_reader = None
        if self.recover_closed_contents and self.isf_path is not None and self.cache is not None:
            try:
                budget = ContentBudget(self.max_content_bytes, self.max_content_bytes * 16, 1024)
                file_reader = FileContents(self.r, FileContents.layout(self.isf_path, self.cache), budget)
            except Exception:
                file_reader = None

        mnt_off = self.l.off('mount', 'mnt')
        for mnt in mounts:
            try:
                mnt_root = self.a.value(mnt + mnt_off, 'vfsmount', 'mnt_root')
                devname_ptr = self.a.value(mnt, 'mount', 'mnt_devname') if self.l.has('mount', 'mnt_devname') else 0
                devname = self.r.cstring(devname_ptr, 128).decode('utf-8', errors='replace') if _is_kvaddr(devname_ptr) else None
            except AnalysisError:
                continue
            if not _is_kvaddr(mnt_root):
                continue

            prefix = self._mount_prefix(mnt, root_mnt)
            queue = deque([(mnt_root, prefix.rstrip('/'))])
            visited = set()

            while queue and len(visited) < self.max_dentries_per_mount:
                dentry, cur_path = queue.popleft()
                if not _is_kvaddr(dentry) or dentry in visited:
                    continue
                visited.add(dentry)
                total_dentries += 1

                try:
                    inode = self.a.value(dentry, 'dentry', 'd_inode')
                except AnalysisError:
                    continue

                display_path = cur_path or '/'
                if not _is_kvaddr(inode):
                    if display_path != '/' and len(negative_dentries) < 128:
                        negative_dentries.append({
                            'dentry_address': hex(dentry),
                            'path': display_path,
                            'mount_address': hex(mnt),
                        })
                else:
                    try:
                        ino = self.a.value(inode, 'inode', 'i_ino')
                        mode = self.a.value(inode, 'inode', 'i_mode')
                        size = self.a.value(inode, 'inode', 'i_size')
                        nlink = self.a.value(inode, 'inode', 'i_nlink')
                        mapping = self.a.value(inode, 'inode', 'i_mapping')
                        mtime = (
                            self.a.value(inode, 'inode', '__i_mtime.tv_sec')
                            if self.l.has('inode', '__i_mtime.tv_sec')
                            else self.a.value(inode, 'inode', 'i_mtime.tv_sec')
                            if self.l.has('inode', 'i_mtime.tv_sec')
                            else None
                        )
                    except AnalysisError:
                        ino, mode, size, nlink, mapping, mtime = None, 0, None, None, 0, None

                    kind = MODE_KINDS.get((mode or 0) & S_IFMT, 'other')
                    is_open = inode in open_inodes
                    unlinked = (nlink == 0) if nlink is not None else False

                    record = {
                        'dentry_address': hex(dentry),
                        'inode_address': hex(inode),
                        'inode': ino,
                        'kind': kind,
                        'mode': oct(mode) if mode is not None else None,
                        'size': size,
                        'link_count': nlink,
                        'unlinked': unlinked,
                        'mtime_sec': mtime,
                        'path': display_path,
                        'mount_address': hex(mnt),
                        'mount_device': devname,
                        'mapping_address': _hex_or_none(mapping),
                        'open_in_process_fds': is_open,
                    }
                    if unlinked and len(unlinked_dentries) < 128:
                        unlinked_dentries.append(record)
                    if not is_open and kind == 'regular' and inode not in seen_inodes and len(closed_files) < self.max_closed_files:
                        seen_inodes.add(inode)
                        if file_reader is not None and _is_kvaddr(mapping) and size and size > 0:
                            try:
                                cache_res = file_reader.recover(mapping, inode, min(size, self.max_content_bytes), set())
                                record['resident_cached_bytes'] = cache_res.get('recovered_bytes', 0)
                                if cache_res.get('extents'):
                                    raw_bytes = b''.join(
                                        bytes.fromhex(e['data_hex'])
                                        for e in cache_res['extents']
                                        if e.get('status') == 'recovered' and e.get('data_hex')
                                    )[:512]
                                    if raw_bytes:
                                        record['preview_hex'] = raw_bytes.hex()
                                        try:
                                            record['preview_utf8'] = raw_bytes.decode('utf-8')
                                        except UnicodeDecodeError:
                                            record['preview_text_lossy'] = raw_bytes.decode('utf-8', errors='replace')
                            except Exception:
                                pass
                        closed_files.append(record)

                for child in self._iter_child_dentries(dentry):
                    cname = self._dentry_name(child)
                    if not cname or cname in ('.', '..'):
                        continue
                    cpath = f'{cur_path}/{cname}' if cur_path else f'/{cname}'
                    queue.append((child, cpath))

        return {
            'status': 'partial' if errors else 'analyzed',
            'mnt_namespace_address': hex(mnt_ns),
            'mnt_namespace_inum': ns_inum,
            'traversal_mode': 'hlist_d_children' if self._has_hlist_children else 'list_d_subdirs',
            'mounts_scanned': len(mounts),
            'dentries_scanned': total_dentries,
            'closed_regular_files_count': len(closed_files),
            'closed_regular_files': closed_files,
            'unlinked_dentries': unlinked_dentries,
            'negative_dentries_count': len(negative_dentries),
            'negative_dentries': negative_dentries[:64],
            **({'errors': errors} if errors else {}),
        }

    def analyze_process(self, task_addr: int, process_row: dict) -> dict[str, Any]:
        if not _is_kvaddr(task_addr):
            return {'status': 'unavailable', 'errors': ['invalid task_struct address']}
        try:
            nsproxy = self.a.value(task_addr, 'task_struct', 'nsproxy')
            mnt_ns = self.a.value(nsproxy, 'nsproxy', 'mnt_ns') if _is_kvaddr(nsproxy) else 0
        except AnalysisError as exc:
            return {'status': 'unavailable', 'errors': [f'nsproxy/mnt_ns read failed: {exc}']}
        if not _is_kvaddr(mnt_ns):
            return {'status': 'unavailable', 'errors': ['null mnt_ns']}

        open_inodes = set()
        for section in ('files', 'network', 'ipc'):
            for f in process_row.get(section) or []:
                if f.get('inode_address'):
                    try:
                        open_inodes.add(int(f['inode_address'], 16))
                    except ValueError:
                        pass
        return self.walk_mnt_namespace(mnt_ns, open_inodes)

    def run(self, processes: dict, tasks: dict) -> StageResult:
        def _populate(procs):
            started = time.perf_counter()
            for pid_str, proc in procs.items():
                if proc.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                    continue
                pid = int(pid_str)
                task = tasks.get(pid)
                if not task:
                    continue
                res = self.analyze_process(task, proc)
                proc['vfs_dcache'] = res
                if res.get('errors'):
                    self.errors.extend({'pid': pid, 'error': e} for e in res['errors'])
            self.seconds = time.perf_counter() - started
            return {
                'enabled': True,
                'status': 'partial' if self.errors else 'complete_in_mount_scope',
                'errors': self.errors,
                'seconds': self.seconds,
            }
        return collect_stage(processes, 'vfs_dcache', _populate)
