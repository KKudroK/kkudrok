"""Track memfd-named tmpfs objects across FD tables, VMAs, and address_space.i_mmap."""
from __future__ import annotations
from kernel_analyzer.common.provenance import resolve_case_paths
from kernel_analyzer.common.output import write_text_new
import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

from kernel_analyzer.common.core_reader import CoreIndex
from kernel_analyzer.forensics.shared import (
    FD_FIELDS, Issues, PATH_FIELDS, SYMBOLS, cache_page, fds, find_task,
    merge_fields, open_capture, path_name, source_metadata, task_threads, tasks,
)
from kernel_analyzer.relations.kernel_io import AnalysisError
from kernel_analyzer.relations.memory_context import MEMORY_FIELDS, walk_vma_ranges, walk_user_pages
from kernel_analyzer.relations.process_files import CONTENT_FIELDS

REQUIRED_FIELDS = merge_fields(PATH_FIELDS, FD_FIELDS, CONTENT_FIELDS, MEMORY_FIELDS, {
    'mm_struct': 'pgd mm_mt map_count',
    'vm_area_struct': 'vm_start vm_end vm_flags vm_file vm_pgoff vm_mm shared.rb',
    'address_space': 'host i_mmap.rb_root.rb_node nrpages',
    'rb_node': '__rb_parent_color rb_right rb_left',
})

MEMFD_FIELDS = REQUIRED_FIELDS

TMPFS_MAGIC = 0x01021994
RAMFS_MAGIC = 0x858458F6
MAX_RB_NODES = 16384
MAX_VMAS = 65536


class MemfdTracker:
    def __init__(self, reader, base_layout, rel_layout, core_index: CoreIndex | None = None):
        self.r = reader
        self.base = base_layout
        self.rel = rel_layout
        self.core_index = core_index
        self.issues = Issues()
        self.mm_to_procs = defaultdict(list)
        self.object_to_fds = defaultdict(list)
        self.proc_fd_complete = {}
        self.fd_index_complete = True
        self.build_global_fd_index()

    def _core_entry_for_peer(self, pid, thread_owners):
        if self.core_index is None:
            return None
        leader_owner = next((o for o in thread_owners if o.get('tid') == pid), None)
        if leader_owner is None:
            return None
        start_boottime = None
        if self.base.has('task_struct', 'start_boottime'):
            try:
                task_addr = int(leader_owner['task_address'], 16)
                start_boottime = self.r.base.u64(task_addr + self.base.off('task_struct', 'start_boottime'))
            except AnalysisError as error:
                self.issues.issue('core_process_identity', error, pid=pid, task_address=leader_owner['task_address'])
        core_entry, _ = self.core_index.match_process(pid, start_boottime)
        return core_entry

    def _object_key(self, file_ptr):
        inode = self.r.value(file_ptr, 'file', 'f_inode')
        mapping = self.r.value(file_ptr, 'file', 'f_mapping')
        if not inode or not mapping:
            raise AnalysisError('Null file inode or mapping')
        if self.r.value(mapping, 'address_space', 'host') != inode:
            raise AnalysisError('File mapping host does not match file inode')
        return inode, mapping

    def build_global_fd_index(self):
        from .shared import preparation_cache
        cache = preparation_cache()
        dump_path = str(getattr(self.r.memory, 'path', '') or '')
        cache_key = (dump_path, self.r.base.slide) if dump_path else None
        if cache is not None and cache_key is not None:
            fd_cache = cache.setdefault('fd_index', {})
            entry = fd_cache.get(cache_key)
            if entry is not None:
                for k, v in entry['mm_to_procs'].items():
                    self.mm_to_procs[k] = list(v)
                for k, v in entry['object_to_fds'].items():
                    self.object_to_fds[k] = list(v)
                self.proc_fd_complete = dict(entry['proc_fd_complete'])
                self.fd_index_complete = entry['fd_index_complete']
                for err in entry['errors']:
                    self.issues.errors.append(dict(err))
                return
        for task_addr, pid in tasks(self.r, self.base, self.issues):
            try:
                comm = self.r.base.comm(task_addr)
            except AnalysisError as error:
                comm = None
                self.issues.issue('process_comm', error, pid=pid, task_address=hex(task_addr))
            before = self.issues.error_count
            seen_files_structs = set()
            for thread_addr, tid in task_threads(self.r, self.rel, task_addr, pid, self.issues):
                try:
                    mm = self.r.value(thread_addr, 'task_struct', 'mm')
                    if mm:
                        self.mm_to_procs[mm].append((pid, comm, thread_addr, tid))
                except AnalysisError as error:
                    self.fd_index_complete = False
                    self.issues.issue('thread_mm', error, pid=pid, tid=tid)
                try:
                    files_ptr = self.r.value(thread_addr, 'task_struct', 'files')
                except AnalysisError as error:
                    self.issues.issue('thread_files', error, pid=pid, tid=tid, task_address=hex(thread_addr))
                    continue
                if not files_ptr or files_ptr in seen_files_structs:
                    continue
                seen_files_structs.add(files_ptr)
                for fd, file_ptr in fds(self.r, self.rel, thread_addr, self.issues):
                    try:
                        key = self._object_key(file_ptr)
                        self.object_to_fds[key].append({'pid': pid, 'tid': tid, 'comm': comm, 'fd': fd, 'file_address': hex(file_ptr)})
                    except AnalysisError as error:
                        self.fd_index_complete = False
                        self.issues.issue('fd_object_identity', error, pid=pid, fd=fd, file_address=hex(file_ptr))
            self.proc_fd_complete[pid] = self.issues.error_count == before
            if not self.proc_fd_complete[pid]:
                self.fd_index_complete = False
        if self.issues.error_count:
            self.fd_index_complete = False
        if cache is not None and cache_key is not None:
            cache.setdefault('fd_index', {})[cache_key] = {
                'mm_to_procs': {k: list(v) for k, v in self.mm_to_procs.items()},
                'object_to_fds': {k: list(v) for k, v in self.object_to_fds.items()},
                'proc_fd_complete': dict(self.proc_fd_complete),
                'fd_index_complete': self.fd_index_complete,
                'errors': [dict(err) for err in self.issues.errors],
            }

    def _is_memfd_file(self, file_ptr):
        inode, mapping = self._object_key(file_ptr)
        sb = self.r.value(inode, 'inode', 'i_sb')
        if not sb:
            raise AnalysisError('Null super_block')
        s_magic = self.r.value(sb, 'super_block', 's_magic')
        f_path = file_ptr + self.rel.off('file', 'f_path')
        path = path_name(self.r, self.rel, f_path) or ''
        base_name = path.rsplit('/', 1)[-1]
        is_memfd = s_magic in (TMPFS_MAGIC, RAMFS_MAGIC) and base_name.startswith('memfd:')
        return is_memfd, path, s_magic, inode, mapping

    def _traverse_i_mmap(self, i_mmap_ptr, expected_mapping):
        rb_node = self.r.value(i_mmap_ptr, 'address_space', 'i_mmap.rb_root.rb_node')
        if not rb_node:
            return []
        vma_rb_off = self.rel.off('vm_area_struct', 'shared.rb')
        vmas = []
        stack = [rb_node]
        visited = set()
        while stack:
            curr = stack.pop()
            if not curr:
                continue
            if curr in visited or len(visited) >= MAX_RB_NODES:
                raise AnalysisError('i_mmap rbtree cycle or traversal limit')
            visited.add(curr)
            vma_addr = curr - vma_rb_off
            vm_file = self.r.value(vma_addr, 'vm_area_struct', 'vm_file')
            if not vm_file or self.r.value(vm_file, 'file', 'f_mapping') != expected_mapping:
                raise AnalysisError('i_mmap node does not point to a VMA for this address_space')
            vmas.append(vma_addr)
            left = self.r.value(curr, 'rb_node', 'rb_left')
            right = self.r.value(curr, 'rb_node', 'rb_right')
            if left:
                stack.append(left)
            if right:
                stack.append(right)
        return vmas

    def _preview(self, mm_addr, vma_start, vm_pgoff, mapping, inode, size, core_entry=None):
        preview = {'virtual_address': hex(vma_start), 'file_offset': vm_pgoff * 4096}
        length = min(64, max(0, size - vm_pgoff * 4096)) if size else 64
        if length == 0:
            preview['mapping_memory'] = {'status': 'empty_at_offset', 'length': 0}
        else:
            kernel_error = None
            try:
                pgd_virt = self.r.value(mm_addr, 'mm_struct', 'pgd')
                pgd_phys = self.r.base.translate_kernel(pgd_virt)
                runs = list(walk_user_pages(self.r, pgd_phys, vma_start, length))
                if runs and runs[0][0] == 'page':
                    _, va, pa, n, _ = runs[0]
                    raw = self.r.memory.read(pa, n)
                    range_start, _, file_offset = self.r.memory.locate(pa)
                    preview['mapping_memory'] = {
                        'status': 'collected',
                        'source': 'resident_process_page',
                        'virtual_address': hex(va),
                        'physical_address': hex(pa),
                        'dump_file_offset': file_offset + pa - range_start,
                        'length': n,
                        'data_hex': raw.hex(),
                        'sha256': hashlib.sha256(raw).hexdigest(),
                    }
                else:
                    preview['mapping_memory'] = {'status': runs[0][0] if runs else 'unmapped'}
            except AnalysisError as error:
                kernel_error = error

            if 'mapping_memory' not in preview or preview['mapping_memory'].get('status') != 'collected':
                if core_entry is not None:
                    try:
                        core_bytes, core_meta = core_entry.open_core().read_contiguous_prefix(vma_start, length)
                        if len(core_bytes) > 0:
                            miss_reason = str(kernel_error) if kernel_error is not None else preview.get('mapping_memory', {}).get('status', 'unmapped')
                            preview['mapping_memory'] = {
                                **core_entry.provenance(),
                                'status': 'collected',
                                'virtual_address': hex(vma_start),
                                'core_file_offset': core_meta['extents'][0]['core_file_offset'],
                                'length': len(core_bytes),
                                'data_hex': core_bytes.hex(),
                                'sha256': hashlib.sha256(core_bytes).hexdigest(),
                                'kernel_page_miss_reason': miss_reason,
                            }
                            kernel_error = None
                    except Exception as core_exc:
                        self.issues.issue('core_fallback', core_exc, virtual_address=hex(vma_start))

            if kernel_error is not None:
                preview['mapping_memory'] = {'status': 'unavailable', 'error': str(kernel_error)}
                self.issues.issue('memfd_mapping_preview', kernel_error, mm_address=hex(mm_addr), virtual_address=hex(vma_start))

        try:
            cache_bytes, cache_source = cache_page(self.r, self.rel, mapping, inode, vm_pgoff)
            limit = min(64, max(0, size - vm_pgoff * 4096)) if size else 64
            snippet = cache_bytes[:limit]
            preview['file_cache'] = {
                **cache_source,
                'status': 'collected',
                'preview_length': len(snippet),
                'preview_data_hex': snippet.hex(),
                'preview_sha256': hashlib.sha256(snippet).hexdigest(),
                'page_sha256': cache_source['sha256'],
            }
        except AnalysisError as error:
            preview['file_cache'] = {'status': 'unavailable', 'error': str(error)}
        return preview

    def analyze_process(self, target_task_addr, target_pid):
        comm = self.r.base.comm(target_task_addr)
        target_mms = set()
        candidate_files = {}

        seen_files_structs = set()
        for thread_addr, _tid in task_threads(self.r, self.rel, target_task_addr, target_pid, self.issues):
            try:
                mm = self.r.value(thread_addr, 'task_struct', 'mm')
                if mm:
                    target_mms.add(mm)
            except AnalysisError as error:
                self.issues.issue('target_thread_mm', error, pid=target_pid, tid=_tid)
            try:
                files_ptr = self.r.value(thread_addr, 'task_struct', 'files')
            except AnalysisError as error:
                self.issues.issue('target_thread_files', error, pid=target_pid, task_address=hex(thread_addr))
                continue
            if not files_ptr or files_ptr in seen_files_structs:
                continue
            seen_files_structs.add(files_ptr)
            for _fd, file_ptr in fds(self.r, self.rel, thread_addr, self.issues):
                try:
                    candidate_files[self._object_key(file_ptr)] = file_ptr
                except AnalysisError as error:
                    self.issues.issue('target_fd_file', error, pid=target_pid, file_address=hex(file_ptr))

        for target_mm in sorted(target_mms):
            try:
                for _, _, vma in walk_vma_ranges(self.r, self.rel, target_mm, limit=MAX_VMAS, report_error=lambda error, entry: self.issues.issue('vma_branch', error, entry=hex(entry))):
                    vm_file = self.r.value(vma, 'vm_area_struct', 'vm_file')
                    if vm_file:
                        candidate_files[self._object_key(vm_file)] = vm_file
            except AnalysisError as error:
                self.issues.issue('target_vma_walk', error, pid=target_pid, mm_address=hex(target_mm))

        memfd_objects = []
        for (inode, mapping), file_ptr in candidate_files.items():
            try:
                is_memfd, path, s_magic, _, _ = self._is_memfd_file(file_ptr)
                if not is_memfd:
                    continue

            except AnalysisError as error:
                self.issues.issue('memfd_object', error, file_address=hex(file_ptr), inode_address=hex(inode), mapping_address=hex(mapping))
                continue

            size = nrpages = None
            try:
                size = self.r.value(inode, 'inode', 'i_size')
                nrpages = self.r.value(mapping, 'address_space', 'nrpages')
            except AnalysisError as error:
                self.issues.issue('memfd_size', error, inode_address=hex(inode))

            mapping_status = 'complete'
            try:
                vmas = self._traverse_i_mmap(mapping, mapping)
            except AnalysisError as error:
                vmas = []
                mapping_status = 'unavailable'
                self.issues.issue('memfd_shared_mappings', error, inode_address=hex(inode), mapping_address=hex(mapping))
            fd_holders = self.object_to_fds.get((inode, mapping), [])
            sharing_peers = []
            for vma in vmas:
                try:
                    vm_mm = self.r.value(vma, 'vm_area_struct', 'vm_mm')
                    vm_start = self.r.value(vma, 'vm_area_struct', 'vm_start')
                    vm_end = self.r.value(vma, 'vm_area_struct', 'vm_end')
                    vm_flags = self.r.value(vma, 'vm_area_struct', 'vm_flags')
                    vm_pgoff = self.r.value(vma, 'vm_area_struct', 'vm_pgoff')
                except AnalysisError as error:
                    self.issues.issue('memfd_vma', error, vma_address=hex(vma))
                    continue

                is_shared = bool(vm_flags & 0x8)
                is_exec = bool(vm_flags & 0x4)
                is_write = bool(vm_flags & 0x2)
                perms = []
                if vm_flags & 0x1:
                    perms.append('READ')
                if is_write:
                    perms.append('WRITE')
                if is_exec:
                    perms.append('EXEC')
                perms.append('SHARED' if is_shared else 'PRIVATE')

                procs = self.mm_to_procs.get(vm_mm, [])
                owner_groups = {}
                for p_pid, p_comm, p_task, p_tid in procs:
                    owner_groups.setdefault((p_pid,p_comm),[]).append({'tid':p_tid,'task_address':hex(p_task)})
                for (p_pid, p_comm), thread_owners in owner_groups.items():
                    open_fds = sorted({x['fd'] for x in fd_holders if x['pid'] == p_pid})
                    fd_complete = self.proc_fd_complete.get(p_pid, False)
                    peer_core_entry = self._core_entry_for_peer(p_pid, thread_owners)
                    sharing_peers.append({
                        'pid': p_pid,
                        'comm': p_comm,
                        'thread_owners': thread_owners,
                        'mm_address': hex(vm_mm),
                        'vma_address': hex(vma),
                        'vma_range': f'{hex(vm_start)}-{hex(vm_end)}',
                        'file_offset': vm_pgoff * 4096,
                        'permissions': perms,
                        'is_executable': is_exec,
                        'is_writable': is_write,
                        'is_shared_mapping': is_shared,
                        'open_fds': open_fds,
                        'fd_index_complete_for_process': fd_complete,
                        'fd_observation': 'OPEN_FD_OBSERVED' if open_fds else ('NO_OPEN_FD_IN_OBSERVED_TABLE' if fd_complete else 'FD_TABLE_INCOMPLETE'),
                        'preview': self._preview(vm_mm, vm_start, vm_pgoff, mapping, inode, size, core_entry=peer_core_entry),
                    })

            cache_preview = {'status': 'empty_file' if size == 0 else 'unavailable', 'data_hex': ''}
            if size:
                try:
                    cache_bytes, cache_source = cache_page(self.r, self.rel, mapping, inode, 0)
                    snippet = cache_bytes[:min(64, size)]
                    cache_preview = {
                        **cache_source,
                        'status': 'collected',
                        'length': len(snippet),
                        'data_hex': snippet.hex(),
                        'sha256': hashlib.sha256(snippet).hexdigest(),
                        'page_sha256': cache_source['sha256'],
                    }
                except AnalysisError as error:
                    cache_preview = {'status': 'unavailable', 'error': str(error), 'data_hex': ''}

            memfd_objects.append({
                'sample_file_address': hex(file_ptr),
                'inode_address': hex(inode),
                'address_space': hex(mapping),
                'mapping_address': hex(mapping),
                'path': path,
                'classification': 'memfd_named_tmpfs_object',
                'superblock_magic': hex(s_magic),
                'file_size': size,
                'cached_pages': nrpages,
                'open_fd_holders': fd_holders,
                'fd_index_complete': self.fd_index_complete,
                'mapped_vma_count': len(sharing_peers),
                'mapping_status': mapping_status,
                'sharing_processes_count': len(set(p['pid'] for p in sharing_peers)),
                'sharing_peers': sharing_peers,
                'peers': sharing_peers,
                'cache_preview': cache_preview,
            })

        return {
            'pid': target_pid,
            'comm': comm,
            'task_address': hex(target_task_addr),
            'status': 'MEMFD_TMPFS_OBJECTS_OBSERVED' if memfd_objects else (
                'INCOMPLETE_SCAN' if self.issues.error_count else 'NO_MEMFD_TMPFS_OBJECTS_OBSERVED'),
            'analysis_complete': self.issues.error_count == 0 and self.fd_index_complete,
            'memfd_objects_count': len(memfd_objects),
            'memfd_count': len(memfd_objects),
            'memfd_objects': memfd_objects,
            'discoveries': memfd_objects,
            'error_count': self.issues.error_count,
            'errors': self.issues.errors,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Detect fileless memfd objects and shared mappings')
    parser.add_argument('--case', type=Path, help='KernelDump directory')
    parser.add_argument('-s', '--symbols', type=Path, help='ISF file or directory')
    parser.add_argument('-f', '--dump', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--isf', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('-p', '--pid', required=True, type=int, help='Target Host PID')
    parser.add_argument('--core-dir', '--poddump', dest='core_dir', type=Path, action='append',
                        help='Optional PodDump directory, manifest.json, or .core file')
    parser.add_argument('--json', action='store_true', help='Output JSON to stdout')
    parser.add_argument('--output', type=Path, help='Output JSON path')
    args = parser.parse_args(argv)
    case = resolve_case_paths(case=args.case, symbols=args.symbols, dump=args.dump, isf=args.isf)

    lime, base_layout, rel_layout, reader = open_capture(case['dump'], case['isf'], REQUIRED_FIELDS)
    try:
        core_index = CoreIndex.from_paths(args.core_dir, case_dir=case.get('case')) if args.core_dir or case.get('case') else None
        tracker = MemfdTracker(reader, base_layout, rel_layout, core_index=core_index)
        task_addr = find_task(reader, base_layout, args.pid, tracker.issues)
        if not task_addr:
            print(f'Error: PID {args.pid} not found.', file=sys.stderr)
            return 1
        result = tracker.analyze_process(task_addr, args.pid)
        result['source'] = source_metadata(case['dump'], case['isf'], reader, __file__)
        out = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            write_text_new(args.output, out + '\n')
        else:
            print(out)
        return 0 if result['analysis_complete'] else 2
    finally:
        lime.close()


if __name__ == '__main__':
    raise SystemExit(main())
