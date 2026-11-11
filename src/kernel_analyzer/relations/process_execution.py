"""Executable backing, retained mappings and established ptrace links.

Kernel object metadata only. No filesystem reads, content scan or malware score.
Reuses the physical-sharing module's VMA walk; --no-memory needs no user PTEs."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
import copy
import gzip
import json
import lzma
import time
from kernel_analyzer.relations.analysis_contracts import ExecutionInputs, StageResult, collect_stage
from collections import defaultdict
from kernel_analyzer.relations.kernel_io import AnalysisError, file_identity


# ---- process_execution ----


FIELDS = {'task_struct': 'mm ptrace parent', 'mm_struct': 'exe_file context.vdso'}


class ExecutionLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': file_identity(path), 'execution_layout': 1}
        data = cache.get('execution_isf', key)
        if data:
            return compiler(data), True
        result = compile_isf(path, lambda raw: compiler.compile(raw, FIELDS, ()))
        cache.put('execution_isf', key, result.data)
        return result, False


def review_reasons(region, backing):
    """Review cues are observed properties, never execution/attack verdicts."""
    result = []
    executable = region['permissions']['execute']
    if executable and region['permissions']['write']:
        result.append('writable_executable_mapping')
    if executable and region['backing'] == 'anonymous' and region.get('role') != 'kernel_vdso':
        result.append('anonymous_executable_mapping')
    if backing.get('unlinked'):
        result.append('unlinked_file_mapping')
    if backing.get('filesystem_magic') == '0x1021994' and (backing.get('path') or '').lstrip('/').startswith('memfd:'):
        result.append('shmem_file_with_memfd_name')
    return result


class Execution:
    def __init__(self, inputs: ExecutionInputs, layout, mappings, paths=True):
        self.inputs, self.r, self.l, self.mapping = inputs, inputs.r, layout, mappings
        self.paths, self.files = paths, {}
        self.errors, self.traces = [], []
        self.seconds = 0

    def value(self, addr, typ, field):
        f = self.l.field(typ, field)
        if not 1 <= f['size'] <= 8:
            raise AnalysisError('Not scalar: ' + typ + '.' + field)
        return self.r.uint(addr + f['offset'], f['size'])

    def file(self, address):
        key = hex(address)
        if key not in self.files:
            entry = copy.deepcopy(self.inputs.files.get(address) or self.inputs.decode_file(address))
            if self.paths:
                entry.update(self.inputs.path(address))
            addresses = ({address} | set(self.inputs.inode_files.get(entry.get('inode_address'), ()))
                         if entry.get('inode_relation_semantics') == 'same_vfs_inode' else {address})
            references = self.inputs.owners(addresses, 0)
            for reference in references:
                opened = self.inputs.files.get(int(reference['file_address'], 16), {})
                mode = opened.get('access_mode')
                reference['access'] = {0: 'none', 1: 'read', 2: 'write', 3: 'read_write'}.get(
                    mode & 3 if mode is not None else None, 'unknown')
                reference['basis'] = 'same_open_file' if reference['file_address'] == key else 'same_vfs_inode'
            entry['current_fd_references'] = references
            entry['fd_owner_search_status'] = 'complete_in_acquired_fd_scope' if self.inputs.owner_index_complete else 'partial'
            entry['status'] = 'partial' if entry['errors'] or entry.get('path_status') == 'read_error' else 'read'
            self.files[key] = entry
        return self.files[key]

    def index_threads(self):
        users, by_task, candidates = defaultdict(lambda: defaultdict(list)), {}, []
        for pid, task in self.inputs.tasks.items():
            try:
                for thread, tid in self.inputs.threads(pid, task):
                    by_task[thread] = (pid, tid)
                    mm = self.value(thread, 'task_struct', 'mm')
                    if mm:
                        users[pid][mm].append(tid)
                    if self.value(thread, 'task_struct', 'ptrace'):
                        candidates.append((pid, tid, thread, self.value(thread, 'task_struct', 'parent')))
            except AnalysisError as exc:
                self.errors.append({'scope': 'thread_execution_index', 'pid': pid, 'error': str(exc)})
        for pid, tid, task, parent in candidates:
            tracer = by_task.get(parent)
            self.traces.append({'tracee_pid': pid, 'tracee_tid': tid,
                'tracer_pid': tracer[0] if tracer else None, 'tracer_tid': tracer[1] if tracer else None,
                'task_address': hex(task), 'tracer_task_address': hex(parent),
                'basis': 'task.ptrace_nonzero_and_parent_pointer',
                'status': 'observed' if tracer else 'tracer_not_in_acquired_task_index'})
        return users

    def space(self, mm, tids):
        out = {'mm_address': hex(mm), 'thread_ids': sorted(tids), 'executable_file': None,
               'mappings': [], 'errors': []}
        try:
            exe = self.value(mm, 'mm_struct', 'exe_file')
            if exe:
                self.file(exe)
                out['executable_file'] = hex(exe)
                out['executable_status'] = 'observed'
            else:
                out['executable_status'] = 'no_exe_file_reference'
        except AnalysisError as exc:
            out['errors'].append({'field': 'mm.exe_file', 'error': str(exc)})
            out['executable_status'] = 'unavailable'
        try:
            vdso = self.value(mm, 'mm_struct', 'context.vdso')
            out['vdso_address'] = hex(vdso) if vdso else None
            out['vdso_status'] = 'read'
        except AnalysisError as exc:
            vdso = None
            out['vdso_status'] = 'unavailable'
            out['errors'].append({'field': 'mm.context.vdso', 'error': str(exc)})
        meta = self.mapping(mm)
        out['vma_count'] = len(meta['vmas'])
        out['errors'].extend(meta['errors'])
        for vma in meta['vmas']:
            backing = self.file(vma['file']) if vma['file'] else {}
            if backing.get('status') == 'partial':
                out['errors'].append({'field': 'vma.vm_file', 'file_address': hex(vma['file']),
                                      'error': 'Backing file metadata or display path is incomplete'})
            # Keep all executable mappings and otherwise hidden unlinked-file
            # mappings, even when no page is present or no ordinary FD remains.
            if not vma['flags'] & 4 and not backing.get('unlinked'):
                continue
            from kernel_analyzer.relations.memory_context import mapping_permissions
            region = {'start': hex(vma['start']), 'end': hex(vma['end']),
                'flags': vma['flags'],
                'vma_address': hex(vma['address']), 'permissions': mapping_permissions(vma['flags']),
                'mapping_mode': 'shared' if vma['flags'] & 8 else 'private',
                'backing': 'file' if vma['file'] else 'anonymous'}
            if vma['file']:
                region['file_address'] = hex(vma['file'])
                region['file_page_offset'] = vma['file_page_offset']
            elif vdso and vma['start'] == vdso:
                region['role'] = 'kernel_vdso'
            region['review_reasons'] = review_reasons(region, backing)
            out['mappings'].append(region)
        referenced = [out['executable_file']] + [m.get('file_address') for m in out['mappings']]
        out['status'] = 'partial' if out['errors'] or any(
            self.files[f]['status'] == 'partial' for f in referenced if f) else 'read_in_supported_scope'
        return out

    def run(self, processes) -> StageResult:
        """Return execution patches, file artifacts and coverage; input is read-only."""
        result = collect_stage(processes, 'execution', self._populate)
        result['files'] = self.files
        return result

    def _populate(self, processes):
        started = time.perf_counter()
        users, spaces = self.index_threads(), {}
        for key, process in processes.items():
            if process.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                continue
            pid = int(key)
            current = []
            for mm, tids in sorted(users[pid].items()):
                if mm not in spaces:
                    spaces[mm] = self.space(mm, [])
                current.append({**spaces[mm], 'thread_ids': sorted(tids)})
            process['execution'] = {'status': 'partial' if any(s['status'] == 'partial' for s in current)
                or any(e['pid'] == pid for e in self.errors) else 'read_in_supported_scope',
                'address_spaces': current, 'ptrace_links': [t for t in self.traces
                    if pid in (t['tracer_pid'], t['tracee_pid'])]}
        self.seconds = time.perf_counter() - started
        return {'enabled': True, 'status': 'partial' if self.errors or any(
            p.get('execution', {}).get('status') == 'partial' for p in processes.values()) else 'read_in_supported_scope',
            'errors': self.errors, 'address_spaces': len(spaces), 'unique_backing_files': len(self.files)}


def present_execution(raw, files, owner):
    def backing(address):
        if not address:
            return None
        entry = files.get(address, {})
        value = {k: copy.deepcopy(entry[k]) for k in ('path', 'path_status',
            'inode', 'device', 'unlinked', 'status', 'fd_owner_search_status') if k in entry}
        value['current_fd_references'] = [{**owner(r['pid']), 'fds': r['fds'],
            'thread_ids': r.get('tids', []), 'access': r['access'], 'basis': r['basis']}
            for r in entry.get('current_fd_references', [])]
        return value
    out = {'status': raw['status'], 'address_spaces': [], 'ptrace_links': []}
    for space in raw['address_spaces']:
        view = {k: copy.deepcopy(space[k]) for k in ('thread_ids', 'executable_status', 'vma_count', 'vdso_status', 'status')}
        view['executable_file'] = backing(space['executable_file'])
        view['mappings'] = []
        for region in space['mappings']:
            item = {k: copy.deepcopy(v) for k, v in region.items() if k not in ('vma_address', 'file_address')}
            if region.get('file_address'):
                item['file'] = backing(region['file_address'])
            view['mappings'].append(item)
        if space['errors']:
            view['issue'] = '실행 파일 또는 매핑 정보 일부를 읽지 못했습니다.'
        out['address_spaces'].append(view)
    for link in raw['ptrace_links']:
        out['ptrace_links'].append({'tracee': owner(link['tracee_pid']), 'tracee_tid': link['tracee_tid'],
            'tracer': owner(link['tracer_pid']) if link['tracer_pid'] is not None else None,
            'tracer_tid': link['tracer_tid'], 'status': link['status'], 'basis': link['basis']})
    return out


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='execution'))
