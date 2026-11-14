"""Process IDs, cgroups, PodDump membership and thread catalog."""
from __future__ import annotations
import argparse
import base64
import bisect
import hashlib
import json
import mmap
import os
import re
import struct
import sys
import tempfile
import time
from kernel_analyzer.relations import kernel_io as identity
from kernel_analyzer.relations.kernel_io import (
    AnalysisError,
    KernelReader,
    PAIR,
    POD_PATTERN,
    CONTAINER_PATTERN,
    SCHEMA,
    CACHE_VERSION,
    KERNEL_IMAGE_BASE,
    U32,
    I32,
    U64,
    LIME_HEADER,
    COLUMNS,
    MissingBytes,
    file_identity,
    Cache,
    SparseLime,
    Layout,
    choose_isf,
    bootstrap,
)
from pathlib import Path
from typing import Any
from collections import defaultdict


# ---- Cgroup membership ----

class CgroupReader:
    def __init__(self, kernel: KernelReader):
        self.kernel = kernel
        self.layout = kernel.layout
        self.paths: dict[int, str] = {}
        self.css: dict[int, dict] = {}
        self.stats = {'css_cache_hits': 0, 'css_sets_decoded': 0,
                      'kernfs_nodes_decoded': 0, 'kernfs_cache_hits': 0}

    def path(self, node: int) -> str:
        if not node:
            raise AnalysisError('cgroup.kernfs_node is null')
        if node in self.paths:
            self.stats['kernfs_cache_hits'] += 1
            return self.paths[node]
        chain = []
        seen = set()
        current = node
        while current and current not in self.paths:
            if current in seen or len(seen) >= 64:
                raise AnalysisError('cgroup kernfs parent cycle or depth limit')
            seen.add(current)
            parent = self.kernel.field_pointer(current, 'kernfs_node', 'parent')
            if not parent:
                self.paths[current] = '/'
                break
            name_pointer = self.kernel.field_pointer(current, 'kernfs_node', 'name')
            name = self.kernel.cstring(name_pointer)
            if not name or '/' in name or any(ord(c) < 32 for c in name):
                raise AnalysisError(f'Invalid cgroup component at {current:#x}')
            chain.append((current, name))
            self.stats['kernfs_nodes_decoded'] += 1
            current = parent
        result = self.paths.get(current, '/')
        for pointer, name in reversed(chain):
            result = result.rstrip('/') + '/' + name
            if len(result) > 4096:
                raise AnalysisError('cgroup path exceeds 4096 characters')
            self.paths[pointer] = result
        return self.paths[node]

    @staticmethod
    def _normalize_pod_uid(raw: str) -> str:
        cleaned = raw.strip().replace('_', '-').lower()
        if len(cleaned) == 32 and '-' not in cleaned:
            return f'{cleaned[:8]}-{cleaned[8:12]}-{cleaned[12:16]}-{cleaned[16:20]}-{cleaned[20:]}'
        return cleaned

    @staticmethod
    def ids(paths: list[str]) -> tuple[str | None, str | None, list[str]]:
        containers, pods = set(), set()
        for path in paths:
            for raw_component in path.replace(':', '/').split('/'):
                component = raw_component.strip()
                if not component:
                    continue
                container = CONTAINER_PATTERN.fullmatch(component)
                pod = POD_PATTERN.search(component)
                if container:
                    containers.add(container[1].lower())
                if pod:
                    pods.add(CgroupReader._normalize_pod_uid(pod[1]))
        errors = []
        if len(containers) > 1:
            errors.append('Ambiguous container IDs in captured cgroup paths')
        if len(pods) > 1:
            errors.append('Ambiguous Pod UIDs in captured cgroup paths')
        return (next(iter(containers)) if len(containers) == 1 else None,
                next(iter(pods)) if len(pods) == 1 else None, errors)

    def resolve(self, pointer: int) -> dict:
        if pointer in self.css:
            self.stats['css_cache_hits'] += 1
            return self.css[pointer]
        self.stats['css_sets_decoded'] += 1
        paths, errors, groups = [], [], set()

        def add(group: int) -> None:
            if not group or group in groups:
                return
            groups.add(group)
            try:
                node = self.kernel.field_pointer(group, 'cgroup', 'kn')
                path = self.path(node)
                if path not in paths:
                    paths.append(path)
            except AnalysisError as exc:
                errors.append(str(exc))

        if not pointer:
            errors.append('task_struct.cgroups is null')
        else:
            try:
                if self.layout.has('css_set', 'dfl_cgrp'):
                    add(self.kernel.field_pointer(pointer, 'css_set', 'dfl_cgrp'))
                # cgrp_links includes both the default hierarchy and v1 hierarchies.
                if self.layout.has('css_set', 'cgrp_links'):
                    if not self.layout.has('cgrp_cset_link', 'cgrp_link'):
                        raise AnalysisError('cgrp_cset_link layout is unsupported')
                    head = pointer + self.layout.off('css_set', 'cgrp_links')
                    current = self.kernel.u64(head)
                    seen = set()
                    previous = head
                    while current != head:
                        if current in seen or len(seen) >= 64:
                            raise AnalysisError('cgroup hierarchy list cycle or limit')
                        seen.add(current)
                        forward, backward = self.kernel.unpack(current, PAIR)
                        if backward != previous:
                            raise AnalysisError('cgroup hierarchy backlink mismatch')
                        link = current - self.layout.off('cgrp_cset_link', 'cgrp_link')
                        if self.layout.has('cgrp_cset_link', 'cset') and self.kernel.field_pointer(
                                link, 'cgrp_cset_link', 'cset') != pointer:
                            raise AnalysisError('cgroup link points to a different css_set')
                        add(self.kernel.field_pointer(link, 'cgrp_cset_link', 'cgrp'))
                        previous, current = current, forward
                    if self.kernel.u64(head + 8) != previous:
                        raise AnalysisError('cgroup hierarchy tail mismatch')
            except AnalysisError as exc:
                errors.append(str(exc))
        if not paths and not errors:
            errors.append('No readable cgroup hierarchy')
        container, pod, conflicts = self.ids(paths)
        errors.extend(conflicts)
        result = {'cgroup': paths, 'container_id': container, 'pod_uid': pod,
                  'errors': errors}
        self.css[pointer] = result
        return result


# ---- Process identity ----
#!/usr/bin/env python3


class ProcessAnalyzer:
    def __init__(self, kernel: KernelReader, max_tasks: int = 1_000_000):
        self.kernel, self.layout = kernel, kernel.layout
        self.max_tasks = max_tasks
        self.cgroups = CgroupReader(kernel)
        self.errors: list[dict] = []
        self.parent_pids: dict[int, int] = {kernel.init_virtual: 0}
        self.namespace_levels: dict[int, int] = {}
        self.namespace_inums: dict[int, int] = {}

    def pid_namespace(self, pointer: int, host_pid: int) -> tuple[int, int]:
        if not pointer:
            raise AnalysisError('task_struct.thread_pid is null')
        level = self.kernel.unpack(pointer + self.layout.off('pid', 'level'), U32)[0]
        if level > 32:
            raise AnalysisError(f'Invalid PID namespace level {level}')
        numbers = pointer + self.layout.off('pid', 'numbers')
        nr_offset = self.layout.off('upid', 'nr')
        if self.kernel.i32(numbers + nr_offset) != host_pid:
            raise AnalysisError('pid.numbers[0].nr does not match host_pid')
        current = numbers + level * self.layout.data['sizes']['upid']
        nr = self.kernel.i32(current + nr_offset)
        ns = self.kernel.u64(current + self.layout.off('upid', 'ns'))
        if ns not in self.namespace_levels:
            self.namespace_levels[ns] = self.kernel.unpack(
                ns + self.layout.off('pid_namespace', 'level'), U32)[0]
        if self.namespace_levels[ns] != level or nr <= 0:
            raise AnalysisError('PID namespace level or number is inconsistent')
        return nr, ns

    def namespace_inum(self, namespace: int) -> int:
        if namespace not in self.namespace_inums:
            common = namespace + self.layout.off('pid_namespace', 'ns')
            inum = self.kernel.unpack(common + self.layout.off('ns_common', 'inum'), U32)[0]
            if not inum:
                raise AnalysisError('PID namespace inum is zero')
            self.namespace_inums[namespace] = inum
        return self.namespace_inums[namespace]

    def analyze(self, pids: list[int] | None = None) -> dict:
        self.errors = []
        wanted = set(pids) if pids is not None else None
        head = self.kernel.head
        seen: set[int] = set()
        selected: dict[int, dict] = {}
        all_pids: dict[int, int] = {}
        closed = False
        tasks_offset = self.layout.off('task_struct', 'tasks')
        # Forward is the normal single pass. Reverse is only attempted after a
        # broken forward traversal; its results always retain partial status.
        for direction in (0, 1):
            current = self.kernel.unpack(head, PAIR)[direction]
            previous = head
            local_seen = set()
            while current != head:
                if current in local_seen or len(seen) >= self.max_tasks:
                    self.errors.append({'kind': 'task_list', 'message': 'Task list cycle or limit',
                                        'address': hex(current)})
                    break
                local_seen.add(current)
                try:
                    links = self.kernel.unpack(current, PAIR)
                except AnalysisError as exc:
                    self.errors.append({'kind': 'task_list', 'message': str(exc),
                                        'address': hex(current)})
                    break
                if links[1 - direction] != previous:
                    self.errors.append({'kind': 'task_list', 'message': 'Task list backlink mismatch',
                                        'address': hex(current)})
                if current not in seen:
                    seen.add(current)
                    task = current - tasks_offset
                    try:
                        pid = self.kernel.i32(task + self.layout.off('task_struct', 'pid'))
                        tgid = self.kernel.i32(task + self.layout.off('task_struct', 'tgid'))
                        if pid <= 0 or pid != tgid:
                            raise AnalysisError('Task is not a valid process leader')
                        if pid in all_pids and all_pids[pid] != task:
                            raise AnalysisError(f'Duplicate host PID {pid}')
                        all_pids[pid] = task
                        self.parent_pids[task] = tgid
                        if wanted is None or pid in wanted:
                            selected[task] = self.extract(task, pid)
                    except AnalysisError as exc:
                        self.errors.append({'kind': 'task', 'message': str(exc),
                                            'address': hex(task)})
                previous, current = current, links[direction]
            else:
                if self.kernel.unpack(head, PAIR)[1 - direction] != previous:
                    self.errors.append({'kind': 'task_list', 'message': 'List tail mismatch'})
                closed = True
                break
            # A second pass is a recovery, never a claim of complete enumeration.
        records, evidence = [], []
        for task, item in selected.items():
            record, detail = item['record'], item['evidence']
            parent = detail.pop('_parent', None)
            if parent is not None:
                try:
                    if parent not in self.parent_pids:
                        self.parent_pids[parent] = self.kernel.i32(
                            parent + self.layout.off('task_struct', 'tgid'))
                    record['host_ppid'] = self.parent_pids[parent]
                    if record['host_ppid'] < 0:
                        raise AnalysisError('Negative parent TGID')
                    detail['field_status']['host_ppid'] = 'read'
                except AnalysisError as exc:
                    record['host_ppid'] = None
                    detail['field_status']['host_ppid'] = 'read_error'
                    detail['errors'].append(str(exc))
            records.append(record)
            evidence.append(detail)
        paired = sorted(zip(records, evidence), key=lambda pair: pair[0]['host_pid'])
        records = [pair[0] for pair in paired]
        evidence = [pair[1] for pair in paired]
        missing = sorted(wanted - {record['host_pid'] for record in records}) if wanted else []
        partial = not closed or bool(self.errors) or bool(missing) or any(d['errors'] for d in evidence)
        return {'schema_version': SCHEMA, 'status': 'partial' if partial else 'complete',
                'scope': 'process leaders reachable through init_task.tasks; excludes PID 0; '
                         'not a hidden-process scan or full-RAM completeness claim',
                'task_list_closed': closed, 'tasks_walked': len(seen),
                'requested_pids': sorted(wanted) if wanted is not None else None,
                'not_found_in_walk': missing, 'records': records, 'evidence': evidence,
                'errors': self.errors, 'cgroup_stats': self.cgroups.stats}

    def extract(self, task: int, pid: int) -> dict:
        record = dict.fromkeys(COLUMNS)
        record['host_pid'] = pid
        detail = {'host_pid': pid, 'task_address': hex(task),
                  'field_status': {'host_pid': 'read'}, 'errors': []}

        def attempt(name: str, operation) -> None:
            try:
                record[name] = operation()
                detail['field_status'][name] = 'read'
            except AnalysisError as exc:
                detail['field_status'][name] = 'read_error'
                detail['errors'].append(f'{name}: {exc}')

        def process_name() -> str:
            size = self.layout.fields['task_struct.comm']['type']['count']
            if not 1 <= size <= 256:
                raise AnalysisError('Invalid task comm size')
            value = self.kernel.read(task + self.layout.off('task_struct', 'comm'), size)
            detail['process_name_bytes_hex'] = value.hex()
            try:
                text = value.split(b'\0', 1)[0].decode('utf-8')
            except UnicodeDecodeError as exc:
                raise AnalysisError('Process comm contains non-UTF-8 bytes') from exc
            return text

        attempt('process_name', process_name)
        try:
            detail['_parent'] = self.kernel.field_pointer(task, 'task_struct', 'real_parent')
        except AnalysisError as exc:
            detail['field_status']['host_ppid'] = 'read_error'
            detail['errors'].append(f'host_ppid: {exc}')
        try:
            namespace_pid, namespace = self.pid_namespace(
                self.kernel.field_pointer(task, 'task_struct', 'thread_pid'), pid)
            record['namespace_pid'] = namespace_pid
            detail['field_status']['namespace_pid'] = 'read'
            detail['pid_namespace_address'] = hex(namespace)
            attempt('pid_namespace_inum', lambda: self.namespace_inum(namespace))
        except AnalysisError as exc:
            detail['field_status']['namespace_pid'] = 'read_error'
            detail['field_status']['pid_namespace_inum'] = 'namespace_unresolved'
            detail['errors'].append(f'namespace_pid: {exc}')
        try:
            result = self.cgroups.resolve(self.kernel.field_pointer(task, 'task_struct', 'cgroups'))
            for name in ('container_id', 'pod_uid', 'cgroup'):
                record[name] = result[name]
                detail['field_status'][name] = (
                    'partial' if result['errors'] else
                    'read' if result[name] else 'not_present_in_supported_cgroup_names')
            detail['errors'].extend(result['errors'])
        except AnalysisError as exc:
            for name in ('container_id', 'pod_uid', 'cgroup'):
                detail['field_status'][name] = 'read_error'
            detail['errors'].append(f'cgroup: {exc}')
        boot_field=next((name for name in ('start_boottime','real_start_time')
                         if self.layout.has('task_struct',name)),None)
        if boot_field:
            try:
                detail['start_boottime_ns'] = self.kernel.u64(
                    task + self.layout.off('task_struct', boot_field))
                detail['start_boottime_field'] = boot_field
            except AnalysisError as exc:
                detail['errors'].append(f'start_boottime: {exc}')
        return {'record': record, 'evidence': detail}


def analyze_dump(dump_path: str | Path, symbol_path: str | Path,
                 pids: list[int] | None = None, cache_dir: str | Path | None = None,
                 max_tasks: int = 1_000_000) -> dict:
    """Shared Python API. None means all process leaders; [] means no targets.

    The caller owns input selection and any Core-to-kernel identity comparison.
    This function never deletes or modifies an input.
    """
    started = time.perf_counter()
    if max_tasks <= 0:
        raise AnalysisError('max_tasks must be positive')
    dump = Path(dump_path).resolve()
    if pids is not None and any(pid <= 0 for pid in pids):
        raise AnalysisError('Host PID arguments must be positive integers')
    manifest_path = dump.parent / 'manifest.json'
    manifest = json.loads(manifest_path.read_bytes()) if manifest_path.is_file() else None
    if manifest and manifest.get('artifact') not in (None, dump.name):
        raise AnalysisError('Adjacent manifest refers to a different artifact')
    if manifest and manifest.get('file_bytes', dump.stat().st_size) != dump.stat().st_size:
        raise AnalysisError('Dump size differs from adjacent manifest')
    cache = Cache(Path(cache_dir) if cache_dir is not None else None)
    isf_path = choose_isf(Path(symbol_path).resolve(), manifest)
    layout, layout_cached = Layout.load(isf_path, cache)
    loaded = time.perf_counter()
    input_identity = file_identity(dump)
    bootstrap_identity = {'dump': input_identity, 'isf': file_identity(isf_path)}
    memory = SparseLime(dump)
    try:
        indexed = time.perf_counter()
        kernel, bootstrap_cached = bootstrap(memory, layout, cache, bootstrap_identity)
        source = (manifest or {}).get('source', {})
        # Metadata is a cross-check, not the authority for structure values.
        if source.get('kernel_banner') and source['kernel_banner'].strip() != layout.banner.rstrip(b'\0').decode().strip():
            raise AnalysisError('Manifest and captured kernel banner disagree')
        if 'page_offset_base' in source and source['page_offset_base'] != kernel.direct_base:
            raise AnalysisError('Manifest and captured direct mapping base disagree')
        for name, address in source.get('symbols', {}).items():
            if name in layout.symbols and layout.symbols[name] + kernel.slide != address:
                raise AnalysisError(f'Manifest and captured symbol address disagree: {name}')
        bootstrapped = time.perf_counter()
        analyzer = ProcessAnalyzer(kernel, max_tasks)
        result = analyzer.analyze(pids)
        analyzed = time.perf_counter()
        if file_identity(dump) != input_identity:
            raise AnalysisError('Input changed during analysis')
        result['input'] = {**input_identity, 'isf': str(isf_path),
                           'manifest': str(manifest_path) if manifest else None,
                           'manifest_scope': (manifest or {}).get('scope'),
                           'manifest_hash_verified': False}
        result['kernel'] = {'banner': layout.banner.rstrip(b'\0').decode().strip(),
                            'slide': hex(kernel.slide), 'phys_base': hex(kernel.phys_base),
                            'page_offset_base': hex(kernel.direct_base),
                            'init_task': hex(kernel.init_virtual)}
        result['stats'] = {'isf_cache_hit': layout_cached, 'bootstrap_cache_hit': bootstrap_cached,
                           'lime_extents': len(memory.ranges), **memory.stats,
                           'seconds': {'symbols': loaded - started, 'index': indexed - loaded,
                                       'bootstrap': bootstrapped - indexed,
                                       'processes': analyzed - bootstrapped,
                                       'total': analyzed - started}}
        result['warnings'] = cache.warnings
        return result
    finally:
        memory.close()


def render_table(records: list[dict]) -> str:
    def display(value: Any) -> str:
        if value is None:
            return '-'
        if isinstance(value, list):
            return ' | '.join(value) or '-'
        return ''.join(c if c.isprintable() else f'\\x{ord(c):02x}' for c in str(value))

    rows = [[display(record[column]) for column in COLUMNS] for record in records]
    widths = [max([len(name)] + [len(row[i]) for row in rows]) for i, name in enumerate(COLUMNS)]
    line = lambda row: '  '.join(value.ljust(width) for value, width in zip(row, widths)).rstrip()
    return '\n'.join([line(COLUMNS), line(['-' * width for width in widths]), *map(line, rows)])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('-s', '--symbols', required=True, type=Path, help='ISF file or symbol directory')
    parser.add_argument('-f', '--file', required=True, type=Path, help='KernelDump LiME file')
    target = parser.add_mutually_exclusive_group()
    target.add_argument('--pid', nargs='+', type=int, help='Host process IDs (TGIDs)')
    target.add_argument('--all', action='store_true', help='All listed process leaders (default)')
    parser.add_argument('--format', choices=('table', 'json'), default='table')
    parser.add_argument('--stats', action='store_true', help='Print timings and counters to stderr')
    parser.add_argument('--no-cache', action='store_true', help='Disable persistent metadata caches')
    parser.add_argument('--cache-dir', type=Path, default=Path(tempfile.gettempdir()) / 'kkudrok_process_identity')
    parser.add_argument('--max-tasks', type=int, default=1_000_000)
    args = parser.parse_args(argv)
    if args.max_tasks <= 0:
        parser.error('--max-tasks must be positive')
    try:
        result = analyze_dump(args.file, args.symbols, args.pid,
                              None if args.no_cache else args.cache_dir, args.max_tasks)
        if args.format == 'json':
            print(json.dumps(result, ensure_ascii=True, indent=2))
        else:
            print(render_table(result['records']))
        for warning in result['warnings']:
            print(f'WARNING: {warning}', file=sys.stderr)
        if result['status'] != 'complete':
            print('PARTIAL: inspect --format json for per-field evidence and errors. '
                  f"not_found_in_walk={result['not_found_in_walk']}; "
                  f"list_errors={len(result['errors'])}; "
                  f"process_errors={sum(bool(d['errors']) for d in result['evidence'])}", file=sys.stderr)
        if args.stats:
            print(json.dumps({'stats': result['stats'], 'cgroup_stats': result['cgroup_stats'],
                              'tasks_walked': result['tasks_walked'],
                              'records': len(result['records'])}), file=sys.stderr)
        return 0 if result['status'] == 'complete' else 2
    except (AnalysisError, OSError, ValueError, KeyError, struct.error) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


# ---- PodDump acquisition records ----

def load_manifests(paths):
    """Read real PodDump schema 2. A directory selects nested manifest.json files."""
    sources, targets = [], defaultdict(list)
    expanded = []
    for path in paths:
        path = Path(path).resolve()
        expanded.extend(sorted(path.rglob('manifest.json')) if path.is_dir() else [path])
    for path in sorted(set(expanded)):
        raw = path.read_bytes()
        data = json.loads(raw)
        is_poddump = (
            data.get('tool', '').lower() == 'poddump'
            or str(data.get('format', '')).startswith('PodDump')
        )
        if not is_poddump:
            if len(expanded) == 1:
                raise AnalysisError(f'Not a PodDump manifest: {path}')
            continue
        processes = data.get('processes') if isinstance(data.get('processes'), list) else data.get('dumps')
        if not isinstance(processes, list):
            raise AnalysisError(f'Unsupported PodDump schema: {path}')
        source = {'path': str(path), 'sha256': hashlib.sha256(raw).hexdigest(),
                  'node': data.get('node'), 'boot_id': data.get('boot_id'),
                  'pod_uid': data.get('pod_uid'), 'begin_ns': data.get('begin_ns'),
                  'end_ns': data.get('end_ns'), 'version': data.get('version')}
        sources.append(source)
        for process in processes:
            item = process.get('identity') if isinstance(process.get('identity'), dict) else process
            pid = item.get('pid', item.get('host_pid'))
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                raise AnalysisError(f'Invalid host PID in {path}')
            norm_identity = {
                **item,
                'pid': pid,
                'starttime': item.get('starttime', item.get('starttime_ticks')),
            }
            targets[pid].append({'manifest': str(path), 'identity': norm_identity,
                                 'status': process.get('status', 'ok'),
                                 'file': process.get('file', process.get('core_file')),
                                 'node': source['node'], 'boot_id': source['boot_id'],
                                 'pod_uid': source['pod_uid'],
                                 'thread_identities': process.get('details', {}).get('thread_identities', [])})
    if not sources:
        raise AnalysisError('No PodDump manifests found')
    return sources, dict(targets)


def match_manifest(record, evidence, inputs, kernel_source, ticks):
    matches = []
    for item in inputs:
        checks, conflicts, unknown = {}, [], []
        expected = item['identity']
        pairs = {'boot_id': (item.get('boot_id'), kernel_source.get('boot_id')),
                 'node': (item.get('node'), kernel_source.get('node')),
                 'pod_uid': (item.get('pod_uid'), record.get('pod_uid')),
                 'container_id': (expected.get('container_id'), record.get('container_id')),
                 'starttime_ticks': (expected.get('starttime'),
                                     evidence.get('start_boottime_ns', -1) * ticks // 1_000_000_000
                                     if evidence.get('start_boottime_ns') is not None else None)}
        for name, (wanted, observed) in pairs.items():
            if wanted is None or observed is None or wanted == '' or observed == '':
                checks[name] = 'unverified'
                unknown.append(name)
            else:
                equal = str(wanted) == str(observed)
                checks[name] = 'match' if equal else 'mismatch'
                if not equal:
                    conflicts.append(name)
        # Empty container fields are not positive identity evidence.
        status = 'conflict' if conflicts else 'matched' if not unknown else 'unverified'
        matches.append({**item, 'match_status': status, 'checks': checks,
                        'conflicts': conflicts, 'unverified_fields': unknown})
    return matches


def acquisition_metadata(dump, cache):
    """Bind an adjacent acquisition record to this dump, including moved bundles."""
    manifest = dump.parent / 'manifest.json'
    if manifest.is_file():
        data = json.loads(manifest.read_bytes())
        expected = data.get('lime_sha256')
        if expected is None:
            return data, manifest, False
        record = manifest
    else:
        record = dump.parent / 'collection.json'
        if not record.is_file():
            return {}, None, False
        data = json.loads(record.read_bytes())
        expected = data.get('kernel_sha256')
    if not isinstance(expected, str) or len(expected) != 64:
        raise AnalysisError('Collection record has no usable kernel SHA-256')
    try:
        int(expected, 16)
    except ValueError as exc:
        raise AnalysisError('Invalid kernel SHA-256 in collection record') from exc
    before = identity.file_identity(dump)
    if 'file_bytes' in data and before['size'] != data['file_bytes']:
        raise AnalysisError('Dump size differs from collection record; refusing process attribution')
    key = {'dump': before, 'sha256': expected.lower()}
    cached = cache.get('verified_payload', key)
    verified = True
    if not cached or cached.get('sha256') != expected.lower():
        if os.environ.get('KKUDROK_SKIP_HASH_VERIFY', '').lower() in ('1', 'true', 'yes'):
            verified = False
        else:
            digest = hashlib.sha256()
            with dump.open('rb') as stream:
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    digest.update(block)
            if identity.file_identity(dump) != before:
                raise AnalysisError('Dump changed while verifying collection record')
            if digest.hexdigest() != expected.lower():
                raise AnalysisError('Dump SHA-256 differs from collection record; refusing process attribution')
            cache.put('verified_payload', key, {'sha256': digest.hexdigest()})
    if data.get('boot_id_after', data.get('boot_id')) != data.get('boot_id'):
        raise AnalysisError('Collection crosses different boot IDs')
    if record == manifest:
        return data, manifest, verified
    return {'artifact': dump.name, 'file_bytes': before['size'],
            'lime_sha256': expected.lower(),
            'source': {'node': data.get('node'), 'boot_id': data.get('boot_id')},
            'metadata_origin': 'verified_collection_record'}, record, verified


# ---- Tasks and threads ----

class TaskCatalog:
    def __init__(self, reader, process_result, max_tasks=1_000_000):
        self.r, self.l, self.max_tasks = reader, reader.layout, max_tasks
        self.identities = {p['host_pid']: p for p in process_result['records']}
        self.evidence = {p['host_pid']: p for p in process_result['evidence']}
        self.tasks = {pid: int(e['task_address'], 16) for pid, e in self.evidence.items()}
        self.complete = process_result['task_list_closed'] and not process_result['errors']

    def threads(self, pid, task):
        r, l = self.r, self.l
        yield task, pid
        signal = r.value(task, 'task_struct', 'signal')
        if not signal:
            return
        head = signal + l.off('signal_struct', 'thread_head')
        current = r.uint(head)
        seen, previous = set(), head
        while current != head:
            if not current or current in seen or len(seen) >= self.max_tasks:
                raise AnalysisError('Thread list cycle/limit/null')
            seen.add(current)
            next_node, backward = struct.unpack('<QQ', r.read(current, 16))
            if backward != previous:
                raise AnalysisError('Thread list backlink mismatch')
            thread = current - l.off('task_struct', 'thread_node')
            if thread != task:
                tid = self.r.base.i32(thread + self.r.base.layout.off('task_struct', 'pid'))
                tgid = self.r.base.i32(thread + self.r.base.layout.off('task_struct', 'tgid'))
                if tid <= 0 or tgid != pid:
                    raise AnalysisError('Thread PID/TGID mismatch')
                yield thread, tid
            previous, current = current, next_node
        if r.uint(head + 8) != previous:
            raise AnalysisError('Thread list closing backlink mismatch')


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='identity'))
