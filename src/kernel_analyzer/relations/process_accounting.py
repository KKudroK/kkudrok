"""Kernel-resident process I/O accounting, CPU/faults, loginuid, and FD f_cred lineage.

Provides per-process cumulative I/O metrics (task_struct.ioac), CPU times and page
faults, audit loginuid/sessionid, and per-FD file.f_cred vs task_struct.cred privilege
delegation lineage across Linux 4.18 through 7.0.
"""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf

import gzip
import json
import lzma
import time
from typing import Any

from kernel_analyzer.relations.analysis_contracts import StageResult, collect_stage
from kernel_analyzer.relations.kernel_io import AnalysisError, file_identity

LAYOUT_VERSION = 1

FIELDS = {
    'task_struct': (
        'pid tgid comm utime stime min_flt maj_flt loginuid.val sessionid '
        'ioac.rchar ioac.wchar ioac.syscr ioac.syscw ioac.read_bytes ioac.write_bytes ioac.cancelled_write_bytes '
        'cred real_cred files'
    ),
    'cred': (
        'uid.val gid.val suid.val sgid.val euid.val egid.val fsuid.val fsgid.val '
        'securebits cap_inheritable.val cap_permitted.val cap_effective.val cap_bset.val cap_ambient.val '
        'cap_inheritable.cap cap_permitted.cap cap_effective.cap cap_bset.cap cap_ambient.cap user_ns'
    ),
    'user_namespace': 'ns.inum',
    'file': 'f_cred f_mode f_flags f_pos f_inode f_path',
}


class AccountingLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': file_identity(path), 'accounting_layout': LAYOUT_VERSION}
        data = cache.get('accounting_isf', key)
        if data:
            return compiler(data), True
        result = compile_isf(path, lambda raw: compiler.compile(raw, FIELDS, ()))
        cache.put('accounting_isf', key, result.data)
        return result, False


def read_capability_mask(reader, layout, cred_ptr: int, field_base: str) -> int | None:
    """Read a capability bitmask across Linux 4.18..6.2 (u32 cap[2]) and 6.3+ (u64 val)."""
    val_field = f'{field_base}.val'
    if layout.has('cred', val_field):
        desc = layout.field('cred', val_field)
        return reader.uint(cred_ptr + desc['offset'], desc['size'])
    cap_field = f'{field_base}.cap'
    if layout.has('cred', cap_field):
        desc = layout.field('cred', cap_field)
        size = min(8, desc['size'])
        return reader.uint(cred_ptr + desc['offset'], size)
    return None


def decode_cred_record(reader, layout, cred_ptr: int) -> dict[str, Any] | None:
    if not cred_ptr:
        return None
    out: dict[str, Any] = {'cred_address': hex(cred_ptr)}
    for label, field in (
        ('uid', 'uid.val'), ('gid', 'gid.val'),
        ('suid', 'suid.val'), ('sgid', 'sgid.val'),
        ('euid', 'euid.val'), ('egid', 'egid.val'),
        ('fsuid', 'fsuid.val'), ('fsgid', 'fsgid.val'),
        ('securebits', 'securebits'),
    ):
        if layout.has('cred', field):
            desc = layout.field('cred', field)
            out[label] = reader.uint(cred_ptr + desc['offset'], desc['size'])
    for cap_name in ('cap_effective', 'cap_permitted', 'cap_inheritable', 'cap_bset', 'cap_ambient'):
        mask = read_capability_mask(reader, layout, cred_ptr, cap_name)
        if mask is not None:
            out[cap_name] = hex(mask)
    if layout.has('cred', 'user_ns'):
        user_ns = reader.uint(cred_ptr + layout.off('cred', 'user_ns'), 8)
        out['user_namespace_address'] = hex(user_ns) if user_ns else None
        if user_ns and layout.has('user_namespace', 'ns.inum'):
            desc = layout.field('user_namespace', 'ns.inum')
            out['user_namespace_inum'] = reader.uint(user_ns + desc['offset'], desc['size'])
    return out


class ProcessAccounting:
    """Extract kernel-resident I/O accounting, CPU/faults, loginuid, and FD f_cred lineage."""

    def __init__(self, reader, layout, tasks, tables, process_tables, files, path_lookup):
        self.r = reader
        self.l = layout
        self.tasks = tasks
        self.tables = tables
        self.process_tables = process_tables
        self.files = files
        self.path_lookup = path_lookup
        self.errors: list[dict[str, Any]] = []
        self.seconds = 0.0

    def _scalar(self, addr: int, typ: str, field: str) -> int | None:
        if not self.l.has(typ, field):
            return None
        desc = self.l.field(typ, field)
        if not 1 <= desc['size'] <= 8:
            return None
        val = self.r.uint(addr + desc['offset'], desc['size'])
        if desc['kind'] == 'bitfield':
            val = (val >> desc['bit_position']) & ((1 << desc['bit_length']) - 1)
        return val

    def decode_task(self, pid: int, task: int) -> dict[str, Any]:
        out: dict[str, Any] = {
            'status': 'read',
            'io_accounting': {},
            'cpu_and_faults': {},
            'audit_login_context': {},
            'credentials': None,
            'real_credentials': None,
            'fd_credential_lineage': [],
            'privilege_mismatch_fds': [],
            'errors': [],
        }
        try:
            for out_key, field in (
                ('rchar_bytes', 'ioac.rchar'),
                ('wchar_bytes', 'ioac.wchar'),
                ('syscr_calls', 'ioac.syscr'),
                ('syscw_calls', 'ioac.syscw'),
                ('storage_read_bytes', 'ioac.read_bytes'),
                ('storage_write_bytes', 'ioac.write_bytes'),
                ('cancelled_write_bytes', 'ioac.cancelled_write_bytes'),
            ):
                val = self._scalar(task, 'task_struct', field)
                if val is not None:
                    out['io_accounting'][out_key] = val

            for out_key, field in (
                ('utime_ns', 'utime'),
                ('stime_ns', 'stime'),
                ('minor_page_faults', 'min_flt'),
                ('major_page_faults', 'maj_flt'),
            ):
                val = self._scalar(task, 'task_struct', field)
                if val is not None:
                    out['cpu_and_faults'][out_key] = val

            loginuid = self._scalar(task, 'task_struct', 'loginuid.val')
            sessionid = self._scalar(task, 'task_struct', 'sessionid')
            if loginuid is not None:
                out['audit_login_context']['loginuid'] = None if loginuid == 0xFFFFFFFF else loginuid
                out['audit_login_context']['loginuid_raw'] = loginuid
            if sessionid is not None:
                out['audit_login_context']['sessionid'] = None if sessionid == 0xFFFFFFFF else sessionid
                out['audit_login_context']['sessionid_raw'] = sessionid

            cred_ptr = self._scalar(task, 'task_struct', 'cred')
            real_cred_ptr = self._scalar(task, 'task_struct', 'real_cred')
            task_cred = decode_cred_record(self.r, self.l, cred_ptr) if cred_ptr else None
            real_cred = (
                task_cred if real_cred_ptr == cred_ptr
                else decode_cred_record(self.r, self.l, real_cred_ptr) if real_cred_ptr else None
            )
            out['credentials'] = task_cred
            out['real_credentials'] = real_cred

            if self.l.has('file', 'f_cred'):
                seen_fds: set[tuple[int, int]] = set()
                for table in sorted(self.process_tables.get(pid, ())):
                    for fd_num, file_addr in self.tables.get(table, {}).get('entries', ()):
                        if (fd_num, file_addr) in seen_fds:
                            continue
                        seen_fds.add((fd_num, file_addr))
                        try:
                            f_cred_ptr = self._scalar(file_addr, 'file', 'f_cred')
                            f_cred = decode_cred_record(self.r, self.l, f_cred_ptr) if f_cred_ptr else None
                            fmeta = self.files.get(file_addr, {})
                            path_str = fmeta.get('path')
                            if path_str is None and fmeta.get('kind') not in ('socket', 'pipe') and self.path_lookup:
                                path_str = self.path_lookup(file_addr).get('path')
                            mismatch = bool(
                                task_cred and f_cred and (
                                    task_cred.get('euid') != f_cred.get('euid')
                                    or task_cred.get('uid') != f_cred.get('uid')
                                    or task_cred.get('cap_effective') != f_cred.get('cap_effective')
                                )
                            )
                            item = {
                                'fd': fd_num,
                                'file_address': hex(file_addr),
                                'kind': fmeta.get('kind'),
                                'path': path_str,
                                'task_uid': task_cred.get('uid') if task_cred else None,
                                'task_euid': task_cred.get('euid') if task_cred else None,
                                'file_f_cred_address': f_cred.get('cred_address') if f_cred else None,
                                'file_f_cred_uid': f_cred.get('uid') if f_cred else None,
                                'file_f_cred_euid': f_cred.get('euid') if f_cred else None,
                                'file_f_cred_cap_effective': f_cred.get('cap_effective') if f_cred else None,
                                'privilege_mismatch': mismatch,
                            }
                            out['fd_credential_lineage'].append(item)
                            if mismatch:
                                out['privilege_mismatch_fds'].append(item)
                        except AnalysisError as exc:
                            out['errors'].append({'fd': fd_num, 'file_address': hex(file_addr), 'error': str(exc)})
        except AnalysisError as exc:
            out['errors'].append({'scope': 'task_accounting', 'error': str(exc)})
        if out['errors']:
            out['status'] = 'partial'
            self.errors.extend({'pid': pid, **e} for e in out['errors'])
        return out

    def run(self, processes) -> StageResult:
        return collect_stage(processes, 'accounting', self._populate)

    def _populate(self, processes):
        started = time.perf_counter()
        mismatch_count = 0
        for key, process in processes.items():
            if process.get('status') in ('manifest_identity_unverified', 'not_found_in_task_walk'):
                continue
            pid = int(key)
            task = self.tasks.get(pid)
            if not task:
                continue
            acct = self.decode_task(pid, task)
            mismatch_count += len(acct.get('privilege_mismatch_fds', ()))
            process['accounting'] = acct
        self.seconds = time.perf_counter() - started
        return {
            'enabled': True,
            'status': 'partial' if self.errors else 'read_in_supported_scope',
            'processes_analyzed': len(processes),
            'privilege_mismatch_fds_count': mismatch_count,
            'errors': self.errors,
            'seconds': self.seconds,
        }
