"""Kernel-guided non-runtime process memory inspection ('process peek').

Uses kernel structures (task_struct, mm_struct, vm_area_struct, cred, seccomp,
and saved pt_regs on the kernel stack) as authoritative anchors to selectively
peek into user-space process memory:
  1. Launch & execution identity: mm.exe_file, mm.saved_auxv (AT_ENTRY, AT_BASE,
     AT_EXECFN, AT_SECURE), mm.arg_start..arg_end (argv), mm.env_start..env_end
     (environ with automatic secret masking and loader-hijack detection).
  2. Thread user execution context: saved user RIP VMA + surrounding machine
     instructions, saved user RSP top-of-stack return-address candidates into
     executable VMAs, and active syscall user-pointer buffer/path peeks.
  3. Dual-source reading with strict provenance: tries KernelDump user pages
     first (source='kernel_dump') and optionally falls back to a verified
     PodDump ELF Core (source='poddump_core') when user pages were excluded by
     KernelDump collection policy.
"""
from __future__ import annotations

from kernel_analyzer.common.limits import PEEK_LIMITS, add_limits, selected
import argparse
import hashlib
import json
from pathlib import Path
import posixpath
import re
import struct
import sys
from typing import Any

from kernel_analyzer.common.core_reader import CoreIndex, CoreProcessEntry
from kernel_analyzer.common.provenance import resolve_case_paths
from kernel_analyzer.common.output import write_text_new
from kernel_analyzer.forensics.isolation import decode_notable_caps
from kernel_analyzer.forensics.shared import (
    address_space_groups,
    FD_FIELDS, Issues, PATH_FIELDS, SYMBOLS, find_task,
    merge_fields, open_capture, path_name, source_metadata, task_threads,
)
from kernel_analyzer.relations.analysis_contracts import SYSCALLS
from kernel_analyzer.relations.kernel_io import AnalysisError
from kernel_analyzer.relations.memory_context import MEMORY_FIELDS, walk_vma_ranges, walk_user_pages
from kernel_analyzer.relations.process_activity import (
    ACTIVITY_FIELDS, SYMBOLS as ACTIVITY_SYMBOLS, SYSCALL_ARGUMENTS, syscall_arguments,
)
from kernel_analyzer.relations.process_files import CONTENT_FIELDS

PEEK_SYMBOLS = tuple(dict.fromkeys((*SYMBOLS, *ACTIVITY_SYMBOLS)))

REQUIRED_FIELDS = merge_fields(PATH_FIELDS, FD_FIELDS, CONTENT_FIELDS, MEMORY_FIELDS, ACTIVITY_FIELDS, {
    'task_struct': 'cred real_cred seccomp.mode seccomp.filter seccomp.filter_count.counter ptrace',
    'mm_struct': (
        'pgd mm_mt map_count exe_file arg_start arg_end env_start env_end '
        'saved_auxv start_brk brk start_code end_code start_data end_data '
        'start_stack context.vdso'
    ),
    'vm_area_struct': 'vm_start vm_end vm_flags vm_file vm_pgoff vm_mm',
    'cred': 'uid.val euid.val suid.val fsuid.val gid.val egid.val fsgid.val cap_effective.val cap_permitted.val',
})

AUXV_NAMES = {
    3: 'AT_PHDR',
    4: 'AT_PHENT',
    5: 'AT_PHNUM',
    6: 'AT_PAGESZ',
    7: 'AT_BASE',
    8: 'AT_FLAGS',
    9: 'AT_ENTRY',
    11: 'AT_UID',
    12: 'AT_EUID',
    13: 'AT_GID',
    14: 'AT_EGID',
    17: 'AT_CLKTCK',
    23: 'AT_SECURE',
    25: 'AT_RANDOM',
    26: 'AT_HWCAP2',
    31: 'AT_EXECFN',
    33: 'AT_SYSINFO_EHDR',
}

SECRET_KEY_RE = re.compile(
    r'(?:SECRET|TOKEN|PASS(?:WORD|WD|PHRASE)?|KEY|CRED(?:ENTIAL)?S?|AUTH|'
    r'BEARER|COOKIE|SESSION|PRIVATE|JWT|CERT|SIGN(?:ATURE)?|CONN(?:ECTION)?_STR|'
    r'DATABASE_URL|REDIS_URL|WEBHOOK|WEBHOOK_URL|CLIENT_SECRET|ACCESS_KEY)',
    re.IGNORECASE,
)
SAFE_KEY_EXCEPTIONS = {
    'PATH', 'PWD', 'OLDPWD', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'TERM',
    'LANG', 'LC_ALL', 'HOSTNAME', 'SHLVL', '_', 'COLORTERM', 'LS_COLORS',
    'GPG_KEY', 'PYTHON_GET_PIP_SHA256',
}
SECRET_VALUE_RE = re.compile(
    r'^(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|'
    r'AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|'
    r'gh[pousr]_[A-Za-z0-9_]{20,}|'
    r'xox[baprs]-[A-Za-z0-9-]{10,}|'
    r'-----BEGIN [A-Z ]+-----)',
)

HIJACK_ENV_KEYS = {
    'LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH', 'LD_DEBUG', 'LD_PROFILE',
    'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONINSPECT', 'PYTHONHOME',
    'NODE_OPTIONS', 'NODE_PATH', 'PERL5OPT', 'PERL5LIB', 'RUBYOPT', 'RUBYLIB',
    'BASH_ENV', 'ENV', 'PROMPT_COMMAND', 'GCONV_PATH', 'LOCPATH', 'HOSTALIASES',
}
CONTEXT_ENV_KEYS = {
    'PATH', 'PWD', 'OLDPWD', 'HOME', 'USER', 'LOGNAME', 'SHELL', 'TERM',
    'HOSTNAME', 'KUBERNETES_SERVICE_HOST', 'KUBERNETES_SERVICE_PORT',
    'POD_NAME', 'POD_NAMESPACE', 'POD_IP', 'CONTAINER_NAME',
    'SSH_CONNECTION', 'SSH_CLIENT', 'SSH_TTY', 'HISTFILE', 'HISTFILESIZE',
}

MAX_ARGV_BYTES = 16384
MAX_ENV_BYTES = 32768
MAX_STACK_WORDS = 16
MAX_SYSCALL_PEEK_BYTES = 512


def is_secret_env(key: str, value: str) -> bool:
    upper = key.upper()
    if SECRET_VALUE_RE.match(value.strip()):
        return True
    if '://' in value and '@' in value and ':' in value.split('@', 1)[0].split('://', 1)[-1]:
        return True
    if upper not in SAFE_KEY_EXCEPTIONS and SECRET_KEY_RE.search(upper):
        return True
    if mask_inline_secrets(value) != value:
        return True
    return False


def mask_env_value(key: str, value: str) -> tuple[str, bool]:
    if is_secret_env(key, value):
        return f'<masked:len={len(value)}>', True
    return value, False


def mask_inline_secrets(text: str) -> str:
    """Mask inline Bearer/JWT/URL credentials in command lines or buffer previews."""
    text = re.sub(r'(?i)([a-z][a-z0-9+.-]*://[^\s/@:]+:)([^\s/@]+)(@)',
                  lambda m: m.group(1) + f'<masked:len={len(m.group(2))}>' + m.group(3), text)
    text = re.sub(r'(?i)(\b(?:authorization\s*:\s*(?:bearer|basic)\s+|bearer\s+))([^\s"\'&]+)',
                  lambda m: m.group(1) + f'<masked:len={len(m.group(2))}>', text)
    masked = re.sub(
        r'(?i)(\b(?:password|passwd|secret|token|apikey|api_key)\s*(?:[=:]\s*|\s+))([^\s"\'&]+)',
        lambda m: m.group(1) + f'<masked:len={len(m.group(2))}>',
        text,
    )
    masked = re.sub(
        r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b',
        '<masked:jwt>',
        masked,
    )
    return masked


def mask_argv(parts: list[str]) -> list[str]:
    output = []
    hide_next = False
    for part in parts:
        output.append(f'<masked:len={len(part)}>' if hide_next else mask_inline_secrets(part))
        hide_next = bool(re.fullmatch(r'--?[A-Za-z][\w-]*', part)
                         and SECRET_KEY_RE.search(part.lstrip('-')))
    return output


def safe_hex_preview(raw: bytes, limit: int):
    # Hex is reversible; masking only text would expose the same secret.
    text = raw.decode('utf-8', 'replace')
    return None if not raw or mask_inline_secrets(text) != text else raw[:limit].hex()


def compare_entry_backing(executable: dict[str, Any], entry_vma: dict[str, Any]) -> dict[str, str]:
    """Compare backing objects; separately opened struct file objects may share an inode."""
    exe_file, mapped_file = executable.get('file_address'), entry_vma.get('file_address')
    if not exe_file:
        return {'status': 'unknown', 'basis': 'executable_file_unavailable'}
    if not mapped_file:
        return {'status': 'different', 'basis': 'entry_mapping_has_no_file'}
    if exe_file == mapped_file:
        return {'status': 'same', 'basis': 'same_file_address'}
    exe_inode, mapped_inode = executable.get('inode_address'), entry_vma.get('inode_address')
    if exe_inode and mapped_inode:
        if exe_inode == mapped_inode:
            return {'status': 'same', 'basis': 'inode_address'}
        # OverlayFS may expose its logical inode in exe_file and the lower
        # filesystem inode in vm_file. Neither path text nor i_ino alone proves
        # that these different objects belong to different executable files.
        magics = [executable.get('filesystem_magic'), entry_vma.get('filesystem_magic')]
        if '0x794c7630' in magics:
            return {'status': 'unknown', 'basis': 'overlayfs_backing_indirection'}
        if all(magics):
            return {'status': 'different', 'basis': 'inode_address'}
        return {'status': 'unknown', 'basis': 'backing_filesystem_unavailable'}
    return {'status': 'unknown', 'basis': 'backing_inode_unavailable'}


class ProcessPeeker:
    def __init__(self, reader, base_layout, rel_layout, core_index: CoreIndex | None = None, limits=None):
        self.limits = dict(PEEK_LIMITS, **(limits or {}))
        self.r = reader
        self.base = base_layout
        self.rel = rel_layout
        self.core_index = core_index
        self.issues = Issues()

    def _read_user_bytes(self, pgd_phys: int, core_entry: CoreProcessEntry | None,
                         va: int, size: int, *, max_bytes: int = 4096, record_errors: bool = True) -> dict[str, Any]:
        """Select one capture's contiguous observation; never splice captures into a value."""
        read_errors = []
        def report(stage, error, **context):
            read_errors.append({'stage': stage, 'error': str(error), **context})
            if record_errors:
                self.issues.issue(stage, error, **context)
        bounded = min(max(0, size), max_bytes)
        if not va or bounded == 0:
            return {'virtual_address': hex(va), 'requested_bytes': size, 'recovered_bytes': 0,
                    'source': 'none', 'data': b'', 'extents': [], 'missing_ranges': []}
        chunks: list[bytes] = []
        extents: list[dict[str, Any]] = []
        missing: list[dict[str, Any]] = []
        sources_used: set[str] = set()
        contiguous_ok = True
        try:
            runs = list(walk_user_pages(self.r, pgd_phys, va, bounded))
        except AnalysisError as error:
            report('walk_user_pages', error, virtual_address=hex(va), length=bounded)
            runs = [('page_table_error', va, None, bounded, None)]

        for status, run_va, pa, length, _flags in runs:
            offset = run_va - va
            if status == 'page' and pa is not None:
                try:
                    raw = self.r.memory.read(pa, length)
                    range_start, _, file_offset = self.r.memory.locate(pa)
                    if contiguous_ok:
                        chunks.append(raw)
                    extents.append({
                        'offset': offset,
                        'virtual_address': hex(run_va),
                        'length': length,
                        'source': 'kernel_dump',
                        'physical_address': hex(pa),
                        'dump_file_offset': file_offset + pa - range_start,
                        'sha256': hashlib.sha256(raw).hexdigest(),
                    })
                    sources_used.add('kernel_dump')
                    continue
                except AnalysisError as error:
                    status = f'kernel_page_uncollected:{error}'

            contiguous_ok = False
            missing.append({
                'offset': offset,
                'virtual_address': hex(run_va),
                'length': length,
                'reason': status,
            })

        data = b''.join(chunks)
        observations = [{'source': 'kernel_dump', 'contiguous_prefix_bytes': len(data),
                         'extents': extents, 'missing_ranges': missing}]
        if core_entry is not None and len(data) < bounded:
            try:
                core_raw, core_meta = core_entry.open_core().read_contiguous_prefix(va, bounded)
                core_extents = [{**{key: value for key, value in extent.items() if key != 'data_hex'},
                                 **core_entry.provenance(), 'source': 'poddump_core'}
                                for extent in core_meta['extents']]
                observations.append({'source': 'poddump_core', 'contiguous_prefix_bytes': len(core_raw),
                    'extents': core_extents, 'missing_ranges': core_meta['missing_ranges'],
                    'relation_to_kernel': 'separate_capture_exec_generation_not_established'})
                if len(core_raw) > len(data):
                    data, extents, missing = core_raw, core_extents, core_meta['missing_ranges']
                    sources_used = {'poddump_core'}
            except Exception as core_exc:
                report('core_read', core_exc, virtual_address=hex(va), length=bounded)
        if missing or size > bounded:
            report('user_memory_coverage', 'Requested user memory is incomplete',
                              virtual_address=hex(va), requested_bytes=size,
                              recovered_bytes=sum(e['length'] for e in extents),
                              missing_ranges=missing, truncated_by_budget=size > bounded)
        source_label = (
            'none' if not sources_used else
            next(iter(sources_used)) if len(sources_used) == 1 else
            'mixed_kernel_and_core'
        )
        return {
            'virtual_address': hex(va),
            'requested_bytes': size,
            'examined_bytes': bounded,
            'recovered_bytes': sum(e['length'] for e in extents),
            'contiguous_prefix_bytes': len(data),
            'source': source_label,
            'data': data,
            'extents': extents,
            'missing_ranges': missing,
            'read_errors': read_errors,
            'observations': observations,
        }

    def _read_cstring(self, pgd_phys: int, core_entry: CoreProcessEntry | None,
                      va: int, max_len: int = 512) -> dict[str, Any]:
        res = self._read_user_bytes(pgd_phys, core_entry, va, max_len, max_bytes=max_len, record_errors=False)
        raw = res['data']
        if b'\0' not in raw:
            for error in res.get('read_errors', []):
                self.issues.issue(error['stage'], error['error'], **{k:v for k,v in error.items() if k not in ('stage','error')})
            if raw:
                self.issues.issue('cstring_termination', 'String terminator not observed within available bytes', virtual_address=hex(va), limit=max_len)
        if not raw:
            return {'virtual_address': hex(va), 'status': 'unavailable', 'source': res['source'],
                    'text': None, 'missing_ranges': res['missing_ranges']}
        nul = raw.find(b'\0')
        terminated = nul >= 0
        body = raw[:nul] if terminated else raw
        text = mask_inline_secrets(body.decode('utf-8', 'replace'))
        return {
            'virtual_address': hex(va),
            'status': 'complete' if terminated else 'truncated',
            'source': res['source'],
            'length': len(body),
            'text': text,
            'extents': res['extents'],
            'observations': res.get('observations', []),
        }

    def _collect_vmas(self, mm_addr: int, vdso_addr: int) -> list[dict[str, Any]]:
        vmas: list[dict[str, Any]] = []
        try:
            for start, last, entry in walk_vma_ranges(self.r, self.rel, mm_addr, limit=65536, report_error=lambda error, entry: self.issues.issue('vma_branch', error, entry=hex(entry))):
                vm_start = self.r.value(entry, 'vm_area_struct', 'vm_start')
                vm_end = self.r.value(entry, 'vm_area_struct', 'vm_end')
                vm_flags = self.r.value(entry, 'vm_area_struct', 'vm_flags')
                vm_file = self.r.value(entry, 'vm_area_struct', 'vm_file')
                vm_pgoff = self.r.value(entry, 'vm_area_struct', 'vm_pgoff')
                perms = ''.join((
                    'r' if vm_flags & 1 else '-',
                    'w' if vm_flags & 2 else '-',
                    'x' if vm_flags & 4 else '-',
                    's' if vm_flags & 8 else 'p',
                ))
                file_path = None
                inode = None
                filesystem_magic = None
                unlinked = False
                if vm_file:
                    try:
                        file_path = path_name(self.r, self.rel, vm_file + self.rel.off('file', 'f_path'))
                    except AnalysisError:
                        file_path = '<unreadable>'
                    try:
                        inode = self.r.value(vm_file, 'file', 'f_inode')
                        if inode:
                            sb = self.r.value(inode, 'inode', 'i_sb')
                            if sb:
                                filesystem_magic = hex(self.r.value(sb, 'super_block', 's_magic'))
                            unlinked = self.r.value(inode, 'inode', 'i_nlink') == 0
                    except AnalysisError as error:
                        self.issues.issue('vma_file_identity', error, vma_address=hex(entry))
                elif vdso_addr and vm_start == vdso_addr:
                    file_path = '[vdso]'
                vmas.append({
                    'vma_address': hex(entry),
                    'start': vm_start,
                    'end': vm_end,
                    'flags': vm_flags,
                    'permissions': perms,
                    'is_exec': bool(vm_flags & 4),
                    'is_write': bool(vm_flags & 2),
                    'file_address': hex(vm_file) if vm_file else None,
                    'inode_address': hex(inode) if inode else None,
                    'filesystem_magic': filesystem_magic,
                    'file_path': file_path,
                    'file_pgoff': vm_pgoff,
                    'unlinked': unlinked,
                    'is_anonymous_exec': bool((vm_flags & 4) and not vm_file and file_path != '[vdso]'),
                })
        except AnalysisError as error:
            self.issues.issue('vma_walk', error, mm_address=hex(mm_addr))
        return vmas

    @staticmethod
    def _find_vma(vmas: list[dict[str, Any]], address: int) -> dict[str, Any] | None:
        if not address:
            return None
        for vma in vmas:
            if vma['start'] <= address < vma['end']:
                offset = ((vma['file_pgoff'] << 12) + (address - vma['start'])) if vma['file_address'] else (address - vma['start'])
                return {
                    'vma_address': vma['vma_address'],
                    'start': hex(vma['start']),
                    'end': hex(vma['end']),
                    'permissions': vma['permissions'],
                    'file_path': vma['file_path'] or ('[anonymous]' if not vma['file_address'] else None),
                    'file_address': vma['file_address'],
                    'inode_address': vma.get('inode_address'),
                    'filesystem_magic': vma.get('filesystem_magic'),
                    'offset_in_region_or_file': hex(offset),
                    'is_exec': vma['is_exec'],
                    'is_write': vma['is_write'],
                    'is_anonymous_exec': vma['is_anonymous_exec'],
                    'unlinked': vma['unlinked'],
                }
        return None

    def _read_auxv(self, mm_addr: int, vmas: list[dict[str, Any]]) -> dict[str, Any]:
        if not self.rel.has('mm_struct', 'saved_auxv'):
            return {'status': 'not_in_isf', 'entries': {}}
        try:
            off = self.rel.off('mm_struct', 'saved_auxv')
            size = self.rel.fields['mm_struct.saved_auxv']['size']
            raw = self.r.read(mm_addr + off, min(size, 1024))
            entries: dict[str, Any] = {}
            for pos in range(0, len(raw) - (len(raw) % 16), 16):
                a_type, a_val = struct.unpack_from('<QQ', raw, pos)
                if a_type == 0:
                    break
                name = AUXV_NAMES.get(a_type, f'AT_{a_type}')
                entries[name] = hex(a_val) if a_type in (3, 7, 9, 25, 31, 33) else a_val
            entry_va = int(entries['AT_ENTRY'], 16) if 'AT_ENTRY' in entries else 0
            base_va = int(entries['AT_BASE'], 16) if 'AT_BASE' in entries else 0
            return {
                'status': 'read_from_kernel_mm_struct',
                'source': 'kernel_dump',
                'entries': entries,
                'entry_vma': self._find_vma(vmas, entry_va) if entry_va else None,
                'interpreter_base_vma': self._find_vma(vmas, base_va) if base_va else None,
            }
        except AnalysisError as error:
            self.issues.issue('saved_auxv', error, mm_address=hex(mm_addr))
            return {'status': 'error', 'error': str(error), 'entries': {}}

    def _read_argv(self, mm_addr: int, pgd_phys: int, core_entry: CoreProcessEntry | None) -> dict[str, Any]:
        try:
            arg_start = self.r.value(mm_addr, 'mm_struct', 'arg_start')
            arg_end = self.r.value(mm_addr, 'mm_struct', 'arg_end')
        except AnalysisError as error:
            self.issues.issue('mm_arg_bounds', error, mm_address=hex(mm_addr))
            return {'status': 'error', 'error': str(error), 'argv': []}
        if not arg_start or arg_end <= arg_start:
            return {'status': 'empty_bounds', 'arg_start': hex(arg_start), 'arg_end': hex(arg_end), 'argv': []}
        declared = arg_end - arg_start
        res = self._read_user_bytes(pgd_phys, core_entry, arg_start, declared, max_bytes=self.limits["max_argv_bytes"])
        raw = res['data']
        terminated = not raw or raw.endswith(b'\0')
        if not terminated:
            self.issues.issue('argv_termination', 'Final argument terminator was not captured', virtual_address=hex(arg_start))
        if not raw:
            return {
                'status': 'uncollected',
                'arg_start': hex(arg_start),
                'arg_end': hex(arg_end),
                'declared_bytes': declared,
                'source': res['source'],
                'argv': [],
                'missing_ranges': res['missing_ranges'],
            }
        parts = [p for p in raw.split(b'\0') if p]
        argv = mask_argv([p.decode('utf-8', 'replace') for p in parts])
        return {
            'status': 'complete' if res['contiguous_prefix_bytes'] == declared and terminated else 'partial',
            'arg_start': hex(arg_start),
            'arg_end': hex(arg_end),
            'declared_bytes': declared,
            'recovered_bytes': res['recovered_bytes'],
            'source': res['source'],
            'argv': argv,
            'final_item_terminated': terminated,
            'observations': res.get('observations', []),
            'cmdline': ' '.join(argv),
            'extents': res['extents'],
            'missing_ranges': res['missing_ranges'],
        }

    def _read_environ(self, mm_addr: int, pgd_phys: int, core_entry: CoreProcessEntry | None) -> dict[str, Any]:
        try:
            env_start = self.r.value(mm_addr, 'mm_struct', 'env_start')
            env_end = self.r.value(mm_addr, 'mm_struct', 'env_end')
        except AnalysisError as error:
            self.issues.issue('mm_env_bounds', error, mm_address=hex(mm_addr))
            return {'status': 'error', 'error': str(error)}
        if not env_start or env_end <= env_start:
            return {'status': 'empty_bounds', 'env_start': hex(env_start), 'env_end': hex(env_end)}
        declared = env_end - env_start
        res = self._read_user_bytes(pgd_phys, core_entry, env_start, declared, max_bytes=self.limits["max_env_bytes"])
        raw = res['data']
        terminated = not raw or raw.endswith(b'\0')
        if not terminated:
            self.issues.issue('environment_termination', 'Final environment terminator was not captured', virtual_address=hex(env_start))
        if not raw:
            return {
                'status': 'uncollected',
                'env_start': hex(env_start),
                'env_end': hex(env_end),
                'declared_bytes': declared,
                'source': res['source'],
                'hijack_and_loader_vars': {},
                'context_vars': {},
                'other_vars': {},
                'masked_secret_keys': [],
                'missing_ranges': res['missing_ranges'],
            }
        hijack_vars: dict[str, str] = {}
        context_vars: dict[str, str] = {}
        other_vars: dict[str, str] = {}
        masked_keys: list[str] = []
        total_parsed = 0
        for item in raw.split(b'\0'):
            if not item or b'=' not in item:
                continue
            k_bytes, v_bytes = item.split(b'=', 1)
            key = k_bytes.decode('utf-8', 'replace').strip()
            if not key:
                continue
            val = v_bytes.decode('utf-8', 'replace')
            total_parsed += 1
            safe_val, masked = mask_env_value(key, val)
            if masked:
                masked_keys.append(key)
            if key in HIJACK_ENV_KEYS or key.startswith(('LD_', 'PYTHON', 'NODE_')):
                hijack_vars[key] = safe_val
            elif key in CONTEXT_ENV_KEYS or key.startswith(('KUBERNETES_', 'POD_', 'CONTAINER_', 'SSH_')):
                context_vars[key] = safe_val
            else:
                other_vars[key] = safe_val
        return {
            'status': 'complete' if res['contiguous_prefix_bytes'] == declared and terminated else 'partial',
            'env_start': hex(env_start),
            'env_end': hex(env_end),
            'declared_bytes': declared,
            'recovered_bytes': res['recovered_bytes'],
            'source': res['source'],
            'total_parsed_count': total_parsed,
            'final_item_terminated': terminated,
            'observations': res.get('observations', []),
            'hijack_and_loader_vars': hijack_vars,
            'context_vars': context_vars,
            'other_vars': other_vars,
            'masked_secret_keys': sorted(set(masked_keys)),
            'extents': res['extents'],
            'missing_ranges': res['missing_ranges'],
        }

    def _extract_thread_registers(
        self,
        thread_addr: int,
        tid: int,
        core_notes: dict[str, Any] | None,
    ) -> dict[str, Any]:
        try:
            stack = self.r.value(thread_addr, 'task_struct', 'stack')
            geometry = self.rel.data.get('stack_geometry', {})
            regs_offset, stack_size = geometry.get('register_offset'), geometry.get('stack_size')
            regs_size = self.rel.sizes.get('pt_regs')
            if (not stack or type(stack_size) is not int or not 0 < stack_size <= 1024*1024
                    or type(regs_offset) is not int or type(regs_size) is not int
                    or not 0 <= regs_offset <= stack_size - regs_size):
                raise AnalysisError('No verified kernel stack/register boundary')
            if stack:
                cfa = stack + regs_offset
                raw_regs = {
                    name: self.r.value(cfa, 'pt_regs', name)
                    for name in ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9')
                }
                if raw_regs.get('cs') == 0x33 and 0 < raw_regs.get('ip', 0) < (1 << 47):
                    number = raw_regs['orig_ax']
                    syscall_name = None
                    syscall_status = 'user_register_frame'
                    decoded_args: dict[str, Any] = {}
                    if number in SYSCALLS:
                        syscall_name = SYSCALLS[number][0]
                        syscall_status = 'saved_number_known_call_path_unverified'
                        if number in SYSCALL_ARGUMENTS:
                            decoded_args = syscall_arguments(number, raw_regs)
                    return {
                        'register_source': 'kernel_stack_pt_regs',
                        'stack_boundary_basis': geometry.get('basis'),
                        'ip': raw_regs['ip'],
                        'sp': raw_regs['sp'],
                        'orig_ax': number,
                        'syscall_name': syscall_name,
                        'syscall_status': syscall_status,
                        'syscall_arguments': decoded_args,
                    }
        except AnalysisError as error:
            self.issues.issue('thread_registers', error, tid=tid, task_address=hex(thread_addr))

        if core_notes:
            for th in core_notes.get('threads', []):
                if th.get('tid') == tid:
                    regs = th.get('registers') or {}
                    ip = int(regs['ip'], 16) if regs.get('ip') else 0
                    sp = int(regs['sp'], 16) if regs.get('sp') else 0
                    orig_ax = int(regs['orig_ax'], 16) if regs.get('orig_ax') else -1
                    raw_regs = {
                        k: int(regs[k], 16)
                        for k in ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9')
                        if k in regs
                    }
                    syscall_name = None
                    syscall_status = 'core_nt_prstatus'
                    decoded_args = {}
                    native_abi = raw_regs.get('cs') == 0x33
                    if not native_abi:
                        syscall_status = 'core_registers_abi_unverified'
                    if native_abi and orig_ax in SYSCALLS:
                        syscall_name = SYSCALLS[orig_ax][0]
                        syscall_status = 'core_saved_number_known_call_path_unverified'
                        if orig_ax in SYSCALL_ARGUMENTS and len(raw_regs) >= 9:
                            decoded_args = syscall_arguments(orig_ax, raw_regs)
                    if ip:
                        return {
                            'register_source': 'poddump_core_nt_prstatus',
                            'ip': ip,
                            'sp': sp,
                            'orig_ax': orig_ax,
                            'syscall_name': syscall_name,
                            'syscall_status': syscall_status,
                            'syscall_arguments': decoded_args,
                        }
        return {
            'register_source': 'unavailable',
            'ip': 0,
            'sp': 0,
            'orig_ax': None,
            'syscall_name': None,
            'syscall_status': 'unavailable',
            'syscall_arguments': {},
        }

    def _inspect_threads(self, task_addr: int, pid: int, mm_addr: int, pgd_phys: int,
                         vmas: list[dict[str, Any]], layout_bounds: dict[str, int],
                         core_entry: CoreProcessEntry | None, thread_records=None) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        core_notes = None
        if core_entry is not None:
            try:
                core_notes = core_entry.open_core().read_notes()
                for issue in core_notes.get('issues', []):
                    self.issues.issue('core_notes', issue.get('reason', 'Invalid Core note'), pid=pid, note=issue)
            except Exception as exc:
                self.issues.issue('core_notes', exc, pid=pid)

        brk_lo = layout_bounds.get('start_brk', 0)
        brk_hi = layout_bounds.get('brk', 0)
        arg_lo = layout_bounds.get('arg_start', 0)
        env_hi = layout_bounds.get('env_end', 0)

        threads = thread_records if thread_records is not None else list(task_threads(self.r, self.rel, task_addr, pid, self.issues, limit=self.limits["max_threads"]))
        for thread_addr, tid in threads:
            t = self._extract_thread_registers(thread_addr, tid, core_notes)
            ip = t['ip']
            sp = t['sp']
            syscall_name = t['syscall_name']
            syscall_status = t['syscall_status']

            ip_vma = self._find_vma(vmas, ip) if ip else None
            ip_peek = None
            if ip >= 16:
                code_res = self._read_user_bytes(pgd_phys, core_entry, ip - 16, 32, max_bytes=32)
                raw_code = code_res['data']
                before_16 = raw_code[:16] if len(raw_code) >= 16 else b''
                after_16 = raw_code[16:32] if len(raw_code) > 16 else b''
                preceded_by_syscall = len(before_16) >= 2 and before_16[-2:] == b'\x0f\x05'
                ip_peek = {
                    'saved_user_ip': hex(ip),
                    'vma': ip_vma,
                    'source': code_res['source'],
                    'preceded_by_syscall_insn': preceded_by_syscall,
                    'bytes_before_ip_hex': before_16.hex() if before_16 else None,
                    'bytes_at_ip_hex': after_16.hex() if after_16 else None,
                }

            stack_peek = None
            if sp:
                stack_res = self._read_user_bytes(pgd_phys, core_entry, sp, self.limits["max_stack_words"] * 8, max_bytes=self.limits["max_stack_words"] * 8)
                raw_stack = stack_res['data']
                return_candidates: list[dict[str, Any]] = []
                pointer_slots: list[dict[str, Any]] = []
                for idx in range(0, len(raw_stack) - (len(raw_stack) % 8), 8):
                    val = struct.unpack_from('<Q', raw_stack, idx)[0]
                    target_vma = self._find_vma(vmas, val) if 0x1000 <= val < (1 << 47) else None
                    slot_kind = None
                    if target_vma:
                        if target_vma['is_exec']:
                            slot_kind = 'exec_return_candidate'
                            return_candidates.append({
                                'stack_offset': f'+0x{idx:x}',
                                'stack_address': hex(sp + idx),
                                'target_address': hex(val),
                                'file_path': target_vma['file_path'],
                                'offset_in_region_or_file': target_vma['offset_in_region_or_file'],
                                'permissions': target_vma['permissions'],
                                'is_anonymous_exec': target_vma['is_anonymous_exec'],
                            })
                        elif brk_lo and brk_lo <= val < brk_hi:
                            slot_kind = 'heap_pointer'
                        elif arg_lo and arg_lo <= val < env_hi:
                            slot_kind = 'argv_or_env_pointer'
                        else:
                            slot_kind = 'mapped_data_pointer'
                    if slot_kind and len(pointer_slots) < 12:
                        pointer_slots.append({
                            'stack_offset': f'+0x{idx:x}',
                            'value': hex(val),
                            'classification': slot_kind,
                            'target_file': target_vma['file_path'] if target_vma else None,
                        })
                stack_peek = {
                    'saved_user_sp': hex(sp),
                    'sp_vma': self._find_vma(vmas, sp),
                    'source': stack_res['source'],
                    'recovered_bytes': stack_res['recovered_bytes'],
                    'return_address_candidates': return_candidates,
                    'pointer_slots': pointer_slots,
                }

            syscall_peeks: list[dict[str, Any]] = []
            if syscall_status in ('saved_number_known_call_path_unverified',
                                  'core_saved_number_known_call_path_unverified'):
                args = t.get('syscall_arguments') or {}
                for arg_key, role in (
                    ('path_address', 'cstring'),
                    ('buffer_address', 'buffer'),
                    ('iov_address', 'iovec'),
                    ('socket_address', 'sockaddr'),
                ):
                    ptr_hex = args.get(arg_key)
                    if not ptr_hex:
                        continue
                    ptr = int(ptr_hex, 16)
                    if ptr <= 0 or ptr >= (1 << 47):
                        continue
                    if role == 'cstring':
                        cstr = self._read_cstring(pgd_phys, core_entry, ptr, max_len=256)
                        syscall_peeks.append({
                            'argument': arg_key,
                            'role': 'pathname',
                            'virtual_address': hex(ptr),
                            'source': cstr['source'],
                            'status': cstr['status'],
                            'text': cstr['text'],
                        })
                    elif role == 'buffer':
                        req_count = args.get('count')
                        peek_len = min(int(req_count) if isinstance(req_count, int) and req_count > 0 else 256, self.limits["max_syscall_peek_bytes"])
                        buf_res = self._read_user_bytes(pgd_phys, core_entry, ptr, peek_len, max_bytes=self.limits["max_syscall_peek_bytes"])
                        raw_buf = buf_res['data']
                        text_preview = None
                        if raw_buf:
                            try:
                                decoded = raw_buf.decode('utf-8')
                                if '\x00' not in decoded:
                                    text_preview = mask_inline_secrets(decoded[:256])
                            except UnicodeDecodeError:
                                pass
                        syscall_peeks.append({
                            'argument': arg_key,
                            'role': 'io_buffer',
                            'virtual_address': hex(ptr),
                            'requested_bytes': req_count,
                            'examined_bytes': peek_len,
                            'recovered_bytes': buf_res['recovered_bytes'],
                            'source': buf_res['source'],
                            'preview_hex': safe_hex_preview(raw_buf, 128),
                            'preview_text_utf8': text_preview,
                        })
                    elif role == 'iovec':
                        iov_cnt = min(int(args.get('iov_count') or 1), 8)
                        iov_res = self._read_user_bytes(pgd_phys, core_entry, ptr, iov_cnt * 16, max_bytes=128)
                        raw_iov = iov_res['data']
                        segments = []
                        for i in range(0, len(raw_iov) - (len(raw_iov) % 16), 16):
                            iov_base, iov_len = struct.unpack_from('<QQ', raw_iov, i)
                            seg_entry: dict[str, Any] = {'iov_base': hex(iov_base), 'iov_len': iov_len}
                            if 0 < iov_len and 0x1000 <= iov_base < (1 << 47) and len(segments) < 4:
                                sub = self._read_user_bytes(pgd_phys, core_entry, iov_base, min(iov_len, 128), max_bytes=128)
                                seg_entry['source'] = sub['source']
                                seg_entry['recovered_bytes'] = sub['recovered_bytes']
                                seg_entry['preview_hex'] = safe_hex_preview(sub['data'], 64)
                                if sub['data']:
                                    try:
                                        txt = sub['data'].decode('utf-8')
                                        if '\x00' not in txt:
                                            seg_entry['preview_text_utf8'] = mask_inline_secrets(txt[:128])
                                    except UnicodeDecodeError:
                                        pass
                            segments.append(seg_entry)
                        syscall_peeks.append({
                            'argument': arg_key,
                            'role': 'iovec_array',
                            'virtual_address': hex(ptr),
                            'iov_count': args.get('iov_count'),
                            'source': iov_res['source'],
                            'segments': segments,
                        })

            results.append({
                'tid': tid,
                'task_address': hex(thread_addr),
                'mm_address': hex(mm_addr),
                'register_source': t.get('register_source'),
                'syscall_name': syscall_name,
                'syscall_status': syscall_status,
                'ip_peek': ip_peek,
                'stack_peek': stack_peek,
                'syscall_peeks': syscall_peeks,
            })
        return results

    def analyze_process(self, task_addr: int, pid: int) -> dict[str, Any]:
        groups = address_space_groups(self.r, self.rel, task_addr, pid, self.issues,
                                      limit=self.limits['max_threads'])
        results = []
        for mm, owners in groups.items():
            try:
                result = self._analyze_address_space(owners[0][0], pid, thread_records=owners,
                                                     allow_core=any(task == task_addr for task, _ in owners))
            except AnalysisError as error:
                self.issues.issue('address_space', error, mm_address=hex(mm))
                result = {'mm_address': hex(mm) if mm else None, 'status': 'unavailable',
                          'analysis_complete': False}
            result['thread_owners'] = [{'task_address': hex(task), 'tid': tid} for task, tid in owners]
            results.append(result)
        primary = dict(results[0]) if results else {'status': 'unavailable'}
        primary.update(pid=pid, task_address=hex(task_addr), address_spaces=results,
                       summary_scope='leader_execution_identity_and_all_observed_thread_address_spaces')
        primary['thread_peeks'] = [thread for result in results for thread in result.get('thread_peeks', [])]
        primary['analysis_complete'] = bool(results) and all(result.get('analysis_complete') for result in results) and self.issues.error_count == 0
        primary.update(error_count=self.issues.error_count, errors=self.issues.errors)
        return primary

    def _analyze_address_space(self, task_addr: int, pid: int, *, thread_records=None, allow_core=True) -> dict[str, Any]:
        comm = self.r.base.comm(task_addr)
        mm_addr = self.r.value(task_addr, 'task_struct', 'mm')

        start_boottime = None
        if self.base.has('task_struct', 'start_boottime'):
            try:
                start_boottime = self.r.base.u64(task_addr + self.base.off('task_struct', 'start_boottime'))
            except AnalysisError as error:
                self.issues.issue('process_start_identity', error, pid=pid, task_address=hex(task_addr))

        core_entry = None
        core_match_status = 'not_configured'
        if self.core_index is not None and allow_core:
            core_entry, err = self.core_index.match_process(pid, start_boottime)
            core_match_status = 'matched' if core_entry is not None else (err or 'not_found')

        if not mm_addr:
            return {
                'pid': pid,
                'comm': comm,
                'task_address': hex(task_addr),
                'mm_address': None,
                'status': 'no_mm',
                'core_attachment': core_entry.provenance() if core_entry else {'status': core_match_status},
                'analysis_complete': True,
                'error_count': 0,
                'errors': [],
            }

        pgd_virt = self.r.value(mm_addr, 'mm_struct', 'pgd')
        pgd_phys = self.r.base.translate_kernel(pgd_virt)
        vdso_addr = 0
        if self.rel.has('mm_struct', 'context.vdso'):
            try:
                vdso_addr = self.r.value(mm_addr, 'mm_struct', 'context.vdso')
            except AnalysisError as error:
                self.issues.issue('vdso_address', error, pid=pid, mm_address=hex(mm_addr))
                vdso_addr = 0

        vmas = self._collect_vmas(mm_addr, vdso_addr)

        # Read mm_struct layout addresses
        layout_bounds: dict[str, int] = {}
        for field in ('start_code', 'end_code', 'start_data', 'end_data', 'start_brk', 'brk', 'start_stack', 'arg_start', 'arg_end', 'env_start', 'env_end'):
            if self.rel.has('mm_struct', field):
                try:
                    layout_bounds[field] = self.r.value(mm_addr, 'mm_struct', field)
                except AnalysisError as error:
                    self.issues.issue('mm_layout_field', error, mm_address=hex(mm_addr), field=field)

        # Read exe_file
        exe_info: dict[str, Any] = {'file_address': None, 'inode_address': None, 'path': None, 'inode': None, 'unlinked': None}
        if self.rel.has('mm_struct', 'exe_file'):
            try:
                exe_file = self.r.value(mm_addr, 'mm_struct', 'exe_file')
                if exe_file:
                    exe_info['file_address'] = hex(exe_file)
                    exe_info['path'] = path_name(self.r, self.rel, exe_file + self.rel.off('file', 'f_path'))
                    inode = self.r.value(exe_file, 'file', 'f_inode')
                    if inode:
                        exe_info['inode_address'] = hex(inode)
                        sb = self.r.value(inode, 'inode', 'i_sb')
                        if sb:
                            exe_info['filesystem_magic'] = hex(self.r.value(sb, 'super_block', 's_magic'))
                        exe_info['inode'] = self.r.value(inode, 'inode', 'i_ino')
                        exe_info['unlinked'] = self.r.value(inode, 'inode', 'i_nlink') == 0
            except AnalysisError as error:
                self.issues.issue('exe_file', error, mm_address=hex(mm_addr))

        auxv = self._read_auxv(mm_addr, vmas)
        execfn = None
        if 'AT_EXECFN' in auxv.get('entries', {}):
            execfn_va = int(auxv['entries']['AT_EXECFN'], 16)
            if execfn_va:
                execfn = self._read_cstring(pgd_phys, core_entry, execfn_va, max_len=256)

        argv_info = self._read_argv(mm_addr, pgd_phys, core_entry)
        env_info = self._read_environ(mm_addr, pgd_phys, core_entry)

        # Identity / masquerading / hijack observations
        identity_observations: list[dict[str, Any]] = []
        exe_path = exe_info.get('path') or ''
        exe_base = posixpath.basename(exe_path.removesuffix(' (deleted)')) if exe_path else ''
        argv_list = argv_info.get('argv') or []
        argv0_base = posixpath.basename(argv_list[0].lstrip('-')) if argv_list else ''

        if exe_info.get('unlinked') or exe_path.endswith(' (deleted)'):
            identity_observations.append({
                'kind': 'unlinked_executable',
                'severity': 'high' if exe_path.startswith('/memfd:') else 'review',
                'summary': f'실행 파일({exe_path})의 링크 수가 0이거나 삭제된 상태입니다.',
                'exe_path': exe_path,
            })
        if exe_path.startswith('/memfd:'):
            identity_observations.append({
                'kind': 'memfd_executable',
                'severity': 'high',
                'summary': f'프로세스의 주 실행 파일(mm.exe_file)이 메모리 전용 파일({exe_path})입니다.',
                'exe_path': exe_path,
            })
        hijack_vars = env_info.get('hijack_and_loader_vars') or {}
        if any(k in hijack_vars for k in ('LD_PRELOAD', 'LD_AUDIT', 'PYTHONINSPECT', 'PYTHONSTARTUP', 'NODE_OPTIONS', 'BASH_ENV')):
            identity_observations.append({
                'kind': 'loader_or_runtime_hijack_env',
                'severity': 'high' if ('LD_PRELOAD' in hijack_vars or 'LD_AUDIT' in hijack_vars) else 'review',
                'summary': f'동적 로더/실행 환경에 개입하는 환경변수({", ".join(hijack_vars.keys())})가 설정되어 있습니다.',
                'variables': hijack_vars,
            })
        if exe_base and comm and not exe_base.startswith(comm[:15]) and not comm.startswith(exe_base[:15]):
            # Check if comm matches argv[0] or another argv token (e.g. python3 running script.py)
            argv_basenames = {posixpath.basename(a.lstrip('-'))[:15] for a in argv_list if a}
            if comm not in argv_basenames:
                identity_observations.append({
                    'kind': 'comm_exe_mismatch',
                    'severity': 'review',
                    'summary': f'커널 프로세스 이름(comm="{comm}")이 실행 파일("{exe_base}") 및 명령행 인자와 다릅니다.',
                    'comm': comm,
                    'exe_path': exe_path,
                    'argv0': argv_list[0] if argv_list else None,
                })
        entry_vma = auxv.get('entry_vma')
        if entry_vma:
            auxv['entry_executable_comparison'] = compare_entry_backing(exe_info, entry_vma)
            if auxv['entry_executable_comparison']['status'] == 'unknown':
                self.issues.issue('entry_executable_comparison', 'Executable backing identity is not established',
                                  comparison=auxv['entry_executable_comparison'])
        if entry_vma and auxv.get('entry_executable_comparison', {}).get('status') == 'different':
            identity_observations.append({
                'kind': 'entrypoint_outside_exe',
                'severity': 'high' if entry_vma.get('is_anonymous_exec') else 'review',
                'summary': f'보조 벡터의 시작 주소(AT_ENTRY={auxv["entries"].get("AT_ENTRY")})가 주 실행 파일 바깥({entry_vma.get("file_path")})을 가리킵니다.',
                'entry_vma': entry_vma,
            })

        thread_peeks = self._inspect_threads(task_addr, pid, mm_addr, pgd_phys, vmas, layout_bounds, core_entry, thread_records)

        return {
            'pid': pid,
            'comm': comm,
            'task_address': hex(task_addr),
            'mm_address': hex(mm_addr),
            'status': 'IDENTITY_OR_LOADER_ANOMALY_OBSERVED' if identity_observations else 'PEEK_COMPLETED',
            'analysis_complete': self.issues.error_count == 0,
            'core_attachment': core_entry.provenance() if core_entry else {'status': core_match_status},
            'execution_identity': {
                'comm': comm,
                'exe_file': exe_info,
                'execfn': execfn,
                'auxv': auxv,
                'cmdline': argv_info,
                'environment': env_info,
                'address_layout': {
                    k: hex(v) for k, v in layout_bounds.items() if v
                },
                'heap_bytes': (layout_bounds['brk'] - layout_bounds['start_brk'])
                if layout_bounds.get('brk', 0) >= layout_bounds.get('start_brk', 0) > 0 else None,
                'identity_observations': identity_observations,
            },
            'thread_peeks': thread_peeks,
            'error_count': self.issues.error_count,
            'errors': self.issues.errors,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Kernel-guided non-runtime process memory peek')
    parser.add_argument('--case', type=Path, help='KernelDump directory')
    parser.add_argument('-s', '--symbols', type=Path, help='ISF file or directory')
    parser.add_argument('-f', '--dump', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--isf', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('-p', '--pid', required=True, type=int, help='Target Host PID')
    parser.add_argument('--core-dir', '--poddump', dest='core_dir', type=Path, action='append',
                        help='Optional PodDump directory, manifest.json, or .core file')
    parser.add_argument('--json', action='store_true', help='Output JSON to stdout')
    parser.add_argument('--output', type=Path, help='Output JSON path')
    add_limits(parser, PEEK_LIMITS)
    args = parser.parse_args(argv)
    case = resolve_case_paths(case=args.case, symbols=args.symbols, dump=args.dump, isf=args.isf)

    lime, base_layout, rel_layout, reader = open_capture(case['dump'], case['isf'], REQUIRED_FIELDS, symbols=PEEK_SYMBOLS)
    try:
        core_index = CoreIndex.from_paths(args.core_dir, case_dir=case.get('case')) if args.core_dir or case.get('case') else None
        peeker = ProcessPeeker(reader, base_layout, rel_layout, core_index=core_index, limits=selected(args, PEEK_LIMITS))
        task_addr = find_task(reader, base_layout, args.pid, peeker.issues)
        if not task_addr:
            print(f'Error: PID {args.pid} not found.', file=sys.stderr)
            return 1
        result = peeker.analyze_process(task_addr, args.pid)
        result['analysis_limits'] = peeker.limits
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
