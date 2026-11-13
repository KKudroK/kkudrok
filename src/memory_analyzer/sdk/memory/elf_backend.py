"""Read-only ELF64 ET_CORE reader for kernel-guided process memory peeking.

Used only to dereference kernel-observed virtual addresses (such as mm_struct
arg_start/env_start, saved_auxv AT_EXECFN, pt_regs.ip/sp, in-flight syscall
buffers, or executable VMAs) when the corresponding user pages were excluded
from the KernelDump image. Core-derived bytes are always tagged with
source='poddump_core' and separate collection timestamps; they never silently
replace or masquerade as KernelDump physical pages.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any

ELF_HEADER = struct.Struct('<16sHHIQQQIHHHHHH')
PHDR64 = struct.Struct('<IIQQQQQQ')
NOTE_HDR = struct.Struct('<III')

ET_CORE = 4
EM_X86_64 = 62
PT_LOAD = 1
PT_NOTE = 4

NT_PRSTATUS = 1
NT_PRPSINFO = 3
NT_AUXV = 6
NT_FILE = 0x46494C45

CORE_NAME_RE = re.compile(r'^(\d+)_(\d+)\.core$')


class CoreFormatError(RuntimeError):
    """Raised when an ELF core file or PodDump manifest is invalid or mismatched."""


@dataclass(frozen=True)
class CoreSegment:
    vaddr: int
    memsz: int
    file_offset: int
    filesz: int
    flags: int

    @property
    def end_vaddr(self) -> int:
        return self.vaddr + self.memsz

    @property
    def file_backed_end_vaddr(self) -> int:
        return self.vaddr + self.filesz

    @property
    def permissions(self) -> str:
        # ELF p_flags: PF_X=1, PF_W=2, PF_R=4
        return ''.join((
            'r' if self.flags & 4 else '-',
            'w' if self.flags & 2 else '-',
            'x' if self.flags & 1 else '-',
        ))


@dataclass
class CoreProcessEntry:
    pid: int
    core_path: Path
    starttime_ticks: int | None = None
    boot_id: str | None = None
    node: str | None = None
    pod_uid: str | None = None
    container_id: str | None = None
    cgroup: str | None = None
    executable: str | None = None
    begin_ns: int | None = None
    end_ns: int | None = None
    manifest_path: Path | None = None
    captured_runs: list[tuple[int, int]] | None = None
    expected_segments: list[tuple[int, int, int]] | None = None
    capture_status: str | None = None
    coverage_complete: bool | None = None
    expected_sha256: str | None = None
    _hash_stat: tuple | None = field(default=None, init=False, repr=False)
    _sha256: str | None = field(default=None, init=False, repr=False)
    _parsed: ParsedCore | None = field(default=None, init=False, repr=False)

    def sha256(self) -> str:
        stat = self.core_path.stat()
        signature = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        if self._hash_stat is not None and signature != self._hash_stat:
            raise CoreFormatError('Core changed after identity validation')
        if self._sha256 is None:
            digest = hashlib.sha256()
            with self.core_path.open('rb') as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
            after = self.core_path.stat()
            if signature != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise CoreFormatError('Core changed while hashing')
            observed = digest.hexdigest()
            if self.expected_sha256 is not None and observed != self.expected_sha256:
                raise CoreFormatError('Core SHA-256 does not match PodDump capture manifest')
            self._sha256, self._hash_stat = observed, signature
        return self._sha256

    def open_core(self, *, verify_hash: bool = True) -> ParsedCore:
        if verify_hash and (self.expected_sha256 is not None or self._hash_stat is not None):
            self.sha256()
        if self._parsed is None:
            self._parsed = ParsedCore(self.core_path, self.captured_runs, self.expected_segments)
        return self._parsed

    def provenance(
        self,
        kernel_start_ns: int | None = None,
        kernel_end_ns: int | None = None,
        *,
        include_sha256: bool = True,
    ) -> dict[str, Any]:
        delta_ns = None
        if self.begin_ns is not None and kernel_start_ns is not None:
            delta_ns = self.begin_ns - kernel_start_ns
        if include_sha256:
            core_digest = self.sha256()
        else:
            st = self.core_path.stat()
            core_digest = self._sha256 or self.expected_sha256 or f'stat:{st.st_size}:{st.st_mtime_ns}'
        return {
            'source': 'poddump_core',
            'core_path': str(self.core_path.resolve()),
            'core_sha256': core_digest,
            'capture_hash_verified': self.expected_sha256 is not None and (include_sha256 or self._sha256 is not None),
            'capture_relationship': 'same process identity; separate capture times, exec generation not established',
            'manifest_path': str(self.manifest_path.resolve()) if self.manifest_path else None,
            'pid': self.pid,
            'starttime_ticks': self.starttime_ticks,
            'boot_id': self.boot_id,
            'pod_uid': self.pod_uid,
            'container_id': self.container_id,
            'begin_ns': self.begin_ns,
            'end_ns': self.end_ns,
            'kernel_to_core_start_delta_ns': delta_ns,
            'non_atomic_with_kernel_dump': True,
            'capture_status': self.capture_status,
            'coverage_complete': self.coverage_complete,
        }


class ParsedCore:
    """Validated read-only ELF64 ET_CORE image."""

    def __init__(self, path: Path, captured_runs: list[tuple[int, int]] | None = None,
                 expected_segments: list[tuple[int, int, int]] | None = None):
        self.path = path.resolve(strict=True)
        self.file_size = self.path.stat().st_size
        self.expected_segments = expected_segments
        self.captured_runs = None
        if captured_runs is not None:
            merged = []
            for start, end in sorted(captured_runs):
                if type(start) is not int or type(end) is not int or not 0 <= start < end <= 2**64:
                    raise CoreFormatError('Invalid PodDump captured range')
                if merged and start <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
                else:
                    merged.append((start, end))
            self.captured_runs = merged
        self.segments: list[CoreSegment] = []
        self.auxv: dict[int, int] = {}
        self.prpsinfo: dict[str, Any] | None = None
        self.thread_ids: list[int] = []
        self.ambiguous_thread_ids: set[int] = set()
        self.threads: list[dict[str, Any]] = []
        self.note_issues: list[dict[str, Any]] = []
        self._parse_headers()

    def _parse_headers(self) -> None:
        if self.file_size < ELF_HEADER.size:
            raise CoreFormatError(f'Truncated ELF header in {self.path}')
        with self.path.open('rb') as stream:
            raw_hdr = stream.read(ELF_HEADER.size)
            (ident, e_type, e_machine, e_version, _entry, e_phoff, _shoff,
             _flags, _ehsize, e_phentsize, e_phnum, _shentsize, _shnum, _shstrndx) = ELF_HEADER.unpack(raw_hdr)
            if ident[:4] != b'\x7fELF' or ident[4] != 2 or ident[5] != 1 or e_version != 1:
                raise CoreFormatError(f'Unsupported ELF ident in {self.path}')
            if e_type != ET_CORE or e_machine != EM_X86_64:
                raise CoreFormatError(f'Expected x86-64 ET_CORE in {self.path} (type={e_type}, machine={e_machine})')
            if _ehsize != ELF_HEADER.size or e_phentsize != PHDR64.size or not 0 < e_phnum < 65535:
                raise CoreFormatError(f'Invalid program header table in {self.path}')
            table_end = e_phoff + e_phentsize * e_phnum
            if e_phoff == 0 or table_end > self.file_size:
                raise CoreFormatError(f'Program header table exceeds file size in {self.path}')
            stream.seek(e_phoff)
            table = stream.read(e_phentsize * e_phnum)
            notes_to_parse: list[tuple[int, int]] = []
            for index in range(e_phnum):
                off = index * e_phentsize
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = PHDR64.unpack_from(table, off)
                if p_type == PT_LOAD:
                    if p_filesz > p_memsz or p_offset + p_filesz > self.file_size or p_vaddr + p_memsz > 2**64:
                        raise CoreFormatError(f'Invalid PT_LOAD segment bounds in {self.path}')
                    if p_memsz > 0:
                        self.segments.append(CoreSegment(
                            vaddr=p_vaddr,
                            memsz=p_memsz,
                            file_offset=p_offset,
                            filesz=p_filesz,
                            flags=p_flags,
                        ))
                elif p_type == PT_NOTE and p_filesz:
                    if p_offset + p_filesz <= self.file_size:
                        notes_to_parse.append((p_offset, p_filesz))
                    else:
                        self.note_issues.append({'offset': p_offset, 'reason': 'note_segment_outside_file'})
            self.segments.sort(key=lambda seg: (seg.vaddr, seg.end_vaddr))
            if not self.segments or any(a.end_vaddr > b.vaddr for a, b in zip(self.segments, self.segments[1:])):
                raise CoreFormatError('Missing or overlapping PT_LOAD memory ranges')
            if self.expected_segments is not None:
                observed = [(seg.vaddr, seg.vaddr + seg.filesz, seg.file_offset)
                            for seg in self.segments if seg.filesz]
                if observed != sorted(self.expected_segments):
                    raise CoreFormatError('PodDump captured runs disagree with Core PT_LOAD offsets')
            for n_off, n_sz in notes_to_parse:
                self._read_note_segment(stream, n_off, n_sz)

    def _read_note_segment(self, stream, offset, size):
        # Large XSAVE notes must not hide later threads' CPU registers.
        cursor, end = offset, offset + size
        while cursor + NOTE_HDR.size <= end:
            stream.seek(cursor)
            header = stream.read(NOTE_HDR.size)
            namesz, descsz, kind = NOTE_HDR.unpack(header)
            name_aligned, desc_aligned = (namesz + 3) & ~3, (descsz + 3) & ~3
            next_note = cursor + NOTE_HDR.size + name_aligned + desc_aligned
            if next_note > end:
                self.note_issues.append({'offset': cursor, 'reason': 'truncated_note'})
                return
            if kind in (NT_AUXV, NT_PRSTATUS, NT_PRPSINFO) and namesz <= 256:
                name = stream.read(name_aligned)
                if descsz <= 1024 * 1024:
                    self._parse_notes(header + name + stream.read(desc_aligned))
                else:
                    self.note_issues.append({'offset': cursor, 'type': kind,
                        'bytes': descsz, 'reason': 'individual_note_limit', 'limit': 1024 * 1024})
            cursor = next_note
        if cursor != end:
            self.note_issues.append({'offset': cursor, 'reason': 'trailing_note_bytes'})

    def _parse_notes(self, data: bytes) -> None:
        pos = 0
        limit = len(data)
        while pos + NOTE_HDR.size <= limit:
            namesz, descsz, n_type = NOTE_HDR.unpack_from(data, pos)
            pos += NOTE_HDR.size
            name_aligned = (namesz + 3) & ~3
            desc_aligned = (descsz + 3) & ~3
            if pos + name_aligned + desc_aligned > limit:
                break
            name = data[pos:pos + namesz].rstrip(b'\0')
            pos += name_aligned
            desc = data[pos:pos + descsz]
            pos += desc_aligned
            if name != b'CORE':
                continue
            minimum = {NT_AUXV: 16, NT_PRSTATUS: 336, NT_PRPSINFO: 136}.get(n_type)
            if minimum and descsz < minimum:
                self.note_issues.append({'type': n_type, 'bytes': descsz, 'reason': 'short_known_note'})
                continue
            if n_type == NT_AUXV and descsz >= 16:
                for off in range(0, descsz - (descsz % 16), 16):
                    a_type, a_val = struct.unpack_from('<QQ', desc, off)
                    if a_type == 0:
                        break
                    self.auxv[a_type] = a_val
            elif n_type == NT_PRSTATUS and descsz >= 336:
                # Linux x86_64 elf_prstatus: pr_pid at offset 32 (i32), pr_reg at offset 112 (27 * u64)
                pr_pid = struct.unpack_from('<i', desc, 32)[0]
                if pr_pid <= 0:
                    self.note_issues.append({'reason': 'invalid_thread_id', 'tid': pr_pid})
                    continue
                if pr_pid in self.thread_ids or pr_pid in self.ambiguous_thread_ids:
                    self.ambiguous_thread_ids.add(pr_pid)
                    self.thread_ids = [tid for tid in self.thread_ids if tid != pr_pid]
                    self.threads = [thread for thread in self.threads if thread['tid'] != pr_pid]
                    self.note_issues.append({'reason': 'duplicate_thread_registers', 'tid': pr_pid})
                    continue
                if pr_pid > 0 and pr_pid not in self.thread_ids:
                    self.thread_ids.append(pr_pid)
                reg_names = (
                    'r15', 'r14', 'r13', 'r12', 'bp', 'bx', 'r11', 'r10', 'r9', 'r8',
                    'ax', 'cx', 'dx', 'si', 'di', 'orig_ax', 'ip', 'cs', 'flags', 'sp', 'ss',
                )
                reg_vals = struct.unpack_from('<21Q', desc, 112)
                self.threads.append({
                    'tid': pr_pid,
                    'registers': {k: hex(v) for k, v in zip(reg_names, reg_vals)},
                })
            elif n_type == NT_PRPSINFO and descsz >= 136:
                if self.prpsinfo is not None:
                    self.note_issues.append({'reason': 'duplicate_process_info'})
                    continue
                # Linux x86_64 elf_prpsinfo: pr_fname[16] at offset 40, pr_psargs[80] at offset 56
                fname = desc[40:56].split(b'\0', 1)[0].decode('utf-8', 'replace')
                psargs = desc[56:136].split(b'\0', 1)[0].decode('utf-8', 'replace')
                self.prpsinfo = {'fname': fname, 'psargs': psargs, 'pid': struct.unpack_from('<i', desc, 24)[0]}

    def read_notes(self) -> dict[str, Any]:
        return {
            'auxv': dict(self.auxv),
            'prpsinfo': self.prpsinfo,
            'thread_ids': list(self.thread_ids),
            'threads': list(self.threads),
            'issues': list(self.note_issues),
            'ambiguous_thread_ids': sorted(self.ambiguous_thread_ids),
        }

    def _is_in_captured_runs(self, va: int, length: int) -> bool:
        if self.captured_runs is None:
            return True
        end = va + length
        for run_start, run_end in self.captured_runs:
            if run_start <= va and end <= run_end:
                return True
        return False

    def read_virtual(self, address: int, size: int, *, max_bytes: int = 65536) -> dict[str, Any]:
        """Read up to max_bytes from [address, address + size) across PT_LOAD segments."""
        if size < 0:
            raise ValueError('Negative read size')
        bounded = min(size, max_bytes)
        extents: list[dict[str, Any]] = []
        missing: list[dict[str, Any]] = []
        if bounded == 0:
            return {'address': hex(address), 'requested_bytes': size, 'examined_bytes': 0,
                    'recovered_bytes': 0, 'extents': [], 'missing_ranges': []}
        with self.path.open('rb') as stream:
            cursor = address
            stop = address + bounded
            while cursor < stop:
                matched = None
                next_seg_start = stop
                for seg in self.segments:
                    if seg.vaddr <= cursor < seg.file_backed_end_vaddr:
                        matched = seg
                        break
                    if seg.vaddr > cursor:
                        next_seg_start = min(next_seg_start, seg.vaddr)
                if matched is None:
                    omitted = next((seg for seg in self.segments if seg.file_backed_end_vaddr <= cursor < seg.end_vaddr), None)
                    if omitted is not None:
                        gap_end = min(stop, omitted.end_vaddr)
                        missing.append({'offset': cursor-address, 'virtual_address': hex(cursor),
                                        'length': gap_end-cursor, 'reason': 'excluded_by_poddump_coverage'})
                        cursor = gap_end
                        continue
                    gap_end = min(stop, next_seg_start)
                    missing.append({'offset': cursor - address, 'virtual_address': hex(cursor),
                                    'length': gap_end - cursor, 'reason': 'not_in_core_pt_load'})
                    cursor = gap_end
                    continue
                chunk_end = min(stop, matched.file_backed_end_vaddr)
                if self.captured_runs is not None:
                    run = next(((lo, hi) for lo, hi in self.captured_runs if hi > cursor), None)
                    if run is None or run[0] > cursor:
                        gap_end = min(chunk_end, run[0] if run else chunk_end)
                        missing.append({'offset': cursor - address, 'virtual_address': hex(cursor),
                                        'length': gap_end - cursor, 'reason': 'excluded_by_poddump_coverage'})
                        cursor = gap_end
                        continue
                    chunk_end = min(chunk_end, run[1])
                chunk_len = chunk_end - cursor
                if not self._is_in_captured_runs(cursor, chunk_len):
                    missing.append({'offset': cursor - address, 'virtual_address': hex(cursor),
                                    'length': chunk_len, 'reason': 'excluded_by_poddump_coverage'})
                    cursor = chunk_end
                    continue
                file_pos = matched.file_offset + (cursor - matched.vaddr)
                stream.seek(file_pos)
                data = stream.read(chunk_len)
                if len(data) != chunk_len:
                    raise CoreFormatError(f'Short read in {self.path} at offset {file_pos}')
                extents.append({
                    'offset': cursor - address,
                    'virtual_address': hex(cursor),
                    'length': chunk_len,
                    'core_file_offset': file_pos,
                    'segment_permissions': matched.permissions,
                    'data_hex': data.hex(),
                    'sha256': hashlib.sha256(data).hexdigest(),
                })
                cursor = chunk_end
        recovered = sum(e['length'] for e in extents)
        return {
            'address': hex(address),
            'requested_bytes': size,
            'examined_bytes': bounded,
            'truncated_by_budget': size > bounded,
            'recovered_bytes': recovered,
            'extents': extents,
            'missing_ranges': missing,
        }

    def read_contiguous_prefix(self, address: int, max_size: int) -> tuple[bytes, dict[str, Any]]:
        """Return contiguous bytes starting at address (up to first gap) plus read metadata."""
        meta = self.read_virtual(address, max_size, max_bytes=max_size)
        parts: list[bytes] = []
        expected = 0
        for ext in meta['extents']:
            if ext['offset'] != expected:
                break
            parts.append(bytes.fromhex(ext['data_hex']))
            expected += ext['length']
        return b''.join(parts), meta


class CoreIndex:
    """Index of verified PodDump Core files matched by host PID, boot_id, and starttime."""

    def __init__(self, expected_boot_id: str | None = None, expected_node: str | None = None,
                 clock_ticks_per_second: int = 100,
                 kernel_start_ns: int | None = None, kernel_end_ns: int | None = None):
        self.expected_boot_id = expected_boot_id
        self.expected_node = expected_node
        self.clock_ticks_per_second = clock_ticks_per_second
        self.kernel_start_ns = kernel_start_ns
        self.kernel_end_ns = kernel_end_ns
        self.by_pid: dict[int, list[CoreProcessEntry]] = {}
        self.manifests: list[dict[str, Any]] = []
        self.issues: list[dict[str, Any]] = []
        self.core_roots: list[Path] = []

    @classmethod
    def from_paths(cls, paths: list[Path] | None = None, *, case_dir: Path | None = None,
                   expected_boot_id: str | None = None, expected_node: str | None = None,
                   clock_ticks_per_second: int = 100,
                   kernel_start_ns: int | None = None, kernel_end_ns: int | None = None,
                   auto_discover_sibling: bool = True) -> CoreIndex:
        if case_dir is not None:
            manifest = Path(case_dir) / 'manifest.json'
            if manifest.is_file():
                raw = json.loads(manifest.read_text(encoding='utf-8'))
                if raw.get('tool') == 'kerneldump':
                    source = raw.get('source') or {}
                    expected_boot_id = expected_boot_id or source.get('boot_id')
                    expected_node = expected_node or source.get('node')
                    kernel_start_ns = raw.get('start_ns') if kernel_start_ns is None else kernel_start_ns
                    kernel_end_ns = raw.get('end_ns') if kernel_end_ns is None else kernel_end_ns
        index = cls(expected_boot_id=expected_boot_id, expected_node=expected_node,
                    clock_ticks_per_second=clock_ticks_per_second,
                    kernel_start_ns=kernel_start_ns, kernel_end_ns=kernel_end_ns)
        candidates: list[Path] = []
        for item in paths or ():
            if item is not None:
                candidates.append(Path(item))
        index.core_roots = [p.resolve() for p in candidates if p.is_dir()]
        # Process explicit manifests before loose Core discovery, so verified
        # identity and coverage take precedence over filename-only entries.
        candidates.sort(key=lambda p: 0 if p.is_file() and p.suffix == '.json' else 1)
        if auto_discover_sibling and case_dir is not None:
            resolved_case = Path(case_dir).resolve()
            for sibling in (resolved_case / 'poddump', resolved_case.parent / 'poddump',
                            resolved_case / 'core', resolved_case.parent / 'core'):
                if sibling.is_dir() and sibling not in candidates:
                    candidates.append(sibling)
        seen_paths: set[Path] = set()
        for candidate in candidates:
            try:
                resolved = candidate.resolve(strict=True)
            except OSError as exc:
                index.issues.append({'path': str(candidate), 'error': str(exc)})
                continue
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            if resolved.is_file():
                if resolved.suffix == '.json':
                    index.add_manifest(resolved)
                elif resolved.suffix == '.core':
                    index.add_core_file(resolved)
            elif resolved.is_dir():
                index.add_directory(resolved)
        return index

    def add_directory(self, directory: Path) -> None:
        manifest_files = sorted(directory.rglob('manifest.json'))
        if len(manifest_files) > 64:
            self.issues.append({'directory': str(directory), 'error': 'PodDump manifest discovery capped at 64 files'})
        for manifest in manifest_files[:64]:
            self.add_manifest(manifest)
        core_files = sorted(directory.rglob('*.core'))
        if len(core_files) > 256:
            self.issues.append({'directory': str(directory), 'error': 'PodDump Core discovery capped at 256 files'})
        for core_file in core_files[:256]:
            if not any(e.core_path == core_file.resolve() for entries in self.by_pid.values() for e in entries):
                self.add_core_file(core_file)

    def add_manifest(self, manifest_path: Path) -> None:
        try:
            raw = json.loads(manifest_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            self.issues.append({'manifest': str(manifest_path), 'error': str(exc)})
            return
        if not isinstance(raw, dict):
            return
        current_schema = raw.get('tool') == 'PodDump' and raw.get('schema') == 2
        legacy_schema = raw.get('format') == 'PodDump.Manifest'
        if not (current_schema or legacy_schema):
            self.issues.append({'manifest': str(manifest_path), 'error': 'Not a supported PodDump manifest'})
            return
        boot_id = raw.get('boot_id')
        node = raw.get('node')
        if self.expected_boot_id and boot_id != self.expected_boot_id:
            self.issues.append({
                'manifest': str(manifest_path),
                'error': f'PodDump boot_id {boot_id} differs from KernelDump boot_id {self.expected_boot_id}',
            })
            return
        if self.expected_node and node != self.expected_node:
            self.issues.append({
                'manifest': str(manifest_path),
                'error': f'PodDump node {node} differs from KernelDump node {self.expected_node}',
            })
            return
        pod_uid = raw.get('pod_uid')
        manifest_dir = manifest_path.resolve().parent
        rows: list[dict[str, Any]] = []
        if isinstance(raw.get('processes'), list):
            rows = [r for r in raw['processes'] if isinstance(r, dict)]
        elif raw.get('format') == 'PodDump.Manifest' and isinstance(raw.get('dumps'), list):
            rows = [r for r in raw['dumps'] if isinstance(r, dict)]
        else:
            return
        self.manifests.append({
            'path': str(manifest_path.resolve()),
            'boot_id': boot_id,
            'node': node,
            'pod_uid': pod_uid,
            'begin_ns': raw.get('begin_ns'),
            'end_ns': raw.get('end_ns'),
        })
        for row in rows:
            if current_schema and row.get('status') not in ('complete', 'partial'):
                self.issues.append({'manifest': str(manifest_path), 'status': row.get('status'),
                                    'error': 'Core row is not a completed durable collection'})
                continue
            identity = row.get('identity') if isinstance(row.get('identity'), dict) else row
            pid = identity.get('pid') or identity.get('host_pid') or row.get('host_pid') or row.get('pid')
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                continue
            starttime = identity.get('starttime', identity.get('starttime_ticks'))
            if type(starttime) is not int or starttime < 0:
                starttime = None
            core_rel = row.get('file') or row.get('partial_file') or row.get('core_path') or row.get('core_file')
            if isinstance(core_rel, str) and core_rel:
                core_path = (manifest_dir / core_rel).resolve()
            elif starttime is not None:
                core_path = (manifest_dir / f'{pid}_{starttime}.core').resolve()
            else:
                continue
            if core_path.parent != manifest_dir:
                self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                    'error': 'Core path escapes PodDump collection directory'})
                continue
            if not core_path.is_file():
                moved = {p.resolve() for root in self.core_roots
                         if (p := root / core_path.name).is_file() and p.resolve().parent == root}
                if len(moved) > 1:
                    self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                        'error': 'Ambiguous Core in explicit directories'})
                    continue
                if moved:
                    core_path = moved.pop()
            if not core_path.is_file():
                continue
            details = row.get('details') if isinstance(row.get('details'), dict) else {}
            coverage = details.get('coverage') if isinstance(details.get('coverage'), dict) else {}
            partial = current_schema and row.get('status') == 'partial'
            if partial and (coverage.get('complete') is not False
                            or type(details.get('durable_ns')) is not int
                            or type(details.get('partial_retained_ns')) is not int
                            or not coverage.get('captured_runs')):
                self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                    'error': 'Partial Core needs durable retention and a nonempty captured run ledger'})
                continue
            if current_schema and not partial and coverage.get('complete') is not True:
                self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                    'error': 'Core row lacks complete captured coverage'})
                continue
            if current_schema and not isinstance(coverage.get('captured_runs'), list):
                self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                    'error': 'Core row lacks captured run ledger'})
                continue
            runs = None
            if isinstance(coverage.get('captured_runs'), list):
                rows_valid = all(isinstance(r, dict) and type(r.get('start')) is int
                                 and type(r.get('end')) is int and 0 <= r['start'] < r['end'] <= 2**64
                                 and (not current_schema or type(r.get('file_offset')) is int
                                      and 0 <= r['file_offset'] < 2**64)
                                 for r in coverage['captured_runs'])
                if not rows_valid:
                    self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                        'error': 'Invalid PodDump captured range'})
                    continue
                runs = [(r['start'], r['end']) for r in coverage['captured_runs']]
            expected_segments = ([(r['start'], r['end'], r['file_offset'])
                                  for r in coverage['captured_runs']] if current_schema else None)
            entry = CoreProcessEntry(
                pid=pid,
                core_path=core_path,
                starttime_ticks=starttime,
                boot_id=boot_id,
                node=node,
                pod_uid=pod_uid or row.get('pod_uid'),
                container_id=identity.get('container_id') or row.get('container_id'),
                cgroup=identity.get('cgroup') or row.get('cgroup'),
                executable=details.get('executable'),
                expected_sha256=details.get('core_sha256'),
                begin_ns=row.get('begin_ns', raw.get('begin_ns')),
                end_ns=row.get('end_ns', raw.get('end_ns')),
                manifest_path=manifest_path.resolve(),
                captured_runs=runs,
                expected_segments=expected_segments,
                capture_status=row.get('status'),
                coverage_complete=coverage.get('complete'),
            )
            if partial:
                try:
                    entry.open_core()
                except (CoreFormatError, OSError) as exc:
                    self.issues.append({'manifest': str(manifest_path), 'pid': pid,
                                        'error': f'Invalid partial Core or captured run ledger: {exc}'})
                    continue
            self.by_pid.setdefault(pid, []).append(entry)

    def add_core_file(self, core_path: Path) -> None:
        match = CORE_NAME_RE.match(core_path.name)
        pid = int(match.group(1)) if match else None
        starttime = int(match.group(2)) if match else None
        if pid is None:
            try:
                parsed = ParsedCore(core_path)
                if parsed.thread_ids:
                    pid = parsed.thread_ids[0]
            except CoreFormatError as exc:
                self.issues.append({'core': str(core_path), 'error': str(exc)})
                return
        if pid is None or pid <= 0:
            return
        entry = CoreProcessEntry(
            pid=pid,
            core_path=core_path.resolve(),
            starttime_ticks=starttime,
        )
        self.by_pid.setdefault(pid, []).append(entry)

    def match_process(self, pid: int, start_boottime_ns: int | None = None) -> tuple[CoreProcessEntry | None, str | None]:
        """Return a verified CoreProcessEntry for (pid, start_boottime_ns), or (None, reason)."""
        candidates = self.by_pid.get(pid) or []
        if not candidates:
            return None, 'no_core_for_pid'
        if not self.expected_boot_id or start_boottime_ns is None or self.clock_ticks_per_second <= 0:
            return None, 'kernel_execution_identity_unavailable'
        expected_ticks = None
        if start_boottime_ns is not None and self.clock_ticks_per_second > 0:
            expected_ticks = (start_boottime_ns * self.clock_ticks_per_second) // 1_000_000_000
        verified: list[CoreProcessEntry] = []
        for entry in candidates:
            if entry.boot_id != self.expected_boot_id or not entry.manifest_path or entry.starttime_ticks is None:
                continue
            if self.expected_node and entry.node != self.expected_node:
                continue
            # Match the main kernel identity gate and SDK indexer exactly.
            # A nearby tick alone is not evidence of the same process execution.
            if entry.starttime_ticks != expected_ticks:
                continue
            verified.append(entry)
        if not verified:
            return None, 'core_execution_identity_unverified'
        if len({entry.core_path for entry in verified}) != 1:
            return None, 'ambiguous_core_for_process'
        entry = verified[0]
        try:
            parsed = entry.open_core()
            if entry.pid not in parsed.thread_ids:
                raise CoreFormatError('Core NT_PRSTATUS has no matching process leader PID')
        except (CoreFormatError, OSError) as exc:
            self.issues.append({'core': str(entry.core_path), 'pid': pid, 'error': str(exc)})
            return None, 'core_header_or_capture_ledger_mismatch'
        return entry, None
