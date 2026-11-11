"""Bounded, read-only parser for PodDump's Linux x86-64 ELF core files."""
import errno
import operator
import os
import struct
from pathlib import Path
from threading import Lock
from types import MappingProxyType

from .errors import InputFormatError
from .models import CapturedRange, FileMapping, Note, ThreadContext, InputLimits

ADDRESS_LIMIT = 1 << 64
METADATA_LIMIT = 64 * 1024 * 1024
REGISTER_NAMES = (
    'r15', 'r14', 'r13', 'r12', 'rbp', 'rbx', 'r11', 'r10', 'r9', 'r8',
    'rax', 'rcx', 'rdx', 'rsi', 'rdi', 'orig_rax', 'rip', 'cs', 'eflags',
    'rsp', 'ss', 'fs_base', 'gs_base', 'ds', 'es', 'fs', 'gs',
)


def require(condition, message):
    if not condition:
        raise InputFormatError(message)


class CoreFile:
    def __init__(self, path, limits=None):
        self.limits = limits or InputLimits()
        self.path = Path(path)
        # Path stat and fstat can report different ctime meanings on Windows.
        # Retain each observation for comparisons through the same API.
        self.initial_path_stat = self.path.stat()
        self._lock = Lock()
        self._pread = getattr(os, 'pread', None)
        self._file = self.path.open('rb', buffering=0)
        self.fd = self._file.fileno()
        try:
            self.initial_stat = os.fstat(self.fd)
            self.file_size = self.initial_stat.st_size
            self._parse()
        except BaseException:
            self.close()
            raise

    def close(self):
        with self._lock:
            if self.fd is not None:
                self._file.close()
                self.fd = None

    def pread(self, offset, size):
        with self._lock:
            if self.fd is None:
                raise ValueError('core is closed')
            if self._pread is not None:
                return self._pread(self.fd, size, offset)
            size = operator.index(size)
            if size < 0:
                raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
            # The private stream's cursor is used only here. Keep seek/read and
            # close serialized; unbuffered reads preserve short-read evidence.
            self._file.seek(offset)
            return self._file.read(size)

    def _metadata(self, offset, size):
        require(0 <= size <= self.limits.max_elf_metadata_bytes and 0 <= offset <= self.file_size
                and size <= self.file_size - offset, 'ELF metadata outside file bounds')
        data = self.pread(offset, size)
        require(len(data) == size, 'ELF metadata truncated during read')
        return data

    def _parse(self):
        header = struct.unpack('<16sHHIQQQIHHHHHH', self._metadata(0, 64))
        ident, kind, machine, version = header[:4]
        require(ident[:7] == b'\x7fELF\x02\x01\x01',
                'expected ELF64 little-endian version 1')
        require(kind == 4, 'expected ET_CORE')
        require(machine == 62, 'unsupported architecture: initial support is Linux x86-64')
        require(version == 1 and header[8] == 64 and header[9] == 56,
                'invalid ELF header or program-header size')
        phoff, phnum = header[5], header[10]
        require(phoff >= 64 and 0 < phnum < 0xffff,
                'invalid/unsupported program-header count or offset')
        raw = self._metadata(phoff, phnum * 56)
        loads, memory_spans, notes = [], [], []
        note_bytes = 0
        for i in range(phnum):
            ptype, flags, offset, vaddr, _, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', raw, i * 56)
            require(offset <= self.file_size and filesz <= self.file_size - offset,
                    'ELF segment extends beyond core file')
            if ptype == 1:
                require(filesz <= memsz and vaddr + memsz <= ADDRESS_LIMIT,
                        'invalid PT_LOAD size or address overflow')
                require(flags & ~7 == 0, 'unsupported PT_LOAD permission flags')
                require(align in (0, 1) or (align & (align - 1) == 0
                        and offset % align == vaddr % align), 'invalid PT_LOAD alignment')
                if memsz:
                    memory_spans.append((vaddr, vaddr + memsz))
                if filesz:
                    loads.append(CapturedRange(vaddr, vaddr + filesz, offset, flags))
            elif ptype == 4:
                note_bytes += filesz
                require(note_bytes <= self.limits.max_note_bytes, 'ELF notes exceed metadata limit')
                notes.extend(self._parse_notes(self._metadata(offset, filesz)))
        memory_spans.sort()
        require(all(a[1] <= b[0] for a, b in zip(memory_spans, memory_spans[1:])),
                'overlapping PT_LOAD virtual ranges')
        self.loads = tuple(sorted(loads, key=lambda r: r.start))
        self.notes = tuple(notes)
        self.architecture = 'x86_64'
        self._decode_notes()

    @staticmethod
    def _parse_notes(data):
        off = 0
        while off < len(data):
            require(len(data) - off >= 12, 'truncated ELF note header')
            namesz, descsz, kind = struct.unpack_from('<III', data, off)
            off += 12
            name_end = off + namesz
            desc_start = off + ((namesz + 3) & ~3)
            desc_end = desc_start + descsz
            next_offset = desc_start + ((descsz + 3) & ~3)
            require(0 < namesz <= 256 and next_offset <= len(data),
                    'invalid ELF note name or descriptor length')
            yield Note(data[off:name_end].rstrip(b'\0'), kind, data[desc_start:desc_end])
            off = next_offset

    def _decode_notes(self):
        records = []
        seen_tids = set()
        pid = None
        files = None
        auxv = None
        for note in self.notes:
            if note.owner == b'CORE' and note.kind == 1:
                require(len(note.data) == 336, 'invalid x86-64 NT_PRSTATUS length')
                tid = struct.unpack_from('<i', note.data, 32)[0]
                require(tid > 0 and tid not in seen_tids, 'invalid or duplicate NT_PRSTATUS TID')
                seen_tids.add(tid)
                values = struct.unpack_from('<27Q', note.data, 112)
                records.append(dict(tid=tid, registers=MappingProxyType(dict(zip(REGISTER_NAMES, values))),
                                    fp_registers=None, xstate=None))
            elif (note.owner, note.kind) in ((b'CORE', 2), (b'LINUX', 0x202)):
                require(bool(records), 'FP/XSAVE note without preceding thread status')
                key = 'fp_registers' if note.kind == 2 else 'xstate'
                require(records[-1][key] is None, 'duplicate thread FP/XSAVE note')
                require(len(note.data) == 512 if key == 'fp_registers' else len(note.data) >= 576,
                        'invalid x86-64 FP/XSAVE note size')
                records[-1][key] = note.data
            elif note.owner == b'CORE' and note.kind == 3:
                require(pid is None and len(note.data) == 136, 'invalid/duplicate NT_PRPSINFO')
                pid = struct.unpack_from('<i', note.data, 24)[0]
                require(pid > 0, 'invalid NT_PRPSINFO PID')
            elif note.owner == b'CORE' and note.kind == 6:
                require(auxv is None, 'duplicate NT_AUXV note')
                auxv = self._decode_auxv(note.data)
            elif note.owner == b'CORE' and note.kind == 0x46494c45:
                require(files is None, 'duplicate NT_FILE note')
                files = self._decode_files(note.data)
        require(pid is not None and bool(records), 'missing process/thread identity notes')
        self.auxv = MappingProxyType(auxv or {})
        self.pid = pid
        self.threads = tuple(ThreadContext(**r) for r in records)
        self.file_mappings = files if files is not None else ()

    @staticmethod
    def _decode_files(data):
        require(len(data) >= 16, 'truncated NT_FILE')
        count, page_size = struct.unpack_from('<QQ', data)
        require(page_size > 0 and page_size & (page_size - 1) == 0,
                'invalid NT_FILE page size')
        table_end = 16 + count * 24
        require(table_end <= len(data), 'NT_FILE count exceeds descriptor')
        names = data[table_end:].split(b'\0')
        require(len(names) == count + 1 and names[-1] == b'', 'invalid NT_FILE pathname list')
        files = []
        for i in range(count):
            start, end, pages = struct.unpack_from('<QQQ', data, 16 + i * 24)
            offset = pages * page_size
            require(start < end and offset < ADDRESS_LIMIT
                    and offset + end - start <= ADDRESS_LIMIT, 'NT_FILE address/offset overflow')
            require(bool(names[i]), 'empty NT_FILE pathname')
            files.append(FileMapping(start, end, offset, names[i]))
        ordered = sorted(files, key=lambda r: r.start)
        require(all(a.end <= b.start for a, b in zip(ordered, ordered[1:])),
                'overlapping NT_FILE mappings')
        return tuple(files)


    @staticmethod
    def _decode_auxv(data):
        require(bool(data) and len(data) % 16 == 0, 'invalid NT_AUXV length')
        result = {}
        pairs = list(struct.iter_unpack('<QQ', data))
        require(pairs[-1][0] == 0, 'NT_AUXV missing AT_NULL')
        for tag, value in pairs[:-1]:
            require(tag != 0, 'NT_AUXV data after AT_NULL')
            require(tag not in result or result[tag] == value, 'conflicting NT_AUXV tag')
            result[tag] = value
        return result
