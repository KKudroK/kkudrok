"""Shared read-only LiME physical backend, used by the SDK and kernel engines."""
from __future__ import annotations
import bisect
import mmap
import os
import struct
import threading
from pathlib import Path
LIME_HEADER = struct.Struct("<IIQQQ")
_SPARSE_CACHE_LOCK = threading.RLock()
_SPARSE_INDEX_CACHE: dict[tuple, tuple[int, tuple, tuple, tuple]] = {}

class AnalysisError(RuntimeError):
    """An unavailable byte, unsupported layout, or inconsistent structure."""


class MissingBytes(AnalysisError):
    pass


class SparseLime:
    """Read-only mmap plus physical extent index; omitted pages stay missing."""

    def __init__(self, path: Path):
        resolved = Path(path).resolve()
        self.file = resolved.open('rb')
        self.mem: mmap.mmap | None = None
        self.ranges: list[tuple[int, int, int]] = []
        self.starts: list[int] = []
        self.file_starts: list[int] = []
        self.last = -1
        self.stats = {'read_calls': 0, 'read_bytes': 0, 'unpack_calls': 0,
                      'unpack_bytes': 0, 'zero_copy_unpacks': 0,
                      'string_search_bytes': 0, 'bootstrap_scan_bytes': 0,
                      'bootstrap_candidates_checked': 0}
        try:
            st = os.fstat(self.file.fileno())
            cache_key = (str(resolved), st.st_size, st.st_mtime_ns)
            self.mem = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ)
            with _SPARSE_CACHE_LOCK:
                cached = _SPARSE_INDEX_CACHE.get(cache_key)
            if cached is not None and cached[0] == len(self.mem):
                _, c_ranges, c_starts, c_file_starts = cached
                self.ranges = list(c_ranges)
                self.starts = list(c_starts)
                self.file_starts = list(c_file_starts)
                return
            offset = 0
            while offset < len(self.mem):
                if offset + LIME_HEADER.size > len(self.mem):
                    raise AnalysisError(f'Truncated LiME header at {offset:#x}')
                magic, version, start, end, _ = LIME_HEADER.unpack_from(self.mem, offset)
                if magic != 0x4C694D45 or version != 1 or end < start:
                    raise AnalysisError(f'Invalid LiME header at {offset:#x}')
                payload = offset + LIME_HEADER.size
                next_offset = payload + end - start + 1
                if next_offset > len(self.mem):
                    raise AnalysisError(f'Truncated LiME payload at {offset:#x}')
                if self.ranges and start < self.ranges[-1][1]:
                    raise AnalysisError('LiME physical extents overlap or are not sorted')
                self.ranges.append((start, end + 1, payload))
                self.starts.append(start)
                self.file_starts.append(payload)
                offset = next_offset
            if not self.ranges:
                raise AnalysisError('Empty LiME image')
            with _SPARSE_CACHE_LOCK:
                if len(_SPARSE_INDEX_CACHE) >= 8:
                    _SPARSE_INDEX_CACHE.pop(next(iter(_SPARSE_INDEX_CACHE)), None)
                _SPARSE_INDEX_CACHE[cache_key] = (
                    len(self.mem),
                    tuple(self.ranges),
                    tuple(self.starts),
                    tuple(self.file_starts),
                )
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self.mem is not None:
            self.mem.close()
            self.mem = None
        self.file.close()

    def locate(self, address: int) -> tuple[int, int, int]:
        if self.last >= 0:
            span = self.ranges[self.last]
            if span[0] <= address < span[1]:
                return span
        index = bisect.bisect_right(self.starts, address) - 1
        if index < 0 or address >= self.ranges[index][1]:
            raise MissingBytes(f'Physical bytes not collected at {address:#x}')
        self.last = index
        return self.ranges[index]

    def read(self, address: int, size: int) -> bytes:
        if size < 0 or size > 65536:
            raise AnalysisError(f'Invalid bounded read size: {size}')
        self.stats['read_calls'] += 1
        self.stats['read_bytes'] += size
        chunks = []
        while size:
            start, end, offset = self.locate(address)
            take = min(size, end - address)
            position = offset + address - start
            chunks.append(self.mem[position:position + take])
            size -= take
            address += take
        return b''.join(chunks)

    def availability(self, address: int, length: int) -> tuple[bool, int]:
        """Contiguous captured extent or known hole, using LiME headers only."""
        if address < 0 or length <= 0:
            raise AnalysisError('Invalid physical availability interval')
        index = bisect.bisect_right(self.starts, address) - 1
        if index >= 0 and address < self.ranges[index][1]:
            return True, min(length, self.ranges[index][1] - address)
        following = index + 1
        end = self.starts[following] if following < len(self.starts) else address + length
        return False, min(length, end - address)

    def unpack(self, address: int, compiled: struct.Struct) -> tuple:
        self.stats['unpack_calls'] += 1
        self.stats['unpack_bytes'] += compiled.size
        start, end, offset = self.locate(address)
        if address + compiled.size <= end:
            self.stats['zero_copy_unpacks'] += 1
            return compiled.unpack_from(self.mem, offset + address - start)
        return compiled.unpack(self.read(address, compiled.size))

    def file_to_physical(self, offset: int) -> int:
        index = bisect.bisect_right(self.file_starts, offset) - 1
        if index >= 0:
            start, end, base = self.ranges[index]
            if base <= offset < base + end - start:
                return start + offset - base
        raise MissingBytes(f'File offset {offset:#x} is a LiME header, not memory')

