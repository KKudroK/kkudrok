"""7. glibc 힙  (formerly rust_state/heap_glibc.py)

glibc malloc heap census from captured memory (x86-64, glibc >= 2.32 safe-linking).

Walks every chunk of the main heap and of thread-arena heaps, finds mmapped
chunks, and separates live from free: a chunk is free when the next chunk's
PREV_INUSE bit is clear (bins), or when it sits on a tcache or fastbin list,
which keep that bit set. Arena and tcache structures are located from the
heap itself; no libc symbol is needed.
"""
import struct
from bisect import bisect_right
from dataclasses import dataclass, field


PREV_INUSE, IS_MMAPPED, NON_MAIN = 1, 2, 4
HEAP_MAX = 64 << 20
TCACHE_CHUNK = 0x290
MALLOC_STATE_TOP = 96          # offset of `top` in struct malloc_state (glibc 2.26+)
MALLOC_STATE_SIZE = 2200
TCACHE_BINS = 64


@dataclass(frozen=True)
class Allocation:
    address: int        # user pointer (chunk + 16)
    size: int           # usable bytes
    chunk: int
    arena: str
    state: str          # live | free_bin | free_tcache | free_fastbin | top | unknown


@dataclass
class HeapReport:
    allocations: list = field(default_factory=list)       # live only, sorted by address
    free: list = field(default_factory=list)
    arenas: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    status: str = 'not_run'
    foreign_heap: bool = False
    main_allocator: str = 'glibc'
    unknown: list = field(default_factory=list)

    def __post_init__(self):
        self._starts = None

    def find(self, address):
        """The live allocation whose user bytes contain address, or None."""
        if self._starts is None:
            self._starts = [a.address for a in self.allocations]
        index = bisect_right(self._starts, address) - 1
        if index >= 0:
            item = self.allocations[index]
            if item.address <= address < item.address + item.size:
                return item
        return None


def _walk(reader, start, end, arena):
    """Chunks from start to end; returns (chunks, reached_end)."""
    chunks, cursor = [], start
    # Read headers only. A large or partly missing payload must not cause a
    # whole-arena allocation or discard already recovered headers.
    while cursor + 16 <= end and len(chunks) < 1_000_000:
        raw = reader.read(cursor, 16)
        if raw is None:
            return chunks, False
        size = struct.unpack_from('<Q', raw, 8)[0]
        csize = size & ~7
        if csize < 32 or csize % 16 or cursor + csize > end:
            return chunks, False
        chunks.append((cursor, csize, size & 7))
        cursor += csize
        if cursor == end:
            return chunks, True
    return chunks, cursor == end


def _classify(reader, chunks, arena, region_end, reached_end=False):
    """Do not identify the last recovered chunk as top after an interrupted walk."""
    out = []
    for i, (chunk, csize, flags) in enumerate(chunks):
        if i == len(chunks) - 1:
            state = 'top' if reached_end and chunk + csize == region_end else 'unknown'
            out.append(Allocation(chunk + 16, csize - 16, chunk, arena, state))
            continue
        nxt = chunks[i + 1][2]
        state = 'live' if nxt & PREV_INUSE else 'free_bin'
        out.append(Allocation(chunk + 16, csize - 8 if state == 'live' else csize - 16, chunk, arena, state))
    return out


def _decode_tcache_ptr(position, stored, chunk_set, safe_linking):
    revealed = stored ^ (position >> 12)
    if safe_linking is True:
        return revealed, True
    if safe_linking is False:
        return stored, False
    # Probe glibc >= 2.32 safe-linking vs legacy unmangled pointers using known chunks.
    if (revealed - 16) in chunk_set and (stored - 16) not in chunk_set:
        return revealed, True
    if (stored - 16) in chunk_set and (revealed - 16) not in chunk_set:
        return stored, False
    return (revealed, True) if (revealed - 16) in chunk_set else (stored, safe_linking)


def _decode_fastbin_ptr(position, stored, chunk_set, safe_linking):
    revealed = stored ^ (position >> 12)
    if safe_linking is True:
        return revealed, True
    if safe_linking is False:
        return stored, False
    if revealed in chunk_set and stored not in chunk_set:
        return revealed, True
    if stored in chunk_set and revealed not in chunk_set:
        return stored, False
    return (revealed, True) if revealed in chunk_set else (stored, safe_linking)


def _tcache_frees(reader, tcache_chunk, chunk_set, safe_linking=None):
    """Chunks on one thread's tcache lists; entries[] are plain, next links are mangled in glibc>=2.32."""
    base = tcache_chunk + 16
    raw = reader.read(base, TCACHE_BINS * 2 + TCACHE_BINS * 8)
    if raw is None:
        return None
    counts = struct.unpack_from(f'<{TCACHE_BINS}H', raw)
    entries = struct.unpack_from(f'<{TCACHE_BINS}Q', raw, TCACHE_BINS * 2)
    if any(c > 1024 for c in counts) or not any(counts):
        return set() if not any(counts) and not any(entries) else None
    found = set()
    detected = safe_linking
    for count, entry in zip(counts, entries):
        cursor, steps = entry, 0
        while cursor and steps < count:
            chunk = cursor - 16
            if chunk not in chunk_set:
                return None                   # not a tcache after all
            found.add(chunk)
            stored = reader.u64(cursor)
            if stored is None:
                break
            if stored == 0:
                cursor = 0
            else:
                cursor, detected = _decode_tcache_ptr(cursor, stored, chunk_set, detected)
            steps += 1
    return found


def _find_main_arena(reader, top_chunk):
    """struct malloc_state whose `top` field holds the main heap's top chunk."""
    needle = struct.pack('<Q', top_chunk)
    for image in reader.images.images:
        for load in image.load_ranges:
            if not load.flags & 2:
                continue
            for start, data in reader.pieces(load.start, load.end):
                at = data.find(needle)
                while at >= 0:
                    base = start + at - MALLOC_STATE_TOP
                    if (start + at) % 8 == 0 and _plausible_arena(reader, base):
                        return base
                    at = data.find(needle, at + 1)
    return None


def _plausible_arena(reader, base):
    """Every bin of a real malloc_state is a consistent doubly linked list head.

    bin_at(m, i) is the address 16 bytes before bins[2i-2]. An empty bin has
    fd == bk == header; a non-empty one has fd->bk == header and bk->fd == header.
    Requiring this for (nearly) all 127 bins rejects coincidental matches of the
    top pointer, whatever the bins currently hold.
    """
    raw = reader.read(base, MALLOC_STATE_SIZE)
    if raw is None:
        return False
    consistent = 0
    for i in range(127):
        header = base + 112 + i * 16 - 16
        fd, bk = struct.unpack_from('<QQ', raw, 112 + i * 16)
        if fd == header and bk == header:
            consistent += 1
        elif fd and bk and reader.u64(fd + 24) == header and reader.u64(bk + 16) == header:
            consistent += 1
    nxt = struct.unpack_from('<Q', raw, 2160)[0]
    return consistent >= 120 and nxt != 0


def _fastbin_frees(reader, arena_base, chunk_set, safe_linking=None):
    found = set()
    detected = safe_linking
    for i in range(10):
        cursor = reader.u64(arena_base + 16 + i * 8)
        steps = 0
        while cursor and steps < 100000 and cursor in chunk_set:
            found.add(cursor)
            stored = reader.u64(cursor + 16)
            if stored is None:
                break
            if stored == 0:
                cursor = 0
            else:
                cursor, detected = _decode_fastbin_ptr(cursor + 16, stored, chunk_set, detected)
            steps += 1
    return found


def _detect_foreign_allocator(reader):
    paths = " ".join((getattr(img, "path", "") or "").lower() for img in reader.images.images)
    for name in ("jemalloc", "mimalloc", "tcmalloc", "musl"):
        if name in paths:
            return name
    return None


def recover_heap(reader):
    report = HeapReport()
    foreign = _detect_foreign_allocator(reader)
    if foreign:
        report.foreign_heap = True
        report.main_allocator = foreign
        report.issues.append(f"foreign allocator detected ({foreign}); glibc heap census skipped")
    regions = []
    main = next((m for m in reader.mappings if m.path == '[heap]'), None)
    if main is not None:
        start = (main.start + 15) & ~15
        regions.append(('main', start, main.end))
    else:
        report.issues.append('no [heap] mapping (brk heap unused or not captured)')
    for mapping in reader.mappings:
        if mapping.path or mapping.is_file_backed or not mapping.flags & 2 or mapping.start % HEAP_MAX:
            continue
        info = reader.read(mapping.start, 48)
        if info is None:
            continue
        ar_ptr, prev, size = struct.unpack_from('<QQQ', info)
        if not (0 < size <= HEAP_MAX and mapping.start + size <= mapping.end):
            continue
        # First chunk follows heap_info (and malloc_state on an arena's first heap).
        for header in (48, 32):
            first = mapping.start + header
            if ar_ptr == first:
                first += MALLOC_STATE_SIZE
            first = ((first + 16 + 15) & ~15) - 16
            chunks, ok = _walk(reader, first, mapping.start + size, f'arena@{ar_ptr:#x}')
            if ok:
                regions.append((f'arena@{ar_ptr:#x}', first, mapping.start + size))
                report.arenas.append(dict(arena=ar_ptr, heap=mapping.start, size=size, first_chunk=first,
                                          heap_info_size=header))
                break
    every = []
    for arena, start, end in regions:
        chunks, ok = _walk(reader, start, end, arena)
        if arena == 'main' and not ok and not chunks:
            # Missing headers cannot distinguish another allocator from a
            # partial capture. Leave these bytes to the raw scans.
            report.issues.append('main heap headers unavailable or not recognized as glibc; raw scan only')
            continue
        if not ok:
            report.issues.append(f'{arena}: chunk walk stopped early at {start:#x}+')
        if arena == 'main' and chunks:
            report.arenas.insert(0, dict(arena='main', heap=start, size=end - start, first_chunk=start,
                                         top=chunks[-1][0] if ok else None,
                                         walked_end=chunks[-1][0] + chunks[-1][1]))
        every.extend(_classify(reader, chunks, arena, end, ok))
    chunk_set = {a.chunk for a in every}
    frees = set()
    for a in every:
        if a.state == 'live' and a.size + 8 == TCACHE_CHUNK:
            tcache = _tcache_frees(reader, a.chunk, chunk_set)
            if tcache is not None:
                frees |= {('free_tcache', c) for c in tcache}
    main_top = next((x.get('top') for x in report.arenas if x['arena'] == 'main'), None)
    arena_bases = [x['arena'] for x in report.arenas if x['arena'] != 'main']
    if main_top:
        base = _find_main_arena(reader, main_top)
        if base is None:
            report.issues.append('main arena not located; fastbin frees may be counted live')
        else:
            arena_bases.append(base)
            report.arenas[0]['malloc_state'] = base
    for base in set(arena_bases):
        frees |= {('free_fastbin', c) for c in _fastbin_frees(reader, base, chunk_set)}
    free_state = {c: s for s, c in frees}
    for a in every:
        state = free_state.get(a.chunk, a.state)
        if state == 'live':
            report.allocations.append(a)
        elif state == 'unknown':
            report.unknown.append(a)
        else:
            report.free.append(Allocation(a.address, a.size, a.chunk, a.arena, state))
    # Large requests are separate mappings that begin with an IS_MMAPPED chunk header.
    for mapping in reader.mappings:
        if mapping.path or mapping.is_file_backed or not mapping.flags & 2:
            continue
        head = reader.read(mapping.start, 16)
        if head is None:
            continue
        prev_size, size = struct.unpack('<QQ', head)
        csize = size & ~7
        if size & IS_MMAPPED and prev_size == 0 and 0 < csize <= mapping.end - mapping.start \
                and csize % 4096 == 0:
            report.allocations.append(Allocation(mapping.start + 16, csize - 16, mapping.start, 'mmap', 'live'))
    report.allocations.sort(key=lambda a: a.address)
    report.status = ('unsupported' if report.foreign_heap and not report.allocations
                     else 'complete' if not report.issues else 'partial')
    return report
