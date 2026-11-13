"""Resident ELF inventory using captured bytes and NT_FILE; never opens an executable."""
import struct
from bisect import bisect_right
from dataclasses import replace

from .elf import ADDRESS_LIMIT, require
from .errors import InputFormatError, MemoryReadError
from .models import ImageLoad, ImageRecord, ImageReport, MemoryGap, ScanRange


def normalized_path(path):
    return path.removesuffix(' (deleted)')


def _read_image(memory, mapping, limits):
    base = mapping.start
    header = struct.unpack('<16sHHIQQQIHHHHHH', memory.read_va(base, 64))
    ident, kind, machine, version, entry, phoff = header[:6]
    require(ident[:7] == b'\x7fELF\x02\x01\x01' and kind in (2, 3)
            and machine == 62 and version == 1, 'unsupported resident ELF')
    phent, phnum = header[9:11]
    require(header[8] == 64 and phent == 56 and 0 < phnum <= limits.max_image_program_headers,
            'invalid resident ELF header count or size')
    require(64 <= phoff and phoff + phnum * phent <= limits.max_elf_metadata_bytes
            and base + phoff + phnum * phent <= ADDRESS_LIMIT, 'resident program header bounds')
    candidates = [m.start + phoff - m.file_offset for m in memory.file_mappings
                  if m.path_bytes == mapping.path_bytes and m.file_offset <= phoff
                  < m.file_offset + m.end - m.start]
    for address in candidates[:limits.max_images]:
        try:
            raw = memory.read_va(address, phnum * phent)
            return _decode_image(memory, mapping, header, raw, address)
        except (InputFormatError, MemoryReadError, ValueError):
            continue
    raise InputFormatError('resident program headers unavailable or inconsistent')


def _decode_image(memory, mapping, header, raw, phdr_va):
    base, kind, entry, phoff = mapping.start, header[1], header[4], header[5]
    phent, phnum = header[9:11]
    entries = [struct.unpack_from('<IIQQQQQQ', raw, i * phent) for i in range(phnum)]
    loads = [p for p in entries if p[0] == 1]
    anchors = [p for p in loads if p[2] == 0 and p[5] >= 64]
    require(len(anchors) == 1, 'resident ELF needs one offset-zero header load')
    bias = base - anchors[0][3]
    require(bias >= 0 and (kind != 2 or bias == 0), 'inconsistent resident ELF load bias')
    ranges = []
    for _, flags, offset, va, _, filesz, memsz, align in loads:
        require(filesz <= memsz and bias + va + memsz <= ADDRESS_LIMIT
                and offset + filesz <= ADDRESS_LIMIT and flags & ~7 == 0,
                'invalid resident PT_LOAD size or address')
        require(align in (0, 1) or (align & (align - 1) == 0 and va % align == offset % align),
                'invalid resident PT_LOAD alignment')
        if filesz:
            ranges.append(ImageLoad(bias + va, bias + va + filesz, offset, flags))
    ranges.sort(key=lambda r: r.start)
    require(all(a.end <= b.start for a, b in zip(ranges, ranges[1:])), 'overlapping resident loads')
    require(any(r.file_offset <= phoff and phoff + len(raw) <= r.file_offset + r.end - r.start
                and r.start + phoff - r.file_offset == phdr_va for r in ranges),
            'program headers disagree with PT_LOAD mapping')
    for p in entries:
        if p[0] == 6:
            require(bias + p[3] == phdr_va and p[2] == phoff and p[5] >= len(raw),
                    'PT_PHDR disagrees with program headers')
    # Compare at virtual addresses, not all pairs of matching file offsets: RELRO
    # and separate loads may map the same file page more than once.
    file_maps = sorted(memory.file_mappings, key=lambda m: m.start)
    starts = [m.start for m in file_maps]
    for region in ranges:
        cursor = region.start
        while cursor < region.end:
            index = bisect_right(starts, cursor) - 1
            require(index >= 0, 'resident load missing NT_FILE mapping')
            item = file_maps[index]
            require(item.start <= cursor < item.end and item.path_bytes == mapping.path_bytes
                    and item.file_offset + cursor - item.start == region.file_offset + cursor - region.start,
                    'resident load disagrees with NT_FILE offset/path')
            cursor = min(item.end, region.end)
    require(entry + bias < ADDRESS_LIMIT, 'resident entry overflow')
    return ImageRecord(f'elf:{base:x}:{bias:x}', base, bias, mapping.path,
                       mapping.path_bytes, tuple(ranges), phdr_va, phnum, phent, bias + entry)


def _subtract(start, end, occupied):
    """Subtract sorted nonoverlapping intervals without materializing bytes."""
    cursor = start
    for left, right in occupied:
        if right <= cursor:
            continue
        if left >= end:
            break
        if left > cursor:
            yield cursor, left
        cursor = max(cursor, right)
    if cursor < end:
        yield cursor, end


def _read_image_from_auxv(memory, limits):
    """Fallback ELF reconstruction from AUXV when NT_FILE is absent (static binaries)."""
    auxv = memory.auxv
    phdr_va = auxv.get(3)
    phent = auxv.get(4)
    phnum = auxv.get(5)
    entry = auxv.get(9)
    if not (phdr_va and phent == 56 and 0 < (phnum or 0) <= limits.max_image_program_headers and entry):
        return None
    for base in dict.fromkeys((phdr_va - 64, phdr_va & ~0xFFF)):
        try:
            hdr_bytes = memory.read_va(base, 64)
            header = struct.unpack('<16sHHIQQQIHHHHHH', hdr_bytes)
            ident, kind, machine, version, _h_entry, phoff = header[:6]
            if ident[:7] != b'\x7fELF\x02\x01\x01' or kind not in (2, 3) or machine != 62 or version != 1:
                continue
            if header[9] != phent or header[10] != phnum or base + phoff != phdr_va:
                continue
            raw = memory.read_va(phdr_va, phnum * phent)
            entries = [struct.unpack_from('<IIQQQQQQ', raw, i * phent) for i in range(phnum)]
            loads = [p for p in entries if p[0] == 1]
            anchors = [p for p in loads if p[2] == 0 and p[5] >= 64]
            if len(anchors) != 1:
                continue
            bias = base - anchors[0][3]
            ranges = []
            for _, flags, offset, va, _, filesz, memsz, _ in loads:
                if filesz and bias + va + memsz <= ADDRESS_LIMIT:
                    ranges.append(ImageLoad(bias + va, bias + va + filesz, offset, flags))
            ranges.sort(key=lambda r: r.start)
            path = memory.capture.executable or "<static_main>"
            return ImageRecord(f'elf:{base:x}:{bias:x}', base, bias, path, path.encode('utf-8', 'replace'),
                               tuple(ranges), phdr_va, phnum, phent, entry, main_basis=('AUXV', 'resident_ELF'))
        except (InputFormatError, MemoryReadError, struct.error, ValueError):
            continue
    return None


def discover_images(memory, limits):
    images, issues, unresolved = [], [], []
    anchors = [m for m in memory.file_mappings if m.file_offset == 0]
    inventory_complete = len(anchors) <= limits.max_images
    for mapping in anchors[:limits.max_images]:
        try:
            images.append(_read_image(memory, mapping, limits))
        except (InputFormatError, MemoryReadError, ValueError) as exc:
            issues.append(f'image at {mapping.start:#x}: {exc}')
            unresolved.append(mapping)
    if not images:
        aux_img = _read_image_from_auxv(memory, limits)
        if aux_img is not None:
            images.append(aux_img)
    if not inventory_complete:
        issues.append('image inventory limit reached')
    executable = memory.capture.executable
    path_matches = [i for i in images if executable and
                    normalized_path(i.path) == normalized_path(executable)]
    observed = {tag: value for tag, value in memory.auxv.items() if tag in (3, 4, 5, 9)}
    aux_matches = [i for i in images if observed and all(observed.get(tag, expected) == expected
                   for tag, expected in ((3, i.phdr_va), (4, i.phent), (5, i.phnum), (9, i.entry)))]
    if observed and len(observed) < 4:
        issues.append('incomplete AUXV image evidence')
    selected, status, basis = None, 'unbound', []
    if executable:
        if path_matches and observed and not any(i in aux_matches for i in path_matches):
            status = 'conflict'
            issues.append('executable and AUXV image evidence disagree')
        else:
            candidates = [i for i in path_matches if not observed or i in aux_matches]
            unresolved_main = any(normalized_path(m.path) == normalized_path(executable) for m in unresolved)
            if unresolved_main and len(observed) < 4:
                issues.append('unresolved executable header prevents unique main image selection')
                candidates = []
            if len(candidates) == 1:
                selected = candidates[0]
                basis = ['manifest_executable', *(['NT_FILE'] if anchors else ()), 'resident_ELF']
                if observed:
                    basis.append('AUXV_crosscheck')
    elif len(observed) == 4 and len(aux_matches) == 1:
        selected = aux_matches[0]
        basis = ['AUXV', *(['NT_FILE'] if anchors else ()), 'resident_ELF']
    if selected is not None:
        status = 'identified'
    if not inventory_complete and status != 'conflict':
        selected, status = None, 'incomplete'
    main_id = selected.image_id if selected else None
    images = tuple(replace(i, main_basis=tuple(basis)) if i.image_id == main_id else i for i in images)
    main_ranges = tuple(ScanRange(r.start, r.end, main_id, 'main')
                        for r in (selected.load_ranges if selected else ()))
    captured = [(r.start, r.end) for r in memory.captured_ranges]
    gaps = tuple(MemoryGap(a, b, 'not_captured') for r in main_ranges
                 for a, b in _subtract(r.start, r.end, captured))
    return ImageReport(images, main_id, status, main_ranges, gaps, tuple(issues), inventory_complete, tuple(m.start for m in unresolved))


def build_scan_ranges(memory, images):
    """Disjoint captured spans, main RW first; uncaptured bytes never become scan data."""
    ordered = sorted(images.images, key=lambda i: i.image_id != images.main_image_id)
    desired = []
    for image in ordered:
        main = image.image_id == images.main_image_id
        loads = sorted(image.load_ranges, key=lambda r: not (r.flags & 2 and not r.flags & 1))
        desired.extend(ScanRange(r.start, r.end, image.image_id, 'main' if main else 'image') for r in loads)
    # A sweep partitions captured spans once, including boundaries between images.
    boundaries = sorted({p for r in desired for p in (r.start, r.end)})
    by_start = sorted(desired, key=lambda r: r.start)
    starts = [r.start for r in by_start]
    pieces = []
    for captured in memory.captured_ranges:
        points = [captured.start]
        lo, hi = bisect_right(boundaries, captured.start), bisect_right(boundaries, captured.end - 1)
        points.extend(boundaries[lo:hi]); points.append(captured.end)
        for a, b in zip(points, points[1:]):
            idx = bisect_right(starts, a) - 1
            owner = by_start[idx] if idx >= 0 and a < by_start[idx].end else None
            pieces.append(ScanRange(a, b, owner.image_id if owner else None, owner.purpose if owner else 'unbound'))
    rank = {(r.image_id, r.start): i for i, r in enumerate(desired)}
    def priority(piece):
        idx = bisect_right(starts, piece.start) - 1
        owner = by_start[idx] if idx >= 0 and piece.start < by_start[idx].end else None
        return rank[(owner.image_id, owner.start)] if owner else len(desired), piece.start
    pieces.sort(key=priority)
    result = []
    for r in pieces:
        if result and (result[-1].end, result[-1].image_id, result[-1].purpose) == (r.start, r.image_id, r.purpose):
            result[-1] = replace(result[-1], end=r.end)
        else:
            result.append(r)
    return tuple(result)
