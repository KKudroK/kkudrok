"""Virtual mappings, address-space owners and optional physical sharing."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
import bisect
import struct
import gzip
import lzma
import json
from kernel_analyzer.relations import kernel_io as identity
import time
from dataclasses import dataclass
from kernel_analyzer.relations.kernel_io import AnalysisError, validate_page_entry
from kernel_analyzer.relations.analysis_contracts import MemoryInputs, MappingSnapshot, StageResult, collect_stage
from types import MappingProxyType
from collections import defaultdict


# ---- Physical intervals ----

PAGE = 4096

PFN_MASK = 0x000ffffffffff000

TABLE = struct.Struct('<512Q')

def union_intervals(intervals):
    result = []
    for start, end in sorted(intervals):
        if start >= end:
            continue
        if result and start <= result[-1][1]:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return result

def interval_pages(intervals):
    if isinstance(intervals, set):
        if all(isinstance(value, int) for value in intervals):
            return len(intervals)
        intervals = [(value, value + 1) if isinstance(value, int) else value for value in intervals]
    return sum(end - start for start, end in union_intervals(intervals))

def add_physical(intervals, start, end):
    intervals.add(start if end == start + 1 else (start, end))

def append_piece(ranges, local_va, peer_va, pfn, count, profile):
    """Merge in numeric form while streaming; no repeated hex parsing per page."""
    if ranges:
        prev = ranges[-1]
        size = prev[2] * PAGE
        if prev[3] == profile and prev[0] + size == local_va and prev[1] + size == peer_va:
            prev[2] += count
            physical = prev[4]
            if physical[-1][0] + physical[-1][1] == pfn:
                physical[-1][1] += count
            else:
                physical.append([pfn, count])
            return
    ranges.append([local_va, peer_va, count, profile, [[pfn, count]]])

@dataclass(slots=True)
class Span:
    mm: int
    vma: int
    va: int
    pfn: int
    count: int
    permissions: int  # bit0 writable, bit1 user-accessible, bit2 executable
    pkey: int
    leaf_shift: int

    @property
    def end(self):
        return self.pfn + self.count

class PhysicalFilter:
    def __init__(self, spans):
        self.ranges = union_intervals((s.pfn, s.end) for s in spans)
        self.starts = [r[0] for r in self.ranges]
        self.quick = ({pfn for lo, hi in self.ranges for pfn in range(lo, hi)}
                      if sum(hi - lo for lo, hi in self.ranges) <= 500000 else None)

    def intersect(self, start, end):
        index = max(0, bisect.bisect_right(self.starts, start) - 1)
        while index < len(self.ranges):
            lo, hi = self.ranges[index]
            if lo >= end:
                break
            if hi > start:
                yield max(start, lo), min(end, hi)
            index += 1

class SpanIndex:
    """PFN -> compact span indices, retaining only cross-process sharing."""
    def __init__(self, spans, users=None):
        self.spans, self.pages = spans, {}
        for i, span in enumerate(spans):
            for pfn in range(span.pfn, span.end):
                old = self.pages.get(pfn)
                if old is None:
                    self.pages[pfn] = i
                elif isinstance(old, int):
                    self.pages[pfn] = [old, i]
                else:
                    old.append(i)
        if users is not None:
            self.pages = {pfn: values for pfn, values in self.pages.items()
                if len({pid for i in ([values] if isinstance(values, int) else values)
                        for pid in users[spans[i].mm]}) > 1}

    def overlaps(self, start, end):
        if end == start + 1:
            values = self.pages.get(start)
            if values is None:
                return
            for i in ([values] if isinstance(values, int) else values):
                yield self.spans[i], start, end
            return
        found = set()
        for pfn in range(start, end):
            values = self.pages.get(pfn)
            if isinstance(values, int):
                found.add(values)
            elif values:
                found.update(values)
        for i in sorted(found):
            span = self.spans[i]
            yield span, max(start, span.pfn), min(end, span.end)

def current_permissions(span):
    return {'writable': bool(span.permissions & 1), 'user_accessible': bool(span.permissions & 2),
            'executable': bool(span.permissions & 4), 'protection_key': span.pkey}

def write_status(vma, span):
    if not vma['flags'] & 2:
        return 'not_writable_in_vma'
    if not span.permissions & 2:
        return 'not_user_accessible_in_page_tables'
    return 'page_tables_allow_write' if span.permissions & 1 else 'write_protected_in_page_tables'


# ---- Virtual memory areas ----


def maple_range_slot_count(maximum, last_pivot, node_max, metadata_end):
    # The last slot overlays metadata when the final pivot is the node's bound.
    return metadata_end + 1 if not last_pivot else maximum - 1 if last_pivot == node_max else maximum

def mapping_permissions(flags):
    return {'read': bool(flags & 1), 'write': bool(flags & 2), 'execute': bool(flags & 4)}

def walk_vmas(reader, layout, read_value, report_error, max_nodes, mm, meta):
    if not layout.has('mm_struct', 'mm_mt.ma_root'):
        return walk_legacy_vmas(layout, read_value, report_error, max_nodes, mm, meta)
    root = read_value(mm, 'mm_struct', 'mm_mt.ma_root')
    todo, seen, found = [(root, 0, bool(root & 2), 0, (1 << 64) - 1)], set(), []
    while todo:
        entry, depth, is_node, node_min, node_max = todo.pop()
        if len(seen) >= max_nodes:
            report_error('vma_limit', 'Maple node limit reached; retained verified VMAs', meta)
            break
        try:
            if not entry:
                continue
            if entry in seen or depth > 31 or len(seen) >= max_nodes:
                raise AnalysisError('Maple tree cycle/depth/node limit')
            seen.add(entry)
            if not is_node:
                if entry < PAGE:
                    raise AnalysisError('Reserved Maple tree value in VMA slot')
                if read_value(entry, 'vm_area_struct', 'vm_mm') != mm:
                    raise AnalysisError('VMA mm backlink mismatch')
                start, end, flags, file, pgoff = (read_value(entry, 'vm_area_struct', n)
                    for n in ('vm_start', 'vm_end', 'vm_flags', 'vm_file', 'vm_pgoff'))
                if start >= end or start % PAGE or end % PAGE:
                    raise AnalysisError('Invalid VMA interval')
                found.append({'address': entry, 'start': start, 'end': end,
                              'flags': flags, 'file': file, 'file_page_offset': pgoff})
                continue
            node, kind = entry & ~255, (entry >> 3) & 15
            if read_value(node, 'maple_node', 'parent') & ~255 == node:
                raise AnalysisError('Retired Maple node')
            if kind == 0:
                member = 'slot'
                count = layout.field('maple_node', member)['size'] // 8
            elif kind in (1, 2):
                member = 'mr64.slot'
                maximum = layout.field('maple_node', member)['size'] // 8
                last_pivot = node + layout.off('maple_node', 'mr64.pivot') + (maximum - 2) * 8
                last = reader.uint(last_pivot)
                count = maple_range_slot_count(maximum, last, node_max,
                    read_value(node, 'maple_node', 'mr64.meta.end') if not last else 0)
                if not 0 < count <= maximum:
                    raise AnalysisError('Maple range slot count invalid')
            elif kind == 3:
                member = 'ma64.slot'
                count = read_value(node, 'maple_node', 'ma64.meta.end') + 1
                if not 0 < count <= layout.field('maple_node', member)['size'] // 8:
                    raise AnalysisError('Maple allocation slot count invalid')
            else:
                raise AnalysisError('Unsupported Maple node type')
            data = reader.read(node + layout.off('maple_node', member), count * 8)
            pivots = (struct.unpack('<' + 'Q' * (count - 1), reader.read(node + layout.off('maple_node',
                       'ma64.pivot' if kind == 3 else 'mr64.pivot'), (count - 1) * 8)) if kind else ())
            lower = node_min
            for i, (value,) in enumerate(struct.iter_unpack('<Q', data)):
                upper = pivots[i] if i < len(pivots) else node_max
                if upper < lower or upper > node_max:
                    raise AnalysisError('Invalid Maple pivot interval')
                if value:
                    todo.append((value, depth + 1, kind >= 2, lower, upper))
                lower = upper + 1
        except AnalysisError as error:
            report_error('vma_branch', str(error), {**meta, 'entry': hex(entry)})
    found.sort(key=lambda v: v['start'])
    conflicting = set()
    component = []
    component_end = 0
    for vma in found:
        if component and vma['start'] >= component_end:
            if len(component) > 1:
                conflicting.update(component)
            component = []
        component.append(vma['address'])
        component_end = max(component_end, vma['end'])
    if len(component) > 1:
        conflicting.update(component)
    if conflicting:
        report_error('vma_overlap', 'Conflicting VMA intervals excluded; unrelated VMAs retained', meta)
        found = [vma for vma in found if vma['address'] not in conflicting]
    try:
        if layout.has('mm_struct', 'map_count') and read_value(mm, 'mm_struct', 'map_count') != len(found):
            report_error('vma_count', 'Maple VMA count differs from mm.map_count', meta)
    except AnalysisError as error:
        report_error('vma_count', str(error), meta)
    return found


def walk_legacy_vmas(layout, read_value, report_error, max_nodes, mm, meta):
    """Read the pre-Maple VMA list using this capture's exact ISF fields."""
    if not layout.has('mm_struct', 'mmap') or not layout.has('vm_area_struct', 'vm_next'):
        raise AnalysisError('ISF has neither a Maple VMA tree nor a legacy VMA list')
    entry = read_value(mm, 'mm_struct', 'mmap')
    seen, found, previous = set(), [], 0
    while entry:
        if entry < PAGE or entry & 7 or entry in seen or len(seen) >= max_nodes:
            raise AnalysisError('Legacy VMA invalid pointer/cycle/node limit')
        seen.add(entry)
        if read_value(entry, 'vm_area_struct', 'vm_mm') != mm:
            raise AnalysisError('Legacy VMA mm backlink mismatch')
        if layout.has('vm_area_struct', 'vm_prev') and read_value(entry, 'vm_area_struct', 'vm_prev') != previous:
            raise AnalysisError('Legacy VMA previous backlink mismatch')
        start, end, flags, file, pgoff = (read_value(entry, 'vm_area_struct', name)
            for name in ('vm_start', 'vm_end', 'vm_flags', 'vm_file', 'vm_pgoff'))
        if start >= end or start % PAGE or end % PAGE or (found and found[-1]['end'] > start):
            raise AnalysisError('Legacy VMA invalid/overlapping interval')
        found.append({'address': entry, 'start': start, 'end': end,
                      'flags': flags, 'file': file, 'file_page_offset': pgoff})
        previous, entry = entry, read_value(entry, 'vm_area_struct', 'vm_next')
    if layout.has('mm_struct', 'map_count') and read_value(mm, 'mm_struct', 'map_count') != len(found):
        report_error('vma_count', 'Legacy VMA count differs from mm.map_count', meta)
    return found


def walk_vma_ranges(reader, layout, mm, limit=65536, report_error=None):
    """Provide the same inclusive range tuples for both kernel VMA indexes."""
    if layout.has('mm_struct', 'mm_mt.ma_root'):
        yield from MapleTree(reader, layout).walk(mm + layout.off('mm_struct', 'mm_mt'), limit=limit, report_error=report_error)
        return

    def fail(scope, message, metadata):
        raise AnalysisError(message)

    for vma in walk_legacy_vmas(layout, reader.value, fail, limit, mm, {}):
        yield vma['start'], vma['end'] - 1, vma['address']


# ---- Memory symbol layout ----

FIELDS = {
    'task_struct': 'mm', 'mm_struct': 'mm_mt mm_mt.ma_root mmap pgd map_count',
    'vm_area_struct': 'vm_mm vm_start vm_end vm_flags vm_file vm_pgoff vm_next vm_prev',
    'maple_node': 'parent slot mr64.slot mr64.pivot mr64.meta.end ma64.slot ma64.pivot ma64.meta.end',
}

MEMORY_FIELDS = FIELDS


class MapleTree:
    """Compatibility wrapper around Maple tree VMA traversal."""

    def __init__(self, reader, layout):
        self.r = reader
        self.l = layout

    def walk(self, mt_addr: int, limit: int = 65536, report_error=None):
        root_off = self.l.off('mm_struct', 'mm_mt.ma_root') - self.l.off('mm_struct', 'mm_mt')
        root = self.r.uint(mt_addr + root_off, 8)
        todo = [(root, 0, bool(root & 2), 0, (1 << 64) - 1)]
        seen = set()
        items = []
        while todo:
            entry, depth, is_node, node_min, node_max = todo.pop()
            if len(seen) >= limit:
                error = AnalysisError('Maple tree node limit')
                if report_error is None:
                    raise error
                report_error(error, entry)
                break
            try:
                if not entry:
                    continue
                if entry in seen or depth > 31 or len(seen) >= limit:
                    raise AnalysisError('Maple tree cycle/depth/node limit')
                seen.add(entry)
                if not is_node:
                    if entry < PAGE:
                        raise AnalysisError('Reserved Maple tree value in VMA slot')
                    items.append((node_min, node_max, entry))
                    continue
                node, kind = entry & ~255, (entry >> 3) & 15
                if self.r.value(node, 'maple_node', 'parent') & ~255 == node:
                    raise AnalysisError('Retired Maple node')
                if kind == 0:
                    member = 'slot'
                    count = self.l.field('maple_node', member)['size'] // 8
                elif kind in (1, 2):
                    member = 'mr64.slot'
                    maximum = self.l.field('maple_node', member)['size'] // 8
                    last_pivot = node + self.l.off('maple_node', 'mr64.pivot') + (maximum - 2) * 8
                    last = self.r.uint(last_pivot)
                    count = maple_range_slot_count(
                        maximum,
                        last,
                        node_max,
                        self.r.value(node, 'maple_node', 'mr64.meta.end') if not last else 0,
                    )
                    if not 0 < count <= maximum:
                        raise AnalysisError('Maple range slot count invalid')
                elif kind == 3:
                    member = 'ma64.slot'
                    count = self.r.value(node, 'maple_node', 'ma64.meta.end') + 1
                    if not 0 < count <= self.l.field('maple_node', member)['size'] // 8:
                        raise AnalysisError('Maple allocation slot count invalid')
                else:
                    raise AnalysisError('Unsupported Maple node type')
                data = self.r.read(node + self.l.off('maple_node', member), count * 8)
                pivots = (
                    struct.unpack(
                        '<' + 'Q' * (count - 1),
                        self.r.read(
                            node + self.l.off('maple_node', 'ma64.pivot' if kind == 3 else 'mr64.pivot'),
                            (count - 1) * 8,
                        ),
                    )
                    if kind
                    else ()
                )
                lower = node_min
                for i, (value,) in enumerate(struct.iter_unpack('<Q', data)):
                    upper = pivots[i] if i < len(pivots) else node_max
                    if upper < lower or upper > node_max:
                        raise AnalysisError('Invalid Maple pivot interval')
                    if value:
                        todo.append((value, depth + 1, kind >= 2, lower, upper))
                    lower = upper + 1
            except AnalysisError as error:
                if report_error is None:
                    raise
                report_error(error, entry)
        items.sort(key=lambda item: item[0])
        yield from items


def walk_user_pages(reader, pgd_phys: int, start_va: int, length: int):
    """Yield page translation runs for [start_va, start_va + length)."""
    shifts = (48, 39, 30, 21, 12) if getattr(reader.base, 'la57', False) else (39, 30, 21, 12)
    remaining = max(0, int(length))
    curr_va = int(start_va)
    while remaining > 0:
        page_off = curr_va & (PAGE - 1)
        chunk = min(remaining, PAGE - page_off)
        table_phys = pgd_phys
        writable = True
        phys_addr = None
        for shift in shifts:
            idx = (curr_va >> shift) & 0x1FF
            raw = reader.memory.read(table_phys + idx * 8, 8)
            entry = struct.unpack('<Q', raw)[0]
            if not (entry & 1):
                phys_addr = None
                break
            if not (entry & 4):
                raise AnalysisError(f'Non-user page table entry at shift {shift} for {hex(curr_va)}')
            writable = writable and bool(entry & 2)
            if shift == 12 or (shift in (30, 21) and (entry & 0x80)):
                page_mask = (1 << shift) - 1
                phys_base = entry & PFN_MASK & ~page_mask
                phys_addr = phys_base | (curr_va & page_mask)
                break
            table_phys = entry & PFN_MASK
        if phys_addr is None:
            yield ('unmapped', curr_va, None, chunk, False)
        else:
            yield ('page', curr_va, phys_addr, chunk, writable)
        curr_va += chunk
        remaining -= chunk

SYMBOLS = ('empty_zero_page', 'huge_zero_pfn', 'sme_me_mask')

class MemoryLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': identity.file_identity(path), 'memory_layout': 3}
        data = cache.get('memory_isf', key)
        if data:
            return compiler(data), True
        result = compile_isf(path, lambda raw: compiler.compile(raw, FIELDS, SYMBOLS))
        cache.put('memory_isf', key, result.data)
        return result, False


# ---- Page table traversal ----


class UserPageTables:
    def __init__(self, reader, value, error, max_pages, max_tables, stats):
        self.r, self.value, self.error = reader, value, error
        self.max_pages, self.max_tables, self.stats = max_pages, max_tables, stats
        self.tables, self.zero_ranges, self.page_limit_hit = {}, [], False
        self.user_end = 1 << (56 if reader.levels == 5 else 47)

    def table(self, physical):
        if physical in self.tables:
            data = self.tables[physical]
            if data is None:
                raise AnalysisError('Page-table page was unavailable in this dump')
            return data
        if len(self.tables) >= self.max_tables:
            raise AnalysisError('Page-table metadata cache limit')
        self.tables[physical] = None
        data = TABLE.unpack(self.r.memory.read(physical, PAGE))
        self.tables[physical] = data
        self.stats['page_table_pages'] += 1
        return data

    @staticmethod
    def append_span(result, span):
        if result:
            old = result[-1]
            if (old.mm == span.mm and old.vma == span.vma and old.end == span.pfn and
                    old.va + old.count * PAGE == span.va and old.permissions == span.permissions and
                    old.pkey == span.pkey and old.leaf_shift == span.leaf_shift):
                old.count += span.count
                return
        result.append(span)

    def walk(self, mm, meta, filter=None):
        spans = []
        root = self.r.physical(self.value(mm, 'mm_struct', 'pgd'))
        if not 0 < root < (1 << 52) or root % PAGE:
            raise AnalysisError('Invalid physical page-table root')
        meta['pgd_physical'] = root
        shifts = ([48] if self.r.levels == 5 else []) + [39, 30, 21, 12]

        def visit(table, level, low, high, writable=True, user=True, executable=True):
            if self.page_limit_hit:
                return
            shift = shifts[level]
            try:
                entries = self.table(table)
            except AnalysisError as exc:
                self.error('page_table', exc, meta, physical=hex(table), virtual_start=hex(low), virtual_end=hex(high))
                return
            if shift == 12:
                first, last = (low >> 12) & 511, ((high - 1) >> 12) & 511
                zero = self.zero_ranges
                for index in range(first, last + 1):
                    entry = entries[index]
                    if not entry & 1:
                        meta['nonpresent_virtual_pages'] += 1
                        continue
                    if self.stats['present_pages_examined'] >= self.max_pages:
                        self.page_limit_hit = True
                        self.error('present_page_limit', 'Present mapping page budget reached', meta)
                        return
                    self.stats['present_pages_examined'] += 1
                    meta['present_pages'] += 1
                    pfn = (entry & PFN_MASK) >> 12
                    if any(lo <= pfn < hi for lo, hi in zero):
                        self.stats['zero_pages_excluded'] += 1
                        meta['zero_pages_excluded'] += 1
                        continue
                    if filter and filter.quick is not None and pfn not in filter.quick:
                        continue
                    if filter and filter.quick is None and not any(filter.intersect(pfn, pfn + 1)):
                        continue
                    permissions = (int(writable and bool(entry & 2)) |
                                   (int(user and bool(entry & 4)) << 1) |
                                   (int(executable and not bool(entry & (1 << 63))) << 2))
                    va = low + (index - first) * PAGE
                    self.append_span(spans, Span(mm, vma_index, va, pfn, 1, permissions, (entry >> 59) & 15, 12))
                return
            for index in range((low >> shift) & 511, (((high - 1) >> shift) & 511) + 1):
                entry = entries[index]
                base = (low & ~((1 << (shift + 9)) - 1)) | (index << shift)
                lo, hi = max(low, base), min(high, base + (1 << shift))
                if not entry & 1:
                    meta['nonpresent_virtual_pages'] += (hi - lo) // PAGE
                    continue  # Includes swap/PROT_NONE; never fabricate PFNs.
                try:
                    validate_page_entry(entry, shift)
                except AnalysisError as exc:
                    self.error('page_table', exc, meta, virtual_start=hex(lo), virtual_end=hex(hi))
                    continue
                write, accessible, execute = writable and bool(entry & 2), user and bool(entry & 4), executable and not bool(entry & (1 << 63))
                physical = entry & PFN_MASK
                if shift == 12 or (shift in (21, 30) and entry & 128):
                    page_count = (hi - lo) // PAGE
                    remaining = self.max_pages - self.stats['present_pages_examined']
                    if page_count > remaining:
                        page_count = max(0, remaining)
                        self.page_limit_hit = True
                        self.error('present_page_limit', 'Present mapping page budget reached', meta)
                    if not page_count:
                        return
                    self.stats['present_pages_examined'] += page_count
                    meta['present_pages'] += page_count
                    pfn = ((physical & ~((1 << shift) - 1)) + (lo - base)) // PAGE
                    intervals = [(pfn, pfn + page_count)]
                    for zero_lo, zero_hi in self.zero_ranges:
                        clipped = []
                        for begin, end in intervals:
                            if begin < zero_hi and zero_lo < end:
                                excluded = min(end, zero_hi) - max(begin, zero_lo)
                                self.stats['zero_pages_excluded'] += excluded
                                meta['zero_pages_excluded'] += excluded
                                if begin < zero_lo:
                                    clipped.append((begin, zero_lo))
                                if zero_hi < end:
                                    clipped.append((zero_hi, end))
                            else:
                                clipped.append((begin, end))
                        intervals = clipped
                    for begin, end in intervals:
                        for first, last in (filter.intersect(begin, end) if filter else [(begin, end)]):
                            self.append_span(spans, Span(mm, vma_index, lo + (first - pfn) * PAGE, first, last - first,
                                int(write) | (int(accessible) << 1) | (int(execute) << 2), (entry >> 59) & 15, shift))
                else:
                    if entry & 128 and shift not in (21, 30):
                        self.error('page_table', 'Invalid large-page marker at upper level', meta)
                        continue
                    visit(physical, level + 1, lo, hi, write, accessible, execute)
                if self.page_limit_hit:
                    return

        for vma_index, vma in enumerate(meta['vmas']):
            if self.page_limit_hit:
                self.error('present_page_limit', 'Mapping walk incomplete after global page budget', meta)
                break
            if vma['flags'] & (0x400 | 0x4000 | 0x10000000):
                meta['special_mapping_pages_excluded'] += (vma['end'] - vma['start']) // PAGE
                continue  # PFNMAP/IO/MIXEDMAP can describe devices, not normal RAM.
            lo, hi = vma['start'], min(vma['end'], self.user_end)
            if lo < hi:
                visit(root, 0, lo, hi)
            else:
                meta['outside_user_half_pages'] += (vma['end'] - vma['start']) // PAGE
        return spans


# ---- Memory relationships ----


class MemoryContext:
    def __init__(self, inputs: MemoryInputs, layout, max_pages=4_000_000, max_ranges=20000,
                 max_nodes=65536, max_tables=65536, paths=True):
        self.inputs, self.r, self.l = inputs, inputs.r, layout
        self.max_pages, self.max_ranges = max_pages, max_ranges
        self.max_nodes, self.max_tables, self.paths = max_nodes, max_tables, paths
        self.mm_users = defaultdict(lambda: defaultdict(list))
        self.pid_mms = defaultdict(set)
        self.mms, self.tables = {}, {}
        self.errors, self.error_count = [], 0
        self.seconds = 0.0
        self.zero_ranges = []
        self.stats = {'processes_in_owner_scope': 0, 'address_spaces': 0, 'page_table_pages': 0,
                      'scanned_address_spaces': 0,
                      'present_pages_examined': 0, 'zero_pages_excluded': 0,
                      'target_spans': 0, 'retained_peer_spans': 0, 'output_ranges': 0, 'output_physical_pieces': 0}
        self.page_reader = UserPageTables(self.r, lambda *a: self.value(*a), self.error, max_pages, max_tables, self.stats)

    @property
    def page_limit_hit(self):
        return self.page_reader.page_limit_hit

    def walk(self, mm, meta, filter=None):
        self.page_reader.zero_ranges = self.zero_ranges
        self.page_reader.max_pages = self.max_pages
        return self.page_reader.walk(mm, meta, filter)

    def vmas(self, mm, meta):
        return walk_vmas(self.r, self.l, self.value, self.error, self.max_nodes, mm, meta)

    def value(self, address, typ, name):
        f = self.l.field(typ, name)
        if not 1 <= f['size'] <= 8:
            raise AnalysisError('Not scalar: ' + typ + '.' + name)
        return self.r.uint(address + f['offset'], f['size'])

    def get_mapping(self, mm):
        """Return/reuse one VMA observation; this service alone writes its cache."""
        if mm not in self.mms:
            meta = {'vmas': [], 'errors': [], 'error_count': 0, 'vma_status': 'unavailable'}
            self.mms[mm] = meta
            try:
                meta['vmas'] = self.vmas(mm, meta)
                meta['vma_status'] = 'partial' if meta['error_count'] else 'read'
            except AnalysisError as exc:
                self.error('execution_vma_walk', exc, meta, mm_address=hex(mm))
        return self.mms[mm]

    def snapshot(self) -> MappingSnapshot:
        return MappingSnapshot(MappingProxyType(self.mms), MappingProxyType(self.mm_users), self.paths, tuple(self.errors))

    def run(self, processes, *, physical=False) -> StageResult:
        """Return memory patches and coverage without modifying supplied process records."""
        return collect_stage(processes, 'memory', self._populate_physical if physical else self._populate_mappings)

    def error(self, scope, exc, meta=None, **location):
        row = {'scope': scope, 'error': str(exc), **location}
        self.error_count += 1
        if len(self.errors) < 128:
            self.errors.append(row)
        if meta is not None:
            meta['error_count'] += 1
            if len(meta['errors']) < 64:
                meta['errors'].append(row)

    def index_users(self, physical=True):
        for pid, task in self.inputs.tasks.items():
            self.stats['processes_in_owner_scope'] += 1
            try:
                for thread, tid in self.inputs.threads(pid, task):
                    mm = self.value(thread, 'task_struct', 'mm')
                    if mm:
                        self.mm_users[mm][pid].append(tid)
                        self.pid_mms[pid].add(mm)
            except AnalysisError as exc:
                self.error('thread_mm_index', exc, pid=pid)
        self.stats['address_spaces'] = len(self.mm_users)
        if not physical:
            return
        # Shared kernel zero pages are not evidence of data exchange between apps.
        try:
            if 'sme_me_mask' in self.l.symbols:
                if self.r.uint(self.l.symbols['sme_me_mask'] + self.r.base.slide):
                    raise AnalysisError('Encrypted physical-address mappings are unsupported')
            if 'empty_zero_page' in self.l.symbols:
                pfn = self.r.physical(self.l.symbols['empty_zero_page'] + self.r.base.slide) // PAGE
                self.zero_ranges.append((pfn, pfn + 1))
            if 'huge_zero_pfn' in self.l.symbols:
                pfn = self.r.uint(self.l.symbols['huge_zero_pfn'] + self.r.base.slide)
                if 0 < pfn < (1 << 40):
                    self.zero_ranges.append((pfn, pfn + 512))
        except AnalysisError as exc:
            self.error('architecture_or_zero_page', exc)
            if 'Encrypted' in str(exc):
                raise


    def scan_mm(self, mm, filter=None):
        self.stats['scanned_address_spaces'] += 1
        meta = {'vmas': [], 'errors': [], 'error_count': 0, 'present_pages': 0,
                'vma_status': 'unavailable',
                'nonpresent_virtual_pages': 0, 'outside_user_half_pages': 0, 'zero_pages_excluded': 0,
                'special_mapping_pages_excluded': 0}
        self.mms[mm] = meta
        try:
            meta['vmas'] = self.vmas(mm, meta)
            meta['vma_status'] = 'partial' if meta['error_count'] else 'read'
            return self.walk(mm, meta, filter)
        except AnalysisError as exc:
            self.error('address_space', exc, meta, mm_address=hex(mm))
            return []

    def vma_view(self, mm, index):
        vma = self.mms[mm]['vmas'][index]
        out = {'start': hex(vma['start']), 'end': hex(vma['end']),
               'vma_address': hex(vma['address']), 'flags': vma['flags'],
               'file_address': hex(vma['file']) if vma['file'] else None,
               'mapping_mode': 'shared' if vma['flags'] & 8 else 'private',
               'permissions': mapping_permissions(vma['flags']),
               'backing': 'file' if vma['file'] else 'anonymous',
               'file_page_offset': vma['file_page_offset']}
        if vma['file'] and self.paths:
            out.update(self.inputs.path(vma['file']))
        return out

    def _populate_mappings(self, processes):
        """Find target address-space users and file mapping owners, without PTEs.

        Peer VMA metadata is needed to find users who have closed their FD.
        Only the target VMAs and mappings of target resources are exported;
        file_mapping_context performs the resource-bounded peer selection.
        """
        started = time.perf_counter()
        eligible = [int(pid) for pid, p in processes.items() if p.get('status') not in
                    ('manifest_identity_unverified', 'not_found_in_task_walk')]
        if eligible:
            self.index_users(physical=False)
        target_mms = {mm for pid in eligible for mm in self.pid_mms[pid]}
        for mm in sorted(self.mm_users):
            meta = {'vmas': [], 'errors': [], 'error_count': 0, 'vma_status': 'unavailable'}
            self.mms[mm] = meta
            try:
                meta['vmas'] = self.vmas(mm, meta)
                meta['vma_status'] = 'partial' if meta['error_count'] else 'read'
            except AnalysisError as exc:
                self.error('mapping_metadata', exc, meta, mm_address=hex(mm))
            if mm in target_mms:
                try:
                    meta['pgd_physical'] = self.r.physical(self.value(mm, 'mm_struct', 'pgd'))
                except AnalysisError as exc:
                    self.error('mapping_root', exc, meta, mm_address=hex(mm))
        self.stats['vma_address_spaces_walked'] = len(self.mms)
        for pid in eligible:
            spaces = []
            for mm in sorted(self.pid_mms[pid]):
                meta = self.mms[mm]
                spaces.append({'mm_address': hex(mm), 'thread_ids': self.mm_users[mm][pid],
                    'owners': [{'pid': owner, 'thread_ids': tids}
                               for owner, tids in sorted(self.mm_users[mm].items())],
                    'pgd_physical': hex(meta['pgd_physical']) if 'pgd_physical' in meta else None,
                    'virtual_regions': [self.vma_view(mm, i) for i in range(len(meta['vmas']))],
                    'errors': meta['errors']})
            processes[str(pid)]['memory'] = {'physical_sharing_enabled': False,
                'address_spaces': spaces, 'status': 'partial' if self.error_count else 'read_in_vma_scope'}
        self.seconds = time.perf_counter() - started
        return {'enabled': True, 'physical_sharing_enabled': False,
            'status': 'partial' if self.error_count else 'read_in_vma_scope',
            'stats': self.stats, 'errors': self.errors, 'error_count': self.error_count,
            'incomplete_owner_pids': sorted({pid for mm, meta in self.mms.items() if meta['error_count']
                                            for pid in self.mm_users[mm]})}

    def process(self, pid, targets, index):
        mms = self.pid_mms[pid]
        out = {'status': 'read_in_supported_scope', 'shared_regions': [], 'errors': [],
               'physical_sharing_enabled': True,
               'permission_profiles': [],
               'address_spaces': [{'mm_address': hex(mm), 'thread_ids': self.mm_users[mm][pid],
                    'owners': [{'pid': owner, 'thread_ids': tids}
                               for owner, tids in sorted(self.mm_users[mm].items())],
                    'vma_count': len(self.mms[mm]['vmas']), 'present_pages': self.mms[mm]['present_pages'],
                    'nonpresent_virtual_pages': self.mms[mm]['nonpresent_virtual_pages'],
                    'special_mapping_pages_excluded': self.mms[mm]['special_mapping_pages_excluded'],
                    'zero_pages_excluded': self.mms[mm]['zero_pages_excluded'],
                    'pgd_physical': hex(self.mms[mm]['pgd_physical']) if 'pgd_physical' in self.mms[mm] else None,
                    'error_count': self.mms[mm]['error_count'], 'errors': self.mms[mm]['errors'],
                    'virtual_regions': [self.vma_view(mm, i) for i in range(len(self.mms[mm]['vmas']))]}
                    for mm in sorted(mms)]}
        if not mms:
            out['status'] = 'no_user_address_space_observed'
        regions, shared_physical, peers_found = {}, set(), set()
        local_writable, peer_writable, profiles = set(), set(), {}
        def priority(span):
            flags = self.mms[span.mm]['vmas'][span.vma]['flags']
            return (0 if flags & 8 and flags & 2 else 1 if flags & 2 else 2, span.mm, span.va)
        truncated = False
        for local in sorted((s for mm in mms for s in targets.get(mm, [])), key=priority):
            vma = self.mms[local.mm]['vmas'][local.vma]
            for other, begin, end in index.overlaps(local.pfn, local.end):
                peer_users = {p: tids for p, tids in self.mm_users[other.mm].items() if p != pid}
                if not peer_users:
                    continue
                region_key = local.mm, local.vma
                if region_key not in regions:
                    regions[region_key] = {**self.vma_view(*region_key),
                        'mm_address': hex(local.mm), 'vma_address': hex(vma['address']),
                        'thread_ids': self.mm_users[local.mm][pid], '_physical': set(), '_peers': {}}
                region = regions[region_key]
                add_physical(region['_physical'], begin, end)
                add_physical(shared_physical, begin, end)
                peer_vma = self.mms[other.mm]['vmas'][other.vma]
                local_va = local.va + (begin - local.pfn) * PAGE
                peer_va = other.va + (begin - other.pfn) * PAGE
                style = (local.permissions, local.pkey, other.permissions, other.pkey,
                         bool(vma['flags'] & 2), bool(peer_vma['flags'] & 2), local.leaf_shift, other.leaf_shift)
                if style not in profiles:
                    profiles[style] = len(out['permission_profiles'])
                    out['permission_profiles'].append({
                        'local_page_permissions': current_permissions(local), 'peer_page_permissions': current_permissions(other),
                        'local_write_status': write_status(vma, local), 'peer_write_status': write_status(peer_vma, other),
                        'local_leaf_page_bytes': 1 << local.leaf_shift, 'peer_leaf_page_bytes': 1 << other.leaf_shift})
                if write_status(vma, local) == 'page_tables_allow_write':
                    add_physical(local_writable, begin, end)
                if write_status(peer_vma, other) == 'page_tables_allow_write':
                    add_physical(peer_writable, begin, end)
                for peer_pid, tids in peer_users.items():
                    if self.stats['output_physical_pieces'] >= 2_000_000:
                        truncated = True
                        break
                    peers_found.add(peer_pid)
                    key = peer_pid, other.mm, other.vma
                    peers = region['_peers']
                    if key not in peers:
                        peers[key] = {'pid': peer_pid, **self.vma_view(other.mm, other.vma),
                                      'thread_ids': tids, 'same_address_space': local.mm == other.mm,
                                      'mm_address': hex(other.mm), '_physical': set(), '_ranges': []}
                    peer = peers[key]
                    add_physical(peer['_physical'], begin, end)
                    append_piece(peer['_ranges'], local_va, peer_va, begin, end - begin, profiles[style])
                    self.stats['output_physical_pieces'] += 1
                if truncated:
                    break
            if truncated:
                break
        range_count = 0
        for region in regions.values():
            region['shared_physical_pages'] = interval_pages(region.pop('_physical'))
            region['peers'] = []
            for peer in sorted(region.pop('_peers').values(), key=lambda p: (p['pid'], p['start'])):
                peer['shared_physical_pages'] = interval_pages(peer.pop('_physical'))
                combined = [{'local_start': hex(local_va), 'peer_start': hex(peer_va),
                             'page_count': count, 'permission_profile': profile, 'physical_runs': runs}
                            for local_va, peer_va, count, profile, runs in sorted(peer.pop('_ranges'))]
                remaining = max(0, self.max_ranges - range_count)
                if len(combined) > remaining:
                    combined = combined[:remaining]
                    truncated = True
                peer['ranges'] = combined
                range_count += len(combined)
                if combined:
                    region['peers'].append(peer)
            if region['peers']:
                out['shared_regions'].append(region)
        out['summary'] = {'shared_physical_pages': interval_pages(shared_physical),
                          'local_page_table_writable_shared_pages': interval_pages(local_writable),
                          'peer_page_table_writable_shared_pages': interval_pages(peer_writable),
                          'shared_regions': len(out['shared_regions']), 'peer_pids': sorted(peers_found),
                          'range_limit_reached': truncated}
        self.stats['output_ranges'] += range_count
        if truncated:
            out['errors'].append({'scope': 'range_limit', 'error': 'Shared mapping output limit reached'})
        if self.error_count or truncated:
            out['status'] = 'partial'
        return out

    def _populate_physical(self, processes):
        started = time.perf_counter()
        self.index_users()
        eligible = [int(pid) for pid, p in processes.items() if p.get('status') not in
                    ('manifest_identity_unverified', 'not_found_in_task_walk')]
        target_mms = sorted({mm for pid in eligible for mm in self.pid_mms[pid]})
        targets = {mm: self.scan_mm(mm) for mm in target_mms}
        target_spans = [s for spans in targets.values() for s in spans]
        self.stats['target_spans'] = len(target_spans)
        physical_filter = PhysicalFilter(target_spans)
        matched = list(target_spans)
        if physical_filter.ranges:
            for mm in sorted(self.mm_users):
                if mm in targets:
                    continue
                if self.page_limit_hit:
                    self.error('peer_search_limit', 'Remaining address spaces were not scanned')
                    break
                matched.extend(self.scan_mm(mm, physical_filter))
        self.stats['retained_peer_spans'] = len(matched)
        index = SpanIndex(matched, self.mm_users)
        self.stats['shared_pfns_in_index'] = len(index.pages)
        for pid in eligible:
            processes[str(pid)]['memory'] = self.process(pid, targets, index)
        self.seconds = time.perf_counter() - started
        return {'enabled': True, 'physical_sharing_enabled': True, 'status': 'partial' if self.error_count or any(p.get('memory', {}).get('status') == 'partial' for p in processes.values()) else 'complete_in_present_mapping_scope',
                'stats': self.stats, 'errors': self.errors, 'error_count': self.error_count,
                'max_present_pages': self.max_pages, 'max_ranges_per_pid': self.max_ranges,
                'max_output_physical_pieces': 2_000_000,
                'incomplete_owner_pids': sorted({pid for mm, meta in self.mms.items() if meta['error_count']
                                                  for pid in self.mm_users[mm]}),

                }


def present_memory(raw, owner):
    """Keep user VAs/permissions; leave kernel roots and physical runs in evidence."""
    result = {'status': raw['status'], 'summary': raw['summary'], 'address_spaces': [],
              'peers': [], 'shared_regions': []}
    identities = {}
    for mm in raw['address_spaces']:
        result['address_spaces'].append({k: v for k, v in mm.items() if k not in ('mm_address', 'pgd_physical', 'errors', 'virtual_regions')})
    for region in raw['shared_regions']:
        entry = {k: v for k, v in region.items() if k not in ('mm_address', 'vma_address', 'peers', 'path_error')}
        entry['peers'] = []
        for peer in region['peers']:
            if peer['pid'] not in identities:
                identities[peer['pid']] = owner(peer['pid'])
            value = {k: peer[k] for k in ('pid', 'start', 'end', 'mapping_mode', 'permissions', 'shared_physical_pages')}
            if peer.get('path') != region.get('path'):
                value['path'] = peer.get('path')
            ranges = []
            profile_ids = {r['permission_profile'] for r in peer['ranges']}
            counts = defaultdict(int)
            for r in peer['ranges']:
                profile = raw['permission_profiles'][r['permission_profile']]
                counts[(profile['local_write_status'], profile['peer_write_status'],
                        profile['local_page_permissions']['writable'], profile['peer_page_permissions']['writable'])] += r['page_count']
            value['write_access_summary'] = [{'local_write_status': a, 'peer_write_status': b,
                'local_page_table_writable': local_rw, 'peer_page_table_writable': peer_rw, 'mapped_pages': n}
                for (a, b, local_rw, peer_rw), n in sorted(counts.items())]
            # All peers and permission counts remain visible. Large fragmented
            # VA lists are a bounded preview; raw evidence retains every run.
            shown = sorted(peer['ranges'], key=lambda r: (
                raw['permission_profiles'][r['permission_profile']]['peer_write_status'] != 'page_tables_allow_write',
                raw['permission_profiles'][r['permission_profile']]['local_write_status'] != 'page_tables_allow_write',
                int(r['local_start'], 16), int(r['peer_start'], 16)))[:32]
            value['total_ranges'] = len(peer['ranges'])
            value['ranges_truncated_in_view'] = len(peer['ranges']) > len(shown)
            for r in shown:
                row = {k: v for k, v in r.items() if k not in ('permission_profile', 'physical_runs')}
                if len(profile_ids) != 1:
                    profile = raw['permission_profiles'][r['permission_profile']]
                    row.update({k: profile[k] for k in ('local_write_status', 'peer_write_status')})
                    row['local_page_table_writable'] = profile['local_page_permissions']['writable']
                    row['peer_page_table_writable'] = profile['peer_page_permissions']['writable']
                ranges.append(row)
            value['ranges'] = ranges
            entry['peers'].append(value)
        result['shared_regions'].append(entry)
    result['peers'] = [identities[pid] for pid in sorted(identities)]
    if raw['errors']:
        result['issue'] = '메모리 공유 범위 일부를 표시하지 못했습니다. 근거 상세의 오류와 한도를 확인합니다.'
    return result


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='memory'))
