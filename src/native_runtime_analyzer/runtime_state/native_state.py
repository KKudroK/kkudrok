"""Thread snapshots and narrowly validated native object candidates.

Go's allgs, stack maps and typed heap do not exist here. A saved x86-64 register
is observed, a frame-pointer chain is validated but incomplete, and a possible
C++ vptr is never promoted to a whole-object or field-layout assertion.
"""

import re
import struct
from bisect import bisect_right

from go_runtime_analyzer.memory_input.errors import MemoryReadError

from native_runtime_analyzer.runtime_metadata.elf_metadata import PT_GNU_RELRO, executable, file_offset, phdrs

MANGLED_TYPE_NAME = re.compile(r'(?:[0-9]|N)[A-Za-z0-9_]*\Z')


def _word(memory, address):
    if not memory.is_captured(address, 8):
        return None
    try:
        return struct.unpack('<Q', memory.read_va(address, 8))[0]
    except (OSError, ValueError, MemoryReadError):
        return None


def _rtti_name(memory, address, limit=256):
    if address is None:
        return None
    data = bytearray()
    for index in range(limit):
        if not memory.is_captured(address + index, 1):
            return None
        try:
            value = memory.read_va(address + index, 1)[0]
        except (OSError, ValueError, MemoryReadError):
            return None
        if value == 0:
            return data.decode('ascii', errors='replace')
        data.append(value)
    return None


def _owner(pc, functions, positions):
    # A function anchor with unknown size is an association candidate only.
    index = bisect_right(positions, pc) - 1
    if index < 0:
        return None, 'unavailable'
    best = functions[index]
    if best['size'] and pc < positions[index] + best['size']:
        return best, 'observed'
    if pc - positions[index] <= 65536:
        return best, 'candidate'
    return None, 'unavailable'


def _frame(memory, pc, sp, bp, index, functions, positions, source):
    owner, match = _owner(pc, functions, positions)
    return dict(index=index, pc=hex(pc), sp=hex(sp), bp=hex(bp) if bp else None,
                function=owner['name'] if owner else None,
                function_address=owner['address'] if owner else None,
                association=match if index == 0 or match == 'unavailable' else 'candidate',
                frame_status='observed' if index == 0 else 'candidate', source=source,
                evidence=dict(registers='NT_PRSTATUS' if index == 0 else None,
                              return_slot=hex(sp - 8) if index else None,
                              core_offset=file_offset(memory, sp - 8) if index else None))


def _frames(memory, thread, functions, positions, max_frames=64):
    regs = thread.registers
    pc, sp, bp = regs.get('rip', 0), regs.get('rsp', 0), regs.get('rbp', 0)
    frames = [_frame(memory, pc, sp, bp, 0, functions, positions, 'register_snapshot')]
    stack = memory.find_mapping(sp) if sp else None
    if stack is None or not stack.writable or bp is None or not stack.start <= bp < stack.end:
        return frames
    seen = set()
    while len(frames) < max_frames and bp and bp not in seen:
        seen.add(bp)
        mapping = memory.find_mapping(bp)
        if mapping != stack or bp + 16 > stack.end:
            break
        parent, return_pc = _word(memory, bp), _word(memory, bp + 8)
        if parent is None or not return_pc or not executable(memory, return_pc - 1):
            break
        if not bp + 16 <= parent <= mapping.end - 16 or parent - bp > (1 << 20):
            break
        frames.append(_frame(memory, return_pc, bp + 16, parent, len(frames),
                             functions, positions, 'saved_frame_pointer'))
        bp = parent
    return frames


def _stack_roots(memory, thread, max_words=64):
    sp = thread.registers.get('rsp', 0)
    mapping = memory.find_mapping(sp)
    if mapping is None or not mapping.writable:
        return []
    roots = []
    for i in range(min(max_words, (mapping.end - sp) // 8)):
        slot = sp + i * 8
        value = _word(memory, slot)
        if value is None:
            break
        target = memory.find_mapping(value) if value else None
        if target is not None and memory.is_captured(value, 1):
            roots.append(dict(kind='stack_pointer_candidate', tid=thread.tid,
                              slot_va=hex(slot), target_va=hex(value),
                              core_offset=file_offset(memory, slot),
                              status='candidate', reason='stack word may be a stale pointer'))
    return roots


def _without_intervals(start, end, excluded):
    """Yield the parts of [start, end) outside ELF relocation-only regions."""
    cursor = start
    for left, right in sorted(excluded):
        if right <= cursor or left >= end:
            continue
        if cursor < left:
            yield cursor, min(left, end)
        cursor = min(end, max(cursor, right))
    if cursor < end:
        yield cursor, end


def _global_roots(memory, images, max_scan=8 << 20, max_roots=20000):
    main = next((image for image in images.images if image.image_id == images.main_image_id), None)
    if main is None:
        return [], ['main module globals unavailable']
    roots, scanned = [], 0
    headers = phdrs(memory, main)
    relro = [(main.load_bias + h['vaddr'], main.load_bias + h['vaddr'] + h['memsz'])
             for h in headers if h['type'] == PT_GNU_RELRO]
    for region in headers:
        # ImageLoad deliberately describes only file bytes. Native .bss is
        # zero-initialized in the ELF file and can hold live global pointers
        # beyond p_filesz, so use the *memory* extent with Core coverage checks.
        if region['type'] != 1 or not (region['flags'] & 2):
            continue
        start = main.load_bias + region['vaddr']
        end = start + region['memsz']
        for run in memory.captured_ranges:
            for left, right in _without_intervals(max(start, run.start),
                                                   min(end, run.end), relro):
                cursor = left + (-left) % 8
                while cursor + 8 <= right and scanned < max_scan and len(roots) < max_roots:
                    size = min(1 << 20, right - cursor, max_scan - scanned)
                    size -= size % 8
                    if size <= 0:
                        break
                    try:
                        raw = memory.read_va(cursor, size)
                    except MemoryReadError:
                        return roots, ['global pointer scan read error']
                    for offset, (value,) in enumerate(struct.iter_unpack('<Q', raw)):
                        if not value:
                            continue
                        target = memory.find_mapping(value)
                        if target and memory.is_captured(value, 1):
                            slot = cursor + offset * 8
                            roots.append(dict(kind='global_pointer_candidate', slot_va=hex(slot),
                                target_va=hex(value), core_offset=file_offset(memory, slot),
                                status='candidate', reason='pointer-shaped word; no source-level type'))
                            if len(roots) == max_roots:
                                break
                    cursor += size
                    scanned += size
            if scanned >= max_scan or len(roots) >= max_roots:
                break
    issues = ['global pointer scan budget reached'] if scanned >= max_scan else []
    if len(roots) >= max_roots:
        issues.append('global pointer candidate limit reached')
    return roots, issues


def _main_readable_words(memory, images, max_scan, issues):
    main = next((image for image in images.images if image.image_id == images.main_image_id), None)
    if main is None:
        return
    scanned = 0
    for header in phdrs(memory, main):
        if header['type'] != 1 or not header['flags'] & 4:
            continue
        start = main.load_bias + header['vaddr']
        end = start + header['memsz']
        for run in memory.captured_ranges:
            cursor = max(start, run.start)
            cursor += (-cursor) % 8
            stop = min(end, run.end)
            while cursor + 8 <= stop and scanned < max_scan:
                size = min(1 << 20, stop - cursor, max_scan - scanned) & ~7
                if not size:
                    break
                try:
                    raw = memory.read_va(cursor, size)
                except MemoryReadError:
                    if 'rtti discovery read error' not in issues:
                        issues.append('rtti discovery read error')
                    cursor += size
                    scanned += size
                    continue
                for index, (word,) in enumerate(struct.iter_unpack('<Q', raw)):
                    yield cursor + index * 8, word
                cursor += size
                scanned += size


def _discovered_vtables(memory, images, modules, max_scan=16 << 20):
    """Find app RTTI and vtables even when the app's dynsym was stripped.

    This is bounded to the main image and relies on resident Itanium ABI RTTI.
    A matching vtable is still only a class/subobject candidate.
    """
    class_anchors = {}
    for module in modules:
        for item in module['cpp_vtables']:
            if item['name'] in (
                '_ZTVN10__cxxabiv117__class_type_infoE',
                '_ZTVN10__cxxabiv120__si_class_type_infoE',
                '_ZTVN10__cxxabiv121__vmi_class_type_infoE'):
                class_anchors[item['address'] + 16] = item['name']
    if not class_anchors:
        return {}, []
    issues = []
    main = next((image for image in images.images if image.image_id == images.main_image_id), None)
    if main is not None and sum(h['memsz'] for h in phdrs(memory, main)
                                if h['type'] == 1 and h['flags'] & 4) > max_scan:
        issues.append('rtti discovery scan budget reached')
    typeinfos = {}
    for address, word in _main_readable_words(memory, images, max_scan, issues):
        if word not in class_anchors:
            continue
        name_pointer = _word(memory, address + 8)
        name = _rtti_name(memory, name_pointer)
        if name and MANGLED_TYPE_NAME.fullmatch(name):
            typeinfos[address] = (name_pointer, name)
    discovered = {}
    for address, word in _main_readable_words(memory, images, max_scan, issues):
        if word not in typeinfos or address < 8:
            continue
        raw_offset = _word(memory, address - 8)
        first_method = _word(memory, address + 8)
        if raw_offset is None or first_method is None or not executable(memory, first_method):
            continue
        offset_to_top = raw_offset - (1 << 64) if raw_offset & (1 << 63) else raw_offset
        if abs(offset_to_top) > (1 << 20):
            continue
        name_pointer, name = typeinfos[word]
        discovered[address + 8] = (images.main_image_id, None, word, name_pointer,
                                    'rtti_inverse_scan', name)
    return discovered, issues


def _vptrs(memory, images, modules, max_scan=16 << 20, max_records=10000):
    """Locate exported Itanium ABI vtable address points in captured RW data.

    The slot is a vptr location; due to multiple inheritance it need not be the
    beginning of a complete C++ object. Without RTTI, class identity is weak.
    """
    table = {}
    for module in modules:
        for item in module['cpp_vtables']:
            if item['address'] is not None:
                suffix = item['name'][4:]
                table[item['address'] + 16] = (module['id'], item['name'],
                    module['cpp_typeinfo'].get(suffix),
                    module['cpp_type_names'].get(suffix), 'dynsym', None)
    discovered, discovery_issues = _discovered_vtables(memory, images, modules)
    for address_point, item in discovered.items():
        table.setdefault(address_point, item)
    if not table:
        return [], discovery_issues
    records, scanned = [], 0
    for region in memory.captured_ranges:
        if not (region.flags & 2):
            continue
        cursor = region.start + ((-region.start) % 8)
        while cursor + 8 <= region.end and scanned < max_scan and len(records) < max_records:
            size = min(1 << 20, region.end - cursor, max_scan - scanned)
            size -= size % 8
            if size <= 0:
                break
            try:
                raw = memory.read_va(cursor, size)
            except MemoryReadError:
                return records, discovery_issues + ['vptr scan read error']
            for offset, (value,) in enumerate(struct.iter_unpack('<Q', raw)):
                if value in table:
                    slot = cursor + offset * 8
                    module, name, typeinfo, type_name, origin, discovered_name = table[value]
                    observed_typeinfo = _word(memory, value - 8)
                    observed_name_ptr = (_word(memory, typeinfo + 8)
                                         if typeinfo is not None else None)
                    rtti_valid = (typeinfo is not None and type_name is not None
                                  and observed_typeinfo == typeinfo
                                  and observed_name_ptr == type_name)
                    offset_word = _word(memory, value - 16) if rtti_valid else None
                    offset_to_top = (offset_word - (1 << 64) if offset_word is not None
                                     and offset_word & (1 << 63) else offset_word)
                    complete_base = (slot + offset_to_top if offset_to_top is not None
                                     and abs(offset_to_top) <= (1 << 20) else None)
                    if complete_base is not None and not memory.is_captured(complete_base, 1):
                        complete_base = None
                    records.append(dict(kind='cpp_vptr_candidate', slot_va=hex(slot),
                        vtable_address_point=hex(value), vtable_symbol=name,
                        typeinfo_va=hex(typeinfo) if typeinfo is not None else None,
                        type_name_va=hex(type_name) if type_name is not None else None,
                        type_name_mangled=(_rtti_name(memory, type_name) if rtti_valid
                                           else discovered_name),
                        vtable_origin=origin,
                        offset_to_top=offset_to_top,
                        complete_object_base_candidate=(hex(complete_base)
                                                        if complete_base is not None else None),
                        rtti_consistency='observed' if rtti_valid else 'unavailable',
                        module=module, status='candidate',
                        reason='verified RTTI may name a subobject; it does not reveal fields or complete object base',
                        evidence=dict(core_offset=file_offset(memory, slot), size=8)))
                    if len(records) == max_records:
                        break
            cursor += size
            scanned += size
    return records, discovery_issues + (['vptr scan budget reached'] if scanned >= max_scan else [])


def recover_state(memory, images, metadata):
    functions = metadata['functions']
    positions = [int(item['address'], 16) for item in functions]
    threads, roots = [], []
    for thread in memory.threads:
        frames = _frames(memory, thread, functions, positions)
        threads.append(dict(tid=thread.tid,
                            registers={name: hex(value) for name, value in thread.registers.items()},
                            frames=frames,
                            unwind_status='partial',
                            unwind_reason='frame-pointer chain only; optimized/omitted frames unknown'))
        roots.extend(_stack_roots(memory, thread))
    globals_, global_issues = _global_roots(memory, images)
    roots.extend(globals_)
    vptrs, vptr_issues = _vptrs(memory, images, metadata['modules'])
    issues = [*global_issues, *vptr_issues]
    return dict(status='partial' if issues else 'complete', subject='os_threads', threads=threads,
                roots=roots, cpp_vptr_candidates=vptrs,
                heap=dict(status='unavailable',
                          reason='allocator and per-object type are not universal C/C++ metadata'),
                local_variables=dict(status='unavailable',
                                     reason='Core has no universal C/C++ variable names or locations'),
                issues=issues)
