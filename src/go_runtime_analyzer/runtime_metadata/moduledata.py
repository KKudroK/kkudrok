"""Observe moduledata links without confusing absent bytes with contradictions.

Checks use pass/partial/invalid. A partial endpoint or capture check permits
independent function reads; an invalid structural/link/endpoint check does not.
Callers must require known nfunc, pcHeader, slice:ftab, slice:pclntable,
table:pclntable, ftab_link, ftab_count, ftab_storage and text prerequisites before
dependent calculations. Source/name tables have their own slice/table checks.
Never use validation != 'invalid' as a substitute for prerequisite checks.
"""
from go_runtime_analyzer.memory_input.elf import ADDRESS_LIMIT
from go_runtime_analyzer.memory_input.memory import ProcessMemory
from go_runtime_analyzer.memory_input.models import PreparedInput, ScanRange

from .models import (HeaderRecord, MetadataBudget, ModuleRecord,
                     SliceObservation, TextSection)
from .pcheader import read_field
from .profiles import MetadataProfile
from .scan import scan_bytes

_SLICES = {'funcnametab': (1, 1), 'cutab': (4, 4), 'filetab': (1, 1),
           'pctab': (1, 1), 'pclntable': (1, 1), 'ftab': (8, 4),
           'textsectmap': (24, 8)}
_TABLES = (('funcnametab', 'funcnameOffset'), ('cutab', 'cuOffset'),
           ('filetab', 'filetabOffset'), ('pctab', 'pctabOffset'),
           ('pclntable', 'pclnOffset'))


def _covered(memory, address, size, flags=0):
    """Mapping coverage may cross adjacent extents, independently of capture."""
    if not 0 <= address < ADDRESS_LIMIT or size < 0 or address + size > ADDRESS_LIMIT:
        return False
    end = address + size
    while address < end:
        mapping = memory.find_mapping(address)
        if mapping is None or mapping.flags & flags != flags:
            return False
        address = min(end, mapping.end)
    return True


def text_address(module: ModuleRecord, entryoff: int, *, terminal: bool = False) -> int:
    """Translate only a verified complete map; terminal accepts the final end.

    Raises ValueError for unknown/invalid maps or offsets in section gaps. A
    partial module with independently verified text remains usable here.
    """
    if module.checks.get('text') != 'pass':
        raise ValueError('text mapping unavailable or invalid')
    if type(entryoff) is not int or not 0 <= entryoff < ADDRESS_LIMIT:
        raise ValueError('text offset outside sections')
    for index, section in enumerate(module.text_sections):
        if (section.vaddr <= entryoff < section.end
                or terminal and index == len(module.text_sections)-1 and entryoff == section.end):
            return section.baseaddr + entryoff - section.vaddr
    raise ValueError('text offset outside sections')


def parse_module(memory: ProcessMemory, address: int, header: HeaderRecord,
                 profile: MetadataProfile, *, budget: MetadataBudget) -> ModuleRecord:
    """Decode every prefix word independently and validate observed links.

    ftab length includes a nominal final eight-byte element; only its four-byte
    entryoff exists. Capacity arithmetic is checked, but mapping/capture never
    requires that phantom final funcoff. No table is bulk-read for validation.
    """
    memory.verify_unchanged()
    if (type(address) is not int or not 0 <= address < ADDRESS_LIMIT
            or address % profile.ptr_size
            or address + profile.module_offsets['textsectmap'] + profile.slice_size > ADDRESS_LIMIT):
        return ModuleRecord(address, header, validation='invalid',
                            issues=('module address overflow or misalignment',),
                            checks={'module_address': 'invalid'})
    scalars, slices, checks, issues = {}, {}, {}, []

    def check(name, passed, reason):
        checks[name] = 'partial' if passed is None else 'pass' if passed else 'invalid'
        if passed is not True:
            issues.append(f'{name}: {reason}')

    def observe(label, pointer, size=profile.ptr_size):
        obs = read_field(memory, pointer, size, budget=budget, byte_order=profile.byte_order)
        issues.extend(f'{label}: {reason}' for reason in obs.issues)
        return obs

    check('header', True if header.validation == 'valid' else
          False if header.validation == 'invalid' else None, 'header is not fully validated')
    for name, offset in profile.module_offsets.items():
        if name in _SLICES:
            words = [observe(f'{name}.{word}', address+offset+i*profile.ptr_size)
                     for i, word in enumerate(('data', 'length', 'capacity'))]
            slices[name] = SliceObservation(*words)
        else:
            scalars[name] = observe(name, address+offset)
    pc_header = scalars['pcHeader'].value
    check('pcHeader', None if pc_header is None else pc_header == header.address,
          'pcHeader pointer missing or disagrees with candidate header')
    for name, descriptor in slices.items():
        width, alignment = _SLICES[name]
        data, length, capacity = (descriptor.data.value, descriptor.length.value, descriptor.capacity.value)
        errors = []
        if length is not None and capacity is not None and length > capacity:
            errors.append('length exceeds capacity')
        for label, count in (('length', length), ('capacity', capacity)):
            if count is not None and count*width >= ADDRESS_LIMIT:
                errors.append(f'{label} width overflow')
        if data is not None:
            if any(value is not None and value > 0 for value in (length, capacity)):
                if data == 0 or data % alignment:
                    errors.append('nonnull aligned data required')
            for label, count in (('length', length), ('capacity', capacity)):
                if count is not None and data + count*width > ADDRESS_LIMIT:
                    errors.append(f'{label} address overflow')
        extent = None if length is None else length*width
        if name == 'ftab' and extent:
            extent -= profile.ftab_entry_size-profile.ftab_sentinel_size
        if data is not None and extent is not None and not _covered(memory, data, extent):
            errors.append('live extent is unmapped')
        check('slice:'+name, False if errors else None if None in (data, length, capacity) else True,
              '; '.join(errors) or 'slice descriptor has missing words')
        # Captured coverage is evidence availability, never a structural link.
        # pclntable includes alignment padding and per-function records. Their
        # required bytes are checked individually by endpoint/function readers.
        # A single-section text map ignores its backing array, like the runtime.
        if name not in ('textsectmap', 'pclntable') and data is not None and extent is not None and not errors:
            check('capture:'+name, True if memory.is_captured(data, extent) else None,
                  'live table bytes are not fully captured')
    for index, (name, offset_name) in enumerate(_TABLES):
        descriptor = slices[name]
        data, length = descriptor.data.value, descriptor.length.value
        offset = header.table_offsets.get(offset_name)
        errors = []
        if data is not None and offset is not None:
            if header.address + offset >= ADDRESS_LIMIT or data != header.address + offset:
                errors.append('data disagrees with pcHeader-relative table')
        next_offset = header.table_offsets.get(_TABLES[index+1][1]) if index+1 < len(_TABLES) else None
        if data is not None and length is not None and next_offset is not None:
            if data + length*_SLICES[name][0] > header.address + next_offset:
                errors.append('table overlaps the next table')
        known = data is not None and offset is not None and length is not None
        if index+1 < len(_TABLES):
            known = known and next_offset is not None
        check('table:'+name, False if errors else True if known else None,
              '; '.join(errors) or 'table link or extent unavailable')
    ftab, pcln = slices['ftab'], slices['pclntable']
    count = header.nfunc
    required = count*profile.ftab_entry_size+profile.ftab_sentinel_size if count is not None and count > 0 else None
    check('ftab_link', None if ftab.data.value is None or pcln.data.value is None else
          ftab.data.value == pcln.data.value, 'ftab must begin at pclntable')
    check('ftab_count', None if ftab.length.value is None or count is None else
          count > 0 and ftab.length.value == count+1, 'ftab length must be nfunc+1')
    storage_known = required is not None and pcln.length.value is not None and ftab.data.value is not None
    check('ftab_storage', None if not storage_known else
          required < ADDRESS_LIMIT and required <= pcln.length.value
          and _covered(memory, ftab.data.value, required), 'nfunc*8+4 storage missing or invalid')
    text, etext = scalars['text'].value, scalars['etext'].value
    minimum, maximum = scalars['minpc'].value, scalars['maxpc'].value
    for name, lo, hi in (('pc_bounds', minimum, maximum), ('text_bounds', text, etext)):
        invalid = (any(value is not None and value <= 0 for value in (lo, hi))
                   or lo is not None and hi is not None and lo >= hi)
        check(name, False if invalid else None if lo is None or hi is None else True,
              'bounds must form a positive nonempty ordered interval')
    # Evaluate all known pairs, including transitive inequalities whose middle
    # word is missing. Unknown values cannot erase an observed contradiction.
    pairs = ((text, minimum, False), (text, maximum, True), (text, etext, True),
             (minimum, maximum, True), (minimum, etext, True), (maximum, etext, False))
    invalid = any(lo is not None and hi is not None and (lo > hi or strict and lo == hi)
                  for lo, hi, strict in pairs)
    check('pc_text_bounds', False if invalid else None if None in (text, etext, minimum, maximum)
          else True, 'PC bounds must lie within text/etext')
    section_slice = slices['textsectmap']
    section_count = section_slice.length.value
    sections, section_words = [], []
    text_errors, text_unknown = [], False
    if section_count is not None and section_count > budget.limits.max_text_sections:
        text_unknown = True
        issues.append('text: text section limit exceeded')
    elif section_count is not None and section_count > 1 and checks['slice:textsectmap'] == 'pass':
        for index in range(section_count):
            if budget.remaining('decode_bytes') < profile.ptr_size:
                budget.consume('decode_bytes', profile.ptr_size)
                text_unknown = True
                issues.append('text: decode_bytes budget exhausted')
                break
            values = []
            for i, name in enumerate(('vaddr', 'end', 'baseaddr')):
                label = f'textsectmap[{index}].{name}'
                obs = observe(label, section_slice.data.value + index*profile.textsect_size + i*profile.ptr_size)
                scalars[label] = obs
                values.append(obs.value)
            section_words.append(values)
            if None in values:
                text_unknown = True
            else:
                sections.append(TextSection(*values))
    elif section_count is not None and section_count <= 1 and checks['slice:textsectmap'] == 'pass':
        if checks['text_bounds'] == 'pass':
            sections.append(TextSection(0, etext-text, text))
            section_words.append((0, etext-text, text))
    else:
        text_unknown = True
    previous_logical, previous_physical = 0, 0
    previous_start, previous_base = 0, 0
    for lo, hi, base in section_words:
        # Missing relocation words must not erase known logical contradictions,
        # nor may a missing logical word hide an observed bad relocated base.
        if ((lo is not None and lo < max(previous_logical, previous_start))
                or (hi is not None and hi <= previous_logical)
                or (lo is not None and hi is not None and lo >= hi)):
            text_errors.append('text sections overlap or are out of order')
        if base is not None and (base < max(previous_physical, previous_base)
                or text is not None and base < text
                or etext is not None and base >= etext
                or not _covered(memory, base, 1, 1)):
            text_errors.append('relocated text section is invalid or nonexecutable')
        if None not in (lo, hi, base):
            end = base + hi - lo
            if (not base < end < ADDRESS_LIMIT or etext is not None and end > etext
                    or not _covered(memory, base, end-base, 1)):
                text_errors.append('relocated text section is invalid or nonexecutable')
            previous_physical = end
        if lo is not None:
            previous_start = lo
        if hi is not None:
            previous_logical = hi
        if base is not None:
            previous_base = base
    text_invalid = bool(text_errors) or checks['text_bounds'] == 'invalid'
    check('text', False if text_invalid else None if text_unknown or not sections
          or checks['text_bounds'] != 'pass' else True,
          '; '.join(dict.fromkeys(text_errors)) or 'complete text mapping unavailable')
    # Preserve independent endpoint words even when one is absent. Never use an
    # invalid/missing slice/link to authorize a dependent read.
    endpoint_keys = ('slice:ftab', 'slice:pclntable', 'table:pclntable',
                     'pcHeader', 'ftab_link', 'ftab_count', 'ftab_storage')
    ready = all(checks[key] == 'pass' for key in endpoint_keys) and header.validation != 'invalid'
    if ready:
        first = observe('ftab_first_entry', ftab.data.value, 4)
        funcoff = observe('ftab_first_funcoff', ftab.data.value+4, 4)
        terminal = observe('ftab_terminal', ftab.data.value+count*profile.ftab_entry_size, 4)
        scalars.update(ftab_first_entry=first, ftab_first_funcoff=funcoff, ftab_terminal=terminal)
        check('ftab_first_funcoff', None if funcoff.value is None else
              funcoff.value % 4 == 0 and required <= funcoff.value
              and funcoff.value+profile.func_size <= pcln.length.value,
              'first _func is missing or outside pclntable after ftab')
        check('ftab_order', None if first.value is None or terminal.value is None else
              first.value < terminal.value, 'first entry must precede terminal entry')
        module = ModuleRecord(address, header, scalars, slices, tuple(sections), checks=checks)
        for name, obs, pc, is_terminal in (('minpc', first, minimum, False), ('maxpc', terminal, maximum, True)):
            passed = None
            if obs.value is not None and checks['text'] == 'pass':
                try:
                    translated = text_address(module, obs.value, terminal=is_terminal)
                    passed = None if pc is None else translated == pc
                except ValueError:
                    passed = False
            check('ftab_'+name, passed, 'translated ftab endpoint is missing or disagrees with '+name)
    else:
        check('ftab_endpoints', None, 'endpoint prerequisites unavailable or invalid')
    memory.verify_unchanged()
    validation = ('invalid' if 'invalid' in checks.values() else
                  'partial' if 'partial' in checks.values() or issues else 'valid')
    return ModuleRecord(address, header, scalars, slices, tuple(sections), validation,
                        tuple(dict.fromkeys(issues)), checks)


def _writable_image_ranges(prepared):
    """Keep excluded/missing writable scope, restricting actual reads in scan."""
    image = next((image for image in prepared.images.images
                  if image.image_id == prepared.routing.image_id), None)
    if image is None or prepared.routing.status != 'selected':
        return ()
    ranges = []
    for load in image.load_ranges:
        cursor = load.start
        for mapping in prepared.memory.mappings:
            if mapping.end <= cursor:
                continue
            if mapping.start >= load.end:
                break
            if cursor < mapping.start:
                stop = min(mapping.start, load.end)
                if load.flags & 2:
                    ranges.append(ScanRange(cursor, stop, image.image_id, 'moduledata'))
                cursor = stop
            stop = min(mapping.end, load.end)
            if mapping.writable:
                ranges.append(ScanRange(cursor, stop, image.image_id, 'moduledata'))
            cursor = stop
        if cursor < load.end and load.flags & 2:
            ranges.append(ScanRange(cursor, load.end, image.image_id, 'moduledata'))
    return tuple(ranges)


def find_modules(prepared: PreparedInput, headers: tuple[HeaderRecord, ...],
                 profile: MetadataProfile, *, budget: MetadataBudget) -> tuple[ModuleRecord, ...]:
    """Return all aligned reference candidates, including rejected/partial ones.

    No first-candidate winner is selected. Every scan result, including empty
    scope and no matches, remains available through budget.scan_results.
    """
    memory = prepared.memory
    memory.verify_unchanged()
    ranges, modules, seen = _writable_image_ranges(prepared), [], set()
    for header in headers:
        if header.validation == 'invalid':
            continue
        scan = scan_bytes(memory, ranges, header.address.to_bytes(profile.ptr_size, profile.byte_order), budget=budget)
        for match in scan.matches:
            address = match-profile.module_offsets['pcHeader']
            if address % profile.ptr_size or address in seen:
                continue
            seen.add(address)
            modules.append(parse_module(memory, address, header, profile, budget=budget))
    memory.verify_unchanged()
    return tuple(modules)
