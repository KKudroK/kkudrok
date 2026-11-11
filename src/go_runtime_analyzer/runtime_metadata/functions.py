"""Function identities, bounded names and code coverage from validated modules.

Metadata validation and code capture are independent; neither establishes that
any function executed. The final ftab word is an upper bound, not a body size.
"""
from dataclasses import replace

from go_runtime_analyzer.memory_input.memory import ProcessMemory
from go_runtime_analyzer.memory_input.models import EvidenceRange, ReadResult

from .models import FunctionRecord, MetadataBudget, ModuleRecord
from .moduledata import text_address
from .pcheader import read_field
from .profiles import MetadataProfile

_REQUIRED = ('pcHeader', 'slice:ftab', 'slice:pclntable', 'table:pclntable',
             'ftab_link', 'ftab_count', 'ftab_storage', 'text')
_SIGNED = ('nameOff', 'args', 'startLine')


def _read_name(memory, address, size, budget):
    """Return a strict UTF-8 C string and its exact positioned read evidence.

    Read small bounded chunks, stopping at the first NUL or unavailable chunk.
    A NUL before a later gap in that chunk still completes the name. Decode work
    is charged for every requested byte, including bytes after an early NUL.
    """
    limit = min(size, budget.limits.max_name_bytes)
    fragments, gaps, raw = [], [], bytearray()
    cursor = address
    while cursor < address + limit:
        amount = min(64, address+limit-cursor, budget.remaining('decode_bytes'))
        if amount == 0:
            budget.consume('decode_bytes', 1)
            return None, ReadResult(address, cursor-address, tuple(fragments), tuple(gaps)), 'name decode_bytes budget exhausted', False
        obs = read_field(memory, cursor, amount, budget=budget)
        result = obs.read
        fragments.extend(result.fragments)
        gaps.extend(result.gaps)
        # Only contiguous bytes before the first gap can establish a C string.
        prefix_end = min((gap.start for gap in gaps), default=cursor+amount)
        for fragment in result.fragments:
            if fragment.address >= prefix_end:
                break
            raw.extend(fragment.data[:prefix_end-fragment.address])
        nul = raw.find(0)
        if nul >= 0:
            stop = address+nul+1
            read = ReadResult(address, stop-address,
                              tuple(replace(f, data=f.data[:stop-f.address]) for f in fragments if f.address < stop),
                              tuple(g for g in gaps if g.start < stop))
            if nul == 0:
                return None, read, 'empty function name', True
            try:
                return bytes(raw[:nul]).decode('utf-8'), read, None, False
            except UnicodeDecodeError:
                return None, read, 'invalid name UTF-8', True
        cursor += amount
        if gaps:
            return None, ReadResult(address, cursor-address, tuple(fragments), tuple(gaps)), 'name bytes unavailable', False
    read = ReadResult(address, cursor-address, tuple(fragments), tuple(gaps))
    if size > limit:
        return None, read, 'name limit reached before NUL', False
    return None, read, 'name NUL missing within funcnametab slice', True


def _code_ranges(module, start, end):
    """Keep relocated sections separate and reject untranslatable logical gaps."""
    if start == end:
        return ()
    cursor, ranges = start, []
    for section in module.text_sections:
        if section.end <= cursor or section.vaddr >= end:
            continue
        if section.vaddr > cursor:
            raise ValueError('logical text gap in function range')
        stop = min(section.end, end)
        ranges.append((section.baseaddr+cursor-section.vaddr,
                       section.baseaddr+stop-section.vaddr))
        cursor = stop
    if cursor != end:
        raise ValueError('function range outside text sections')
    return tuple(ranges)


def _capture(memory, ranges):
    if not ranges:
        return 'not_applicable'
    if all(memory.is_captured(start, end-start) for start, end in ranges):
        return 'complete'
    if any(load.start < end and start < load.end
           for start, end in ranges for load in memory.captured_ranges):
        return 'partial'
    return 'unavailable'


def recover_functions(memory: ProcessMemory, module: ModuleRecord, profile: MetadataProfile, *,
                      budget: MetadataBudget) -> tuple[FunctionRecord, ...]:
    """Preserve independent ftab/_func fields even when another word is absent.

    Invalid modules and missing geometry/link prerequisites authorize no reads.
    Partial endpoint/capture checks alone do not discard other readable functions.
    Caller retains the module's aggregate validation/issues for report status.
    """
    memory.verify_unchanged()
    count = module.header.nfunc
    if (module.validation == 'invalid' or module.header.validation == 'invalid'
            or 'invalid' in module.checks.values() or count is None or count <= 0
            or any(module.checks.get(key) != 'pass' for key in _REQUIRED)):
        return ()
    pcln = module.slices['pclntable']
    base, length = pcln.data.value, pcln.length.value
    ftab = module.slices['ftab'].data.value
    required = count*profile.ftab_entry_size + profile.ftab_sentinel_size
    name_ready = all(module.checks.get(key) == 'pass'
                     for key in ('slice:funcnametab', 'table:funcnametab'))
    records, previous_entry = [], None
    for index in range(count):
        if budget.remaining('decode_bytes') < 4:
            budget.consume('decode_bytes', 4)
            break
        if not budget.consume('functions', 1):
            break
        fields, issues = {}, []
        invalid = False

        def observe(label, address, size, signed=False):
            obs = read_field(memory, address, size, budget=budget,
                             byte_order=profile.byte_order, signed=signed)
            fields[label] = obs
            issues.extend(f'{label}: {reason}' for reason in obs.issues)
            return obs.value

        def contradiction(reason):
            nonlocal invalid
            invalid = True
            issues.append(reason)

        entry = observe('ftab.entryOff', ftab+index*profile.ftab_entry_size, 4)
        offset = observe('ftab.funcoff', ftab+index*profile.ftab_entry_size+4, 4)
        following = observe('ftab.nextEntryOff', ftab+(index+1)*profile.ftab_entry_size, 4)
        entry_address, upper, ranges, capture = None, None, (), 'not_checked'
        # Nondecreasing ftab entries may alias the verified final text end.
        for value, label in ((entry, 'entry'), (following, 'upper bound')):
            if value is None:
                continue
            try:
                pc = text_address(module, value, terminal=True)
                if label == 'entry':
                    entry_address = pc
                else:
                    upper = pc
            except ValueError as exc:
                contradiction(f'invalid {label}: {exc}')
        if ((entry is not None and following is not None and entry > following)
                or previous_entry is not None and any(value is not None and previous_entry > value
                                                        for value in (entry, following))):
            contradiction('invalid ftab entry order')
        if entry is not None:
            previous_entry = entry
        if entry_address is not None and upper is not None and entry <= following:
            try:
                ranges = _code_ranges(module, entry, following)
                capture = _capture(memory, ranges)
                if len(ranges) > 1:
                    issues.append('code spans multiple text sections; upper bound does not imply contiguous bytes')
            except ValueError as exc:
                contradiction(str(exc))
        metadata_address, name, name_read = None, None, None
        if offset is not None:
            if offset % 4 or offset < required or offset+profile.func_size > length:
                contradiction('invalid _func offset: alignment or pclntable bounds')
            else:
                metadata_address = base+offset
                for key, position in profile.func_offsets.items():
                    observe(key, metadata_address+position, profile.func_widths[key], key in _SIGNED)
                func_entry = fields['entryOff'].value
                if entry is not None and func_entry is not None and entry != func_entry:
                    contradiction('_func entry mismatch with ftab')
                # A missing ftab entry cannot hide an independently bad _func PC.
                if func_entry is not None:
                    try:
                        text_address(module, func_entry, terminal=True)
                    except ValueError as exc:
                        contradiction(f'invalid _func entry: {exc}')
                name_offset = fields['nameOff'].value
                names = module.slices.get('funcnametab')
                name_bounds = (names.length.value, names.capacity.value) if names else ()
                if name_offset is not None and (name_offset < 0
                        or any(bound is not None and name_offset >= bound for bound in name_bounds)):
                    contradiction('invalid name offset outside funcnametab slice')
                elif not name_ready:
                    issues.append('funcnametab slice or link unavailable')
                elif name_offset is not None:
                    if entry is None or func_entry is None:
                        issues.append('name association unavailable: _func entry match unverified')
                    elif entry != func_entry:
                        issues.append('name association rejected: _func entry mismatch')
                    else:
                        name, name_read, reason, bad = _read_name(
                            memory, names.data.value+name_offset, names.length.value-name_offset, budget)
                        if reason:
                            (contradiction if bad else issues.append)(reason)
        evidence = []
        for key, observation in fields.items():
            if observation.read:
                evidence.extend(EvidenceRange(f.address, len(f.data), f.file_offset, key)
                                for f in observation.read.fragments)
        if name_read:
            evidence.extend(EvidenceRange(f.address, len(f.data), f.file_offset, 'function name')
                            for f in name_read.fragments)
        # Missing code is reported independently and never changes metadata validity.
        partial = (any(obs.value is None for obs in fields.values())
                   or metadata_address is None or name is None or entry_address is None or upper is None)
        records.append(FunctionRecord(index, name, metadata_address, entry_address, upper,
                                      ranges, capture, fields, tuple(evidence), tuple(dict.fromkeys(issues)),
                                      name_read, 'invalid' if invalid else 'partial' if partial else 'valid'))
    memory.verify_unchanged()
    return tuple(records)
