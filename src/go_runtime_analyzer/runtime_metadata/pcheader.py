"""pcHeader restoration using an already selected metadata layout profile."""
from go_runtime_analyzer.memory_input.elf import ADDRESS_LIMIT
from go_runtime_analyzer.memory_input.memory import ProcessMemory
from go_runtime_analyzer.memory_input.models import PreparedInput, ReadResult

from .models import FieldObservation, HeaderRecord, MetadataBudget
from .profiles import MetadataProfile
from .scan import scan_bytes, selected_scan_ranges

_TABLES = ('funcnameOffset', 'cuOffset', 'filetabOffset', 'pctabOffset', 'pclnOffset')


def read_field(memory: ProcessMemory, address: int, size: int, *,
               budget: MetadataBudget, byte_order: str = 'little',
               signed: bool = False) -> FieldObservation:
    """Read a scalar independently, retaining every positioned fragment/gap.

    Charge requested decode bytes before reading, including unavailable bytes.
    The caller owns candidate charging; this helper only charges decode work.
    """
    if not 0 <= address < ADDRESS_LIMIT or address + size > ADDRESS_LIMIT:
        return FieldObservation(address, issues=('field address overflow',))
    if not budget.consume('decode_bytes', size):
        return FieldObservation(address, issues=('decode_bytes budget exhausted',))
    fragments, gaps = [], []
    cursor = address
    while cursor < address + size:
        amount = min(address + size - cursor, memory.limits.max_read_bytes)
        result = memory.read_va_partial(cursor, amount)
        fragments.extend(result.fragments)
        gaps.extend(result.gaps)
        cursor += amount
    read = ReadResult(address, size, tuple(fragments), tuple(gaps))
    if not read.complete:
        return FieldObservation(address, read=read, issues=('field bytes unavailable',))
    value = int.from_bytes(b''.join(f.data for f in fragments), byte_order, signed=signed)
    return FieldObservation(address, value, read)


def parse_header(memory: ProcessMemory, address: int, profile: MetadataProfile, *,
                 budget: MetadataBudget) -> HeaderRecord:
    """Return valid/invalid/partial observations without asserting a Go release.

    nfunc is an intptr; max_functions is an enumeration budget, not a validity
    limit. Structural overflow is rejected independently of processing budgets.
    """
    memory.verify_unchanged()
    if (type(address) is not int or not 0 <= address < ADDRESS_LIMIT
            or address + profile.header_size > ADDRESS_LIMIT):
        return HeaderRecord(address, validation='invalid', issues=('header address overflow',))
    fields = {name: read_field(memory, address + offset, profile.header_widths[name],
                              budget=budget, byte_order=profile.byte_order,
                              signed=name == 'nfunc')
              for name, offset in profile.header_offsets.items()}
    values = {name: obs.value for name, obs in fields.items()}
    issues = []
    for name, expected in (('magic', int.from_bytes(profile.magic, profile.byte_order)),
                           ('pad1', 0), ('pad2', 0), ('ptrSize', profile.ptr_size),
                           ('minLC', profile.min_lc), ('reserved', 0)):
        if values[name] is not None and values[name] != expected:
            issues.append(f'invalid {name}')
    nfunc, nfiles = values['nfunc'], values['nfiles']
    if nfunc is not None and nfunc <= 0:
        issues.append('nonpositive nfunc')
    previous = profile.header_size
    for name in _TABLES:
        offset = values[name]
        if offset is not None:
            if offset < profile.header_size:
                issues.append(f'offset inside header: {name}')
            if offset < previous:
                issues.append(f'offset order: {name}')
            if address + offset >= ADDRESS_LIMIT:
                issues.append(f'address overflow: {name}')
            previous = offset
    if (nfiles is not None and values['pctabOffset'] is not None
            and values['filetabOffset'] is not None
            and nfiles > max(0, values['pctabOffset'] - values['filetabOffset'])):
        issues.append('nfiles exceeds filetab span')
    if nfunc is not None and nfunc > 0:
        ftab_size = nfunc * profile.ftab_entry_size + profile.ftab_sentinel_size
        offset = values['pclnOffset']
        if (ftab_size >= ADDRESS_LIMIT
                or (offset is not None and address + offset + ftab_size > ADDRESS_LIMIT)):
            issues.append('ftab range overflow')
    invalid = bool(issues)
    for name, obs in fields.items():
        issues.extend(f'{name}: {issue}' for issue in obs.issues)
    memory.verify_unchanged()
    return HeaderRecord(address, nfunc, nfiles, {name: values[name] for name in _TABLES}, fields,
                        'invalid' if invalid else 'partial' if issues else 'valid', tuple(issues))


def find_headers(prepared: PreparedInput, profile: MetadataProfile, *,
                 budget: MetadataBudget) -> tuple[HeaderRecord, ...]:
    """Discover and examine magic candidates; preserve rejected and partial records."""
    memory = prepared.memory
    memory.verify_unchanged()
    scan = scan_bytes(memory, selected_scan_ranges(prepared), profile.magic, budget=budget)
    headers = tuple(parse_header(memory, address, profile, budget=budget) for address in scan.matches)
    memory.verify_unchanged()
    return headers
