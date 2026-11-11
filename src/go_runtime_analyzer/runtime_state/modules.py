"""Runtime-private fields of metadata-selected modules, never a module scan.

Ranges are half open. `gofunc` is a selected-image readable load/mapping envelope,
not the semantic extent of go:funcdesc; every consumer must bound its payload.
"""
import struct
from go_runtime_analyzer.memory_input.models import EvidenceRange, ImageLoad, ImageRecord
from .models import FieldObservation, RuntimeModule, SliceObservation

_LIMIT = 1 << 64


def contains(bounds, address, size=1):
    a, b = bounds
    return (type(address) is int and type(size) is int and size >= 0
            and a is not None and b is not None and 0 <= a <= address
            and address + size <= b <= _LIMIT)


def slice_range(item, stride=1):
    if item is None:
        return (None, None)
    a, n, cap = item.data.value, item.length.value, item.capacity.value
    if (None in (a, n, cap) or not 0 <= n <= cap or a < 0
            or a+n*stride > _LIMIT or (n and not a)):
        return (None, None)
    return a, a+n*stride


def _covered(start, end, loads, flags):
    if not 0 <= start <= end <= _LIMIT:
        return False
    if start == end:
        return True
    cursor = start
    for left, right, permissions in loads:
        if right <= cursor:
            continue
        if left > cursor or permissions & flags != flags:
            return False
        cursor = min(end, right)
        if cursor == end:
            return True
    return start == end


def image_contains(module, address, size=1):
    """Membership in verified selected-image readable memory loads only."""
    if type(address) is not int or type(size) is not int or size < 0:
        return False
    loads = sorted((a,b,4) for key,(a,b) in module.ranges.items()
                   if key.startswith('image_readable:') and None not in (a,b))
    return bool(loads) and _covered(address, address+size, loads, 4)


def _mapped(memory, start, end, flags):
    cursor = start
    while cursor < end:
        mapping = memory.find_mapping(cursor)
        if mapping is None or mapping.flags & flags != flags:
            return False
        cursor = min(end, mapping.end)
    return True


class _EnvelopeError(ValueError):
    pass


def _load_envelopes(reader, metadata, image):
    """Extend only the supplied image's known file loads to verified p_memsz.

    ImageRecord.load_ranges end at p_filesz. Reread its known PHDR table, retain
    the read evidence, and compare every file load before trusting memory tails.
    No image discovery, path-based ownership or image-ID parsing takes place.
    """
    evidence = []
    def require(condition, reason):
        if not condition:
            raise _EnvelopeError(reason)
    try:
        require(image is not None and metadata.image_id is not None
                and image.image_id == metadata.image_id, 'selected image provenance unavailable/mismatched')
        require(type(image.load_bias) is int and 0 <= image.load_bias < _LIMIT,
                'invalid selected image load bias')
        amount = image.phnum * 56
        require(image.phent == 56 and 0 < image.phnum <= reader.memory.limits.max_image_program_headers
                and amount <= reader.memory.limits.max_elf_metadata_bytes, 'invalid selected PHDR count/width')
        files = sorted(image.load_ranges, key=lambda r: r.start)
        require(any(r.flags & 4 and contains((r.start, r.end), image.header_va, 64) for r in files),
                'selected ELF header outside readable file load')
        containing = [r for r in files if r.flags & 4 and contains((r.start, r.end), image.phdr_va, amount)]
        require(len(containing) == 1, 'selected PHDR table outside readable file load')
        phoff = containing[0].file_offset + image.phdr_va - containing[0].start
        require(64 <= phoff and phoff + amount <= reader.memory.limits.max_elf_metadata_bytes,
                'selected PHDR file offset outside metadata limit')
        read = reader.read(image.phdr_va, amount)
        evidence.extend(EvidenceRange(f.address, len(f.data), f.file_offset, 'selected image PHDR')
                        for f in read.fragments)
        require(read.complete, 'selected PHDR bytes unavailable: '+','.join(g.reason for g in read.gaps))
        raw = b''.join(f.data for f in read.fragments)
        entries = [struct.unpack_from('<IIQQQQQQ', raw, i*56) for i in range(image.phnum)]
        decoded, memory, anchors = [], [], []
        for kind, permissions, offset, va, _, filesz, memsz, align in entries:
            if kind != 1:
                continue
            start = image.load_bias + va
            require(filesz <= memsz and start < _LIMIT and start + memsz <= _LIMIT
                    and offset + filesz <= _LIMIT and permissions & ~7 == 0,
                    'invalid selected PT_LOAD memory geometry')
            require(align in (0, 1) or align & (align-1) == 0 and va % align == offset % align,
                    'invalid selected PT_LOAD alignment')
            if offset == 0 and filesz >= 64:
                anchors.append(start)
            if filesz:
                decoded.append(ImageLoad(start, start+filesz, offset, permissions))
            if memsz:
                memory.append((start, start+memsz, permissions))
        require(anchors == [image.header_va], 'selected PT_LOAD header/load-bias mismatch')
        require(sorted(decoded, key=lambda r: r.start) == files, 'selected PHDR file loads changed')
        memory.sort()
        require(all(a[1] <= b[0] for a,b in zip(memory, memory[1:])), 'overlapping selected memory loads')
        for kind, _, offset, va, _, filesz, _, _ in entries:
            if kind == 6:
                require(image.load_bias+va == image.phdr_va and offset == phoff and filesz >= amount,
                        'selected PT_PHDR association changed')
        return tuple(memory), tuple(evidence), None
    except _EnvelopeError as exc:
        return (), tuple(evidence), str(exc)


def extend_modules(reader, metadata, profile, *, image: ImageRecord | None = None):
    """Observe native fields; only bound image evidence authorizes data ranges.

    image must come from this PreparedInput and match metadata.image_id. Missing
    provenance preserves raw fields and withholds global/type/gofunc authority.
    image_readable:* ranges describe envelopes, never extra discovery regions.
    """
    loads, image_evidence, image_issue = _load_envelopes(reader, metadata, image)
    records = []
    for result in metadata.modules:
        md = result.module
        fields, slices, ranges, checks, issues = dict(md.scalars), dict(md.slices), {}, {}, []
        if md.address is None or not 0 < md.address <= _LIMIT-profile.sizes['moduledata']:
            records.append(RuntimeModule(md.address, md, status='invalid', issues=('module address unavailable/overflow',)))
            continue
        for key, (off, width) in profile.layouts['moduledata'].items():
            if key in ('typelinks', 'itablinks', 'textsectmap'):
                slices[key] = SliceObservation(*(reader.field(md.address+off+n, 8, signed=n!=0) for n in (0, 8, 16)))
            elif key in ('gcdatamask', 'gcbssmask'):
                fields[key+'.n'] = reader.field(md.address+off, 4, signed=True)
                fields[key+'.bytedata'] = reader.field(md.address+off+8, 8)
            else:
                fields[key] = reader.field(md.address+off, width)

        def value(key):
            return fields.get(key, FieldObservation()).value

        def bounds(key, a, b):
            valid = a is not None and b is not None and 0 <= a <= b <= _LIMIT
            state = 'partial' if None in (a, b) else 'pass' if valid else 'invalid'
            checks[key] = state
            ranges[key] = (a, b) if valid else (None, None)
            if state != 'pass': issues.append(key+': '+state)
            return ranges[key]

        for key in ('data', 'bss', 'noptrdata', 'noptrbss', 'text', 'types'):
            bounds(key, value(key), value('e'+key))
        image_ready = (not image_issue and _covered(md.header.address, md.header.address+72, loads, 4)
                       and _covered(md.address, md.address+profile.sizes['moduledata'], loads, 4))
        checks['selected_image'] = 'pass' if image_ready else 'partial'
        if not image_ready:
            issues.append(image_issue or 'module/header origin outside selected image loads')
        if image_ready:
            for index, (start, end, flags) in enumerate(loads):
                if flags & 4:
                    key = f'image_readable:{index}'
                    ranges[key] = (start, end); checks[key] = 'load_envelope'
        for key in ('data', 'bss', 'noptrdata', 'noptrbss', 'types'):
            start, end = ranges[key]
            if checks[key] != 'pass':
                continue
            flags = 4 if key == 'types' else 6
            if not image_ready:
                ranges[key] = (None, None); checks[key] = 'partial'
            elif not (_covered(start, end, loads, flags) and _mapped(reader.memory, start, end, flags)):
                ranges[key] = (None, None); checks[key] = 'invalid'
                issues.append(key+': outside selected image memory permissions/envelope')
        base, end = ranges['types']
        if profile.release == 'go1.27.3':
            length = value('typedesclen')
            desc_end = base+length if None not in (base, length) else None
            bounds('type_descriptors', base, desc_end)
            if desc_end is not None and (end is None or desc_end > end or length < 8):
                ranges['type_descriptors'] = (None, None); checks['type_descriptors'] = 'invalid'
                issues.append('type_descriptors: outside types or missing pointer prefix')
            offset, size = value('itaboffset'), value('itabsize')
            a = base+offset if None not in (base, offset) else None
            b = a+size if None not in (a, size) else None
            bounds('itabs', a, b)
            if None not in (a, b) and not contains(ranges['types'], a, b-a):
                ranges['itabs'] = (None, None); checks['itabs'] = 'invalid'; issues.append('itabs: outside types')
        else:
            ranges['type_descriptors'] = ranges['types']; checks['type_descriptors'] = checks['types']
            for key, stride in (('typelinks', 4), ('itablinks', 8)):
                ranges[key] = slice_range(slices.get(key), stride)
                checks[key] = 'pass' if ranges[key][0] is not None else 'partial'
                a, b = ranges[key]
                if a is not None and (not image_ready or not _covered(a, b, loads, 4)):
                    ranges[key] = (None, None); checks[key] = 'partial' if not image_ready else 'invalid'
                    issues.append(key+': table outside selected image readable loads')
        for key in ('pctab', 'pclntable', 'cutab', 'filetab', 'funcnametab'):
            ranges[key] = slice_range(slices.get(key), 4 if key == 'cutab' else 1)
            checks[key] = 'pass' if ranges[key][0] is not None else 'partial'
        start = value('gofunc')
        mapping = reader.memory.find_mapping(start) if start is not None and 0 < start < _LIMIT else None
        owners = [(a,b) for a,b,flags in loads if flags & 4 and a <= (start or 0) < b]
        if image_ready and mapping and mapping.readable and len(owners) == 1:
            ranges['gofunc'] = (start, min(mapping.end, owners[0][1])); checks['gofunc'] = 'load_mapping_envelope'
        else:
            ranges['gofunc'] = (None, None); checks['gofunc'] = 'partial'; issues.append('gofunc: selected-image load envelope unavailable')
        for key in ('typemap', 'next'):
            checks[key] = 'unsupported' if value(key) else 'pass' if value(key) == 0 else 'partial'
            if checks[key] != 'pass': issues.append(key+': '+checks[key])
        evidence = image_evidence + tuple(EvidenceRange(f.address, len(f.data), f.file_offset, key)
                         for key, obs in fields.items() if obs.read for f in obs.read.fragments)
        status = 'invalid' if 'invalid' in checks.values() else 'partial' if issues or any(o.value is None for o in fields.values()) else 'valid'
        records.append(RuntimeModule(md.address, md, ranges, fields, slices, checks, status, tuple(issues), evidence))
    return tuple(records)
