"""Bounded GC pointer locations and explicitly conditional object seeds.

Exact default Go1.26.10/1.27.3 amd64 profiles only. Pointer maps establish
locations, not pointee types, snapshot atomicity, GC survival or execution history.
StackObjects describe candidate storage; dynamic GC reachability is not replayed.
"""
import re
from .models import FieldObservation, ObjectSeed, RootReport
from .modules import contains, image_contains

_LIMIT = 1 << 64
_SPECIAL_IDS = frozenset((2, 3, 4, 6, 9, 12, 13, 20, 21, 22))


class _Unavailable(ValueError):
    def __init__(self, reason, status='partial'):
        super().__init__(reason)
        self.status = status


def _require(condition, reason, status='invalid'):
    if not condition:
        raise _Unavailable(reason, status)


def _value(fields, key):
    return fields.get(key, FieldObservation()).value


def decode_gc_program(reader, module, address, expected_words):
    """Global opcode stream (no length prefix), retaining only observed prefix.

    Repeat counts are additional copies of the preceding suffix. Every byte is
    charged and every opcode has a local work bound, including zero-growth ops.
    Output reserves shared slots before materializing any expansion.
    """
    bits = []; evidence = []; cursor = address; issues = []; stopped = False
    status = 'partial'
    try:
        _require(type(expected_words) is int and 0 <= expected_words < _LIMIT,
                 'invalid global word count')
        _require(type(address) is int and 0 < address < _LIMIT, 'GC program absent', 'partial')
        def byte():
            nonlocal cursor
            _require(image_contains(module, cursor), 'GC program outside owner image', 'partial')
            item = reader.field(cursor, 1); evidence.append(item); cursor += 1
            _require(item.value is not None, 'GC program byte unavailable', 'partial')
            return item.value
        def varint():
            value = 0
            for shift in range(0, 70, 7):
                b = byte()
                _require(shift < 63 or b <= 1, 'GC program uint64 varint overflow')
                value |= (b & 127) << shift
                if b < 128:
                    return value
            raise _Unavailable('GC program uint64 varint overflow', 'invalid')
        for _ in range(reader.budget.limits.max_collection_elements):
            op = byte()
            if op == 0:
                stopped = True
                break
            width = op & 127
            if op < 128:
                amount = width
                _require(len(bits)+amount <= expected_words, 'GC program exceeds region')
                _require(reader.budget.consume('slots', amount), 'GC program slot budget', 'partial')
                # Read one literal byte at a time so a captured prefix survives.
                for offset in range(0, width, 8):
                    b = byte()
                    bits.extend((b >> i) & 1 for i in range(min(8, width-offset)))
            else:
                if width == 0:
                    width = varint()
                count = varint()
                _require(0 < width <= len(bits), 'GC program repeat lacks preceding pattern')
                amount = width * count
                _require(amount < _LIMIT and len(bits)+amount <= expected_words,
                         'GC program repeat exceeds region/uint64')
                _require(reader.budget.consume('slots', amount), 'GC program slot budget', 'partial')
                if amount:
                    pattern = bits[-width:]
                    bits.extend(pattern * count)
        else:
            raise _Unavailable('GC program instruction limit')
        if stopped and len(bits) != expected_words:
            issues.append('GC program short coverage')
        status = 'valid' if stopped and len(bits) == expected_words else 'partial'
    except _Unavailable as exc:
        status = exc.status; issues.append(str(exc))
    return dict(address=address, bits=tuple(bits), count=len(bits), stopped=stopped,
                status=status, completion=status == 'valid', issues=tuple(issues), evidence=tuple(evidence))


def _runtime_mask(reader, module, region, words):
    fields = module.fields; key = 'gc'+region+'mask'
    n = _value(fields, key+'.n'); address = _value(fields, key+'.bytedata')
    bits = []; evidence = tuple(fields[k] for k in (key+'.n', key+'.bytedata') if k in fields)
    reads = []; issues = []; status = 'partial'
    try:
        _require(n is not None and address is not None, 'runtime mask header unavailable', 'partial')
        _require(0 <= n <= words, 'runtime mask count outside region')
        _require(n == 0 or 0 < address < _LIMIT and address+(n+7)//8 <= _LIMIT,
                 'runtime mask pointer absent/overflow')
        # Prefix acquisition still works when the remaining shared slot limit is small.
        for offset in range(0, n, 8):
            amount = min(8, n-offset)
            _require(reader.budget.consume('slots', amount), 'runtime mask slot budget', 'partial')
            item = reader.field(address+offset//8, 1); reads.append(item)
            _require(item.value is not None, 'runtime mask byte unavailable', 'partial')
            bits.extend((item.value >> i) & 1 for i in range(amount))
        status = 'valid' if n == words else 'partial'
        if n != words:
            issues.append('runtime mask short coverage')
    except _Unavailable as exc:
        status = exc.status; issues.append(str(exc))
    return dict(address=address, declared_count=n, bits=tuple(bits), count=len(bits), status=status,
                completion=status == 'valid', issues=tuple(issues), evidence=evidence+tuple(reads))


def _pointer(reader, kind, slot, basis, *, evidence=(), **origin):
    item = reader.field(slot, 8); value = item.value; target = None
    target_status = 'missing' if value is None else 'nil' if value == 0 else 'missing'
    if value:
        target = reader.read(value, 1)
        target_status = 'captured' if target.complete else 'missing'
    complete = value is not None and target_status != 'missing'
    return dict(kind=kind, slot_address=slot, value=value, location_status='observed',
                target_status=target_status, basis=tuple(basis),
                status='missing' if value is None else 'observed', completion=complete,
                issues=() if complete else ('pointer slot unavailable' if value is None else 'target byte unavailable',),
                evidence=tuple(evidence)+(item,)+(target,) if target is not None else tuple(evidence)+(item,),
                **origin)


def _global_regions(reader, modules):
    records = []; regions = []; issues = []
    for module in modules:
        for region in ('data', 'bss'):
            bounds = module.ranges.get(region, (None, None))
            a, b = bounds
            if None in bounds or not contains(bounds, a, b-a):
                issues.append('global '+region+' range unavailable')
                continue
            words = (b-a)//8
            program = decode_gc_program(reader, module, _value(module.fields, 'gc'+region), words)
            mask = _runtime_mask(reader, module, region, words)
            left, right = program['bits'], mask['bits']; common = min(len(left), len(right))
            conflicts = tuple(i for i in range(common) if left[i] != right[i])
            matched = next(iter(conflicts), common)
            count_mismatch = (program['stopped'] and mask['declared_count'] is not None
                              and len(left) != mask['declared_count'])
            comparison = dict(matched_prefix=matched, compared_count=common, conflicts=conflicts,
                              count_mismatch=count_mismatch,
                              program_missing=((len(left), words),) if len(left) < words else (),
                              mask_missing=((len(right), words),) if len(right) < words else ())
            complete = program['completion'] and mask['completion'] and not conflicts and not count_mismatch
            local = program['issues']+mask['issues']
            if conflicts or count_mismatch:
                local += ('global GC program/runtime mask conflict',)
            regions.append(dict(kind='global_'+region, module_address=module.module_address,
                                start=a, end=b, expected_words=words, program=program,
                                runtime_mask=mask, comparison=comparison, completion=complete,
                                status='observed' if complete else 'partial', issues=local))
            for basis, result, other in (('gc_program', program, right), ('runtime_mask', mask, left)):
                for i, bit in enumerate(result['bits']):
                    if bit:
                        records.append(_pointer(reader, 'global_'+region, a+8*i, (basis,),
                            module_address=module.module_address, word_index=i,
                            conflict=i < len(other) and other[i] != bit, evidence=(result,)))
            issues.extend(local)
    return records, regions, issues


def _pc_value(fn, index, logical):
    stream = fn.stream(index)
    if stream.status == 'absent' and stream.completion:
        return -1, stream.evidence
    relative = logical-fn.logical_start if None not in (logical, fn.logical_start) else None
    row = next((r for r in stream.intervals if relative is not None and r.start <= relative < r.end), None)
    _require(row is not None, 'PCDATA query unavailable', 'partial')
    return row.value, stream.evidence


def _frame_geometry(g, frame, fn):
    lo, hi = (_value(g.native_fields, key) for key in ('stack.lo', 'stack.hi'))
    sp, fp, varp, argp = (frame.get(k) for k in ('sp', 'fp', 'varp', 'argp'))
    _require(None not in (lo, hi, sp, fp, varp, argp), 'stack geometry unavailable', 'partial')
    _require(0 < lo <= sp <= varp < fp <= hi < _LIMIT and fp == argp
             and all(v % 8 == 0 for v in (lo, hi, sp, fp, varp, argp)), 'invalid stack geometry')
    _require(frame.get('flag') == 0 and frame.get('funcID') not in (None, *_SPECIAL_IDS),
             'unsupported special frame', 'partial')
    _require(_value(g.native_fields, 'asyncSafePoint') == 0, 'async stack context unavailable/unsupported', 'partial')
    policy = frame.get('stackmap_policy')
    _require(policy in ('entry_index_zero', 'continuation_minus_one'), 'stackmap continuation unsupported', 'partial')
    physical, logical = frame.get('stackmap_pc'), frame.get('stackmap_logical_pc')
    _require(physical is not None and logical is not None and fn.logical_pc(physical) == logical,
             'stackmap PC association unavailable', 'partial')
    raw = frame.get('raw_pc'); entry = fn.function.entry_address
    _require(raw is not None and (physical == raw == entry if policy == 'entry_index_zero'
                                 else raw > entry and physical == raw-1), 'stackmap continuation conflict')
    unsafe, evidence = _pc_value(fn, 0, logical)
    _require(unsafe == -1, 'unsafe/restart PC does not authorize precise roots', 'partial')
    index = 0 if policy == 'entry_index_zero' else _pc_value(fn, 1, logical)[0]
    _require(index >= -1, 'invalid stack map index')
    return (lo, hi), sp, varp, argp, max(index, 0), evidence


def _stack_map(reader, fn, fd_index, index):
    """Reserve shared work before lazy PCFunction materializes its bit indices."""
    fd = fn.funcdata(fd_index)
    _require(fd['status'] == 'valid', 'required stack map unavailable', 'partial')
    at = fd['address']; bounds = fn.module.ranges.get('gofunc', (None, None))
    _require(contains(bounds, at, 8), 'stack map header outside owner')
    nbit = reader.field(at+4, 4, signed=True)
    _require(nbit.value is not None, 'stack map bit count unavailable', 'partial')
    _require(nbit.value >= 0, 'invalid stack map bit count')
    _require(reader.budget.consume('slots', nbit.value), 'stack map slot budget', 'partial')
    result = fn.stackmap(fd_index, index)
    # Partial selected maps retain only positioned, observed set bits. Invalid
    # headers/index/geometry never authorize locations, even if bytes exist.
    _require(result['status'] == 'valid' or (result['status'] == 'partial'
             and result['issues'] == ('stackmap bitmap bytes unavailable',)),
             'stack map bitmap unavailable/invalid', 'partial')
    return result


def _stack_objects(reader, fn, bounds, sp, varp, argp, args, origin):
    remaining = reader.budget.remaining('candidates')
    if not remaining:
        reader.budget.consume('candidates', 1)
        return [], ['stack object candidate budget']
    result = fn.stack_objects(max_records=remaining); candidates = []; issues = []
    if result['status'] == 'absent':
        return candidates, issues
    if not result['completion']:
        issues.extend(result['issues'] or ('stack objects incomplete',))
    fd = fn.funcdata(2); at = fd.get('address')
    for i, row in enumerate(result['records']):
        if not reader.budget.consume('candidates', 1):
            issues.append('stack object candidate budget'); break
        try:
            off, size, ptr = (_value(row, key) for key in ('off', 'size', 'ptrBytes'))
            _require(None not in (off, size, ptr), 'stack object fields unavailable', 'partial')
            _require(size > 0 and 0 <= ptr <= size and ptr % 8 == 0, 'invalid stack object geometry')
            record_at = at+8+i*16 if at is not None else None
            owner = (_value(fn.module.fields, 'gofunc'), _value(fn.module.fields, 'epclntab'))
            _require(contains(owner, record_at, 16)
                     and contains(fn.module.ranges.get('gofunc', (None, None)), record_at, 16),
                     'stack object owner mismatch')
            address = (varp if off < 0 else argp)+off
            if address < sp:
                issues.append('stack object storage not yet allocated'); continue
            _require(contains(bounds, address, size) and (address+size <= varp if off < 0
                         else args is not None and args >= 0 and off+size <= args), 'stack object outside frame storage')
            gcdata = row.get('gcdata_address'); amount = (ptr//8+7)//8
            _require(ptr//8 <= reader.budget.limits.max_collection_elements,
                     'stack object bitmap local word limit', 'partial')
            _require(image_contains(fn.module, gcdata, amount), 'stack object bitmap outside owner image')
            _require(reader.budget.consume('slots', ptr//8), 'stack object bitmap slot budget', 'partial')
            raw = reader.read(gcdata, amount)
            fields = []; local = []
            # Positioned fragments preserve independent available mask bytes.
            for fragment in raw.fragments:
                for j, byte in enumerate(fragment.data):
                    byte_index = fragment.address+j-gcdata
                    for k in range(min(8, ptr//8-byte_index*8)):
                        if byte & (1 << k):
                            fields.append(_pointer(reader, 'stack_object_pointer', address+8*(byte_index*8+k),
                                ('stack_object_bitmap',), evidence=(raw,), reachability='unproven', **origin))
            if not raw.complete:
                local.append('stack object bitmap unavailable')
            candidate = dict(kind='stack_object', address=address, extent=size,
                record_address=record_at, gcdata_address=gcdata, pointer_slots=tuple(fields),
                reachability='unproven', status='candidate', completion=raw.complete and all(f['completion'] for f in fields),
                issues=tuple(local), evidence=(result, raw), **origin)
            candidates.append(candidate); issues.extend(local)
        except _Unavailable as exc:
            issues.append(str(exc))
    return candidates, issues


def _receiver(reader, fn, frame, bounds, argp, origin):
    """Name+exact initialized spill is only a conditional receiver hypothesis.

    ArgInfo has no receiver tag or ABI type binding. No argp+0 convention, ABI
    lowering engine, aggregate/generic/closure/wrapper inference is introduced.
    """
    name = fn.function.name
    match = re.fullmatch(r'([^()\[\]]+)\.\(\*([^().\[\]]+)\)\.([A-Za-z_][A-Za-z_0-9]*)', name or '')
    if match is None or fn.scalar('funcID') != 0 or fn.scalar('flag') != 0:
        return None
    info = fn.arg_info()
    if not info['completion'] or info['status'] != 'valid' or not info['entries']:
        return None
    entries = info['entries']
    if any('marker' in e for e in entries) or entries[0].get('size') != 8:
        return None
    logical = frame.get('source_logical_pc')
    if logical is None or frame.get('lookup_pc') is None or fn.logical_pc(frame['lookup_pc']) != logical:
        return None
    index, pc_evidence = _pc_value(fn, 3, logical)
    # Positive bitmap required: absent/idx<=0 printing conventions prove no spill.
    if index <= 0:
        return None
    live = fn.arg_live_info(index, 1)
    if not live['completion'] or live['status'] != 'valid':
        return None
    start = live['start_offset']; off = entries[0]['offset']
    if start is None or off < start or not live['bits'] or not live['bits'][0] & 1:
        return None
    slot = argp+off
    if not contains(bounds, slot, 8):
        return None
    _require(reader.budget.consume('candidates', 1), 'receiver candidate budget', 'partial')
    item = _pointer(reader, 'receiver_spill', slot, ('method_name', 'exact_arginfo_scalar', 'stored_spill_bitmap'),
                    evidence=(info, live, pc_evidence),
                    receiver_type_name=match[1]+'.'+match[2], role_status='hypothesis', **origin)
    item['status'] = 'candidate'
    return item


def recover_roots(reader, modules, goroutines, pc_metadata, profile):
    """Retain independent locations when another region/frame/target is missing."""
    if profile.release not in ('go1.26.10', 'go1.27.3') or profile.ptr_size != 8:
        return RootReport(status='unsupported', issues=('unsupported runtime root profile',))
    records, regions, issues = _global_regions(reader, modules); candidates = []
    visited = 0
    for g in goroutines.records:
        for frame_index, frame in enumerate(g.frames):
            if visited >= reader.budget.limits.max_frames:
                issues.append('root frame work limit'); break
            visited += 1
            fn = pc_metadata.records.get(frame.get('function'))
            if fn is None:
                issues.append('root frame function unavailable'); continue
            if fn.reader is not reader:
                issues.append('root PC metadata reader/session mismatch'); continue
            try:
                bounds, sp, varp, argp, index, safe_evidence = _frame_geometry(g, frame, fn)
            except _Unavailable as exc:
                issues.append(str(exc)); continue
            origin = dict(goroutine_address=g.address, frame_index=frame_index, function=fn.id,
                          raw_pc=frame.get('raw_pc'), stackmap_pc=frame.get('stackmap_pc'), map_index=index)
            args = fn.scalar('args')
            for kind, fd, required in (('stack_local', 1, varp > sp), ('stack_arg', 0, args is not None and args//8 > 0)):
                if kind == 'stack_arg' and (args is None or args < 0):
                    issues.append('dynamic/missing argument geometry unsupported'); continue
                if not required:
                    continue
                try:
                    bitmap = _stack_map(reader, fn, fd, index); nbit = bitmap['nbit']
                    begin = varp-8*nbit if fd == 1 else argp
                    _require(contains(bounds, begin, 8*nbit) and (begin >= sp and begin+8*nbit <= varp if fd == 1 else True),
                             'stack pointer map outside frame/stack')
                    if not bitmap['completion']:
                        issues.extend(bitmap['issues'])
                    for i in bitmap['pointer_slots']:
                        records.append(_pointer(reader, kind, begin+8*i, ('stack_pointer_map',),
                            evidence=(safe_evidence, bitmap), bitmap_bit=i, **origin))
                except _Unavailable as exc:
                    issues.append(str(exc))
            objects, object_issues = _stack_objects(reader, fn, bounds, sp, varp, argp, args, origin)
            candidates.extend(objects); issues.extend(object_issues)
            try:
                receiver = _receiver(reader, fn, frame, bounds, argp, origin)
                if receiver is not None:
                    candidates.append(receiver)
            except _Unavailable as exc:
                issues.append(str(exc))
    complete = (goroutines.completion and all(r['completion'] for r in regions)
                and all(r['completion'] for r in records) and all(c['completion'] for c in candidates)
                and not issues and not reader.budget.issues)
    issues.extend(reader.budget.issues)
    return RootReport(tuple(records), tuple(candidates), 'complete' if complete else 'partial', complete,
                      tuple(dict.fromkeys(issues)), tuple(regions))


def object_seeds(types, heap, roots):
    """Only validated descriptors bind views; all heap membership is candidate.

    Heap headers describe an element layout, not rounded payload remainder or
    inferred array length. Typed field/interface child seeds are Task6's job.
    """
    seeds = {}; names = {}
    for typ in types.records.values():
        if typ.status == 'valid' and typ.size is not None and typ.size >= 0:
            names.setdefault(typ.name, []).append(typ)
    root_addresses = {}
    for root in roots.records:
        if root.get('value'):
            root_addresses.setdefault(root['value'], []).append(root)
    for allocation in heap.allocations:
        typ = types.records.get(allocation.get('type_id'))
        address = allocation.get('payload_address'); extent = allocation.get('object_size')
        if (typ is None or typ.status != 'valid' or extent != typ.size
                or type(address) is not int or type(extent) is not int
                or not 0 < address < address+extent <= _LIMIT
                or extent > allocation.get('payload_size', 0)
                or allocation.get('type_status') != 'associated'
                or allocation.get('occupancy') != 'occupied'
                or allocation.get('initialization') != 'initialized'):
            continue
        linked = tuple(root_addresses.get(address, ()))
        basis = (allocation.get('type_basis') or 'allocation_type', 'occupied_initialized_first_element')
        if linked:
            basis += ('exact_root_payload_pointer',)
        seed = ObjectSeed(address, typ.id, extent, basis, 'candidate', (allocation,)+linked)
        seeds[(address, typ.id, extent)] = seed
    for root in roots.candidates:
        if root.get('kind') != 'receiver_spill' or root.get('role_status') != 'hypothesis':
            continue
        matches = names.get(root.get('receiver_type_name'), ())
        address = root.get('value')
        if len(matches) != 1 or not address:
            continue
        typ = matches[0]
        if (typ.kind is None or not 1 <= typ.kind <= 26 or typ.kind in (20, 22)
                or not 0 < address < _LIMIT or address+typ.size > _LIMIT
                or typ.size and root.get('target_status') != 'captured'):
            continue
        seed = ObjectSeed(address, typ.id, typ.size,
                          ('conditional_receiver_name_spill',), 'candidate', (root,))
        seeds.setdefault((address, typ.id, typ.size), seed)
    return tuple(seeds.values())
