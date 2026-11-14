"""8. 타입 객체와 참조 그래프  (formerly rust_state/objects.py)

Typed objects over the heap census, using the offline profile's std layouts.

Rust heap blocks carry no type. Types come from structure that must exist at
run time:
* Vec/String: (cap, ptr, len) whose ptr is exactly a live block's start and
whose capacity fits that block's usable size;
* dyn objects: (data, vtable) fat pointers whose vtable has the runtime
layout [drop_in_place, size, align, methods...]; Box<dyn T> data is a block
start, Arc<dyn T> points at an ArcInner (strong, weak, value);
* hashbrown tables: ctrl bytes after the buckets inside one block, full-slot
count equal to `items`;
* std::process::Child: a known child pid at the profiled offset.
Every inference keeps its location and the rule that produced it.
"""
import codecs
import struct
from array import array
from dataclasses import dataclass, field
from rust_runtime_analyzer.code_reconstruction.observations import format_family, scan_format_objects


ELEMENT_SIZES = (1, 2, 4, 8, 12, 16, 24, 32, 40, 48, 56, 64, 72, 80, 96, 128)


@dataclass
class TypedObject:
    object_id: int
    kind: str                       # string | vec | box_dyn | arc_dyn | hashmap | child | arc
    type_name: str
    location: int                   # address of the value (struct) itself
    holder: str                     # alloc:<addr> | stack:<tid> | static:<image> | anon
    target: int | None = None       # heap block the value owns or points to
    size: int | None = None
    fields: dict = field(default_factory=dict)
    rule: str = ''
    confidence: str = 'heuristic'
    alternatives: tuple = ()


@dataclass
class Region:
    start: int
    data: bytes
    kind: str          # alloc | stack | static | anon
    label: str


MAX_REGION_BYTES = 1 << 30   # pure-Python word scans; beyond this the census is cut and reported


def collect_regions(reader, heap, threads, issues=None, max_bytes=MAX_REGION_BYTES):
    """Budget address ranges BEFORE reading payloads; preserve readable prefixes."""
    ranges = sorted(_collect(reader, heap, threads),
                    key=lambda r: {'stack': 0, 'static': 1, 'alloc': 2, 'anon': 3}[r[2]])
    used, kept = 0, []
    for low, high, kind, label in ranges:
        take = min(high - low, max_bytes - used)
        if take < high - low and issues is not None:
            issues.append(f'region budget {max_bytes} bytes reached; scan truncated at {low + take:#x}')
        if take <= 0:
            break
        used += take  # Charge missing bytes too, keeping work bounded on sparse inputs.
        run_start, buffer, captured = None, bytearray(), 0
        for address, data in reader.pieces(low, low + take, overlap=0):
            captured += len(data)
            if run_start is not None and run_start + len(buffer) != address:
                kept.append(Region(run_start, bytes(buffer), kind, label))
                run_start, buffer = None, bytearray()
            if run_start is None:
                run_start = address
            buffer.extend(data)
        if buffer:
            kept.append(Region(run_start, bytes(buffer), kind, label))
        if captured < take and issues is not None:
            issues.append(f'region {label}: {take - captured} bytes unavailable')
        if take < high - low:
            break
    return kept


def _collect(reader, heap, threads):
    """Describe ranges without reading any bytes."""
    for a in heap.allocations:
        yield a.address, a.address + a.size, 'alloc', f'alloc:{a.address:#x}'
    for a in heap.unknown:
        yield a.address, a.address + a.size, 'anon', f'unknown_heap:{a.address:#x}'
    for arena in heap.arenas:
        end = arena['heap'] + arena['size']
        if arena.get('walked_end', end) < end:
            low = arena['walked_end']
            yield low, end, 'anon', f'unknown_heap:{low:#x}'
    heap_ranges = []
    for arena in heap.arenas:
        heap_ranges.append((arena['heap'], arena['heap'] + arena['size']))
    heap_ranges += [(a.chunk, a.address + a.size) for a in heap.allocations if a.arena == 'mmap']
    stacks = {}
    for t in threads:
        if t.stack:
            sp = (t.frames[0].sp if t.frames else None) or t.stack[0]
            stacks[(t.stack[0], t.stack[1])] = (max(sp - 128, t.stack[0]) & ~7, t.tid)
    walked_main = any(a['arena'] == 'main' for a in heap.arenas)
    for mapping in reader.mappings:
        if not mapping.flags & 2 or not mapping.selected:
            continue
        if (mapping.path == '[heap]' and walked_main) or any(lo <= mapping.start < hi for lo, hi in heap_ranges):
            continue
        key = (mapping.start, mapping.end)
        if key in stacks:
            low, tid = stacks[key]
            yield low, mapping.end, 'stack', f'stack:{tid}'
            continue
        image = reader.image_of(mapping.start)
        if image:
            yield mapping.start, mapping.end, 'static', f'static:{reader.image(image).path}'
        else:
            label = 'heap' if mapping.path == '[heap]' else 'anon'
            yield mapping.start, mapping.end, 'anon', f'{label}:{mapping.start:#x}'


def _words(region):
    # Regions may begin after a capture hole. Align to virtual addresses.
    skip = (-region.start) % 8
    usable = max(0, (len(region.data) - skip) // 8 * 8)
    words = array('Q')
    words.frombytes(region.data[skip:skip + usable])
    return words


def find_vtables(reader, functions):
    """Candidate vtables in read-only image data: [drop|0, size, align, method, ...]."""
    starts = set()
    for image_id in functions.frames:
        starts.update(s for s, _ in functions.all_functions(image_id))
    tables = {}
    for image in reader.images.images:
        for load in image.load_ranges:
            if load.flags & 1:
                continue
            for piece_start, data in reader.pieces(load.start, load.end):
                _scan_vtables(data, piece_start, starts, image, tables)
    return tables


def _scan_vtables(data, base, starts, image, tables):
    """[drop|0, size, align, method, ...] at 8-aligned positions of one captured run."""
    skip = (-base) % 8
    base += skip
    words = array('Q')
    words.frombytes(data[skip:skip + (len(data) - skip) // 8 * 8])
    for i in range(len(words) - 3):
        drop, size, align, first = words[i], words[i + 1], words[i + 2], words[i + 3]
        if align not in (1, 2, 4, 8, 16, 32, 64) or size % align or size > 1 << 24:
            continue
        if first not in starts or (drop and drop not in starts):
            continue
        methods = []
        j = i + 3
        while j < len(words) and words[j] in starts and len(methods) < 64:
            methods.append(words[j])
            j += 1
        tables[base + i * 8] = dict(drop=drop, size=size, align=align, methods=methods, image=image.image_id)


def infer_objects(reader, heap, regions, profile, functions, children=()):
    L = profile['layouts'] if profile else None
    starts = {a.address: a for a in heap.allocations}
    objects, issues = [], []
    vtables = find_vtables(reader, functions)
    child_pids = {c['pid']: c for c in children if 'pid' in c}

    def add(**kwargs):
        objects.append(TypedObject(len(objects), **kwargs))
        return objects[-1]

    if L:
        cap_i, ptr_i, len_i = L['vec.cap'] // 8, L['vec.ptr'] // 8, L['vec.len'] // 8
    else:
        cap_i = ptr_i = len_i = 0
        issues.append('no std layout profile: Vec/String/HashMap/Child inference not run')
    width = max(cap_i, ptr_i, len_i) + 1
    for region in regions:
        skip = (-region.start) % 8
        if skip:
            region = Region(region.start + skip, memoryview(region.data)[skip:], region.kind, region.label)
        words = _words(region)
        n = len(words)
        for i in range(n):
            word = words[i]
            # --- Vec / String: the pointer word is the anchor --------------------
            if L and i - ptr_i >= 0 and i - ptr_i + width <= n and word in starts:
                base = i - ptr_i
                cap, length = words[base + cap_i], words[base + len_i]
                block = starts[word]
                if 0 < cap and length <= cap:
                    element = next((e for e in ELEMENT_SIZES if block.size - 24 < cap * e <= block.size), None)
                    if element is not None:
                        location = region.start + base * 8
                        if element == 1:
                            content = reader.read(word, min(length, 4096)) if length else b''
                            if content is None:
                                issues.append(f'object candidate at {location:#x}: payload unavailable')
                                continue
                            try:
                                value = codecs.getincrementaldecoder('utf-8')().decode(
                                    content, final=len(content) == length)
                            except UnicodeDecodeError:
                                value = None
                            if value and all(c.isprintable() or c in '\t\n\r' for c in value):
                                obj = add(kind='string', type_name='alloc::string::String', location=location,
                                          holder=region.label, target=word, size=length,
                                          fields=dict(cap=cap, len=length,
                                                      value=value, preview_bytes=len(content),
                                                      preview_truncated=len(content) < length),
                                          alternatives=('alloc::vec::Vec<u8>', 'untyped bytes'),
                                          rule='vec triple + printable UTF-8 preview; type is ambiguous')
                            else:
                                obj = add(kind='vec', type_name='alloc::vec::Vec<u8>', location=location,
                                          holder=region.label, target=word, size=length,
                                          fields=dict(cap=cap, len=length, element_size=1,
                                                      preview=content[:64].hex()), rule='vec triple')
                        else:
                            obj = add(kind='vec', type_name=f'alloc::vec::Vec<[{element} bytes]>',
                                      location=location, holder=region.label, target=word, size=length,
                                      fields=dict(cap=cap, len=length, element_size=element), rule='vec triple')
                        obj.fields['element_size_candidates'] = [
                            e for e in ELEMENT_SIZES if block.size - 24 < cap * e <= block.size]
            # --- dyn fat pointer: (data, vtable) ---------------------------------
            if i + 1 < n and words[i + 1] in vtables and word:
                vt_address = words[i + 1]
                vt = vtables[vt_address]
                block = heap.find(word)
                location = region.start + i * 8
                common = dict(vtable=vt_address, value_size=vt['size'], value_align=vt['align'],
                              drop=_fn(functions, vt['drop']), methods=[_fn(functions, m) for m in vt['methods']])
                if (block and word == block.address and _arc_header(reader, word)
                        and max(16, vt['align']) + vt['size'] <= block.size
                        and word % vt['align'] == 0):
                    offset = max(16, vt['align'])
                    strong, weak = reader.u64(word), reader.u64(word + 8)
                    add(kind='arc_dyn', type_name='alloc::sync::Arc<dyn _>', location=location,
                        holder=region.label, target=word, size=vt['size'],
                        fields=dict(common, strong=strong, weak=weak, value=word + offset),
                        alternatives=('alloc::rc::Rc<dyn _>', 'alloc::boxed::Box<dyn _>', '&dyn _'),
                        rule='fat pointer + possible reference-count header')
                elif block and word == block.address and block.size >= vt['size']:
                    add(kind='box_dyn', type_name='alloc::boxed::Box<dyn _>', location=location,
                        holder=region.label, target=word, size=vt['size'], fields=dict(common, value=word),
                        alternatives=('&dyn _', 'untyped fat pointer'),
                        rule='fat pointer + block start')
                elif block is None and reader.mapping_of(word) is not None:
                    add(kind='ref_dyn', type_name='&dyn _', location=location, holder=region.label,
                        target=word, size=vt['size'], fields=dict(common, value=word), rule='fat pointer')
        # --- hashbrown RawTableInner -------------------------------------------
        for obj in (_hash_tables(reader, heap, region, words, L) if L else ()):
            add(**obj)
        # --- std::process::Child ----------------------------------------------
        if L and child_pids:
            pid_off = L['child.pid']
            pidfd_off = L.get('child.pidfd')
            stdin_off = L.get('child.stdin')
            max_off = max(pid_off, pidfd_off or 0, stdin_off or 0) + 4
            for i in range(0, len(region.data) - max_off + 1, 8):
                pid = struct.unpack_from('<i', region.data, i + pid_off)[0]
                if pid not in child_pids:
                    continue
                fields = dict(pid=pid, argv=child_pids[pid].get('argv'))
                if pidfd_off is not None:
                    pidfd = struct.unpack_from('<i', region.data, i + pidfd_off)[0]
                    if not (pidfd == -1 or 0 <= pidfd < 1048576):
                        continue
                    fields['pidfd_raw'] = pidfd
                else:
                    fields['pidfd_raw'] = None
                if stdin_off is not None:
                    stdin_fd = struct.unpack_from('<i', region.data, i + stdin_off)[0]
                    if not (stdin_fd == -1 or 0 <= stdin_fd < 1048576):
                        continue
                    fields['stdin_raw'] = stdin_fd
                else:
                    fields['stdin_raw'] = None
                fields['descriptor_interpretation'] = 'raw profiled fields; Option/FD identity not established'
                add(kind='child', type_name='std::process::Child', location=region.start + i,
                    holder=region.label, fields=fields,
                    rule='known child pid and validated pidfd/stdin fields')
    _reference_wrappers(reader, heap, regions, objects, profile, add)
    if format_family(profile):
        for candidate in scan_format_objects(reader, regions, profile):
            add(**candidate)
    return objects, vtables, issues


def _reference_wrappers(reader, heap, regions, objects, profile, add):
    """Use only the profiled Mutex<String> and ArcInner<Mutex<String>> shapes.

    The profile does not locate the futex/poison fields. Preserve the header bytes
    and mark those states unknown rather than guessing them from small integers.
    """
    if not profile:
        return
    L, sources = profile['layouts'], profile.get('layout_sources', {})
    if ('Mutex<alloc::string::String>' not in sources.get('mutex.data', '') or
            'ArcInner<std::sync::poison::mutex::Mutex<alloc::string::String>>' not in sources.get('arc.data', '') or
            not all(k in L for k in ('mutex.data', 'string.vec', 'arc.data', 'arc.strong', 'arc.weak'))):
        return
    string_size = profile.get('sizes', {}).get('string')
    if not string_size or not 0 <= L['mutex.data'] <= 256:
        return
    payloads = [o for o in objects if o.kind == 'string']
    candidates = {}
    for payload in payloads:
        value = payload.location - L['string.vec']
        mutex = value - L['mutex.data']
        block = heap.find(mutex)
        if block is None or value + string_size > block.address + block.size:
            continue
        # Requiring an allocation boundary and a surviving pointer reduces
        # matches against arbitrary zero padding preceding an unrelated String.
        if mutex == block.address:
            candidates[block.address] = (payload, mutex, block, False)
        elif mutex == block.address + L['arc.data']:
            strong = reader.u64(block.address + L['arc.strong'])
            weak = reader.u64(block.address + L['arc.weak'])
            if strong is not None and weak is not None and 1 <= strong < 1 << 32 and 1 <= weak < 1 << 32:
                candidates[block.address] = (payload, mutex, block, True)
    if not candidates:
        return
    references = {}
    for region in regions:
        skip = (-region.start) % 8
        view = Region(region.start + skip, memoryview(region.data)[skip:], region.kind, region.label)
        for i, word in enumerate(_words(view)):
            if word in candidates and word not in references:
                references[word] = (view.start + i * 8, view.label)
    for base, (payload, mutex, _block, is_arc) in candidates.items():
        if base not in references:
            continue
        header = reader.read(mutex, L['mutex.data']) if L['mutex.data'] else b''
        if header is None:
            continue
        item = add(kind='mutex_string', type_name='std::sync::Mutex<alloc::string::String>',
                   location=mutex, holder=f'alloc:{base:#x}',
                   fields=dict(data=mutex + L['mutex.data'], payload_object=payload.object_id,
                               preview=payload.fields.get('value'),
                               header_raw=header.hex(), lock_state='unknown', poisoned=None,
                               panic_strategy='unknown',
                               state_reason='profile has no futex/poison offsets or panic strategy'),
                   alternatives=('user struct containing a String',),
                   rule='referenced allocation + profiled Mutex<String>.data + String candidate')
        if is_arc:
            location, holder = references[base]
            add(kind='arc_mutex_string', type_name='alloc::sync::Arc<std::sync::Mutex<alloc::string::String>>',
                location=location, holder=holder, target=base,
                fields=dict(strong=reader.u64(base + L['arc.strong']), weak=reader.u64(base + L['arc.weak']),
                            value=mutex, payload_object=item.object_id,
                            preview=payload.fields.get('value')),
                alternatives=('alloc::rc::Rc<std::sync::Mutex<alloc::string::String>>',
                              'user struct with reference-count-like header'),
                rule='profiled ArcInner<Mutex<String>> fields + surviving pointer + payload candidate')


def _fn(functions, address):
    if not address:
        return None
    info = functions.describe(address)
    return dict(address=address, name=info.name, source=info.name_source)


def _arc_header(reader, address):
    strong, weak = reader.u64(address), reader.u64(address + 8)
    return strong is not None and weak is not None and 1 <= strong < 1 << 32 and 1 <= weak < 1 << 32


def _hash_tables(reader, heap, region, words, L):
    ctrl_i, mask_i = L['rawtable.ctrl'] // 8, L['rawtable.bucket_mask'] // 8
    growth_i, items_i = L['rawtable.growth_left'] // 8, L['rawtable.items'] // 8
    n = len(words)
    for i in range(n - 3):
        ctrl, mask, growth, items = words[i + ctrl_i], words[i + mask_i], words[i + growth_i], words[i + items_i]
        buckets = mask + 1
        if mask < 3 or buckets & mask or buckets > 1 << 24 or items > buckets or growth > buckets:
            continue
        block = heap.find(ctrl)
        if block is None or ctrl == block.address or ctrl + buckets + 16 > block.address + block.size:
            continue
        data_bytes = ctrl - block.address
        element = data_bytes // buckets
        if element == 0 or element * buckets > data_bytes or data_bytes - element * buckets >= 16:
            continue
        control = reader.read(ctrl, buckets)
        if control is None or sum(1 for c in control if c < 0x80) != items:
            continue
        full = [b for b, c in enumerate(control) if c < 0x80]
        yield dict(kind='hashmap', type_name=f'hashbrown::RawTable<[{element} bytes]>',
                   location=region.start + i * 8, holder=region.label, target=block.address,
                   size=items, fields=dict(buckets=buckets, items=items, growth_left=growth,
                                           element_size=element,
                                           entries=[ctrl - (b + 1) * element for b in full]),
                   rule='ctrl bytes match items')


def build_graph(heap, regions, objects, threads=(), *, complete=True):
    """Edges between live blocks, roots from non-heap memory and registers, and unreachable blocks."""
    edges, roots = {}, {}
    for thread in threads:
        for name, value in thread.registers.items():
            target = heap.find(value) if 0x1000 <= value < 1 << 47 else None
            if target is not None:
                roots.setdefault(target.address, set()).add(f'register:{thread.tid}:{name}')
    for region in regions:
        words = _words(region)
        for i, word in enumerate(words):
            target = heap.find(word) if 0x1000 <= word < 1 << 47 else None
            if target is None:
                continue
            if region.kind == 'alloc':
                source = int(region.label.split(':', 1)[1], 16)
                if target.address != source:
                    edges.setdefault(source, set()).add(target.address)
            elif not region.label.startswith('unknown_heap:'):
                roots.setdefault(target.address, set()).add(region.label)
    reachable, queue = set(roots), list(roots)
    while queue:
        current = queue.pop()
        for nxt in edges.get(current, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    types = {}
    for obj in objects:
        if obj.target is not None:
            types.setdefault(obj.target, []).append(obj.object_id)
    unreachable = [a for a in heap.allocations if a.address not in reachable]
    return dict(edges={k: sorted(v) for k, v in edges.items()}, roots={k: sorted(v) for k, v in roots.items()},
                reachable=len(reachable), unreachable=[a.address for a in unreachable], typed_targets=types,
                complete=complete, semantics='conservative_pointer_scan')
