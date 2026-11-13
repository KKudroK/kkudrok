"""Recover resident ELF metadata. Never open the executable named by NT_FILE.

The core contains process virtual-memory bytes, not necessarily an ELF section
table or .symtab. We therefore use the *resident* program headers, PT_DYNAMIC,
and PT_GNU_EH_FRAME. Every address admitted below is checked against captured
memory before it is used as a function or symbol anchor.
"""

import re
import struct

from go_runtime_analyzer.memory_input.errors import MemoryReadError

PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_RELRO = 0x6474E552
DT_NULL, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 0, 4, 5, 6, 10, 11
DT_PLTRELSZ, DT_JMPREL, DT_GNU_HASH = 2, 23, 0x6FFFFEF5
DT_RELA, DT_RELASZ, DT_RELAENT, DT_PLTREL = 7, 8, 9, 20
R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT = 6, 7
RUST_LEGACY_HASH = re.compile(r'17h[0-9a-f]{16}E$')


def _read(memory, address, size):
    if not 0 <= size <= memory.max_read_size or not memory.is_captured(address, size):
        return None
    try:
        return memory.read_va(address, size)
    except (OSError, ValueError, MemoryReadError):
        return None


def file_offset(memory, address):
    """Map one VA to its literal byte offset in this Core, never an ELF offset."""
    for run in memory.captured_ranges:
        if run.start <= address < run.end:
            return run.file_offset + address - run.start
    return None


def executable(memory, address):
    mapping = memory.find_mapping(address)
    return bool(mapping and mapping.executable and memory.is_captured(address, 1))


def phdrs(memory, image):
    raw = _read(memory, image.phdr_va, image.phnum * image.phent)
    if raw is None:
        return []
    return [dict(zip(('type', 'flags', 'offset', 'vaddr', 'paddr', 'filesz',
                      'memsz', 'align'), struct.unpack_from('<IIQQQQQQ', raw, i * image.phent)))
            for i in range(image.phnum)]


def _resident(image, value):
    # Dynamic entries and program headers contain link-time virtual addresses.
    return image.load_bias + value


def _dynptr(memory, image, value):
    """PT_DYNAMIC pointers can already be relocated in the captured process.

    The program header's p_vaddr is a link-time address, while DT_STRTAB,
    DT_SYMTAB and friends are usually rewritten to live VAs by the loader.
    Accept either representation only when the resulting byte is captured.
    """
    if value < (1 << 64) and memory.is_captured(value, 1):
        return value
    adjusted = _resident(image, value)
    if adjusted < (1 << 64) and memory.is_captured(adjusted, 1):
        return adjusted
    return None


def _cstring(memory, address, limit=512):
    result = bytearray()
    for step in range(0, limit, 64):
        chunk = _read(memory, address + step, min(64, limit - step))
        if chunk is None:
            break
        end = chunk.find(b'\0')
        result.extend(chunk if end < 0 else chunk[:end])
        if end >= 0:
            return result.decode('utf-8', errors='replace')
    return None


def _build_id(memory, image, headers):
    for ph in headers:
        if ph['type'] != PT_NOTE or ph['filesz'] > (1 << 20):
            continue
        raw = _read(memory, _resident(image, ph['vaddr']), ph['filesz'])
        if raw is None:
            continue
        at = 0
        while at + 12 <= len(raw):
            namesz, descsz, kind = struct.unpack_from('<III', raw, at)
            start = at + 12
            desc = start + ((namesz + 3) & ~3)
            end = desc + descsz
            if end > len(raw):
                break
            if raw[start:start + namesz].rstrip(b'\0') == b'GNU' and kind == 3:
                return raw[desc:end].hex()
            at = desc + ((descsz + 3) & ~3)
    return None


def _dynamic(memory, image, headers):
    tags = {}
    for ph in headers:
        if ph['type'] != PT_DYNAMIC:
            continue
        size = min(ph['memsz'], 1 << 20)
        raw = _read(memory, _resident(image, ph['vaddr']), size)
        if raw is None:
            continue
        for tag, value in struct.iter_unpack('<QQ', raw[:len(raw) // 16 * 16]):
            if tag == DT_NULL:
                return tags
            tags.setdefault(tag, value)
    return tags


def _dyn_count(memory, image, tags, ceiling):
    if DT_HASH in tags:
        pointer = _dynptr(memory, image, tags[DT_HASH])
        raw = _read(memory, pointer, 8) if pointer is not None else None
        if raw is not None:
            return min(struct.unpack_from('<II', raw)[1], ceiling)
    if DT_GNU_HASH not in tags:
        return 0
    base = _dynptr(memory, image, tags[DT_GNU_HASH])
    if base is None:
        return 0
    header = _read(memory, base, 16)
    if header is None:
        return 0
    buckets, first, bloom, _ = struct.unpack('<IIII', header)
    if not 0 < buckets <= ceiling or bloom > ceiling:
        return 0
    bucket_va = base + 16 + bloom * 8
    table = _read(memory, bucket_va, buckets * 4)
    if table is None:
        return 0
    maximum = max(struct.unpack('<' + 'I' * buckets, table))
    if maximum < first:
        return first
    chain_va = bucket_va + buckets * 4
    index = maximum
    while index - first < ceiling:
        chain = _read(memory, chain_va + (index - first) * 4, 4)
        if chain is None:
            return 0
        index += 1
        if struct.unpack('<I', chain)[0] & 1:
            return index
    return 0


def _symbols(memory, image, tags, ceiling=50000):
    if not all(tag in tags for tag in (DT_SYMTAB, DT_STRTAB, DT_STRSZ)):
        return [], {}, ['dynamic symbol table not resident']
    stride = tags.get(DT_SYMENT, 24)
    count = _dyn_count(memory, image, tags, ceiling)
    if stride != 24 or not count or tags[DT_STRSZ] > (16 << 20):
        return [], {}, ['dynamic symbol count or entry size unavailable']
    sym_va = _dynptr(memory, image, tags[DT_SYMTAB])
    str_va = _dynptr(memory, image, tags[DT_STRTAB])
    if sym_va is None or str_va is None:
        return [], {}, ['dynamic symbol bytes absent from Core']
    symbols, by_index = [], {}
    for i in range(count):
        raw = _read(memory, sym_va + i * 24, 24)
        if raw is None:
            break
        name_off, info, other, shndx, value, size = struct.unpack('<IBBHQQ', raw)
        name = (_cstring(memory, str_va + name_off)
                if name_off < tags[DT_STRSZ] else None)
        if not name:
            continue
        address = _resident(image, value) if shndx and value else None
        symbol = dict(index=i, name=name, address=address, size=size,
                      kind=info & 15, binding=info >> 4, defined=bool(shndx),
                      evidence=dict(va=hex(sym_va + i * 24),
                                    core_offset=file_offset(memory, sym_va + i * 24)))
        symbols.append(symbol)
        by_index[i] = symbol
    return symbols, by_index, []


def _imports(memory, image, tags, symbols):
    rows = []
    seen = set()
    # x86-64 may import functions through either JUMP_SLOT (.rela.plt) or
    # GLOB_DAT (.rela.dyn, notably with -fno-plt). GLOB_DAT also imports data.
    tables = ((DT_JMPREL, DT_PLTRELSZ, R_X86_64_JUMP_SLOT, 'jmprel'),
              (DT_RELA, DT_RELASZ, R_X86_64_GLOB_DAT, 'rela'))
    for pointer_tag, size_tag, expected_type, source in tables:
        if pointer_tag not in tags or size_tag not in tags:
            continue
        if source == 'rela' and tags.get(DT_RELAENT, 24) != 24:
            continue
        if source == 'jmprel' and tags.get(DT_PLTREL, DT_RELA) != DT_RELA:
            continue
        size = tags[size_tag]
        if size % 24 or size > 24 * 50000:
            continue  # Reject malformed or unbounded relocation tables.
        base = _dynptr(memory, image, tags[pointer_tag])
        if base is None:
            continue
        for i in range(size // 24):
            raw = _read(memory, base + i * 24, 24)
            if raw is None:
                break
            offset, info, _ = struct.unpack('<QQq', raw)
            if (info & 0xffffffff) != expected_type:
                continue
            symbol = symbols.get(info >> 32)
            if symbol is None or symbol['defined']:
                continue
            got = _resident(image, offset)
            if (got, symbol['name']) in seen:
                continue
            seen.add((got, symbol['name']))
            current = _read(memory, got, 8)
            symbol_kind = ('function' if symbol['kind'] in (2, 10) else
                           'data' if symbol['kind'] == 1 else 'unknown')
            rows.append(dict(name=symbol['name'], got=got,
                             symbol_kind=symbol_kind, relocation_source=source,
                             relocation_type=expected_type,
                             resolved=struct.unpack('<Q', current)[0] if current else None,
                             relocation_va=base + i * 24))
    return rows


def _encoded(memory, data, offset, field_va, encoding, data_base):
    fmt = {3: ('<I', 4), 4: ('<Q', 8), 11: ('<i', 4), 12: ('<q', 8)}.get(encoding & 15)
    if fmt is None or offset + fmt[1] > len(data):
        return None, offset
    value = struct.unpack_from(fmt[0], data, offset)[0]
    modifier = encoding & 0x70
    if modifier == 0x10:
        value += field_va
    elif modifier == 0x30:
        value += data_base
    elif modifier != 0:
        return None, offset
    return value, offset + fmt[1]


def _fde_starts(memory, image, headers, ceiling=50000):
    for ph in headers:
        if ph['type'] != PT_GNU_EH_FRAME or not 4 <= ph['filesz'] <= (8 << 20):
            continue
        base = _resident(image, ph['vaddr'])
        raw = _read(memory, base, ph['filesz'])
        if raw is None or raw[0] != 1:
            continue
        ptr_enc, count_enc, table_enc = raw[1:4]
        _, pos = _encoded(memory, raw, 4, base + 4, ptr_enc, base)
        count, pos = _encoded(memory, raw, pos, base + pos, count_enc, base)
        if count is None or not 0 <= count <= ceiling:
            continue
        result = []
        for _ in range(count):
            pc, pos = _encoded(memory, raw, pos, base + pos, table_enc, base)
            fde, pos = _encoded(memory, raw, pos, base + pos, table_enc, base)
            if pc is None or fde is None:
                break
            if executable(memory, pc):
                result.append(dict(address=pc, fde=fde,
                                   evidence=dict(va=hex(base + pos),
                                                 core_offset=file_offset(memory, base + pos - 1))))
        return result
    return []


def recover_metadata(memory, images):
    """Return bounded module, function, import and C++ RTTI anchors."""
    modules, anchors, problems = [], {}, []
    for image in images.images:
        headers = phdrs(memory, image)
        tags = _dynamic(memory, image, headers)
        symbols, by_index, issues = _symbols(memory, image, tags)
        imports = _imports(memory, image, tags, by_index)
        fdes = _fde_starts(memory, image, headers)
        module = dict(id=image.image_id, path=image.path, header_va=hex(image.header_va),
                      load_bias=hex(image.load_bias), build_id=_build_id(memory, image, headers),
                      is_main=image.image_id == images.main_image_id,
                      dynamic_symbols=len(symbols), fde_entries=len(fdes),
                      imports=[dict(name=x['name'], got=hex(x['got']),
                                    symbol_kind=x['symbol_kind'],
                                    relocation_source=x['relocation_source'],
                                    relocation_type=x['relocation_type'],
                                    resolved=hex(x['resolved']) if x['resolved'] else None)
                               for x in imports], issues=issues)
        modules.append(module)
        for sym in symbols:
            if sym['kind'] != 2 or sym['address'] is None or not executable(memory, sym['address']):
                continue
            key = sym['address']
            row = anchors.setdefault(key, dict(address=key, name=sym['name'],
                module=image.image_id, size=sym['size'], sources=[], imported=False))
            row['sources'].append('dynsym')
        for item in fdes:
            row = anchors.setdefault(item['address'], dict(address=item['address'], name=None,
                module=image.image_id, size=0, sources=[], imported=False))
            row['sources'].append('eh_frame_hdr')
        module['_symbols'] = symbols
        module['_imports'] = imports
    main = next((m for m in modules if m['is_main']), None)
    app_symbols = main['_symbols'] if main else []
    cpp_defined = [s['name'] for s in app_symbols if s['defined']
                   and s['name'].startswith(('_ZTV', '_ZTI', '_ZTS', '_ZN'))
                   and not RUST_LEGACY_HASH.search(s['name'])]
    rust_overlap = [s['name'] for s in app_symbols
                    if s['name'].startswith('_ZN') and RUST_LEGACY_HASH.search(s['name'])]
    cpp_imported = [s['name'] for s in app_symbols if not s['defined']
                    and s['name'].startswith(('_ZTV', '_ZTI', '_ZTS', '_ZN'))
                    and not RUST_LEGACY_HASH.search(s['name'])]
    cpp_runtime = [s['name'] for s in app_symbols if not s['defined']
                   and (s['name'].startswith(('_Znwm', '_Znam', '_Zdl', '_Zda'))
                        or s['name'] in ('__cxa_throw', '__gxx_personality_v0',
                                        '__cxa_guard_acquire'))]
    if main is None:
        problems.append('main executable could not be uniquely identified from captured ELF')
    language = ('cpp_app_symbol_evidence' if cpp_defined else
                'cpp_runtime_import_evidence' if cpp_runtime else
                'cpp_dependency_only' if cpp_imported else
                'native_elf_language_unknown')
    for module in modules:
        module['cpp_vtables'] = [dict(name=s['name'], address=s['address'])
                                  for s in module['_symbols'] if s['name'].startswith('_ZTV')
                                  and s['address'] is not None]
        module['cpp_typeinfo'] = {s['name'][4:]: s['address'] for s in module['_symbols']
                                  if s['name'].startswith('_ZTI') and s['address'] is not None}
        module['cpp_type_names'] = {s['name'][4:]: s['address'] for s in module['_symbols']
                                    if s['name'].startswith('_ZTS') and s['address'] is not None}
        del module['_symbols'], module['_imports']
    functions = sorted(anchors.values(), key=lambda f: f['address'])
    for row in functions:
        row['sources'] = sorted(set(row['sources']))
        row['address'] = hex(row['address'])
    return dict(status='partial' if problems else 'complete', backend='native-linux-amd64',
                language_hint=language,
                language_evidence=dict(app_defined=cpp_defined[:32],
                                       runtime_imports=cpp_runtime[:32],
                                       imported_only=cpp_imported[:32],
                                       rust_legacy_overlap=rust_overlap[:32]),
                main_image=images.main_image_id, modules=modules, functions=functions,
                issues=problems, semantics=dict(function_bounds='symbol size or next anchor is only an upper bound',
                                              c_or_cpp='not decided from absence of Go BuildInfo'))
