"""11. 코드 관찰  (was rust_code/__init__.py)

Code observations without a disassembler dependency.

For each function (bounds from unwind info) the code bytes are scanned for
* direct calls (E8 rel32) whose target is a known function start, and
* RIP-relative operands whose target holds printable read-only bytes
(string literals; Rust literals are not NUL-terminated, so the text is the
printable run at the target, which may run into the next literal).
A byte scan can see a pattern inside another instruction; requiring the target
to be a real function start or a literal keeps false hits rare, and every hit
is reported as an observation, not a decoded instruction.
Artifacts are linked to functions whose literals they contain.
"""
import codecs
import json
import re
import struct
from array import array
from dataclasses import dataclass, field
from rust_runtime_analyzer.memory_input.errors import InputFormatError


def _plain(value):
    # Defined with the report writer; imported here at call time to avoid an import cycle.
    from rust_runtime_analyzer.runtime_analyzer.session import _plain as implementation
    return implementation(value)



PRINTABLE = re.compile(rb'[\x20-\x7e\t\r\n]{4,256}')
RIP_OPCODES = {0x8D, 0x8B, 0x89, 0x3B, 0x39, 0x03, 0x2B, 0x33, 0x23, 0x0B, 0x85, 0xC7, 0x10, 0x11, 0x28,
               0x29, 0x6F, 0x7F}
MIN_LINK = 10
MAX_FMT_BYTES = 1 << 17
MAX_FMT_PARTS = 256


def format_family(profile):
    """Only source-audited releases; no forward compatibility by version guess."""
    release = (profile or {}).get('release')
    if release in {'1.88.0', '1.90.0', '1.91.0', '1.91.1', '1.92.0'}:
        return 'pieces'
    if release in {'1.93.1', '1.94.0', '1.94.1', '1.95.0', '1.97.0', '1.97.1',
                   '1.98.0', '1.99.0', '1.99.1'}:
        return 'template'
    return None


def _decode_template(read, address, *, max_bytes=MAX_FMT_BYTES, max_parts=MAX_FMT_PARTS):
    """Bounded decoder for the source-audited compact fmt template grammar.

    No formatter is executed. Missing bytes and budget limits retain an explicit
    partial result; invalid control codes or UTF-8 invalidate the candidate.
    """
    parts, placeholders, pos, next_arg = [], [], 0, 0

    def take(n):
        nonlocal pos
        if pos + n > max_bytes:
            raise EOFError('template byte budget reached')
        data = read(address + pos, n) if n else b''
        if data is None or len(data) != n:
            raise EOFError('template bytes unavailable')
        pos += n
        return data

    try:
        for _ in range(max_parts):
            tag = take(1)[0]
            if tag == 0:
                return dict(status='complete', parts=parts, placeholders=placeholders, bytes_read=pos)
            if tag <= 0x80:
                length = tag if tag < 0x80 else int.from_bytes(take(2), 'little')
                if not length:
                    raise ValueError('empty extended literal')
                start = address + pos
                text = take(length).decode('utf-8')
                parts.append(dict(address=start, text=text, byte_length=length))
                continue
            if tag < 0xC0:
                raise ValueError('reserved template control byte')
            item = dict(index=next_arg, flags=None, width=None, precision=None,
                        width_indirect=bool(tag & 16), precision_indirect=bool(tag & 32))
            for bit, name, size in ((1, 'flags', 4), (2, 'width', 2),
                                    (4, 'precision', 2), (8, 'index', 2)):
                if tag & bit:
                    item[name] = int.from_bytes(take(size), 'little')
            if (tag & 16 and not tag & 2) or (tag & 32 and not tag & 4):
                raise ValueError('indirect format option without index')
            next_arg = item['index'] + 1
            placeholders.append(item)
        raise EOFError('template part budget reached')
    except (EOFError, ValueError) as exc:
        return dict(status='partial' if isinstance(exc, EOFError) else 'invalid',
                    parts=parts, placeholders=placeholders, bytes_read=pos, issue=str(exc))


def _format_literals(decoded, site, address, limit=MAX_FMT_PARTS):
    if decoded['status'] != 'complete':
        return []
    return [dict(site=site, address=p['address'], text=p['text'],
                 via=f'format template {address:#x}', confidence='heuristic')
            for p in decoded['parts'][:limit] if p['text']
            and all(c.isprintable() or c in '\t\n\r' for c in p['text'])]


def _argument_records(reader, pointer, indices):
    """Capture bounded Argument records without inventing the erased value type.

    Test the two-word x86-64 layout as a candidate, not as a stable Rust ABI.
    Identify the function pointer by executable mapping, not by assuming enum
    field order. Count arguments remain raw words; no target code is called.
    """
    if pointer == 0 or pointer % 8 or len(indices) > MAX_FMT_PARTS:
        return None
    records = []
    for index in sorted(indices):
        if not 0 <= index < MAX_FMT_PARTS:
            return None
        raw = reader.read(pointer + index * 16, 16)
        if raw is None:
            return None
        words = struct.unpack('<QQ', raw)
        formatters = [dict(address=word, possible_value_address=words[1 - i])
                      for i, word in enumerate(words) if (reader.load_of(word) or (0, 0, 0))[2] & 1]
        records.append(dict(index=index, address=pointer + index * 16, raw_words=list(words),
                            record_size_assumption=16,
                            formatter_candidates=formatters, value_type='unknown'))
    return records


def decode_format_arguments(reader, address, profile, *, allow_static_only=False):
    """Return validated layout candidates, not a claim of an identified Rust type.

    These private repr(Rust) fields have no offsets in the shipped profiles.
    Try their possible field orders and expose the selected order explicitly.
    Only referenced, readable arrays/templates are accepted. Erased argument
    values and old Placeholder enum fields are never interpreted as known types.
    """
    family = format_family(profile)
    if family == 'template':
        raw = reader.read(address, 16)
        if raw is None:
            return []
        words, out = struct.unpack('<QQ', raw), []
        for template_i, args_i in ((0, 1), (1, 0)):
            template, args = words[template_i], words[args_i]
            if not template or not _readonly(reader, template):
                continue
            common = dict(representation='template',
                          field_offsets_candidate=dict(template=template_i * 8, args=args_i * 8),
                          template=template, args_word=args)
            if args & 1:
                if not allow_static_only:
                    continue
                length = args >> 1
                if length > 65535:
                    continue
                data = reader.read(template, length) if length else b''
                if data is None:
                    continue
                try:
                    text = data.decode('utf-8')
                except UnicodeDecodeError:
                    continue
                out.append(dict(common, representation='tagged_literal', status='complete',
                                parts=[dict(address=template, text=text, byte_length=length)],
                                arguments=[], placeholders=[]))
                continue
            decoded = _decode_template(reader.read, template)
            if decoded['status'] != 'complete' or not decoded['placeholders']:
                continue
            normal = {p['index'] for p in decoded['placeholders']}
            indices = normal | {p[k] for p in decoded['placeholders']
                                for k in ('width', 'precision') if p[k + '_indirect']}
            records = _argument_records(reader, args, indices)
            if records is None or any(not r['formatter_candidates'] for r in records if r['index'] in normal):
                continue
            out.append(dict(common, **decoded, arguments=records,
                            argument_values='unresolved erased types; formatter addresses are candidates'))
        return out
    if family != 'pieces':
        return []
    raw = reader.read(address, 48)
    if raw is None:
        return []
    words, out = struct.unpack('<6Q', raw), []
    for pieces_i in (0, 2, 4):
        ptr, count = words[pieces_i:pieces_i + 2]
        if not ptr or not 1 <= count <= MAX_FMT_PARTS or not _readonly(reader, ptr):
            continue
        pieces, bytes_read = [], 0
        for index in range(count):
            pair = reader.read(ptr + index * 16, 16)
            if pair is None:
                break
            text_ptr, size = struct.unpack('<QQ', pair)
            if size > 65535 or bytes_read + size > MAX_FMT_BYTES or (size and not _readonly(reader, text_ptr)):
                break
            bytes_read += size
            data = reader.read(text_ptr, size) if size else b''
            if data is None:
                break
            try:
                text = data.decode('utf-8')
            except UnicodeDecodeError:
                break
            pieces.append(dict(address=text_ptr, text=text, byte_length=size))
        if len(pieces) != count:
            continue
        for args_i in (0, 2, 4):
            if args_i == pieces_i:
                continue
            fmt_i = 6 - args_i - pieces_i
            args, argc = words[args_i:args_i + 2]
            fmt, fmtc = words[fmt_i:fmt_i + 2]
            if not args or args % 8 or argc > MAX_FMT_PARTS:
                continue
            if not allow_static_only and argc == 0:
                continue
            if fmt and (fmt % 8 or fmtc > MAX_FMT_PARTS or not _readonly(reader, fmt)):
                continue
            if not fmt and count not in (argc, argc + 1):
                continue
            records = _argument_records(reader, args, set(range(argc)))
            if records is None or (argc and not any(r['formatter_candidates'] for r in records)):
                continue
            if fmt and fmtc and reader.read(fmt, 1) is None:
                continue
            out.append(dict(representation='pieces', status='partial' if fmt else 'complete',
                            field_offsets_candidate=dict(pieces=pieces_i * 8, args=args_i * 8, fmt=fmt_i * 8),
                            parts=pieces, arguments=records, pieces=ptr, args=args,
                            format_options=dict(address=fmt, count=fmtc if fmt else None,
                                                status='unresolved Placeholder layout' if fmt else 'none'),
                            argument_values='unresolved erased types; formatter addresses are candidates'))
    return out


def scan_format_objects(reader, regions, profile, max_probes=16384, max_candidates=256):
    """Scan dynamic runtime regions for validated fmt::Arguments candidates."""
    family = format_family(profile)
    if not family:
        return []
    offsets, size = ((0, 8), 16) if family == 'template' else ((0, 16, 32), 48)
    objects, seen, cache, probes = [], set(), {}, 0
    for region in regions:
        if getattr(region, 'kind', None) == 'static':
            continue
        skip = (-region.start) % 8
        view_start = region.start + skip
        view_data = memoryview(region.data)[skip:]
        usable = max(0, (len(view_data) // 8) * 8)
        words = array('Q')
        words.frombytes(view_data[:usable])
        for index, word in enumerate(words):
            if not word or not _readonly(reader, word):
                continue
            for offset in offsets:
                address = view_start + index * 8 - offset
                if address < view_start or address + size > view_start + len(view_data) or address in seen:
                    continue
                if probes >= max_probes:
                    return objects
                probes += 1
                seen.add(address)
                raw = bytes(view_data[address - view_start:address - view_start + size])
                if raw not in cache:
                    cache[raw] = decode_format_arguments(reader, address, profile, allow_static_only=False)
                candidates = [c for c in cache[raw] if c.get('arguments')
                              and any(p['text'] and all(ch.isprintable() or ch in '\t\n\r' for ch in p['text'])
                                      for p in c['parts'])]
                if not candidates:
                    continue
                if len(objects) >= max_candidates:
                    return objects
                objects.append(dict(
                    kind='fmt_arguments', type_name='core::fmt::Arguments', location=address,
                    holder=region.label,
                    fields=dict(layout_candidates=candidates, type_identity='unconfirmed',
                                rendered_output='not reconstructed'),
                    alternatives=('unrelated pointer/length fields',),
                    rule='version-specific format representation + readable referenced contents',
                ))
    return objects


@dataclass
class FunctionCode:
    start: int
    end: int
    name: str | None
    name_source: str
    image: str | None
    label: str | None
    reasons: set = field(default_factory=set)
    calls: list = field(default_factory=list)
    literals: list = field(default_factory=list)


def _readonly(reader, address):
    """Image data that is not code. RELRO data (.data.rel.ro) is RW in its PT_LOAD
    but read-only after startup, and holds PIE string tables, so it counts."""
    load = reader.load_of(address)
    return bool(load and not load[2] & 1)


CALL_RE = re.compile(rb'\xe8', re.S)
RIP_RE = re.compile(b'[' + b''.join(re.escape(bytes([c])) for c in sorted(RIP_OPCODES)) + b']'
                    + rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', re.S)
ALNUM_RE = re.compile(rb'[A-Za-z0-9]')


def scan_function(reader, functions, starts, start, end):
    """Calls and literal references found by byte patterns (regex scan, C speed)."""
    code = reader.read(start, end - start)
    calls, literals = [], []
    if code is None:
        return calls, literals
    seen_calls, seen_literals = set(), set()
    limit = len(code)
    for match in CALL_RE.finditer(code):
        i = match.start()
        if i + 5 > limit:
            break
        target = (start + i + 5 + struct.unpack_from('<i', code, i + 1)[0]) & ((1 << 64) - 1)
        if target in starts and target not in seen_calls:
            seen_calls.add(target)
            info = functions.describe(target)
            calls.append(dict(site=start + i, target=target, name=info.name, source=info.name_source))
    for match in RIP_RE.finditer(code):
        i = match.start()
        if i + 6 > limit:
            break
        target = (start + i + 6 + struct.unpack_from('<i', code, i + 2)[0]) & ((1 << 64) - 1)
        if target in seen_literals or not _readonly(reader, target):
            continue
        seen_literals.add(target)
        family = getattr(functions, 'format_family', None)
        if family != 'pieces':
            decoded = _decode_template(reader.read, target)
            # Printable length bytes otherwise look like ordinary text. Require
            # a complete grammar and a placeholder or non-whitespace control prefix.
            first = reader.read(target, 1)
            if decoded['status'] == 'complete' and (
                    decoded['placeholders']
                    or (first and ((first[0] < 32 and first[0] not in (9, 10, 13)) or first[0] == 0x80))):
                observed = _format_literals(decoded, start + i, target)
                if observed:
                    literals.extend(observed)
                    continue
        if family != 'template':
            observed = _pieces(reader, start + i, target)
            if observed:
                literals.extend(observed)
                continue
        data = reader.read(target, 256) or reader.read(target, 32)
        if data:
            # Decode only the valid, printable UTF-8 prefix of an untyped literal.
            text = codecs.getincrementaldecoder('utf-8')(errors='replace').decode(data, final=False)
            end_text = next((j for j, c in enumerate(text)
                             if c == '\ufffd' or not (c.isprintable() or c in '\t\n\r')), len(text))
            text = text[:end_text]
            if len(text) >= 4 and sum(c.isalnum() for c in text) >= 3:
                literals.append(dict(site=start + i, address=target, text=text,
                                     confidence='heuristic', length_source='printable prefix'))
                continue
        if family == 'template':
            literals.extend(_pieces(reader, start + i, target))
    return calls, literals


def _template(site, address, data, limit=MAX_FMT_PARTS):
    def read(at, n):
        off = at - address
        return data[off:off + n] if 0 <= off and off + n <= len(data) else None
    return _format_literals(_decode_template(read, address), site, address, limit)


def _pieces(reader, site, table, limit=16):
    """A read-only array of &str (ptr, len): format-string pieces and string tables."""
    out = []
    for k in range(limit):
        ptr, length = reader.u64(table + 16 * k), reader.u64(table + 16 * k + 8)
        if ptr is None or length is None or not 0 < length <= 4096 or not _readonly(reader, ptr):
            break
        raw = reader.read(ptr, length)
        if raw is None:
            break
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            break
        if not text or not all(c.isprintable() or c in '\t\n\r' for c in text):
            break
        out.append(dict(site=site, address=ptr, text=text, via=f'str table {table:#x}',
                        confidence='heuristic', byte_length=length))
    return out


def recover_code(reader, functions, interesting, *, max_functions=20000, max_bytes=64 << 20):
    """interesting: {function_start: set(reasons)}; all main-image functions are scanned for links."""
    starts = set()
    bounds = {}
    for image_id in functions.frames:
        for s, e in functions.all_functions(image_id):
            starts.add(s)
            bounds.setdefault(s, (e, image_id))
    main = reader.images.main_image_id
    order = sorted(bounds, key=lambda s: (s not in interesting, bounds[s][1] != main, s))
    report, scanned, issues = {}, 0, []
    for s in order:
        end, image_id = bounds[s]
        if s not in interesting and image_id != main:
            continue
        if len(report) >= max_functions or scanned >= max_bytes:
            issues.append('code scan budget reached')
            break
        scanned += end - s
        calls, literals = scan_function(reader, functions, starts, s, end)
        info = functions.describe(s)
        report[s] = FunctionCode(s, end, info.name, info.name_source, info.image_path, info.label,
                                 set(interesting.get(s, ())), calls, literals)
    return report, issues


# Instruction-backed, low-level Rust-shaped pseudocode. No source type or ABI
# inference is performed here. Capstone is optional for the original analysis.
def _behavior_decoder():
    try:
        import capstone
    except (ImportError, OSError) as exc:
        return None, f'Capstone unavailable: {exc}; install capstone>=5,<6'
    if capstone.cs_version()[0] != 5:
        return None, 'pseudocode requires Capstone major version 5'
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    return decoder, None


def _behavior_operand(insn, operand, *, address_only=False):
    # Capstone x86 operand kinds: register=1, immediate=2, memory=3.
    if operand.type == 1:
        return insn.reg_name(operand.reg)
    if operand.type == 2:
        return hex(operand.imm) if operand.imm >= 0 else f'-{hex(-operand.imm)}'
    if operand.type != 3:
        return 'unknown_operand'
    mem = operand.mem
    base, index = insn.reg_name(mem.base), insn.reg_name(mem.index)
    if base in ('rip', 'eip'):
        value = (insn.address + insn.size + mem.disp) & ((1 << (32 if base == 'eip' else 64)) - 1)
        terms = [hex(value)]
    else:
        terms = [base] if base else []
        if mem.disp:
            terms.append(str(mem.disp))
    if index:
        terms.append(f'{index} * {mem.scale}')
    address = ' + '.join(terms) or '0'
    if insn.addr_size == 4:
        address = f'wrap_u32({address})'
    segment = insn.reg_name(mem.segment)
    if segment in ('fs', 'gs') and not address_only:
        address = f'{segment}_base + ({address})'
    return address if address_only else f'load_u{operand.size * 8}({address})'


def _behavior_write(insn, operand, value):
    if operand.type == 1:
        return f'{insn.reg_name(operand.reg)} = {value};'
    address = _behavior_operand(insn, operand, address_only=True)
    segment = insn.reg_name(operand.mem.segment)
    if segment in ('fs', 'gs'):
        address = f'{segment}_base + ({address})'
    return f'store_u{operand.size * 8}({address}, {value});'


_BRANCH_CONDITIONS = {
    'je': 'flags.zero', 'jne': '!flags.zero',
    'ja': '!flags.carry && !flags.zero', 'jae': '!flags.carry',
    'jb': 'flags.carry', 'jbe': 'flags.carry || flags.zero',
    'jg': '!flags.zero && flags.sign == flags.overflow', 'jge': 'flags.sign == flags.overflow',
    'jl': 'flags.sign != flags.overflow', 'jle': 'flags.zero || flags.sign != flags.overflow',
    'jo': 'flags.overflow', 'jno': '!flags.overflow', 'js': 'flags.sign', 'jns': '!flags.sign',
    'jp': 'flags.parity', 'jnp': '!flags.parity',
    'jrcxz': 'rcx == 0', 'jecxz': 'ecx == 0',
}


def _behavior_lift(insn, functions, start, end):
    mnemonic, ops = insn.mnemonic, insn.operands
    args = [_behavior_operand(insn, op) for op in ops]
    asm = f'{mnemonic} {insn.op_str}'.strip()
    event = dict(address=hex(insn.address), bytes=bytes(insn.bytes).hex(), assembly=asm,
                 kind='unsupported', supported=False, target=None, text='')
    event['mnemonic'] = mnemonic
    event['operands'] = []
    for op in ops:
        item = dict(kind=op.type, bits=op.size * 8)
        if op.type == 1:
            item['register'] = insn.reg_name(op.reg)
        elif op.type == 2:
            item['value'] = op.imm
        elif op.type == 3:
            item.update(base=insn.reg_name(op.mem.base), index=insn.reg_name(op.mem.index),
                        scale=op.mem.scale, displacement=op.mem.disp,
                        segment=insn.reg_name(op.mem.segment), address_bits=insn.addr_size * 8)
        event['operands'].append(item)
    def finish(kind, text):
        event.update(kind=kind, supported=True, text=text)
        return event
    if mnemonic in ('mov', 'movabs', 'movzx', 'movsx', 'movsxd') and len(ops) == 2:
        value = args[1]
        if mnemonic in ('movzx', 'movsx', 'movsxd'):
            ext = 'zero' if mnemonic == 'movzx' else 'sign'
            value = f'{ext}_extend_u{ops[1].size * 8}_to_u{ops[0].size * 8}({value})'
        kind = 'store' if ops[0].type == 3 else 'load' if ops[1].type == 3 else 'assign'
        return finish(kind, _behavior_write(insn, ops[0], value))
    if mnemonic == 'lea' and len(ops) == 2 and ops[1].type == 3:
        return finish('address', _behavior_write(insn, ops[0], _behavior_operand(insn, ops[1], address_only=True)))
    if mnemonic in ('cmp', 'test') and len(ops) == 2:
        return finish('compare', f'flags = {mnemonic}_u{ops[0].size * 8}({args[0]}, {args[1]});')
    if mnemonic in ('inc', 'dec', 'neg', 'not') and len(ops) == 1:
        return finish('arithmetic', f'x86_{mnemonic}_u{ops[0].size * 8}!({args[0]});')
    if mnemonic in ('shl', 'shr', 'sar', 'imul') and len(ops) in (2, 3):
        return finish('arithmetic', f'x86_{mnemonic}_u{ops[0].size * 8}!({", ".join(args)});')
    if mnemonic.startswith('cmov') and len(ops) == 2 and 'j'+mnemonic[4:] in _BRANCH_CONDITIONS:
        condition = _BRANCH_CONDITIONS['j'+mnemonic[4:]]
        return finish('conditional_assign', f'x86_cmov!({args[0]}, {args[1]}, {condition});')
    if mnemonic in ('add', 'sub', 'and', 'or', 'xor') and len(ops) == 2:
        bits = ops[0].size * 8
        temp = f'value_{insn.address:x}'
        return finish('arithmetic', f'let ({temp}, flags) = {mnemonic}_u{bits}_with_flags({args[0]}, {args[1]}); '
                      + _behavior_write(insn, ops[0], temp))
    if mnemonic in _BRANCH_CONDITIONS or mnemonic in ('jmp', 'call'):
        direct = len(ops) == 1 and ops[0].type == 2
        target = ops[0].imm if direct else None
        event['target'] = hex(target) if target is not None else None
        label = f'bb_{target:x}' if target is not None and start <= target < end else (
            hex(target) if target is not None else (args[0] if args else 'unknown_target'))
        if mnemonic == 'call':
            name = functions.describe(target).name if target is not None else None
            event['callee_name'] = name
            suffix = f' // {json.dumps(name, ensure_ascii=False)}' if name else ''
            return finish('call', f'call!({hex(target) if direct else label}); '
                          f'clobber_unknown_call_state!();{suffix}')
        if mnemonic == 'jmp':
            return finish('jump', f'goto!({label});')
        return finish('branch', f'if {_BRANCH_CONDITIONS[mnemonic]} {{ goto!({label}); }}')
    if mnemonic in ('ret', 'retf'):
        # Far returns are not ordinary function returns.
        if mnemonic == 'ret':
            adjustment = args[0] if args else '0'
            return finish('return', f'return_to_caller!({adjustment});')
    if mnemonic in ('nop', 'endbr64'):
        return finish('marker', f'// {mnemonic}')
    if mnemonic == 'push' and len(ops) == 1:
        return finish('stack', f'x86_push!({args[0]});')
    if mnemonic == 'pop' and len(ops) == 1 and ops[0].type == 1:
        return finish('stack', _behavior_write(insn, ops[0], 'x86_pop!()'))
    if mnemonic == 'leave':
        return finish('stack', 'rsp = rbp; rbp = x86_pop!();')
    if mnemonic == 'ud2':
        return finish('trap', 'trap!();')
    # Unknown instructions may change flags, memory, or registers. Preserve the
    # original instead of pretending they are no-ops or carrying a stale cmp.
    event['text'] = f'unknown_effect!({json.dumps(asm)});'
    return event


def decode_behavior(decoder, reader, functions, function, *, max_instructions=2048, max_bytes=65536):
    start, end = function.start, function.end
    result = dict(status='partial', start=hex(start), end=hex(end), name=function.name,
                  reasons=sorted(function.reasons), issues=[], instructions=[], blocks=[],
                  summary={}, literals=_plain(function.literals), decoded_bytes=0)
    size = min(max(0, end - start), max_bytes)
    if not size:
        result['issues'].append('empty function range or byte budget')
        return result
    # Preserve a captured prefix; never decode bytes across a capture hole.
    pieces = reader.pieces(start, start + size, overlap=0)
    chunks, cursor = [], start
    for address, data in pieces:
        if address != cursor:
            break
        data = bytes(data[:start + size - cursor])
        chunks.append(data)
        cursor += len(data)
        if cursor == start + size:
            break
    raw = b''.join(chunks)
    limit = start + len(raw)
    if limit < end:
        result['issues'].append('function bytes missing or byte budget reached; prefix only')
    pending, decoded, occupied, successors = [start], {}, {}, {}
    while pending and len(decoded) < max_instructions:
        pc = pending.pop()
        if pc in decoded:
            continue
        if pc in occupied:
            result['issues'].append(f'overlapping instruction target {pc:#x}; unresolved')
            continue
        if not start <= pc < limit:
            result['issues'].append(f'uncaptured control-flow target {pc:#x}')
            continue
        insn = next(decoder.disasm(raw[pc-start:pc-start+15], pc, count=1), None)
        if insn is None:
            result['issues'].append(f'invalid or truncated instruction at {pc:#x}')
            continue
        if any(a in occupied for a in range(pc, pc + insn.size)):
            result['issues'].append(f'overlapping instruction at {pc:#x}; unresolved')
            continue
        event = _behavior_lift(insn, functions, start, end)
        decoded[pc] = event
        for address in range(pc, pc + insn.size):
            occupied[address] = pc
        # Groups are Capstone's generic jump=1, call=2, return=3,
        # interrupt=4, interrupt-return=5. Other terminators are conservative.
        groups = set(insn.groups)
        targets = []
        following = pc + insn.size
        if 1 in groups:
            direct = len(insn.operands) == 1 and insn.operands[0].type == 2
            target = insn.operands[0].imm if direct else None
            if target is not None:
                event['target'] = hex(target)
                targets.append((target, 'branch' if insn.mnemonic != 'jmp' else 'jump'))
            else:
                result['issues'].append(f'indirect jump at {pc:#x}; targets unresolved')
            if insn.mnemonic not in ('jmp', 'ljmp'):
                targets.append((following, 'fallthrough'))
        elif not groups.intersection((3, 4, 5)) and insn.mnemonic not in ('ud2', 'hlt'):
            targets.append((following, 'fallthrough'))
        successors[pc] = targets
        for target, kind in reversed(targets):
            if start <= target < end:
                pending.append(target)
            elif kind == 'fallthrough':
                result['issues'].append(f'fallthrough outside function at {pc:#x}')
    if pending:
        result['issues'].append('instruction budget reached')
    leaders = {start}
    for pc, targets in successors.items():
        if decoded[pc]['kind'] in ('branch', 'jump') or len(targets) != 1:
            leaders.update(t for t, _ in targets if t in decoded)
        for target, kind in targets:
            if kind != 'fallthrough' and target in decoded:
                leaders.add(target)
    blocks, assigned = [], set()
    for first in sorted(decoded):
        if first in assigned:
            continue
        rows, pc = [], first
        while pc in decoded and pc not in assigned:
            assigned.add(pc)
            rows.append(decoded[pc])
            links = successors[pc]
            if len(links) != 1 or links[0][1] != 'fallthrough' or links[0][0] in leaders:
                break
            pc = links[0][0]
        last = int(rows[-1]['address'], 16)
        blocks.append(dict(label=f'bb_{first:x}', address=hex(first),
                           instructions=[r['address'] for r in rows],
                           successors=[dict(address=hex(t), kind=k, resolved=t in decoded)
                                       for t, k in successors[last]]))
    rows = [decoded[a] for a in sorted(decoded)]
    result.update(instructions=rows, blocks=blocks, decoded_bytes=len(occupied))
    for row in rows:
        result['summary'][row['kind']] = result['summary'].get(row['kind'], 0) + 1
    if any(not row['supported'] for row in rows):
        result['issues'].append('unsupported instruction effects preserved as unknown_effect')
    result['issues'] = sorted(set(result['issues']))
    result['status'] = 'partial' if result['issues'] else 'decoded'
    return result


def recover_behaviors(reader, functions, relevant, *, mode='auto', max_functions=128, max_bytes=1 << 20):
    report = dict(schema_version=2, status='disabled', backend=None,
                  semantics='instruction_backed_rust_like_pseudocode_not_source', issues=[], functions=[])
    if mode == 'off':
        return report
    decoder, error = _behavior_decoder()
    if error:
        if mode == 'on':
            raise InputFormatError(error)
        report.update(status='unavailable', issues=[error])
        return report
    report.update(status='decoded', backend='capstone-5-x86_64')
    # Prefer current frames and task poll functions over less direct links.
    ordered = sorted(relevant.values(), key=lambda f: (
        not any(r.startswith('stack:') or r == 'tokio task poll' for r in f.reasons), f.start))
    for function in ordered:
        if len(report['functions']) >= max_functions or max_bytes <= 0:
            report['issues'].append('pseudocode function or byte budget reached')
            break
        budget = min(65536, max_bytes)
        max_bytes -= min(max(0, function.end - function.start), budget)
        recovered = decode_behavior(decoder, reader, functions, function, max_bytes=budget)
        recovered['rust_view'] = reconstruct_rust(recovered)
        report['functions'].append(recovered)
    if report['issues'] or any(f['status'] == 'partial' for f in report['functions']):
        report['status'] = 'partial'
    report['rust_status'] = ('partial' if any(f['rust_view']['status'] == 'partial'
                                            for f in report['functions']) else 'structured')
    return report


def _rust_register(name):
    """Canonical general-purpose register, view width, bit shift."""
    for full, dword, word, low, high in (
        ('rax', 'eax', 'ax', 'al', 'ah'), ('rbx', 'ebx', 'bx', 'bl', 'bh'),
        ('rcx', 'ecx', 'cx', 'cl', 'ch'), ('rdx', 'edx', 'dx', 'dl', 'dh'),
        ('rsi', 'esi', 'si', 'sil', None), ('rdi', 'edi', 'di', 'dil', None),
        ('rsp', 'esp', 'sp', 'spl', None), ('rbp', 'ebp', 'bp', 'bpl', None),
    ):
        if name in (full, dword, word, low, high) and name:
            return full, {full: 64, dword: 32, word: 16, low: 8, high: 8}[name], 8 if name == high else 0
    match = re.fullmatch(r'r(8|9|1[0-5])([dwb]?)', name or '')
    if match:
        return 'r' + match[1], {'': 64, 'd': 32, 'w': 16, 'b': 8}[match[2]], 0
    raise ValueError(f'unsupported register {name}')


def reconstruct_rust(function, *, max_steps=4096, max_depth=32):
    """SSA-style expressions and acyclic if/else. Stops at unmodelled effects.

    This models general-purpose registers and memory, not a recovered Rust ABI.
    Branch continuations are duplicated with independent register environments;
    thus no incorrect variable/flag merge is introduced at a control-flow join.
    """
    rows = {int(row['address'], 16): row for row in function['instructions']}
    inputs, issues, serial = set(), [], [0]
    remaining = [max_steps]
    machine_loop = any(row.get('kind') in ('branch', 'jump') and row.get('target')
                       and int(row['target'], 16) <= int(row['address'], 16) and int(row['target'], 16) in rows
                       for row in rows.values())
    block_starts = {int(block['address'], 16) for block in function['blocks']}
    modeled = set()
    opaque_calls = []
    def fresh(prefix):
        serial[0] += 1
        return f'{prefix}_{serial[0]}'
    def read_register(name, env):
        full, bits, shift = _rust_register(name)
        if full not in env:
            inputs.add(full)
            env[full] = f'entry_{full}'
        expression = env[full]
        if shift:
            expression = f'({expression} >> {shift})'
        return expression if bits == 64 else f'({expression} as u{bits})'
    def address(op, row, env):
        if op.get('segment') not in (None, '', 'ds', 'ss', 'es'):
            raise ValueError('segment-relative memory is not reconstructed')
        base = op.get('base')
        if base in ('rip', 'eip'):
            expression = f'{int(row["address"], 16) + len(bytes.fromhex(row["bytes"]))}u64'
        else:
            expression = read_register(base, env) if base else '0u64'
            if base and _rust_register(base)[1] != 64:
                expression = f'({expression} as u64)'
        if op.get('index'):
            index = read_register(op['index'], env)
            expression += f'.wrapping_add(({index} as u64).wrapping_mul({op["scale"]}u64))'
        displacement = op.get('displacement', 0)
        if displacement:
            method = 'wrapping_add' if displacement > 0 else 'wrapping_sub'
            expression += f'.{method}({abs(displacement)}u64)'
        if op.get('address_bits') == 32:
            expression = f'({expression} as u32 as u64)'
        return expression
    def read(op, row, env, lines, indent):
        bits = op['bits']
        if bits not in (8, 16, 32, 64):
            raise ValueError(f'unsupported operand width {bits}')
        if op['kind'] == 1:
            return read_register(op['register'], env)
        if op['kind'] == 2:
            return f'0x{op["value"] & ((1 << bits) - 1):x}u{bits}'
        if op['kind'] == 3:
            expr = address(op, row, env)
            name = fresh('value')
            lines.append(indent + f'let {name} = unsafe {{ ({expr} as *const u{bits}).read_unaligned() }};')
            return name
        raise ValueError('unsupported operand')
    def write(op, value, row, env, lines, indent):
        bits = op['bits']
        if op['kind'] == 3:
            expr = address(op, row, env)
            lines.append(indent + f'unsafe {{ ({expr} as *mut u{bits}).write_unaligned({value} as u{bits}); }}')
            return
        if op['kind'] != 1:
            raise ValueError('unsupported write destination')
        full, width, shift = _rust_register(op['register'])
        if width < 32:
            old = read_register(full, env)
            mask = ((1 << width) - 1) << shift
            value = f'({old} & !0x{mask:x}u64) | ((({value} as u{width}) as u64) << {shift})'
        elif width == 32:
            value = '0u64' if value == '0u32' else f'({value} as u32) as u64'
        else:
            if not machine_loop and re.fullmatch(r'(value_\d+|entry_[a-z0-9]+)', value):
                env[full] = value
                return
            value = f'{value} as u64'
        name = fresh('value')
        if machine_loop:
            lines.append(indent + f'reg_{full} = {value};')
            env[full] = f'reg_{full}'
            return
        lines.append(indent + f'let {name} = {value};')
        env[full] = name
    def condition_for(op, comparison):
        if comparison is None:
            raise ValueError(f'condition flags unavailable for {op}')
        cmp_op, left, right, bits = comparison
        operators = {'je': '==', 'jne': '!=', 'ja': '>', 'jae': '>=', 'jb': '<', 'jbe': '<=',
                     'jg': '>', 'jge': '>=', 'jl': '<', 'jle': '<='}
        if op not in operators or (cmp_op in ('test', 'result') and op not in ('je', 'jne')):
            raise ValueError(f'unsupported condition {op}')
        if cmp_op == 'test':
            return f'(({left} as u{bits}) & ({right} as u{bits})) {operators[op]} 0'
        if cmp_op == 'result':
            return f'{left} {operators[op]} 0'
        if op in ('jg', 'jge', 'jl', 'jle'):
            return f'({left} as i{bits}) {operators[op]} ({right} as i{bits})'
        return f'{left} {operators[op]} {right}'
    def stop(reason, lines, indent):
        issues.append(reason)
        # ASCII JSON string literals are Rust-compatible for these messages.
        lines.append(indent + 'todo!(' + json.dumps(reason, ensure_ascii=True) + ');')
    def walk(pc, env, comparison, seen, depth, indent):
        lines = []
        if depth > max_depth:
            stop('structured branch depth limit', lines, indent)
            return lines
        while True:
            if remaining[0] <= 0:
                stop('structured output budget reached', lines, indent)
                return lines
            remaining[0] -= 1
            if pc in seen:
                stop(f'loop back-edge to {pc:#x}; see instruction view', lines, indent)
                return lines
            if pc not in rows:
                stop(f'unresolved control flow at {pc:#x}', lines, indent)
                return lines
            seen.add(pc)
            row = rows[pc]
            op, operands = row['mnemonic'], row['operands']
            next_pc = pc + len(bytes.fromhex(row['bytes']))
            lines.append(indent + f'// {pc:#x}')
            try:
                if op in ('nop', 'endbr64'):
                    pass
                elif op in ('mov', 'movabs', 'movzx', 'movsx', 'movsxd') and len(operands) == 2:
                    value = read(operands[1], row, env, lines, indent)
                    if op in ('movsx', 'movsxd'):
                        value = f'({value} as i{operands[1]["bits"]} as i64)'
                    write(operands[0], value, row, env, lines, indent)
                elif op == 'lea' and len(operands) == 2:
                    write(operands[0], address(operands[1], row, env), row, env, lines, indent)
                elif op in ('cmp', 'test') and len(operands) == 2:
                    left = read(operands[0], row, env, lines, indent)
                    right = read(operands[1], row, env, lines, indent)
                    if machine_loop:
                        lhs, rhs = fresh('compare'), fresh('compare')
                        lines.extend([indent+f'let {lhs} = {left};', indent+f'let {rhs} = {right};'])
                        left, right = lhs, rhs
                    comparison = (op, left, right, operands[0]['bits'])
                elif op.startswith('cmov') and len(operands) == 2:
                    condition = condition_for('j'+op[4:], comparison)
                    old_value = read(operands[0], row, env, lines, indent)
                    new_value = read(operands[1], row, env, lines, indent)
                    write(operands[0], f'(if {condition} {{ {new_value} }} else {{ {old_value} }})', row, env, lines, indent)
                elif op in ('inc', 'dec', 'neg', 'not') and len(operands) == 1:
                    value = read(operands[0], row, env, lines, indent)
                    bits = operands[0]['bits']
                    if op in ('inc', 'dec'):
                        value = f'({value} as u{bits}).wrapping_{"add" if op == "inc" else "sub"}(1)'
                    elif op == 'neg':
                        value = f'({value} as u{bits}).wrapping_neg()'
                    else:
                        value = f'!({value} as u{bits})'
                    write(operands[0], value, row, env, lines, indent)
                    if op != 'not':comparison = None
                elif op in ('shl', 'shr', 'sar', 'imul') and len(operands) in (2, 3):
                    left = read(operands[-2] if len(operands)==3 else operands[0], row, env, lines, indent)
                    right = read(operands[-1], row, env, lines, indent)
                    bits = operands[0]['bits']
                    if op == 'imul':
                        value = f'({left} as u{bits}).wrapping_mul({right} as u{bits})'
                    else:
                        cast = f'i{bits}' if op == 'sar' else f'u{bits}'
                        method = 'shl' if op == 'shl' else 'shr'
                        count = f'({right} as u32 & {63 if bits == 64 else 31})'
                        # Narrow shifts with a count >= width need explicit x86
                        # semantics, rather than Rust's narrower wrapping mask.
                        if bits < 32:raise ValueError('narrow shift requires additional x86 count handling')
                        value = f'({left} as {cast}).wrapping_{method}({count})'
                    write(operands[0], value, row, env, lines, indent)
                    comparison = None
                elif op in ('add', 'sub', 'and', 'or', 'xor') and len(operands) == 2:
                    bits = operands[0]['bits']
                    if op == 'xor' and operands[0] == operands[1] and operands[0]['kind'] == 1:
                        value = f'0u{bits}'
                    else:
                        left = read(operands[0], row, env, lines, indent)
                        right = read(operands[1], row, env, lines, indent)
                        if op in ('add', 'sub'):
                            value = f'({left} as u{bits}).wrapping_{op}({right} as u{bits})'
                        else:
                            symbol = {'and': '&', 'or': '|', 'xor': '^'}[op]
                            value = f'(({left} as u{bits}) {symbol} ({right} as u{bits}))'
                    write(operands[0], value, row, env, lines, indent)
                    comparison = None  # Do not reuse flags from an older cmp.
                elif op == 'push' and len(operands) == 1 and operands[0]['bits'] == 64:
                    value = read(operands[0], row, env, lines, indent)
                    stack = read_register('rsp', env)
                    pointer = fresh('stack')
                    lines.append(indent + f'let {pointer} = {stack}.wrapping_sub(8u64);')
                    lines.append(indent + f'unsafe {{ ({pointer} as *mut u64).write_unaligned({value} as u64); }}')
                    env['rsp'] = pointer
                    if machine_loop:
                        lines.append(indent+f'reg_rsp = {pointer};')
                        env['rsp'] = 'reg_rsp'
                elif op == 'pop' and len(operands) == 1 and operands[0]['bits'] == 64 and operands[0]['kind'] == 1:
                    stack = read_register('rsp', env)
                    value = fresh('value')
                    lines.append(indent + f'let {value} = unsafe {{ ({stack} as *const u64).read_unaligned() }};')
                    pointer = fresh('stack')
                    lines.append(indent + f'let {pointer} = {stack}.wrapping_add(8u64);')
                    env['rsp'] = pointer
                    if machine_loop:
                        lines.append(indent+f'reg_rsp = {pointer};')
                        env['rsp'] = 'reg_rsp'
                    write(operands[0], value, row, env, lines, indent)
                elif op == 'leave':
                    stack = read_register('rbp', env)
                    value, pointer = fresh('value'), fresh('stack')
                    lines.append(indent + f'let {value} = unsafe {{ ({stack} as *const u64).read_unaligned() }};')
                    lines.append(indent + f'let {pointer} = {stack}.wrapping_add(8u64);')
                    env.update(rsp=pointer, rbp=value)
                    if machine_loop:
                        lines.extend([indent+f'reg_rsp = {pointer};', indent+f'reg_rbp = {value};'])
                        env.update(rsp='reg_rsp', rbp='reg_rbp')
                elif op == 'ret' and not operands:
                    value = read_register('rax', env)
                    lines.append(indent + f'return {value}; // exit rax, original return type unknown')
                    modeled.add(pc)
                    return lines
                elif op == 'jmp' and row['target']:
                    modeled.add(pc)
                    if machine_loop:
                        if int(row['target'], 16) not in block_starts:
                            issues.append(f'unresolved loop-state target {row["target"]}')
                        lines.extend([indent+f'block = {row["target"]};', indent+'continue;'])
                        return lines
                    pc = int(row['target'], 16)
                    continue
                elif row['kind'] == 'branch' and row['target'] and comparison:
                    condition = condition_for(op, comparison)
                    modeled.add(pc)
                    if machine_loop:
                        for target in (int(row['target'], 16), next_pc):
                            if target not in block_starts:
                                issues.append(f'unresolved loop-state target {target:#x}')
                        lines.extend([indent+f'block = if {condition} {{ {row["target"]} }} else {{ {next_pc:#x} }};', indent+'continue;'])
                        return lines
                    lines.append(indent + f'if {condition} {{')
                    lines.extend(walk(int(row['target'], 16), dict(env), comparison, set(seen), depth+1, indent+'    '))
                    lines.append(indent + '} else {')
                    lines.extend(walk(next_pc, dict(env), comparison, set(seen), depth+1, indent+'    '))
                    lines.append(indent + '}')
                    return lines
                elif op == 'call' and len(operands) == 1:
                    target = read(operands[0], row, env, lines, indent)
                    registers = ['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp']+[f'r{i}' for i in range(8,16)]
                    before = ', '.join(f'{r}: {read_register(r, env)}' for r in registers)
                    after = fresh('after_call')
                    lines.append(indent+f'let {after} = unresolved_call({target} as u64, RegisterSnapshot {{ {before} }});')
                    for register in registers:
                        if machine_loop:
                            lines.append(indent+f'reg_{register} = {after}.{register};')
                            env[register] = f'reg_{register}'
                        else:env[register] = f'{after}.{register}'
                    comparison = None
                    issues.append(f'opaque call at {pc:#x}; ABI, effects, and returned register values unresolved')
                    opaque_calls.append(hex(pc))
                else:
                    raise ValueError(f'not reconstructed: {row["assembly"]}')
            except ValueError as exc:
                stop(f'{pc:#x}: {exc}', lines, indent)
                return lines
            modeled.add(pc)
            pc = next_pc
            if machine_loop and pc in block_starts:
                lines.extend([indent+f'block = {pc:#x};', indent+'continue;'])
                return lines
    if machine_loop:
        # Mutable register snapshots allow loop-carried values without unrolling
        # or pretending the original Rust loop variables are known.
        registers = ['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp']+[f'r{i}' for i in range(8,16)]
        inputs.update(registers)
        environment = {r: 'reg_'+r for r in registers}
        body = ['    let mut reg_'+r+' = entry_'+r+';' for r in registers]
        body += [f'    let mut block: u64 = {function["start"]};', '    loop {', '        match block {']
        for block in sorted(block_starts):
            body.append(f'            {block:#x} => {{')
            body.extend(walk(block, dict(environment), None, set(), 0, '                '))
            body.append('            }')
        body += ['            _ => todo!("unresolved block target"),', '        }', '    }']
    else:
        body = walk(int(function['start'], 16), {}, None, set(), 0, '    ')
    arguments = ', '.join(f'entry_{name}: u64' for name in sorted(inputs))
    text = '\n'.join([
        '// Reconstructed machine behavior, not the original Rust source or ABI.',
        '// Inputs are entry register snapshots; result is exit rax, not a proven Rust return value.',
        '// Unsafe memory addresses must be valid in the executing process; dump addresses are not valid here.',
        f'unsafe fn reconstructed_{int(function["start"], 16):x}({arguments}) -> u64 {{', *body, '}',
    ])
    if function['status'] != 'decoded':
        issues.append('instruction view is partial; inspect its issues')
    return dict(status='partial' if issues else 'structured', issues=sorted(set(issues)),
                model='entry_gpr_values_to_exit_rax_and_memory_effects', source=text,
                style='loop_match' if machine_loop else 'if_else', entry_registers=sorted(inputs),
                represented_instructions=len(modeled), modeled_instructions=len(modeled)-len(set(opaque_calls)),
                total_instructions=len(rows), opaque_calls=sorted(set(opaque_calls)),
                original_types_recovered=False, compilation_verified=False)


def render_rust_views(report):
    lines = ['// Rust syntax reconstruction of bounded instruction patterns.',
             '// This file is for review, not execution against dump addresses.',
             '// todo! marks unresolved behavior. Full evidence is in behavior.json.',
             f'// Decoder status: {report["status"]}', '']
    if any(f.get('rust_view', {}).get('opaque_calls') for f in report['functions']):
        registers = ['rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp']+[f'r{i}' for i in range(8,16)]
        lines += ['// Explicit unresolved call boundary; not a guessed Rust function signature.',
                  '#[derive(Clone, Copy)]', 'struct RegisterSnapshot {',
                  *[f'    {r}: u64,' for r in registers], '}',
                  'fn unresolved_call(_target: u64, _before: RegisterSnapshot) -> RegisterSnapshot {',
                  '    todo!("call ABI, memory effects, and register results are not reconstructed")', '}', '']
    for function in report['functions']:
        view = function.get('rust_view') or reconstruct_rust(function)
        lines.append(f'// Function {function["start"]}, structured view: {view["status"]}')
        lines.extend('// ' + issue for issue in view['issues'])
        lines.extend([view['source'], ''])
    return '\n'.join(lines).replace(chr(96), '\\u0060').replace(chr(183), '\\u00b7') + '\n'


def render_behaviors(report):
    lines = ['Rust 형태의 동작 의사 코드', f"상태: {report['status']}",
             '변수와 if/else를 사용하는 Rust 문법 재구성은 reconstructed.rs에서 확인할 수 있습니다.',
             '원본 Rust 또는 컴파일 가능한 코드가 아닙니다. 정적 코드 관찰이며 실행 증거가 아닙니다.',
             '레지스터 이름은 x86 뷰입니다. eax 등 32비트 쓰기는 상위 32비트를 0으로 만듭니다.',
             'load/store는 메모리 접근, flags는 CPU 조건 플래그, goto는 블록 이동입니다.',
             'call 인자와 반환 타입은 미확정입니다. 호출 후 레지스터와 flags의 변경은 알 수 없습니다.',
             'unknown_effect는 레지스터, 메모리, flags를 바꿀 수 있는 미해석 명령입니다.',
             '함수 범위는 기존 분석기가 찾은 범위이며, 외부 분기와 간접 호출 대상은 미확정일 수 있습니다.', '']
    kind_names = dict(load='메모리 읽기', store='메모리 쓰기', assign='값 대입', address='주소 계산',
                      compare='비교 및 비트 검사', arithmetic='연산', branch='조건 분기', jump='분기',
                      call='함수 호출', stack='스택 조작', marker='명령 표식',
                      trap='트랩', unsupported='미해석 명령')
    kind_names['return'] = '반환'
    lines.extend(f'문제: {issue}' for issue in report['issues'])
    for function in report['functions']:
        name = json.dumps(function['name'], ensure_ascii=False) if function['name'] else '(이름 미확인)'
        summary = ', '.join(f'{kind_names.get(kind, kind)} {count}개'
                            for kind, count in function['summary'].items())
        lines.extend(['', f"// 함수 {function['start']} {name}",
                      f"// 상태: {function['status']}; 정적 코드에서 확인한 동작: {summary}"])
        lines.extend(f'// 한계: {issue}' for issue in function['issues'])
        for literal in function['literals'][:16]:
            lines.append('// 문자열 참조 후보: ' + json.dumps(literal, ensure_ascii=False))
        lines.append(f"fn sub_{int(function['start'], 16):x}(machine_state) {{")
        labels = {block['address']: block['label'] for block in function['blocks']}
        for row in function['instructions']:
            if row['address'] in labels:
                lines.append(f"  {labels[row['address']]}:")
            lines.append(f"    {row['text']} // {row['address']}: {row['assembly']}")
        lines.append('}')
    # User-facing reports must not contain formatting control characters from
    # symbol names or observed text. JSON quoting above also keeps lines intact.
    return '\n'.join(lines).replace(chr(96), '\\u0060').replace(chr(183), '\\u00b7') + '\n'


DIGITS = re.compile(r'\d+')
LINKABLE = ('url', 'host', 'endpoint', 'http_request', 'http_response')


def _link_text(artifact):
    value = artifact.value
    if isinstance(value, str):
        return value
    if artifact.kind == 'http_request':
        return ' '.join(str(value.get(k) or '') for k in ('target', 'host'))
    return ''


def link_artifacts(artifacts, code):
    """Attach functions whose string literals appear inside a network artifact's text.

    A shared piece must be at least MIN_LINK characters, start within the first
    8 bytes of the literal, and contain a URL/host character ('.', '/', ':'), so
    generic messages never link. Candidate pairs come from an index of the
    artifacts' MIN_LINK-character substrings, so the cost follows the number of
    real overlaps, not literals x artifacts.
    """
    linkable, shapes = [], {}
    for artifact in artifacts:
        if artifact.kind not in LINKABLE:
            continue
        places = [e for e in artifact.evidence if isinstance(e, dict) and 'holder' in e]
        if places and all(e['holder'].startswith('environment block') for e in places):
            continue                       # inherited from the environment, not built by code
        value = _link_text(artifact)
        # Values that differ only in numbers (ids, ports) come from the same literals:
        # link one representative per shape, then copy links that still fit each member.
        shape = (artifact.kind, DIGITS.sub('0', value))
        if shape in shapes:
            shapes[shape][1].append(artifact)
            continue
        entry = (artifact, value, _artifact_host(artifact), {})
        shapes[shape] = (entry, [])
        linkable.append(entry)
    grams = {}
    for index, (_, value, _, _) in enumerate(linkable):
        for k in range(len(value) - MIN_LINK + 1):
            grams.setdefault(value[k:k + MIN_LINK], set()).add(index)
    for fn in code.values():
        for literal in fn.literals:
            text = literal['text']
            if len(text) < MIN_LINK:
                continue
            candidates = set()
            for skip in range(min(8, len(text) - MIN_LINK + 1)):
                candidates |= grams.get(text[skip:skip + MIN_LINK], set())
            for index in candidates:
                artifact, value, host, best = linkable[index]
                skip, prefix = _shared_prefix(text, value)
                piece = text[skip:skip + prefix]
                # A shared "https://api." says nothing; a URL-shaped piece must carry the host,
                # and a URL artifact links only through a URL-shaped literal.
                if '://' in piece and (not host or host not in piece):
                    continue
                if artifact.kind == 'url' and '://' not in piece:
                    continue
                if host in GENERIC_HOSTS and '://' not in piece:
                    continue
                if prefix >= MIN_LINK and any(c in piece for c in './:'):
                    if fn.start not in best or len(best[fn.start]['literal']) < prefix:
                        byte_skip = len(text[:skip].encode('utf-8'))
                        best[fn.start] = dict(function=fn.start, name=fn.name, label=fn.label,
                                              literal_address=literal['address'] + byte_skip, literal=piece,
                                              site=literal['site'])
    for entry, members in shapes.values():
        artifact, _, _, best = entry
        links = sorted(best.values(), key=lambda l: -len(l['literal']))[:16]
        for target in [artifact] + members:
            value = _link_text(target)
            for link in links:
                if link['literal'] in value:
                    target.code.append(link)
                    code[link['function']].reasons.add('artifact literal')


GENERIC_HOSTS = {'127.0.0.1', '0.0.0.0', 'localhost', '::1', '[::1]'}


def _artifact_host(artifact):
    value = artifact.value
    if artifact.kind == 'host':
        return value
    if artifact.kind == 'endpoint':
        return value.rsplit(':', 1)[0]
    if artifact.kind == 'http_request':
        return value.get('host')
    if isinstance(value, str):
        match = re.match(r'[a-z0-9+.-]+://(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)', value, re.I)
        return match[1] if match else None
    return None


def _shared_prefix(literal, value):
    """(skip, length): longest run of literal, starting within its first 8 bytes, found in value.

    A RIP-relative operand may land a few bytes before the text it loads (a length
    byte or the tail of the previous literal), hence the small skip window.
    """
    best = (0, 0)
    for skip in range(min(8, len(literal))):
        rest = literal[skip:]
        for length in range(min(len(rest), 128), max(MIN_LINK, best[1] + 1) - 1, -1):
            if rest[:length] in value:
                best = (skip, length)
                break
    return best
