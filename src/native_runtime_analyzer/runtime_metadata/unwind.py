"""4. CFI 언와인딩  (formerly rust_state/unwind.py)

DWARF CFI stack unwinding from resident .eh_frame_hdr/.eh_frame (x86-64).

Rust keeps unwind tables in release builds (panics unwind through them), and
glibc keeps them for its own functions, so frames can be recovered without
symbols. Unsupported CFA expressions stop a walk with a recorded reason.
"""
import struct
from bisect import bisect_right
from dataclasses import dataclass


RA, RSP, RBP = 16, 7, 6
DWARF_REGS = {0: 'rax', 1: 'rdx', 2: 'rcx', 3: 'rbx', 4: 'rsi', 5: 'rdi', 6: 'rbp', 7: 'rsp',
              8: 'r8', 9: 'r9', 10: 'r10', 11: 'r11', 12: 'r12', 13: 'r13', 14: 'r14', 15: 'r15', 16: 'rip'}


class CfiError(ValueError):
    pass


@dataclass(frozen=True)
class Fde:
    start: int
    end: int
    cie: dict
    instructions_at: int
    instructions_end: int


def _uleb(reader, address):
    result = shift = 0
    for i in range(10):
        byte = reader.u8(address + i)
        if byte is None:
            raise CfiError('truncated uleb128')
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, address + i + 1
    raise CfiError('uleb128 too long')


def _sleb(reader, address):
    result, end = _uleb(reader, address)
    bits = 7 * (end - address)
    if result & (1 << (bits - 1)):
        result -= 1 << bits
    return result, end


def _encoded(reader, address, encoding, datarel=0):
    if encoding == 0xFF:
        return None, address
    form, application = encoding & 0x0F, encoding & 0x70
    if form == 0x00:
        value, size = reader.u64(address), 8
    elif form == 0x01:
        value, end = _uleb(reader, address)
        size = end - address
    elif form == 0x03:
        value, size = reader.u32(address), 4
    elif form == 0x04:
        value, size = reader.u64(address), 8
    elif form == 0x09:
        value, end = _sleb(reader, address)
        size = end - address
    elif form == 0x0B:
        value, size = reader.i32(address), 4
    elif form == 0x0C:
        raw = reader.read(address, 8)
        value, size = (struct.unpack('<q', raw)[0] if raw else None), 8
    else:
        raise CfiError(f'unsupported pointer encoding {encoding:#x}')
    if value is None:
        raise CfiError('pointer not captured')
    if application == 0x10:
        value += address
    elif application == 0x30:
        value += datarel
    elif application != 0:
        raise CfiError(f'unsupported pointer application {encoding:#x}')
    return value & ((1 << 64) - 1), address + size


class EhFrame:
    """Binary-search table of one image; FDE/CIE parsed lazily and cached."""

    def __init__(self, reader, hdr):
        self.reader, self.hdr = reader, hdr
        version, ptr_enc, count_enc, table_enc = reader.read(hdr, 4) or (0, 0, 0, 0)
        if version != 1:
            raise CfiError('unsupported .eh_frame_hdr')
        _, cursor = _encoded(reader, hdr + 4, ptr_enc, hdr)
        count, cursor = _encoded(reader, cursor, count_enc, hdr)
        if table_enc != 0x3B or not 0 < count < 1 << 22:
            raise CfiError(f'unsupported search table {table_enc:#x}/{count}')
        raw = reader.read(cursor, count * 8)
        if raw is None:
            raise CfiError('search table not captured')
        pairs = struct.unpack(f'<{count * 2}i', raw)
        self.starts = [hdr + pairs[i] for i in range(0, len(pairs), 2)]
        self.fdes = [hdr + pairs[i + 1] for i in range(0, len(pairs), 2)]
        self._cies, self._parsed = {}, {}

    def functions(self):
        """(start, end) of every function with unwind info; parsed on demand."""
        for i in range(len(self.starts)):
            fde = self.fde_at(i)
            if fde:
                yield fde.start, fde.end

    def fde_at(self, index):
        if index in self._parsed:
            return self._parsed[index]
        try:
            fde = self._parse_fde(self.fdes[index])
        except CfiError:
            fde = None
        self._parsed[index] = fde
        return fde

    def lookup(self, pc):
        index = bisect_right(self.starts, pc) - 1
        if index < 0:
            return None
        fde = self.fde_at(index)
        return fde if fde and fde.start <= pc < fde.end else None

    def _cie(self, address):
        if address in self._cies:
            return self._cies[address]
        r = self.reader
        length = r.u32(address)
        if length is None or length == 0xFFFFFFFF:
            raise CfiError('unsupported CIE length')
        end = address + 4 + length
        cursor = address + 8
        version = r.u8(cursor)
        augmentation = r.cstring(cursor + 1, 16)
        if augmentation is None:
            raise CfiError('CIE augmentation not captured')
        cursor += 2 + len(augmentation)
        code_align, cursor = _uleb(r, cursor)
        data_align, cursor = _sleb(r, cursor)
        if version == 1:
            ra, cursor = r.u8(cursor), cursor + 1
        else:
            ra, cursor = _uleb(r, cursor)
        cie = dict(code_align=code_align, data_align=data_align, ra=ra, fde_enc=0, signal=False,
                   z=augmentation.startswith(b'z'))
        if augmentation.startswith(b'z'):
            size, cursor = _uleb(r, cursor)
            body, after = cursor, cursor + size
            for letter in augmentation[1:]:
                if letter == ord('R'):
                    cie['fde_enc'] = r.u8(body)
                    body += 1
                elif letter == ord('P'):
                    enc = r.u8(body)
                    _, body = _encoded(r, body + 1, enc)
                elif letter == ord('L'):
                    body += 1
                elif letter == ord('S'):
                    cie['signal'] = True
            cursor = after
        cie['instructions'] = (cursor, end)
        self._cies[address] = cie
        return cie

    def _parse_fde(self, address):
        r = self.reader
        length = r.u32(address)
        if length is None or length == 0xFFFFFFFF:
            raise CfiError('unsupported FDE length')
        pointer = r.u32(address + 4)
        cie = self._cie(address + 4 - pointer)
        start, cursor = _encoded(r, address + 8, cie['fde_enc'])
        size, cursor = _encoded(r, cursor, cie['fde_enc'] & 0x0F)
        if cie['z']:
            skip, cursor = _uleb(r, cursor)
            cursor += skip
        return Fde(start, start + size, cie, cursor, address + 4 + length)


def _execute(reader, cie, fde, pc):
    """Run CIE then FDE instructions up to pc; return (cfa_reg, cfa_off, rules)."""
    state = dict(cfa=(RSP, 8), rules={})
    initial = {}
    stack = []

    def run(start, end, location, limit, is_fde):
        cursor = start
        while cursor < end:
            op = reader.u8(cursor)
            if op is None:
                raise CfiError('CFI not captured')
            cursor += 1
            high, low = op & 0xC0, op & 0x3F
            if high == 0x40:
                location += low * cie['code_align']
                if is_fde and location > limit:
                    return
            elif high == 0x80:
                offset, cursor = _uleb(reader, cursor)
                state['rules'][low] = ('offset', offset * cie['data_align'])
            elif high == 0xC0:
                state['rules'].pop(low, None)
                if low in initial:
                    state['rules'][low] = initial[low]
            elif op == 0x00:
                pass
            elif op in (0x02, 0x03, 0x04):
                size = {0x02: 1, 0x03: 2, 0x04: 4}[op]
                raw = reader.read(cursor, size)
                cursor += size
                location += int.from_bytes(raw, 'little') * cie['code_align']
                if is_fde and location > limit:
                    return
            elif op in (0x05, 0x11):
                reg, cursor = _uleb(reader, cursor)
                value, cursor = (_uleb if op == 0x05 else _sleb)(reader, cursor)
                state['rules'][reg] = ('offset', value * cie['data_align'])
            elif op == 0x06:
                reg, cursor = _uleb(reader, cursor)
                state['rules'].pop(reg, None)
            elif op in (0x07, 0x08):
                reg, cursor = _uleb(reader, cursor)
                state['rules'][reg] = ('undefined' if op == 0x07 else 'same', 0)
            elif op == 0x09:
                reg, cursor = _uleb(reader, cursor)
                other, cursor = _uleb(reader, cursor)
                state['rules'][reg] = ('register', other)
            elif op == 0x0A:
                stack.append((state['cfa'], dict(state['rules'])))
            elif op == 0x0B:
                if not stack:
                    raise CfiError('restore_state without remember_state')
                state['cfa'], state['rules'] = stack.pop()
            elif op in (0x0C, 0x12):
                reg, cursor = _uleb(reader, cursor)
                value, cursor = (_uleb if op == 0x0C else _sleb)(reader, cursor)
                state['cfa'] = (reg, value * (1 if op == 0x0C else cie['data_align']))
            elif op == 0x0D:
                reg, cursor = _uleb(reader, cursor)
                state['cfa'] = (reg, state['cfa'][1])
            elif op in (0x0E, 0x13):
                value, cursor = (_uleb if op == 0x0E else _sleb)(reader, cursor)
                state['cfa'] = (state['cfa'][0], value * (1 if op == 0x0E else cie['data_align']))
            elif op in (0x0F, 0x10, 0x16):
                if op != 0x0F:
                    reg, cursor = _uleb(reader, cursor)
                size, cursor = _uleb(reader, cursor)
                cursor += size
                if op == 0x0F:
                    state['cfa'] = ('expression', 0)
                else:
                    state['rules'][reg] = ('expression', 0)
            elif op in (0x14, 0x15):
                reg, cursor = _uleb(reader, cursor)
                value, cursor = (_uleb if op == 0x14 else _sleb)(reader, cursor)
                state['rules'][reg] = ('val_offset', value * cie['data_align'])
            elif op == 0x2E:
                _, cursor = _uleb(reader, cursor)
            elif op == 0x2F:
                reg, cursor = _uleb(reader, cursor)
                value, cursor = _uleb(reader, cursor)
                state['rules'][reg] = ('offset', -value * cie['data_align'])
            else:
                raise CfiError(f'unsupported CFA op {op:#x}')

    run(*cie['instructions'], fde.start, pc, False)
    initial.update(state['rules'])
    run(fde.instructions_at, fde.instructions_end, fde.start, pc, True)
    return state['cfa'], state['rules']


def step(reader, fde, regs, pc):
    """Caller registers from callee registers, or raise CfiError."""
    (cfa_reg, cfa_off), rules = _execute(reader, fde.cie, fde, pc)
    if cfa_reg == 'expression':
        raise CfiError('CFA expression not supported')
    base = regs.get(cfa_reg)
    if base is None:
        raise CfiError(f'CFA register {DWARF_REGS.get(cfa_reg, cfa_reg)} unknown')
    cfa = (base + cfa_off) & ((1 << 64) - 1)
    caller = {}
    for reg, value in regs.items():
        if reg in (3, 6, 12, 13, 14, 15):           # callee-saved: same unless a rule says otherwise
            caller[reg] = value
    for reg, (kind, value) in rules.items():
        if kind == 'offset':
            saved = reader.u64(cfa + value)
            if saved is None:
                raise CfiError('saved register not captured')
            caller[reg] = saved
        elif kind == 'val_offset':
            caller[reg] = cfa + value
        elif kind == 'register':
            caller[reg] = regs.get(value)
        elif kind in ('undefined', 'expression'):
            caller.pop(reg, None)
    if RA not in caller or rules.get(RA, ('',))[0] == 'undefined':
        return None, cfa                            # outermost frame
    caller[RSP] = cfa
    return caller, cfa
