"""Turn the instructions of one basic block into C-like statements.

Register values are kept as expressions and written out only when needed:
at a memory write, at a call, and at the end of the block for registers that
are still used later. A statement is never reordered past a memory write or a
call that could change what it reads.
"""
import json

from .dataflow import uses_defs
from .decode import ARGUMENTS, CALLER_SAVED, CALLEE_SAVED, MASK64, REGISTERS, SYSCALL_ARGUMENTS, canonical

EMPTY = frozenset()
CALL_KEEP = frozenset(ARGUMENTS) | frozenset(SYSCALL_ARGUMENTS) | {'rax'}
ALL_MEMORY = '*'
NOPS = frozenset(('nop', 'endbr64', 'endbr32', 'lfence', 'mfence', 'sfence', 'pause', 'fnop', 'wait',
                  'prefetcht0', 'prefetcht1', 'prefetcht2', 'prefetchnta', 'prefetchw', 'vzeroupper',
                  'cld', 'std'))
MOVES = frozenset(('mov', 'movabs', 'movaps', 'movapd', 'movups', 'movupd', 'movdqa', 'movdqu', 'movq', 'movd',
                   'movss', 'movsd', 'vmovaps', 'vmovups', 'vmovdqa', 'vmovdqu', 'vmovq', 'vmovd',
                   'vmovapd', 'vmovupd', 'vmovss', 'vmovsd', 'movdqa64', 'movdqu64', 'movlps', 'movhps',
                   'movlpd', 'movhpd', 'movntdq', 'movntps', 'movnti', 'lddqu'))
BINARY = {'add': ('+', 3), 'sub': ('-', 3), 'and': ('&', 5), 'or': ('|', 7), 'xor': ('^', 6),
          'shl': ('<<', 4), 'sal': ('<<', 4), 'shr': ('>>', 4), 'imul': ('*', 2)}
NEGATED = {'e': 'ne', 'ne': 'e', 'l': 'ge', 'ge': 'l', 'le': 'g', 'g': 'le', 'b': 'ae', 'ae': 'b',
           'be': 'a', 'a': 'be', 's': 'ns', 'ns': 's', 'o': 'no', 'no': 'o', 'p': 'np', 'np': 'p'}
SIGNED = {'e': '==', 'ne': '!=', 'l': '<', 'le': '<=', 'g': '>', 'ge': '>='}
UNSIGNED = {'b': '<', 'be': '<=', 'a': '>', 'ae': '>='}
ZERO = {'e': '== 0', 'ne': '!= 0', 's': '< 0', 'ns': '>= 0', 'l': '< 0', 'ge': '>= 0', 'le': '<= 0', 'g': '> 0'}
SYSCALL_NAMES = {0: 'read', 1: 'write', 2: 'open', 3: 'close', 9: 'mmap', 10: 'mprotect', 11: 'munmap',
                 16: 'ioctl', 17: 'pread64', 18: 'pwrite64', 19: 'readv', 20: 'writev', 32: 'dup', 33: 'dup2',
                 35: 'nanosleep', 39: 'getpid', 41: 'socket', 42: 'connect', 43: 'accept', 44: 'sendto',
                 45: 'recvfrom', 46: 'sendmsg', 47: 'recvmsg', 49: 'bind', 50: 'listen', 56: 'clone',
                 57: 'fork', 59: 'execve', 60: 'exit', 61: 'wait4', 62: 'kill', 87: 'unlink', 101: 'ptrace',
                 202: 'futex', 231: 'exit_group', 232: 'epoll_wait', 257: 'openat', 281: 'epoll_pwait',
                 288: 'accept4', 319: 'memfd_create', 322: 'execveat', 435: 'clone3'}


class Expr:
    __slots__ = ('text', 'leaves', 'loads', 'prec', 'value', 'bits', 'literal')

    def __init__(self, text, leaves=EMPTY, loads=EMPTY, prec=0, value=None, bits=64, literal=None):
        self.text, self.leaves, self.loads = text, leaves, loads
        self.prec, self.value, self.bits = prec, value, bits
        # Text of an unterminated literal (Rust &str): its length is a separate value.
        self.literal = literal


def number(value):
    if -9 <= value <= 9:
        return str(value)
    return hex(value) if value >= 0 else '-' + hex(-value)


def const(value, bits=64):
    width = bits if 0 < bits <= 64 else 64
    value &= (1 << width) - 1
    shown = value
    if width == 64 and value >= 0xFFFFFFFF00000000:
        shown = value - (1 << 64)          # small negative numbers read better signed
    elif width == 32 and value >= 0xFFFF0000:
        shown = value - (1 << 32)
    return Expr(number(shown), value=value, bits=width)


def paren(e, level):
    return f'({e.text})' if e.prec > level else e.text


def binary(op, a, b, prec, bits=64):
    return Expr(f'{paren(a, prec)} {op} {paren(b, prec - 1)}', a.leaves | b.leaves, a.loads | b.loads,
                prec, None, bits)


def call_expr(name, args, bits=64):
    leaves, loads = EMPTY, EMPTY
    for a in args:
        leaves, loads = leaves | a.leaves, loads | a.loads
    return Expr(f'{name}({", ".join(a.text for a in args)})', leaves, loads, 0, None, bits)


def unsigned_type(bits):
    return f'u{bits}' if bits in (8, 16, 32, 64, 128, 256, 512) else 'u64'


def sub_name(full, bits):
    """Name of the register part that holds a value of this width (eax for 32 bits of rax)."""
    if bits >= 64 or full.startswith('xmm'):
        return full
    if full[1:].isdigit():                       # r8..r15
        return full + {32: 'd', 16: 'w', 8: 'b'}.get(bits, '')
    if full in ('rax', 'rbx', 'rcx', 'rdx'):
        return {32: 'e' + full[1:], 16: full[1:], 8: full[1] + 'l'}.get(bits, full)
    return {32: 'e' + full[1:], 16: full[1:], 8: full[1:] + 'l'}.get(bits, full)


def c_string(text):
    return json.dumps(text, ensure_ascii=True)


class BlockCode:
    """Statements of one block and how the block ends."""

    def __init__(self):
        self.lines = []          # (text, pcs)
        self.condition = None    # (text_if_taken, text_if_not_taken) for a conditional jump
        self.terminal = None     # statement that ends the block when control leaves the function


class Lifter:
    def __init__(self, function, context, sp_at, fp_at, live_out, *, rust_abi=False):
        self.function, self.context = function, context
        self.sp_at, self.fp_at, self.live_out = sp_at, fp_at, live_out
        self.rust_abi = rust_abi
        self.saved = {}                 # stack offset -> callee-saved register kept there
        self.slot_bits = {}             # slot name -> {access width: count}
        self.temps = 0
        self.literals = []
        self.address_taken = set()      # slots whose address is passed around: buffers and structs
        self._prescan()

    # -- stack slots ------------------------------------------------------
    def _prescan(self):
        entry = self.function.blocks[0] if self.function.blocks else None
        touched = set()
        if entry:
            for insn in entry.instructions:
                if insn.mnemonic == 'push' and insn.ops and insn.ops[0][0] == 'reg':
                    register = canonical(insn.ops[0][1])
                    sp = self.sp_at.get(insn.pc)
                    if register in CALLEE_SAVED and register not in touched and sp is not None:
                        self.saved[sp - 8] = register
                touched |= insn.writes - {'rsp'}
                if insn.control != 'other':
                    break
        for insn in self.function.instructions:
            if insn.mnemonic == 'lea':
                for op in insn.ops:
                    if op[0] == 'mem':
                        place = self.place(op, insn)
                        if place[0] == 'slot':
                            self.address_taken.add(self.slot_name(place[1]))
                continue
            for op in insn.ops:
                if op[0] == 'mem':
                    place = self.place(op, insn)
                    if place[0] == 'slot' and op[5]:
                        counts = self.slot_bits.setdefault(self.slot_name(place[1]), {})
                        counts[op[5]] = counts.get(op[5], 0) + 1

    def slot_name(self, offset):
        if offset in self.saved:
            return 'saved_' + self.saved[offset]
        if offset == 0:
            return 'retaddr'
        return f'var_{-offset:x}' if offset < 0 else f'arg_{offset:x}'

    def slot_width(self, name):
        counts = self.slot_bits.get(name)
        if not counts:
            return 64
        return max(counts, key=lambda bits: (counts[bits], bits))

    def declarations(self):
        rows = []
        for name in sorted(set(self.slot_bits) | self.address_taken, key=lambda n: (not n.startswith('var_'), n)):
            if name.startswith(('saved_', 'retaddr')):
                continue
            if name in self.address_taken:
                kind = unsigned_type(self.slot_width(name)) if name in self.slot_bits else 'u8'
                rows.append(f'{kind} {name}[];   // address taken: buffer or structure of unknown size')
            else:
                rows.append(f'{unsigned_type(self.slot_width(name))} {name};')
        return rows

    def place(self, op, insn):
        _, base, index, _, disp, _, segment, rip = op
        if segment in ('fs', 'gs'):
            return ('tls', segment)
        if index is None:
            if rip:
                return ('global', disp)
            if base == 'rsp' and self.sp_at.get(insn.pc) is not None:
                return ('slot', self.sp_at[insn.pc] + disp)
            if base == 'rbp' and self.fp_at.get(insn.pc) is not None:
                return ('slot', self.fp_at[insn.pc] + disp)
        return ('memory',)

    # -- one block --------------------------------------------------------
    def lift(self, block, tail_call=False):
        self.env, self.version, self.assigned = {}, {}, set()
        self.flags, self.dirty = None, set()
        self.out = BlockCode()
        self.pc = block.start
        insns = block.instructions
        live_after = [None] * len(insns)
        live = set(self.live_out.get(block.start, ()))
        for position in range(len(insns) - 1, -1, -1):
            live_after[position] = frozenset(live)
            is_tail = tail_call and position == len(insns) - 1
            reads, writes = uses_defs(insns[position], rust_abi=self.rust_abi, tail_call=is_tail)
            live = (live - writes) | reads
        for position, insn in enumerate(insns):
            self.pc, self.live = insn.pc, live_after[position]
            self.keep = self.live | insn.reads | (CALL_KEEP if insn.control in ('call', 'jump', 'syscall') else EMPTY)
            last = position == len(insns) - 1
            if last and insn.control in ('jump', 'conditional_jump', 'return', 'trap'):
                self.terminate(insn, block, tail_call)
            else:
                self.step(insn)
                if last:
                    self.keep = frozenset(self.live_out.get(block.start, ()))
                    self.flush(self.keep)
        return self.out

    def emit(self, text):
        self.out.lines.append((text, [self.pc]))

    def temp(self):
        self.temps += 1
        return f't{self.temps}'

    # -- values -----------------------------------------------------------
    def leaf(self, full, bits=64):
        return Expr(sub_name(full, bits), frozenset((full,)), EMPTY, 0, None, bits)

    def register(self, name):
        full, width = REGISTERS.get(name, (None, 0))
        if full is None:
            return Expr(name)
        if full == 'rsp' and self.sp_at.get(self.pc) is not None:
            return Expr('&' + self.slot_name(self.sp_at[self.pc]), prec=1)
        if full == 'rbp' and self.fp_at.get(self.pc) is not None and 'rbp' not in self.env:
            return Expr('&' + self.slot_name(self.fp_at[self.pc]), prec=1)
        current = self.env.get(full)
        if current is None:
            if width == -8:
                return Expr(name, frozenset((full,)), bits=8)
            return Expr(name, frozenset((full,)), bits=abs(width) if width < 128 else 64)
        if width == -8:
            return Expr(f'(u8)({current.text} >> 8)', current.leaves, current.loads, 1, None, 8)
        if width >= 64 or current.bits <= width:
            return current
        if current.value is not None:
            return const(current.value, width)
        if current.text == sub_name(full, current.bits) and current.leaves == frozenset((full,)):
            return Expr(sub_name(full, width), current.leaves, EMPTY, 0, None, width)
        return Expr(f'({unsigned_type(width)}){paren(current, 0)}', current.leaves, current.loads, 1, None, width)

    def address(self, op, insn):
        _, base, index, scale, disp, _, segment, rip = op
        place = self.place(op, insn)
        if place[0] == 'slot':
            return Expr('&' + self.slot_name(place[1]), prec=1)
        if place[0] == 'global':
            return self.global_address(disp)
        parts = None
        if rip:
            parts = self.global_address(disp)
            disp = 0
        elif base is not None:
            if base == 'rsp' and self.sp_at.get(insn.pc) is not None:
                parts, disp = Expr('&' + self.slot_name(self.sp_at[insn.pc] + disp), prec=1), 0
            elif base == 'rbp' and self.fp_at.get(insn.pc) is not None:
                parts, disp = Expr('&' + self.slot_name(self.fp_at[insn.pc] + disp), prec=1), 0
            else:
                parts = self.register(base)
        if index is not None:
            scaled = self.register(index)
            if scale != 1:
                scaled = binary('*', scaled, const(scale), 2)
            parts = scaled if parts is None else binary('+', parts, scaled, 3)
        if parts is None:
            parts = const(disp)
        elif disp:
            parts = self.add(parts, const(disp))
        if segment in ('fs', 'gs'):
            return Expr(f'{segment}_base + {paren(parts, 3)}', parts.leaves, parts.loads, 3)
        return parts

    def global_address(self, address):
        found = self.context.literal(address)
        if found:
            kind, text = found
            self.literals.append(dict(pc=hex(self.pc), address=hex(address), kind=kind, text=text))
            if kind in ('string', 'text'):
                # In Rust code every string is pointer plus length, also when a zero byte happens to follow.
                delimited = kind == 'text' or self.rust_abi
                return Expr(c_string(text), value=address, literal=text if delimited else None)
            return Expr(text if kind == 'function' else '&' + text, value=address, prec=0 if kind == 'function' else 1)
        return Expr(f'&g_{address:x}', value=address, prec=1)

    def load(self, op, insn):
        bits = op[5] or 64
        place = self.place(op, insn)
        if place[0] == 'slot':
            name = self.slot_name(place[1])
            if bits == self.slot_width(name):
                return Expr(name, EMPTY, frozenset((name,)), 0, None, min(bits, 64))
            return Expr(f'*({unsigned_type(bits)}*)&{name}', EMPTY, frozenset((name,)), 1, None, min(bits, 64))
        if place[0] == 'global':
            imported = self.context.slot_name(op[4])
            if imported:
                return Expr(imported, value=None)
            text = f'g_{op[4]:x}'
            if bits != 64:
                return Expr(f'({unsigned_type(bits)}){text}', EMPTY, frozenset((ALL_MEMORY,)), 1, None, min(bits, 64))
            return Expr(text, EMPTY, frozenset((ALL_MEMORY,)), 0, None, 64)
        if place[0] == 'tls' and op[1] is None and op[2] is None and op[4] == 0x28 and place[1] == 'fs':
            return Expr('stack_guard', EMPTY, EMPTY, 0, None, 64)
        target = self.address(op, insn)
        return Expr(f'*({unsigned_type(bits)}*){paren(target, 0)}', target.leaves,
                    target.loads | {ALL_MEMORY}, 1, None, min(bits, 64))

    def value(self, op, insn):
        if op[0] == 'reg':
            return self.register(op[1])
        if op[0] == 'imm':
            if op[1] > 0xFFFF:
                found = self.context.literal(op[1] & MASK64)
                if found and found[0] in ('string', 'text', 'function'):
                    return self.global_address(op[1] & MASK64)
            return const(op[1], op[2] or 64)
        return self.load(op, insn)

    def add(self, a, b):
        if b.value == 0:
            return a
        if a.value == 0:
            return b
        if a.value is not None and b.value is not None:
            return const(a.value + b.value, max(a.bits, b.bits))
        if b.value is not None and b.value >= 1 << (b.bits - 1) and b.bits in (32, 64):
            return binary('-', a, const((1 << b.bits) - b.value), 3, a.bits)
        return binary('+', a, b, 3, max(a.bits, b.bits))

    # -- writing values out ----------------------------------------------
    def is_pending(self, full):
        e = self.env.get(full)
        return e is not None and not (e.leaves == frozenset((full,)) and e.text == sub_name(full, e.bits))

    def detach(self, full):
        """Before `full` is assigned in the text, keep values that still read its old value."""
        for other, e in list(self.env.items()):
            if other != full and full in e.leaves:
                if other in self.keep:
                    name = self.temp()
                    self.emit(f'{name} = {e.text};')
                    self.env[other] = Expr(name, bits=e.bits)
                else:
                    del self.env[other]
        self.dirty.add(full)

    def materialize(self, full):
        if not self.is_pending(full):
            return
        e = self.env[full]
        self.detach(full)
        self.emit(f'{sub_name(full, e.bits)} = {e.text};')
        self.env[full] = self.leaf(full, e.bits)

    def settle(self, keys, live):
        """A memory write or call is next: write out or drop values that read that memory."""
        def affected(e):
            return bool(e.loads) and (keys is None or ALL_MEMORY in e.loads or bool(e.loads & keys))
        for full, e in list(self.env.items()):
            if full in self.env and affected(self.env[full]) and full in live:
                self.materialize(full)
        if self.flags is not None and any(affected(x) for x in self.flags[1:3] if isinstance(x, Expr)):
            self.flags = None
        return affected

    def drop(self, affected):
        for full, e in list(self.env.items()):
            if affected(e):
                del self.env[full]

    def flush(self, live):
        for full in sorted(self.env):
            if full in self.env and full in live:
                self.materialize(full)

    def set_register(self, name, value):
        full, width = REGISTERS.get(name, (None, 0))
        if full is None or full == 'rip':
            self.emit(f'{name} = {value.text};')
            return
        self.assigned.add(full)
        if width in (8, 16, -8):
            old = self.env.get(full)
            if width > 0 and old is not None and (old.value == 0 or old.bits <= width):
                self.env[full] = Expr(value.text, value.leaves, value.loads, value.prec, value.value, width,
                                      value.literal)
                self.version[full] = self.version.get(full, 0) + 1
                return
            self.materialize(full)
            self.detach(full)
            self.emit(f'{name} = {value.text};')
            self.env[full] = self.leaf(full)
            self.version[full] = self.version.get(full, 0) + 1
            return
        bits = value.bits
        number_value = value.value
        if width == 32:
            bits = min(bits, 32)
            if number_value is not None:
                number_value &= 0xFFFFFFFF
        elif width >= 128:
            bits = 64
        self.env[full] = Expr(value.text, value.leaves, value.loads, value.prec, number_value, bits,
                              value.literal)
        self.version[full] = self.version.get(full, 0) + 1

    def store(self, op, insn, compute):
        """compute() is evaluated after pending values are settled, right before the write."""
        place = self.place(op, insn)
        bits = op[5] or 64
        keys = frozenset((self.slot_name(place[1]),)) if place[0] == 'slot' else None
        affected = self.settle(keys, self.live)
        value = compute()
        if place[0] == 'slot':
            name = self.slot_name(place[1])
            target = name if bits == self.slot_width(name) else f'*({unsigned_type(bits)}*)&{name}'
        elif place[0] == 'global':
            target = f'g_{op[4]:x}' if bits == 64 else f'*({unsigned_type(bits)}*)&g_{op[4]:x}'
        else:
            where = self.address(op, insn)
            target = f'*({unsigned_type(bits)}*){paren(where, 0)}'
        self.emit(f'{target} = {value.text};')
        self.drop(affected)

    def assign(self, op, insn, compute):
        if op[0] == 'reg':
            self.set_register(op[1], compute())
        elif op[0] == 'mem':
            self.store(op, insn, compute)

    # -- conditions -------------------------------------------------------
    def set_flags(self, kind, a, b=None, sources=()):
        self.flags = (kind, a, b, tuple((s, self.version.get(s, 0)) for s in sources))
        self.dirty = set()

    def condition(self, cc, reassigned=()):
        """Text of the condition, or None when a register it reads is about to be reassigned."""
        if cc is None:
            return None
        if self.flags is None:
            return f'flag_{cc}'
        kind, a, b, _ = self.flags
        stale = set(reassigned) | self.dirty
        for e in (a, b):
            if isinstance(e, Expr) and e.leaves & stale:
                return None
        if kind == 'cmp':
            if cc in SIGNED:
                return f'{paren(a, 4)} {SIGNED[cc]} {paren(b, 4)}'
            if cc in UNSIGNED:
                return f'(unsigned){paren(a, 0)} {UNSIGNED[cc]} {paren(b, 0)}'
            if cc in ('s', 'ns'):
                if b.value == 0:
                    return f'{paren(a, 4)} {"<" if cc == "s" else ">="} 0'
                return f'{paren(a, 3)} - {paren(b, 2)} {"<" if cc == "s" else ">="} 0'
        elif kind == 'test':
            if b is None and cc in ZERO:
                return f'{paren(a, 4)} {ZERO[cc]}'
            if b is not None and cc in ('e', 'ne'):
                return f'({paren(a, 5)} & {paren(b, 4)}) {"==" if cc == "e" else "!="} 0'
        elif kind == 'result' and cc in ('e', 'ne', 's', 'ns'):
            return f'{paren(a, 4)} {ZERO[cc]}'
        elif kind == 'success' and cc in ('e', 'ne'):
            return a.text if cc == 'e' else f'!{a.text}'
        subject = a.text if b is None else f'{a.text}, {b.text}'
        return f'{cc}_flag({subject})'

    def branch_condition(self, insn, live):
        """(taken, not_taken) condition texts; pending registers are flushed first."""
        cc = insn.cc
        if cc is None and insn.mnemonic in ('jrcxz', 'jecxz'):
            name = 'rcx' if insn.mnemonic == 'jrcxz' else 'ecx'
            text = self.register(name).text
            self.flush(live)
            return f'{text} == 0', f'{text} != 0'
        pending = {full for full in self.env if full in live and self.is_pending(full)}
        if self.flags is None:
            self.flush(live)
            return f'flag_{cc}', f'flag_{NEGATED.get(cc, "not_" + str(cc))}'
        kind, a, b, sources = self.flags
        renamed = []
        for e, source in zip((a, b), sources):
            full, version = source if source else (None, 0)
            if (isinstance(e, Expr) and full is not None and full in pending
                    and self.version.get(full, 0) == version and full not in self.dirty):
                # The compared value is this register: after the flush its name holds it.
                renamed.append(('after', full, self.env[full].bits))
            else:
                renamed.append(e)
        while len(renamed) < 2:
            renamed.append(b if len(renamed) == 1 else a)
        if all(not isinstance(e, Expr) or not (e.leaves & (pending | self.dirty)) for e in renamed):
            saved = self.flags
            self.flush(live)
            final = [self.leaf(e[1], e[2]) if isinstance(e, tuple) else e for e in renamed]
            self.flags, self.dirty = (kind, final[0], final[1], sources), set()
            taken = self.condition(cc) or f'flag_{cc}'
            other = self.condition(NEGATED.get(cc)) or f'!({taken})'
            self.flags = saved
            return taken, other
        text = self.condition(cc)
        if text is None:
            self.flush(live)
            return f'flag_{cc}', f'flag_{NEGATED.get(cc, "not_" + str(cc))}'
        name = self.temp()
        self.emit(f'{name} = {text};')
        self.flush(live)
        return name, f'!{name}'

    # -- calls ------------------------------------------------------------
    def arguments(self, registers=ARGUMENTS):
        count = 0
        for position, name in enumerate(registers, 1):
            if name in self.assigned:
                count = position
        return [self.register(name) for name in registers[:count]], count

    def callee(self, insn):
        if insn.target_name:
            return self.context.display(insn.target_name)
        if insn.target is not None:
            return self.context.default_name(insn.target)
        op = insn.ops[0] if insn.ops else None
        if op is None:
            return 'unknown_target'
        return f'(*{paren(self.value(op, insn), 0)})'

    def before_call(self):
        def affected(e):
            return bool(e.loads) or bool(e.leaves & CALLER_SAVED)
        for full in sorted(self.env):
            if full in self.env and full in self.live and full not in CALLER_SAVED and affected(self.env[full]):
                self.materialize(full)

    def after_call(self):
        for full in list(self.env):
            if full in CALLER_SAVED or full.startswith('xmm') or self.env[full].loads \
                    or self.env[full].leaves & CALLER_SAVED:
                del self.env[full]
        for full in CALLER_SAVED:
            self.version[full] = self.version.get(full, 0) + 1
        self.flags, self.assigned = None, set()

    def call(self, insn, tail=False):
        self.before_call()
        name = self.callee(insn)
        args, count = self.arguments()
        shown = []
        for position, argument in enumerate(args):
            text = argument.text
            following = args[position + 1] if position + 1 < count else None
            # Rust passes a string as pointer and length in neighbouring registers. The literal
            # has no terminator, so the length argument says where this string ends.
            if (argument.literal is not None and following is not None and following.value is not None
                    and 0 < following.value <= len(argument.literal)):
                text = c_string(argument.literal[:following.value])
            shown.append(text)
        text = f'{name}({", ".join(shown)})' if count else f'{name}()'
        if tail:
            return f'return {text};'
        self.emit((f'rax = {text};' if 'rax' in self.live else f'{text};'))
        self.after_call()
        return None

    # -- terminators ------------------------------------------------------
    def terminate(self, insn, block, tail_call):
        live = self.live_out.get(block.start, ())
        if insn.control == 'conditional_jump':
            self.out.condition = self.branch_condition(insn, live)
            return
        if insn.control == 'return':
            value = self.register('rax')
            if self.rust_abi and 'rdx' in self.assigned:
                text = f'return ({value.text}, {self.register("rdx").text});'
            else:
                text = f'return {value.text};'
            self.out.terminal = (text, [insn.pc])
            return
        if insn.control == 'trap':
            self.flush(live)
            self.out.terminal = (f'trap(); // {insn.mnemonic}: execution cannot continue here', [insn.pc])
            return
        if tail_call:
            self.out.terminal = (self.call(insn, tail=True), [insn.pc])
            return
        if insn.target is None:
            target = self.value(insn.ops[0], insn) if insn.ops else Expr('unknown')
            self.flush(live)
            self.out.terminal = (f'goto *{paren(target, 0)}; // computed jump (jump table or pointer)', [insn.pc])
            return
        self.flush(live)      # direct jump: the structurer decides how to show it

    # -- instructions -----------------------------------------------------
    def step(self, insn):
        m, ops = insn.mnemonic, insn.ops
        if m in NOPS or (m == 'nop' or m.startswith('nop')):
            return
        if insn.control == 'call':
            self.call(insn)
            return
        if insn.control == 'syscall':
            self.syscall(insn)
            return
        handler = getattr(self, 'do_' + m, None)
        if insn.prefix.startswith('rep') and m[:4] in ('movs', 'stos'):
            self.string_operation(insn)
        elif m in MOVES and len(ops) == 2:
            target = canonical(ops[0][1]) if ops[0][0] == 'reg' else None
            source = canonical(ops[1][1]) if ops[1][0] == 'reg' else None
            if target == 'rsp' or (target == 'rbp' and source == 'rsp'):
                return                                # frame setup: shown through named stack slots
            self.assign(ops[0], insn, lambda: self.value(ops[1], insn))
        elif m in BINARY and len(ops) == 2:
            self.arithmetic(insn)
        elif handler is not None and not insn.prefix.startswith('rep'):
            handler(insn)
        elif insn.cc is not None and m.startswith('set') and len(ops) == 1:
            cc = insn.cc
            text = self.condition(cc) or f'flag_{cc}'
            self.assign(ops[0], insn, lambda: Expr(text, self._flag_leaves(), self._flag_loads(), 8, None, 8))
        elif insn.cc is not None and m.startswith('cmov') and len(ops) == 2:
            text = self.condition(insn.cc) or f'flag_{insn.cc}'
            old, new = self.value(ops[0], insn), self.value(ops[1], insn)
            self.set_register(ops[0][1], Expr(f'{text} ? {paren(new, 8)} : {paren(old, 8)}',
                                              old.leaves | new.leaves | self._flag_leaves(),
                                              old.loads | new.loads | self._flag_loads(), 9, None,
                                              max(old.bits, new.bits)))
        else:
            self.generic(insn)

    def _flag_leaves(self):
        if self.flags is None:
            return EMPTY
        return frozenset().union(*(e.leaves for e in self.flags[1:3] if isinstance(e, Expr)))

    def _flag_loads(self):
        if self.flags is None:
            return EMPTY
        return frozenset().union(*(e.loads for e in self.flags[1:3] if isinstance(e, Expr)))

    def _source(self, op):
        return canonical(op[1]) if op[0] == 'reg' else None

    def arithmetic(self, insn):
        m, (dst, src) = insn.mnemonic, insn.ops
        if dst[0] == 'reg' and canonical(dst[1]) == 'rsp':
            return                                    # stack pointer moves are shown as named slots
        op, prec = BINARY[m]
        bits = width_of(dst)
        if m in ('xor', 'sub') and dst == src and dst[0] == 'reg':
            self.set_register(dst[1], const(0, bits))
            self.set_flags('result', const(0, bits))
            return

        def compute():
            a, b = self.value(dst, insn), self.value(src, insn)
            if m == 'add':
                result = self.add(a, b)
            elif m == 'sub' and b.value == 0:
                result = a
            elif a.value is not None and b.value is not None and m in ('and', 'or', 'xor', 'shl', 'sal'):
                folded = {'and': a.value & b.value, 'or': a.value | b.value, 'xor': a.value ^ b.value,
                          'shl': a.value << (b.value & 63), 'sal': a.value << (b.value & 63)}[m]
                result = const(folded, bits)
            else:
                result = binary(op, a, b, prec, bits)
            compute.operands = (a, b, result)
            return result
        if dst[0] == 'reg':
            before = self._source(dst)
            self.set_register(dst[1], compute())
            a, b, result = compute.operands
            if m == 'sub':
                self.flags = ('cmp', a, b, ((None, 0), (self._source(src), self.version.get(self._source(src), 0))))
                self.dirty = set()
                if before in a.leaves or before in b.leaves:
                    self.flags = ('result', self.register(dst[1]), None, ((before, self.version.get(before, 0)),))
            else:
                self.set_flags('result', self.register(dst[1]), None, (before,))
        else:
            self.store(dst, insn, compute)
            self.set_flags('result', self.load(dst, insn))    # the stored value, read back

    def do_cmp(self, insn):
        a, b = insn.ops
        self.set_flags('cmp', self.value(a, insn), self.value(b, insn), (self._source(a), self._source(b)))

    do_comiss = do_comisd = do_ucomiss = do_ucomisd = do_vucomisd = do_vucomiss = do_cmp

    def do_test(self, insn):
        a, b = insn.ops
        if a == b:
            self.set_flags('test', self.value(a, insn), None, (self._source(a),))
        else:
            self.set_flags('test', self.value(a, insn), self.value(b, insn), (self._source(a), self._source(b)))

    def do_lea(self, insn):
        dst, src = insn.ops
        if canonical(dst[1]) == 'rsp':
            return
        target = self.address(src, insn)
        self.set_register(dst[1], Expr(target.text, target.leaves, target.loads, target.prec, target.value,
                                       width_of(dst), target.literal))

    def _extend(self, insn, signed):
        dst, src = insn.ops
        value = self.value(src, insn)
        bits = width_of(src, 32)
        if signed:
            wide = width_of(dst)
            result = Expr(f'(i{wide})(i{bits}){paren(value, 0)}', value.leaves, value.loads, 1, None, wide)
        else:
            result = Expr(value.text, value.leaves, value.loads, value.prec, value.value, min(value.bits, bits)) \
                if value.bits <= bits else \
                Expr(f'({unsigned_type(bits)}){paren(value, 0)}', value.leaves, value.loads, 1, None, bits)
        self.set_register(dst[1], result)

    def do_movzx(self, insn):
        self._extend(insn, False)

    def do_movsx(self, insn):
        self._extend(insn, True)

    def do_movsxd(self, insn):
        self._extend(insn, True)

    def _unary(self, insn, render):
        dst = insn.ops[0]
        if dst[0] == 'reg':
            before = self._source(dst)
            self.set_register(dst[1], render(self.value(dst, insn)))
            self.set_flags('result', self.register(dst[1]), None, (before,))
        else:
            self.store(dst, insn, lambda: render(self.value(dst, insn)))
            self.set_flags('result', self.load(dst, insn))

    def do_inc(self, insn):
        self._unary(insn, lambda v: self.add(v, const(1, v.bits)))

    def do_dec(self, insn):
        self._unary(insn, lambda v: binary('-', v, const(1, v.bits), 3, v.bits))

    def do_neg(self, insn):
        self._unary(insn, lambda v: Expr(f'-{paren(v, 0)}', v.leaves, v.loads, 1, None, v.bits))

    def do_not(self, insn):
        dst = insn.ops[0]
        render = lambda v: Expr(f'~{paren(v, 0)}', v.leaves, v.loads, 1, None, v.bits)
        self.assign(dst, insn, lambda: render(self.value(dst, insn)))

    def do_sar(self, insn):
        dst, src = insn.ops if len(insn.ops) == 2 else (insn.ops[0], ('imm', 1, 8))
        bits = width_of(dst)

        def compute():
            a, b = self.value(dst, insn), self.value(src, insn)
            return Expr(f'(i{bits}){paren(a, 0)} >> {paren(b, 3)}', a.leaves | b.leaves, a.loads | b.loads, 4,
                        None, bits)
        self.assign(dst, insn, compute)
        self.flags = None

    def do_imul(self, insn):
        ops = insn.ops
        if len(ops) == 3:
            a, b = self.value(ops[1], insn), self.value(ops[2], insn)
            self.set_register(ops[0][1], binary('*', a, b, 2, width_of(ops[0])))
        elif len(ops) == 1:
            self._wide_multiply(insn)
        self.flags = None

    def do_mul(self, insn):
        self._wide_multiply(insn)
        self.flags = None

    def _wide_multiply(self, insn):
        src = insn.ops[0]
        bits = width_of(src)
        a = self.register(sub_name('rax', bits))
        b = self.value(src, insn)
        product = binary('*', a, b, 2, bits)
        high = Expr(f'high_half({product.text})', product.leaves, product.loads, 0, None, bits)
        self.set_register(sub_name('rdx', bits), high)
        self.set_register(sub_name('rax', bits), product)

    def _divide(self, insn):
        src = insn.ops[0]
        bits = width_of(src)
        a = self.register(sub_name('rax', bits))
        b = self.value(src, insn)
        quotient, remainder = binary('/', a, b, 2, bits), binary('%', a, b, 2, bits)
        self.set_register(sub_name('rdx', bits), remainder)
        self.set_register(sub_name('rax', bits), quotient)
        self.flags = None

    do_div = do_idiv = _divide

    def do_cdqe(self, insn):
        v = self.register('eax')
        self.set_register('rax', Expr(f'(i64)(i32){paren(v, 0)}', v.leaves, v.loads, 1, None, 64))

    def do_cwde(self, insn):
        v = self.register('ax')
        self.set_register('eax', Expr(f'(i32)(i16){paren(v, 0)}', v.leaves, v.loads, 1, None, 32))

    def _sign_fill(self, insn):
        bits = 64 if insn.mnemonic == 'cqo' else 32
        v = self.register(sub_name('rax', bits))
        self.set_register(sub_name('rdx', bits),
                          Expr(f'sign_of({v.text})', v.leaves, v.loads, 0, None, bits))

    do_cdq = do_cqo = _sign_fill

    def _target_text(self, op, insn):
        """Text of a memory operand as something that can be assigned or have its address taken."""
        bits = op[5] or 64
        place = self.place(op, insn)
        if place[0] == 'slot':
            name = self.slot_name(place[1])
            return name if bits == self.slot_width(name) else f'*({unsigned_type(bits)}*)&{name}'
        if place[0] == 'global':
            return f'g_{op[4]:x}' if bits == 64 else f'*({unsigned_type(bits)}*)&g_{op[4]:x}'
        return f'*({unsigned_type(bits)}*){paren(self.address(op, insn), 0)}'

    def _atomic(self, insn, memory, register, operation):
        """reg = operation(&memory, reg): one statement, because the CPU does it as one step."""
        full = canonical(register[1])
        self.settle(None, self.live)
        self.materialize(full)
        target = self._target_text(memory, insn)
        name = self.register(register[1]).text
        self.emit(f'{name} = {operation}(&{target}, {name});')
        self.detach(full)
        self.env.pop(full, None)
        self.version[full] = self.version.get(full, 0) + 1
        self.assigned.add(full)
        for other in list(self.env):
            if self.env[other].loads:
                del self.env[other]

    def do_xchg(self, insn):
        a, b = insn.ops
        if a[0] == 'reg' and b[0] == 'reg':
            first, second = self.value(a, insn), self.value(b, insn)
            self.set_register(a[1], second)
            self.set_register(b[1], first)
        elif a[0] == 'mem' and b[0] == 'reg':
            self._atomic(insn, a, b, 'atomic_exchange')
        elif a[0] == 'reg' and b[0] == 'mem':
            self._atomic(insn, b, a, 'atomic_exchange')
        else:
            self.generic(insn)

    def do_xadd(self, insn):
        a, b = insn.ops
        if a[0] == 'mem' and b[0] == 'reg':
            self._atomic(insn, a, b, 'atomic_fetch_add')
            self.flags = None
        else:
            self.generic(insn)

    def do_cmpxchg(self, insn):
        a, b = insn.ops
        if a[0] != 'mem' or b[0] != 'reg':
            self.generic(insn)
            return
        bits = a[5] or 64
        self.settle(None, self.live)
        self.materialize('rax')
        self.materialize(canonical(b[1]))
        target = self._target_text(a, insn)
        expected = self.register(sub_name('rax', bits)).text
        name = self.temp()
        # If memory equals the expected value it is replaced; otherwise the expected register receives memory.
        self.emit(f'{name} = atomic_compare_exchange(&{target}, &{expected}, {self.register(b[1]).text});')
        self.detach('rax')
        self.env.pop('rax', None)
        self.version['rax'] = self.version.get('rax', 0) + 1
        for other in list(self.env):
            if self.env[other].loads:
                del self.env[other]
        self.flags = ('success', Expr(name), None, ())
        self.dirty = set()

    def do_push(self, insn):
        sp = self.sp_at.get(insn.pc)
        op = insn.ops[0]
        if sp is None:
            self.generic(insn)
            return
        offset = sp - 8
        if offset in self.saved and op[0] == 'reg' and canonical(op[1]) == self.saved[offset]:
            return                                    # callee-saved register kept for the caller
        name = self.slot_name(offset)
        self.slot_bits.setdefault(name, {64: 1})
        keys = frozenset((name,))
        affected = self.settle(keys, self.live)
        value = self.value(op, insn)
        self.emit(f'{name} = {value.text};')
        self.drop(affected)

    def do_pop(self, insn):
        sp = self.sp_at.get(insn.pc)
        op = insn.ops[0]
        if sp is None or op[0] != 'reg':
            self.generic(insn)
            return
        full = canonical(op[1])
        if self.saved.get(sp) == full:
            self.env.pop(full, None)                  # the caller's value is back; nothing is printed
            self.version[full] = self.version.get(full, 0) + 1
            return
        name = self.slot_name(sp)
        self.set_register(op[1], Expr(name, EMPTY, frozenset((name,)), 0, None, 64))

    def do_leave(self, insn):
        fp = self.fp_at.get(insn.pc)
        if fp is not None and self.saved.get(fp) == 'rbp':
            self.env.pop('rbp', None)
            self.version['rbp'] = self.version.get('rbp', 0) + 1
            return
        self.generic(insn)

    def syscall(self, insn):
        number_expr = self.register('rax')
        name = SYSCALL_NAMES.get(number_expr.value) if number_expr.value is not None else None
        self.before_call()
        args, count = self.arguments(SYSCALL_ARGUMENTS)
        shown = ', '.join(a.text for a in args)
        label = f'syscall_{name}' if name else f'syscall({self.register("rax").text}{", " if count else ""}'
        text = f'{label}({shown})' if name else f'{label}{shown})'
        self.emit(f'rax = {text};' if 'rax' in self.live else f'{text};')
        for full in ('rax', 'rcx', 'r11'):
            self.env.pop(full, None)
            self.version[full] = self.version.get(full, 0) + 1
        for full in list(self.env):
            if self.env[full].loads:
                del self.env[full]
        self.flags, self.assigned = None, set()

    def string_operation(self, insn):
        m = insn.mnemonic
        size = {'b': 1, 'w': 2, 'd': 4, 'q': 8}.get(m[-1], 1)
        self.settle(None, self.live)
        count = self.register('rcx')
        length = count if size == 1 else binary('*', count, const(size), 2)
        if m.startswith('movs'):
            text = f'memcpy({self.register("rdi").text}, {self.register("rsi").text}, {length.text});'
        else:
            value = self.register(sub_name("rax", size * 8)).text
            text = f'memset({self.register("rdi").text}, {value}, {length.text});'
        self.emit(text)
        for full in ('rdi', 'rsi', 'rcx'):
            self.detach(full)
            self.env.pop(full, None)
            self.version[full] = self.version.get(full, 0) + 1
        for full in list(self.env):
            if self.env[full].loads:
                del self.env[full]

    def generic(self, insn):
        """An instruction without its own rule keeps its mnemonic; nothing is invented."""
        m, ops = insn.mnemonic, insn.ops
        writes = {w for w in insn.writes if w != 'rip'}
        memory = [op for op in ops if op[0] == 'mem']
        first = ops[0] if ops else None
        if (first and first[0] == 'reg' and not memory_written(insn) and canonical(first[1]) is not None
                and writes == {canonical(first[1])} and not insn.prefix):
            sources = ops if canonical(first[1]) in insn.reads else ops[1:]
            args = [self.value(op, insn) for op in sources]
            self.set_register(first[1], call_expr(m, args, first[2] if first[2] and first[2] <= 64 else 64))
            self.flags = None
            return
        if not writes and not memory_written(insn) and not insn.prefix and ops:
            # Only flags change (bt, comparisons of other kinds): keep it for the next condition.
            args = [self.value(op, insn) for op in ops]
            self.flags = ('opaque', call_expr(m, args), None, ())
            self.dirty = set()
            return
        # Opaque statement: registers it reads must hold their values by name first.
        if memory:
            self.settle(None, self.live)
        for full in sorted(insn.reads):
            if full in self.env:
                self.materialize(full)
        text = (insn.prefix + ' ' if insn.prefix else '') + m + (' ' + insn.op_str if insn.op_str else '')
        self.emit(f'asm("{text}");')
        for full in writes:
            self.detach(full)
            self.env.pop(full, None)
            self.version[full] = self.version.get(full, 0) + 1
            self.assigned.add(full)
        if memory:
            for full in list(self.env):
                if self.env[full].loads:
                    del self.env[full]
        self.flags = None


def width_of(op, default=64):
    """Operand width in bits; register and immediate keep it at [2], memory at [5]."""
    bits = op[5] if op[0] == 'mem' else op[2]
    return bits if bits and bits <= 64 else default


def memory_written(insn):
    """True when the first operand is memory: for unknown instructions treat it as a write."""
    return bool(insn.ops) and insn.ops[0][0] == 'mem'
