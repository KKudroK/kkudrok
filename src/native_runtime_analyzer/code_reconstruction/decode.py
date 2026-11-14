"""Decode captured x86-64 machine code. Only bytes present in the Core are decoded."""
from .models import Instruction

CALLER_SAVED = frozenset(('rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'))
CALLEE_SAVED = frozenset(('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'))
ARGUMENTS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
SYSCALL_ARGUMENTS = ('rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9')
PREFIXES = frozenset(('rep', 'repe', 'repne', 'repz', 'repnz', 'lock', 'bnd', 'notrack', 'data16', 'addr32'))
CONDITIONS = frozenset(('e', 'ne', 'l', 'le', 'g', 'ge', 'b', 'be', 'a', 'ae', 's', 'ns', 'o', 'no', 'p', 'np'))
ALIASES = {'z': 'e', 'nz': 'ne', 'c': 'b', 'nc': 'ae', 'nae': 'b', 'nb': 'ae', 'na': 'be', 'nbe': 'a',
           'nge': 'l', 'nl': 'ge', 'ng': 'le', 'nle': 'g', 'pe': 'p', 'po': 'np'}
MASK64 = (1 << 64) - 1


def _register_table():
    table = {}
    for letter in 'abcd':
        full = f'r{letter}x'
        table.update({full: (full, 64), f'e{letter}x': (full, 32), f'{letter}x': (full, 16),
                      f'{letter}l': (full, 8), f'{letter}h': (full, -8)})
    for name in ('si', 'di', 'bp', 'sp'):
        full = 'r' + name
        table.update({full: (full, 64), 'e' + name: (full, 32), name: (full, 16), name + 'l': (full, 8)})
    for number in range(8, 16):
        full = f'r{number}'
        table.update({full: (full, 64), full + 'd': (full, 32), full + 'w': (full, 16), full + 'b': (full, 8)})
    for number in range(32):
        full = f'xmm{number}'
        table.update({full: (full, 128), f'ymm{number}': (full, 256), f'zmm{number}': (full, 512)})
    table['rip'] = ('rip', 64)
    return table


REGISTERS = _register_table()


def canonical(name):
    """64-bit parent register, or None for registers this layer does not model."""
    entry = REGISTERS.get(name)
    return entry[0] if entry else None


def _condition(text):
    text = ALIASES.get(text, text)
    return text if text in CONDITIONS else None


class Decoder:
    """One capstone handle; decoding never guesses bytes that were not captured."""

    def __init__(self):
        try:
            from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
        except ImportError as exc:
            raise RuntimeError('capstone>=5 is required for machine code recovery') from exc
        self.engine = Cs(CS_ARCH_X86, CS_MODE_64)
        self.engine.detail = True
        self.groups = (CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_INT)
        self._reg_names = {}
        self._canon_regs = {}

    def _reg_name(self, insn, reg_id):
        name = self._reg_names.get(reg_id)
        if name is None and reg_id not in self._reg_names:
            name = insn.reg_name(reg_id)
            self._reg_names[reg_id] = name
        return name

    def _canon_reg(self, insn, reg_id):
        name = self._canon_regs.get(reg_id)
        if name is None and reg_id not in self._canon_regs:
            name = canonical(self._reg_name(insn, reg_id))
            self._canon_regs[reg_id] = name
        return name

    def decode(self, data, address, file_offset=None):
        """Yield instructions for one contiguous captured span."""
        call_group, jump_group, ret_group, int_group = self.groups
        reg_name = self._reg_name
        canon_reg = self._canon_reg
        for insn in self.engine.disasm(data, address):
            words = insn.mnemonic.split()
            mnemonic = words[-1] if words else ''
            prefix = ' '.join(w for w in words[:-1] if w in PREFIXES)
            ops = []
            try:
                operands = insn.operands
            except Exception:  # noqa: BLE001 -- capstone has no operand details for a few instructions
                operands = ()
            for operand in operands:
                bits = operand.size * 8
                if operand.type == 1:
                    ops.append(('reg', reg_name(insn, operand.reg), bits))
                elif operand.type == 2:
                    ops.append(('imm', operand.imm, bits))
                elif operand.type == 3:
                    mem = operand.mem
                    base = reg_name(insn, mem.base) if mem.base else None
                    index = reg_name(insn, mem.index) if mem.index else None
                    segment = reg_name(insn, mem.segment) if mem.segment else None
                    if base == 'rip':
                        absolute = (insn.address + insn.size + mem.disp) & MASK64
                        ops.append(('mem', None, index, mem.scale, absolute, bits, segment, True))
                    else:
                        ops.append(('mem', base, index, mem.scale, mem.disp, bits, segment, False))
            if insn.group(call_group):
                control = 'call'
            elif insn.group(ret_group):
                control = 'return'
            elif insn.group(jump_group):
                control = 'jump' if mnemonic == 'jmp' else 'conditional_jump'
            elif mnemonic in ('syscall', 'sysenter'):
                control = 'syscall'
            elif mnemonic in ('ud2', 'hlt', 'int3', 'ud1', 'ud0') or insn.group(int_group):
                control = 'trap'
            else:
                control = 'other'
            target = None
            if control in ('call', 'jump', 'conditional_jump') and ops and ops[0][0] == 'imm':
                target = ops[0][1] & MASK64
            cc = None
            if control == 'conditional_jump':
                cc = _condition(mnemonic[1:])
            elif mnemonic.startswith('set'):
                cc = _condition(mnemonic[3:])
            elif mnemonic.startswith('cmov'):
                cc = _condition(mnemonic[4:])
            try:
                read, written = insn.regs_access()
            except Exception:  # noqa: BLE001 -- details unavailable: no modelled register is touched
                read, written = (), ()
            reads = frozenset(filter(None, (canon_reg(insn, r) for r in read)))
            writes = frozenset(filter(None, (canon_reg(insn, r) for r in written)))
            yield Instruction(insn.address, insn.size, bytes(insn.bytes), mnemonic, insn.op_str, tuple(ops),
                              control, target, cc, reads, writes,
                              None if file_offset is None else file_offset + insn.address - address,
                              None, prefix)
