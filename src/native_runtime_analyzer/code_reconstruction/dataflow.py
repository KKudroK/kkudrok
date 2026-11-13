"""Two small analyses the pseudocode needs: stack offsets and register liveness.

Both are conservative. An unknown stack offset is None, never a guess, and a
register is treated as live whenever its later use cannot be ruled out.
"""
from .decode import ARGUMENTS, CALLEE_SAVED, CALLER_SAVED, canonical

RETURN_USES = frozenset(('rax', 'rsp', 'xmm0')) | CALLEE_SAVED
CALL_USES = frozenset(ARGUMENTS) | {'rsp'} | frozenset(f'xmm{n}' for n in range(8))
CALL_DEFS = CALLER_SAVED | frozenset(f'xmm{n}' for n in range(16))
SYSCALL_USES = frozenset(('rax', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9'))
SYSCALL_DEFS = frozenset(('rax', 'rcx', 'r11'))
ZEROING = frozenset(('xor', 'sub', 'pxor', 'xorps', 'xorpd', 'vpxor', 'vxorps', 'vxorpd'))


def stack_offsets(function):
    """Offset of rsp and of the frame pointer before each instruction.

    Offsets are relative to rsp at function entry (where the return address
    is). fp is None while rbp does not hold a frame address.
    """
    sp_at, fp_at = {}, {}
    if not function.blocks:
        return sp_at, fp_at
    entry = {function.blocks[0].start: (0, None)}
    for _ in range(6):
        changed = False
        for block in function.blocks:
            if block.start not in entry:
                continue
            sp, fp = entry[block.start]
            for insn in block.instructions:
                sp_at[insn.pc], fp_at[insn.pc] = sp, fp
                sp, fp = _stack_effect(insn, sp, fp)
            for successor in block.successors:
                state = (sp, fp)
                if successor not in entry:
                    entry[successor] = state
                    changed = True
                elif entry[successor] != state:
                    old = entry[successor]
                    merged = (old[0] if old[0] == sp else None, old[1] if old[1] == fp else None)
                    if merged != old:
                        entry[successor] = merged
                        changed = True
        if not changed:
            break
    for block in function.blocks:
        if block.start not in entry:         # unreachable from the entry: offsets unknown
            for insn in block.instructions:
                sp_at.setdefault(insn.pc, None)
                fp_at.setdefault(insn.pc, None)
    return sp_at, fp_at


def _stack_effect(insn, sp, fp):
    m, ops = insn.mnemonic, insn.ops
    first = ops[0] if ops else None
    dest = canonical(first[1]) if first and first[0] == 'reg' else None
    if m == 'push':
        return (None if sp is None else sp - 8), fp
    if m == 'pop':
        sp = None if sp is None else sp + 8
        if dest == 'rbp':
            fp = None
        elif dest == 'rsp':
            sp = None
        return sp, fp
    if m == 'leave':
        return (None if fp is None else fp + 8), None
    if m in ('call', 'ret', 'retf') or insn.control in ('call', 'return'):
        return sp, fp
    if dest == 'rsp':
        second = ops[1] if len(ops) > 1 else None
        if m in ('sub', 'add') and second and second[0] == 'imm' and sp is not None:
            return (sp - second[1] if m == 'sub' else sp + second[1]), fp
        if m == 'mov' and second and second[0] == 'reg' and canonical(second[1]) == 'rbp':
            return fp, fp
        if m == 'lea' and second and second[0] == 'mem' and second[2] is None and not second[7]:
            if second[1] == 'rsp' and sp is not None:
                return sp + second[4], fp
            if second[1] == 'rbp' and fp is not None:
                return fp + second[4], fp
        return None, fp
    if dest == 'rbp':
        second = ops[1] if len(ops) > 1 else None
        if m == 'mov' and second and second[0] == 'reg' and canonical(second[1]) == 'rsp':
            return sp, sp
        if m in ('cmp', 'test'):
            return sp, fp
        return sp, None
    if 'rsp' in insn.writes and m not in ('cmp', 'test'):
        return None, fp
    if 'rbp' in insn.writes:
        return sp, None
    return sp, fp


def uses_defs(insn, *, rust_abi=False, tail_call=False, explicit=False):
    """Registers an instruction reads and fully overwrites, for liveness.

    With explicit=True a call reads only what its own operands name. That
    answers "which argument registers does this function itself look at",
    which is what the printed signature shows.
    """
    reads = set(insn.reads)
    writes = set(insn.writes)
    reads.discard('rip')
    writes.discard('rip')
    control = insn.control
    if control == 'call':
        return (reads - {'rsp'} if explicit else reads | CALL_USES), set(CALL_DEFS)
    if control == 'return':
        return set(RETURN_USES | ({'rdx'} if rust_abi else set())), set()
    if control == 'syscall':
        return set(SYSCALL_USES), set(SYSCALL_DEFS)
    if control == 'jump' and tail_call:
        return (reads if explicit else reads | CALL_USES | CALLEE_SAVED), set()
    if control == 'jump' and insn.target is None:
        # Jump table or computed jump: every register may be read at the destination.
        return reads | CALL_USES | CALLEE_SAVED | {'rax', 'r10', 'r11'}, set()
    ops = insn.ops
    if insn.mnemonic in ZEROING and len(ops) == 2 and ops[0][0] == 'reg' and ops[0] == ops[1]:
        reads.discard(canonical(ops[0][1]))
    # A write to an 8/16-bit part keeps the rest of the register: it is also a read.
    for op in ops[:1]:
        if op[0] == 'reg' and op[2] in (8, 16):
            name = canonical(op[1])
            if name in writes:
                reads.add(name)
    return reads, writes


def liveness(function, *, rust_abi=False, explicit=False):
    """live_out per block start, by the usual backward fixpoint."""
    tail_calls = {e.source for e in function.edges if e.kind == 'tail_call'}
    summary = {}
    for block in function.blocks:
        gen, kill = set(), set()
        for insn in block.instructions:
            tail = insn is block.instructions[-1] and block.start in tail_calls
            reads, writes = uses_defs(insn, rust_abi=rust_abi, tail_call=tail, explicit=explicit)
            gen |= reads - kill
            kill |= writes
        summary[block.start] = (gen, kill)
    external = {e.source for e in function.edges if e.kind == 'external' or e.status == 'unresolved'}
    everything = set(CALL_USES | CALLEE_SAVED | CALLER_SAVED)
    live_in = {b.start: set() for b in function.blocks}
    live_out = {b.start: set() for b in function.blocks}
    changed = True
    while changed:
        changed = False
        for block in reversed(function.blocks):
            out = set()
            for successor in block.successors:
                out |= live_in[successor]
            if block.start in external and not explicit:
                out |= everything      # control leaves to code this function does not show
            gen, kill = summary[block.start]
            new_in = gen | (out - kill)
            if out != live_out[block.start] or new_in != live_in[block.start]:
                live_out[block.start], live_in[block.start] = out, new_in
                changed = True
    return live_in, live_out
