"""Basic blocks, edges and call sites of one decoded function."""
from .models import Block, CallSite, Edge


def build_cfg(function, resolver):
    """Fill function.blocks/edges/calls.

    resolver(address, slot=False) returns (name, is_function_start). With
    slot=True the address is a data slot that holds a code pointer.
    """
    instructions = function.instructions
    if not instructions:
        return
    by_pc = {i.pc: n for n, i in enumerate(instructions)}
    leaders = {instructions[0].pc}
    for number, insn in enumerate(instructions):
        following = instructions[number + 1].pc if number + 1 < len(instructions) else None
        if insn.control in ('jump', 'conditional_jump', 'return', 'trap'):
            if following is not None:
                leaders.add(following)
            if insn.target is not None and insn.target in by_pc:
                leaders.add(insn.target)
        # Missing bytes also start a block: control cannot fall across a gap.
        if following is not None and following != insn.pc + insn.size:
            leaders.add(following)
    starts = sorted(leaders)
    blocks = []
    for number, start in enumerate(starts):
        first = by_pc[start]
        last = by_pc[starts[number + 1]] if number + 1 < len(starts) else len(instructions)
        members = instructions[first:last]
        tail = members[-1]
        blocks.append(Block(start, tail.pc + tail.size, members, tail.control))
    index = {b.start: b for b in blocks}
    edges, calls = [], []
    for number, block in enumerate(blocks):
        tail = block.instructions[-1]
        following = blocks[number + 1].start if number + 1 < len(blocks) else None
        falls = following is not None and following == block.end
        if tail.control in ('jump', 'conditional_jump'):
            if tail.target is None:
                edges.append(Edge(block.start, None, 'indirect', 'unresolved'))
            elif tail.target in index:
                edges.append(Edge(block.start, tail.target,
                                  'taken' if tail.control == 'conditional_jump' else 'jump', 'resolved'))
                block.successors.append(tail.target)
            elif function.start <= tail.target < function.end:
                # Inside the function but not at a decoded instruction boundary.
                edges.append(Edge(block.start, tail.target, 'taken', 'unresolved'))
            else:
                name, is_function = resolver(tail.target)
                tail.target_name = name
                kind = 'tail_call' if tail.control == 'jump' and is_function else 'external'
                edges.append(Edge(block.start, tail.target, kind, 'external'))
                if kind == 'tail_call':
                    calls.append(CallSite(function.start, tail.pc, tail.target, name, 'tail',
                                          'resolved' if name else 'candidate', tail.file_offset, tail.raw))
        if tail.control not in ('jump', 'return', 'trap') and falls:
            edges.append(Edge(block.start, following, 'fallthrough', 'resolved'))
            block.successors.append(following)
        for insn in block.instructions:
            if insn.control == 'call':
                calls.append(_call_site(function, insn, resolver))
            elif insn.control == 'syscall':
                calls.append(CallSite(function.start, insn.pc, None, 'syscall', 'syscall', 'resolved',
                                      insn.file_offset, insn.raw))
    for block in blocks:
        for successor in block.successors:
            index[successor].predecessors.append(block.start)
    function.blocks, function.edges, function.calls = blocks, edges, calls


def _call_site(function, insn, resolver):
    if insn.target is not None:
        name, _ = resolver(insn.target)
        insn.target_name = name
        return CallSite(function.start, insn.pc, insn.target, name, 'direct',
                        'resolved' if name else 'candidate', insn.file_offset, insn.raw)
    operand = insn.ops[0] if insn.ops else None
    if operand and operand[0] == 'mem' and operand[7] and operand[2] is None:
        # call [rip+slot]: the slot is a GOT entry or a function pointer kept in data.
        name, _ = resolver(operand[4], slot=True)
        insn.target_name = name
        return CallSite(function.start, insn.pc, None, name, 'got_indirect',
                        'resolved' if name else 'unresolved_indirect', insn.file_offset, insn.raw)
    return CallSite(function.start, insn.pc, None, None, 'indirect', 'unresolved_indirect',
                    insn.file_offset, insn.raw)
