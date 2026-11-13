"""Assemble block statements into C-like pseudocode with if/else and loops.

Blocks are always written in address order. A forward conditional jump over
the following blocks becomes `if`, a backward jump becomes a loop, and every
other jump stays a `goto`. This keeps the text faithful to the machine code:
structure is only a nicer way to print jumps that are really there.
"""
from .dataflow import liveness, stack_offsets
from .decode import ARGUMENTS
from .lift import Lifter
from .models import Pseudocode

INDENT = '    '
MAX_DEPTH = 12


def machine_listing(function, reason):
    lines = [f'// machine listing only: {reason}']
    line_map = []
    for insn in function.instructions:
        text = f'{insn.pc:#x}: {(insn.prefix + " " if insn.prefix else "")}{insn.mnemonic} {insn.op_str}'.rstrip()
        lines.append(text)
        line_map.append(dict(line=len(lines), pcs=[hex(insn.pc)]))
    return Pseudocode('\n'.join(lines), line_map, 'machine_listing', [reason])


def render_function(function, context, limits, *, rust_abi=False):
    if not function.instructions:
        return None
    if len(function.instructions) > limits.max_pseudocode_instructions:
        return machine_listing(function, 'function is larger than the pseudocode budget')
    try:
        return _render(function, context, rust_abi)
    except Exception as exc:  # noqa: BLE001 -- one function must not stop the others; the reason is kept
        return machine_listing(function, f'pseudocode generation failed: {type(exc).__name__}: {exc}')


def _render(function, context, rust_abi):
    blocks = function.blocks
    sp_at, fp_at = stack_offsets(function)
    live_in, live_out = liveness(function, rust_abi=rust_abi)
    lifter = Lifter(function, context, sp_at, fp_at, live_out, rust_abi=rust_abi)
    tail_calls = {e.source for e in function.edges if e.kind == 'tail_call'}
    codes = [lifter.lift(block, block.start in tail_calls) for block in blocks]
    function.literals = lifter.literals
    position = {b.start: n for n, b in enumerate(blocks)}
    count = len(blocks)

    def jump_target(n):
        tail = blocks[n].instructions[-1]
        if tail.control in ('jump', 'conditional_jump') and tail.target in position:
            return position[tail.target]
        return None

    contiguous = [n + 1 < count and blocks[n].end == blocks[n + 1].start for n in range(count)]

    # -- candidate regions over block indices (inclusive intervals) -------
    loops = []
    for n in range(count):
        target = jump_target(n)
        if target is not None and target <= n:
            kind = 'do_while' if blocks[n].terminator == 'conditional_jump' else 'forever'
            loops.append((target, n, kind))
    loops.sort(key=lambda item: (item[0], -item[1]))
    accepted_loops = []
    for loop in loops:
        if (all(_nested((loop[0], loop[1]), (other[0], other[1])) and other[0] != loop[0]
                    for other in accepted_loops)
                and _reaches(blocks, position, loop[0], loop[1])
                and sum(other[0] <= loop[0] <= other[1] for other in accepted_loops) < MAX_DEPTH):
            accepted_loops.append(loop)

    def enclosing_loops(n):
        return [loop for loop in accepted_loops if loop[0] <= n <= loop[1]]

    regions = [(loop[0], loop[1], 'loop') for loop in accepted_loops]
    constructs = []          # (head, last block of the whole if/else) already accepted
    conditionals = {}

    def region_fits(region, head):
        """A new brace pair must nest with the others and must not cut an accepted if or loop in two.

        The `if` line is printed at `head`, just before the region. A loop or brace pair that
        does not contain the head but overlaps the region must lie completely inside it;
        otherwise the `if` would sit outside a loop while its body sits inside.
        """
        for first, final, _ in regions:
            if final < region[0] or region[1] < first:
                continue
            if first <= head <= final:
                if not (first <= region[0] and region[1] <= final):
                    return False
            elif not (region[0] <= first and final <= region[1]):
                return False
        return all(last <= region[1] for other, last in constructs if region[0] <= other <= region[1])

    def head_fits(head, last):
        """The closing brace must come before the end of every region that contains the head."""
        if sum(first <= head <= final for first, final, _ in regions) >= MAX_DEPTH:
            return False                              # very deep nesting reads worse than a goto
        for first, final, kind in regions:
            if first <= head <= final and last > (final - 1 if kind == 'loop' else final):
                return False
        return True

    candidates = []
    for n in range(count):
        if blocks[n].terminator != 'conditional_jump' or not contiguous[n]:
            continue
        target = jump_target(n)
        if target is None or target <= n + 1:
            continue
        candidates.append((target - n, n, target))
    for _, head, join in sorted(candidates, reverse=True):
        body = (head + 1, join - 1)
        if not (head_fits(head, join - 1) and region_fits(body, head)):
            continue
        otherwise = None
        last = join - 1
        skip = jump_target(last)
        if blocks[last].terminator == 'jump' and skip is not None and skip > join:
            alternative = (join, skip - 1)
            if (head_fits(head, skip - 1) and region_fits(alternative, head)
                    and not _outside_entries(blocks, alternative, position, head)):
                otherwise = alternative
        regions.append((body[0], body[1], 'if'))
        if otherwise:
            regions.append((otherwise[0], otherwise[1], 'else'))
        constructs.append((head, otherwise[1] if otherwise else join - 1))
        conditionals[head] = (join, otherwise)

    loop_by_head = {}
    for loop in accepted_loops:
        loop_by_head.setdefault(loop[0], []).append(loop)

    # -- which jumps are printed as structure, which need a label ---------
    absorbed = set()
    for head, (join, otherwise) in conditionals.items():
        absorbed.add((head, join))
        if otherwise:
            absorbed.add((join - 1, otherwise[1] + 1))
    for start, end, _ in accepted_loops:
        absorbed.add((end, start))

    def innermost(n):
        inside = enclosing_loops(n)
        return min(inside, key=lambda loop: loop[1] - loop[0]) if inside else None

    def jump_statement(source, target):
        loop = innermost(source)
        if loop is not None:
            if target == loop[1] + 1:
                return 'break;'
            if target == loop[0] and loop[2] == 'forever':
                return 'continue;'
        return None

    labels = set()
    for n in range(count):
        target = jump_target(n)
        if target is None or (n, target) in absorbed:
            continue
        if jump_statement(n, target) is None:
            labels.add(target)

    # -- emission ----------------------------------------------------------
    lines, line_map = [], []

    def out(text, pcs=(), depth=0):
        lines.append(INDENT * depth + text)
        line_map.append(dict(line=len(lines), pcs=[hex(pc) for pc in pcs]))

    def goto(source, target, depth, condition=None):
        statement = jump_statement(source, target) or f'goto L_{blocks[target].start:x};'
        pcs = [blocks[source].instructions[-1].pc]
        out(f'if ({condition}) {statement}' if condition else statement, pcs, depth)

    def external(n, depth, condition=None):
        tail = blocks[n].instructions[-1]
        if tail.target is None:
            return
        name = context.display(tail.target_name) if tail.target_name else f'loc_{tail.target:x}'
        statement = f'goto {name}; // outside this function'
        out(f'if ({condition}) {statement}' if condition else statement, [tail.pc], depth)

    def emit(lo, hi, depth, opened):
        n = lo
        while n <= hi:
            pending = [loop for loop in loop_by_head.get(n, ()) if loop not in opened and loop[1] <= hi]
            if pending:
                loop = pending[0]
                start, end, kind = loop
                if start in labels:
                    out(f'L_{blocks[start].start:x}:', (), max(depth - 1, 0))
                    labels.discard(start)
                    emitted_labels.add(start)
                out('do {' if kind == 'do_while' else 'while (true) {', (), depth)
                emit(start, end, depth + 1, opened | {loop})
                tail = blocks[end].instructions[-1]
                if kind == 'do_while':
                    out(f'}} while ({codes[end].condition[0]});', [tail.pc], depth)
                else:
                    out('}', [tail.pc], depth)
                n = end + 1
                continue
            block, code = blocks[n], codes[n]
            if n in labels and n not in emitted_labels:
                out(f'L_{block.start:x}:', (), max(depth - 1, 0))
                emitted_labels.add(n)
            for text, pcs in code.lines:
                out(text, pcs, depth)
            tail = block.instructions[-1]
            target = jump_target(n)
            if code.terminal is not None:
                out(code.terminal[0], code.terminal[1], depth)
            elif block.terminator == 'conditional_jump':
                taken, not_taken = code.condition
                if n in conditionals:
                    join, otherwise = conditionals[n]
                    out(f'if ({not_taken}) {{', [tail.pc], depth)
                    emit(n + 1, join - 1, depth + 1, opened)
                    if otherwise:
                        out('} else {', [blocks[join - 1].instructions[-1].pc], depth)
                        emit(otherwise[0], otherwise[1], depth + 1, opened)
                        out('}', (), depth)
                        n = otherwise[1] + 1
                    else:
                        out('}', (), depth)
                        n = join
                    continue
                if target is None:
                    external(n, depth, taken)
                elif (n, target) not in absorbed:
                    if target == n + 1 and contiguous[n]:
                        out(f'// {taken}: both paths continue below', [tail.pc], depth)
                    else:
                        goto(n, target, depth, taken)
                if not contiguous[n] and (n, target) not in absorbed:
                    out('// the next instructions are not in the captured code', [tail.pc], depth)
            elif block.terminator == 'jump':
                if target is None:
                    external(n, depth)
                elif (n, target) not in absorbed:
                    goto(n, target, depth)
            elif not contiguous[n] and block.terminator not in ('return', 'trap') and n + 1 < count:
                out('// control continues into bytes that could not be decoded', [tail.pc], depth)
            n += 1

    emitted_labels = set()
    explicit_in, _ = liveness(function, rust_abi=rust_abi, explicit=True)
    arguments = _arguments(explicit_in.get(blocks[0].start, ()))
    name = function.display_name
    out('// Generated from machine code. Names are generated; this is not the original source.')
    out(f'u64 {name}({", ".join("u64 " + a for a in arguments)})', [function.start])
    out('{', ())
    for declaration in lifter.declarations():
        out(declaration, (), 1)
    emit(0, count - 1, 1, frozenset())
    out('}', ())
    structured = bool(conditionals or accepted_loops)
    issues = [f'bytes not decoded: {g["start"]}..{g["end"]} ({g["reason"]})' for g in function.gaps]
    return Pseudocode('\n'.join(lines), line_map, 'structured' if structured else 'labels', issues)


def _nested(a, b):
    """True when two inclusive intervals are disjoint or one contains the other."""
    if a[1] < b[0] or b[1] < a[0]:
        return True
    return (a[0] <= b[0] and b[1] <= a[1]) or (b[0] <= a[0] and a[1] <= b[1])


def _reaches(blocks, position, head, tail):
    """True when `tail` can be reached from `head` without leaving blocks head..tail.

    Only then is the backward jump a loop. Otherwise the tail is a block the
    compiler placed later (often error handling) that jumps back up.
    """
    seen, work = {head}, [head]
    while work:
        n = work.pop()
        if n == tail:
            return True
        for successor in blocks[n].successors:
            index = position[successor]
            if head <= index <= tail and index not in seen:
                seen.add(index)
                work.append(index)
    return False


def _outside_entries(blocks, region, position, head):
    """Blocks outside `region` (other than `head`) that jump into it."""
    entries = []
    for n in range(region[0], region[1] + 1):
        for pred in blocks[n].predecessors:
            index = position[pred]
            if not region[0] <= index <= region[1] and index != head:
                entries.append(index)
    return entries


def _arguments(live_at_entry):
    highest = 0
    for number, register in enumerate(ARGUMENTS, 1):
        if register in live_at_entry:
            highest = number
    return list(ARGUMENTS[:highest])
