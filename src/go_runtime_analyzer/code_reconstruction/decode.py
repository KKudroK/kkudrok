"""Validate existing metadata, then decode reachable amd64 bytes once.

The instruction adapter and reachable traversal follow Go1.26's focused
control_flow/instructions.py and decode.py. No original pipeline is imported.
"""
from bisect import bisect_right
from collections import deque

import capstone as cs
from capstone import x86_const as x

from go_runtime_analyzer.memory_input.models import MemoryGap
from go_runtime_analyzer.runtime_metadata.functions import _code_ranges
from go_runtime_analyzer.runtime_metadata.moduledata import text_address
from go_runtime_analyzer.runtime_metadata.profiles import select_profile

from .models import FunctionCode, Instruction


class InstructionDecoder:
    def __init__(self):
        self.engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.engine.detail = True
        self.unsupported = {getattr(x, 'X86_INS_'+name) for name in (
            'LCALL', 'LJMP', 'RETF', 'RETFQ', 'IRET', 'IRETD', 'IRETQ',
            'SYSCALL', 'SYSRET', 'SYSENTER', 'SYSEXIT', 'INT', 'INT1', 'INTO',
            'RSM', 'VMCALL', 'VMLAUNCH', 'VMRESUME', 'VMMCALL', 'VMRUN',
            'XBEGIN', 'XABORT', 'XEND') if hasattr(x, 'X86_INS_'+name)}
        self.traps = {getattr(x, 'X86_INS_'+name) for name in ('INT3', 'UD0', 'UD1', 'UD2', 'HLT')
                      if hasattr(x, 'X86_INS_'+name)}
        self.loops = {x.X86_INS_LOOP, x.X86_INS_LOOPE, x.X86_INS_LOOPNE}

    def decode(self, raw, address):
        # Capstone count=0 means unlimited; each admitted attempt decodes one.
        return next(self.engine.disasm(raw, address, count=1), None)

    def describe(self, insn, provenance):
        groups = set(insn.groups)
        kind, reason = 'sequential', None
        if insn.id in self.unsupported:
            kind, reason = 'unsupported', 'unsupported_control_transfer'
        elif insn.id in self.traps:
            kind = 'trap'
        elif insn.id == x.X86_INS_CALL:
            kind = 'call'
        elif insn.id == x.X86_INS_JMP:
            kind = 'jump'
        elif cs.CS_GRP_JUMP in groups or insn.id in self.loops:
            kind = 'conditional'
        elif insn.id == x.X86_INS_RET:
            kind = 'return'
        elif groups.intersection({cs.CS_GRP_CALL, cs.CS_GRP_RET, cs.CS_GRP_IRET,
                                  cs.CS_GRP_INT, cs.CS_GRP_BRANCH_RELATIVE}):
            kind, reason = 'unsupported', 'unsupported_control_transfer'
        operands = []
        for op in insn.operands:
            item = dict(size=op.size, access_bits=op.access,
                        access_status='backend_reported' if op.access else 'unspecified',
                        read=bool(op.access & cs.CS_AC_READ), write=bool(op.access & cs.CS_AC_WRITE))
            if op.type == x.X86_OP_REG:
                item.update(kind='register', register=insn.reg_name(op.reg), register_id=op.reg)
            elif op.type == x.X86_OP_IMM:
                item.update(kind='immediate', immediate=op.imm)
            elif op.type == x.X86_OP_MEM:
                m = op.mem
                item.update(kind='memory', role='address_expression' if insn.id == x.X86_INS_LEA else 'memory_operand',
                            memory=dict(segment=insn.reg_name(m.segment), base=insn.reg_name(m.base),
                                        index=insn.reg_name(m.index), scale=m.scale, displacement=m.disp))
            else:
                item.update(kind='unknown', operand_type=op.type)
            operands.append(item)
        target = None
        if kind in ('call', 'jump', 'conditional') and operands and operands[0]['kind'] == 'immediate':
            # Preserve the raw signed immediate while interpreting branch PCs as uint64.
            value = operands[0]['immediate']
            if -(1 << 63) <= value < (1 << 64):
                target = value & ((1 << 64)-1)
        status = 'backend_reported'
        try:
            reads, writes = insn.regs_access()
            reads, writes = [insn.reg_name(r) for r in reads], [insn.reg_name(r) for r in writes]
        except cs.CsError:
            reads, writes, status = None, None, 'unavailable'
        return Instruction(insn.address, insn.size, bytes(insn.bytes).hex(), insn.mnemonic,
            insn.op_str, insn.id, [insn.group_name(g) for g in sorted(groups)], operands,
            reads, writes, dict(eflags=insn.eflags, fpu_flags=insn.fpu_flags,
                                interpretation='backend_union_flags'), kind, target,
            provenance, access_status=status, reason=reason)


def _covered(ranges, start, end, flags=0):
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= 1 << 64:
        return False
    for region in ranges:
        if region.start <= start < region.end and region.flags & flags == flags:
            start = min(end, region.end)
            if start == end:
                return True
    return False


def _authorize(ctx, module, function):
    """Check existing observations only; never recover metadata a second time."""
    prepared, metadata = ctx.prepared, ctx.runtime.metadata
    profile = select_profile(prepared.routing)
    image = next((image for image in prepared.images.images
                  if image.image_id == prepared.routing.image_id), None)
    if (profile is None or image is None or metadata.image_id != image.image_id
            or prepared.memory.architecture != 'x86_64'):
        return 'selected image or amd64 metadata profile unavailable'
    header = module.header
    required = ('pcHeader', 'slice:ftab', 'slice:pclntable', 'table:pclntable',
                'ftab_link', 'ftab_count', 'ftab_storage', 'text')
    if (header.validation == 'invalid' or module.validation == 'invalid'
            or 'invalid' in module.checks.values()
            or any(module.checks.get(key) != 'pass' for key in required)):
        return 'module/pcHeader/ftab/text prerequisites unavailable or contradictory'
    if (not _covered(image.load_ranges, header.address, header.address+profile.header_size)
            or type(module.address) is not int
            or not _covered(image.load_ranges, module.address,
                            module.address+profile.module_offsets['textsectmap']+profile.slice_size)):
        return 'module or pcHeader outside selected image'
    pointer = module.scalars.get('pcHeader')
    if (pointer is None or pointer.value != header.address
            or pointer.address != module.address+profile.module_offsets['pcHeader']):
        return 'module pcHeader ownership mismatch'
    count, index = header.nfunc, function.index
    if type(count) is not int or type(index) is not int or not 0 <= index < count:
        return 'function index outside pcHeader function table'
    ftab, pcln = module.slices['ftab'], module.slices['pclntable']
    base, length = pcln.data.value, pcln.length.value
    if (type(base) is not int or type(length) is not int or length < count*8+4
            or ftab.data.value != base or ftab.length.value != count+1
            or header.table_offsets.get('pclnOffset') is None
            or base != header.address+header.table_offsets['pclnOffset']
            or not _covered(image.load_ranges, base, base+length)):
        return 'ftab/pclntable ownership or bounds mismatch'
    expected = {'ftab.entryOff': base+index*8, 'ftab.funcoff': base+index*8+4,
                'ftab.nextEntryOff': base+(index+1)*8}
    values = {}
    for key, address in expected.items():
        observation = function.fields.get(key)
        if (observation is None or observation.address != address
                or type(observation.value) is not int or not 0 <= observation.value < 1 << 32):
            return f'{key} missing or outside owned ftab'
        values[key] = observation.value
    offset = values['ftab.funcoff']
    if (offset % 4 or offset < count*8+4 or offset+profile.func_size > length
            or function.metadata_address != base+offset):
        return '_func address or offset outside pclntable bounds'
    observation = function.fields.get('entryOff')
    if (observation is None or observation.address != function.metadata_address
            or observation.value != values['ftab.entryOff']):
        return '_func entry mismatch with ftab'
    entry, following = values['ftab.entryOff'], values['ftab.nextEntryOff']
    if entry > following:
        return 'ftab entry order mismatch'
    # Match recover_functions: a missing word cannot erase the last known
    # predecessor. Name-only validation failures do not invalidate code bounds.
    for prior_index in range(index-1, -1, -1):
        matches = ctx.functions.get((module.address, prior_index), ())
        if len(matches) != 1:
            continue
        prior = matches[0][1].fields.get('ftab.entryOff')
        if (prior is None or type(prior.value) is not int
                or prior.address != base+prior_index*8):
            continue
        if prior.value > entry:
            return 'ftab entry order mismatch with known predecessor'
        break
    try:
        ranges = _code_ranges(module, entry, following)
        if (function.entry_address != text_address(module, entry, terminal=True)
                or function.end_address_upper_bound != text_address(module, following, terminal=True)
                or function.code_ranges != ranges):
            return 'function entry/end/ranges disagree with text mapping'
    except ValueError as exc:
        return str(exc)
    for start, end in ranges:
        if (not _covered(image.load_ranges, start, end, 1)
                or not _covered(prepared.memory.mappings, start, end, 1)):
            return 'function range outside selected image executable loads/mappings'
    return None


def _read_code(ctx, code):
    memory, budget = ctx.prepared.memory, ctx.budget
    for start, end in code.function['code_ranges']:
        cursor = start
        while cursor < end:
            amount = min(end-cursor, memory.max_read_size, 64 << 10,
                         budget.remaining('read_bytes'))
            if not amount:
                budget.consume('read_bytes', 1)
                code.gaps.append(MemoryGap(cursor, end, 'code_read_budget'))
                break
            if not budget.consume('read_bytes', amount):
                break
            result = memory.read_va_partial(cursor, amount)
            code.fragments.extend(result.fragments)
            code.gaps.extend(result.gaps)
            cursor += amount
    code.code_evidence.update(
        requested_bytes=sum(end-start for start,end in code.function['code_ranges']),
        captured_bytes=sum(len(fragment.data) for fragment in code.fragments),
        gaps=[dict(start=gap.start,end=gap.end,reason=gap.reason,errno=gap.errno) for gap in code.gaps])


def _window(code, starts, address):
    """Join adjacent captured bytes within one text section, at most 15 bytes."""
    stop = next(end for start,end in code.function['code_ranges'] if start <= address < end)
    index = bisect_right(starts, address)-1
    raw, provenance, cursor = bytearray(), [], address
    while 0 <= index < len(code.fragments) and len(raw) < 15 and cursor < stop:
        fragment = code.fragments[index]
        offset = cursor-fragment.address
        if not 0 <= offset < len(fragment.data):
            break
        size = min(15-len(raw),len(fragment.data)-offset,stop-cursor)
        raw.extend(fragment.data[offset:offset+size])
        provenance.append(dict(fragment_index=index,offset=offset,size=size,
                               file_offset=fragment.file_offset+offset))
        cursor += size
        index += 1
    return bytes(raw), provenance


def _decode_reachable(ctx, code):
    budget = ctx.budget.for_function(code.key)
    starts = [fragment.address for fragment in code.fragments]
    queue, scheduled, owned, records = deque(), set(), {}, {}
    decoder = InstructionDecoder()

    def problem(pc, reason, **details):
        code.unexplored_instructions.append(dict(pc=pc,reason=reason,**details))
        if reason not in code.issues:
            code.issues.append(reason)

    def schedule(pc, *, fallthrough=False):
        if pc is None or pc in scheduled or not any(a <= pc < b for a,b in code.function['code_ranges']):
            return
        scheduled.add(pc)
        (queue.appendleft if fallthrough else queue.append)(pc)

    entry = code.function['entry_pc']
    schedule(entry)
    if not queue:
        problem(entry,'entry has no code range')
    while queue:
        pc = queue.popleft()
        if pc in owned:
            if owned[pc] != pc:
                problem(pc,'target_inside_instruction',instruction_pc=owned[pc])
            continue
        raw, provenance = _window(code,starts,pc)
        if not raw:
            problem(pc,'missing_entry_bytes' if pc == entry else 'missing_code_bytes')
            continue
        if not budget.consume('instructions',1):
            for pending in (pc,*queue):
                problem(pending,**budget.last_failure)
            break
        insn = decoder.decode(raw,pc)
        if insn is None:
            problem(pc,'decode_stopped',available_bytes=len(raw))
            continue
        if insn.address != pc or not 1 <= insn.size <= len(raw) or bytes(insn.bytes) != raw[:insn.size]:
            problem(pc,'decoder_disagreement')
            continue
        conflict = next((owned[address] for address in range(pc,pc+insn.size) if address in owned),None)
        if conflict is not None:
            problem(pc,'overlapping_instruction',instruction_pc=conflict)
            continue
        proof, remaining = [], insn.size
        for fragment in provenance:
            amount = min(remaining,fragment['size'])
            proof.append(dict(fragment,size=amount))
            remaining -= amount
            if not remaining:
                break
        instruction = decoder.describe(insn,proof)
        records[pc] = instruction
        for address in range(pc,instruction.end):
            owned[address] = pc
        if instruction.control in ('jump','conditional'):
            schedule(instruction.target)
        # Prioritize fallthrough when a branch points inside a later instruction.
        if instruction.control in ('sequential','conditional','call'):
            schedule(instruction.end,fallthrough=True)
    code.instructions = [records[pc] for pc in sorted(records)]
    code.structured_complete = code.processing_complete = bool(records) and not code.unexplored_instructions


def decode_function(ctx, function_id):
    """Return one canonical function record, preserving rejected identities too."""
    memory = ctx.prepared.memory
    memory.verify_unchanged()
    if ctx.runtime.source_memory is not memory:
        raise ValueError('runtime report no longer belongs to this PreparedInput')
    identity = tuple(function_id)
    if len(identity) != 2:
        raise ValueError('function identity must be (module address, index)')
    if identity in ctx.decoded:
        return ctx.decoded[identity]
    matches = ctx.functions.get(identity,())
    module, function = matches[0] if len(matches) == 1 else (None,None)
    code = FunctionCode(identity[0],dict(index=identity[1],name=function.name if function else None,
        entry_pc=function.entry_address if function else None,
        end_address_upper_bound=function.end_address_upper_bound if function else None,
        code_ranges=list(function.code_ranges) if function else []),function)
    ctx.decoded[identity] = code
    reason = _authorize(ctx,module,function) if function is not None else 'function identity unavailable or ambiguous'
    if reason:
        code.issues.append(reason)
    elif not ctx.budget.consume('functions',1):
        code.issues.append('functions budget exhausted')
    else:
        code.anchor_status = 'accepted'
        _read_code(ctx,code)
        _decode_reachable(ctx,code)
    memory.verify_unchanged()
    ctx.decoded[identity] = code
    return code
