"""Adapt canonical CFG results to the existing fixed-width IR engine."""
from .instruction_ir.lift import lift_function as _lift


def _owned(ctx, code):
    ctx.prepared.memory.verify_unchanged()
    if ctx.decoded.get(code.key) is not code or ctx.cfg.get(code.key) is not code:
        raise ValueError('IR requires the canonical CFG from this CodeContext')


def lift_function(ctx, code):
    _owned(ctx, code)
    if code.ir is None:
        code.ir = _lift(code, evidence=ctx.evidence, budget=ctx.engine_for(code))
    return code


def _call_targets(code):
    # Ownership alone does not authorize a summary: exact direct entry and a
    # verified decoded instruction boundary must agree with the lifted target.
    return {call.address: dict(identity=(call.callee['module_address'], call.callee['index']),
                               entry_pc=call.callee['entry_pc'])
            for call in code.calls if call.callee is not None and call.form == 'direct'
            and call.kind == 'call' and call.status == 'resolved'
            and call.target_kind == 'entry' and call.boundary_status == 'verified'
            and call.target == call.callee['entry_pc']}


def _exact_owner(ctx, pc):
    """Reuse the canonical metadata interval index, including overlap refusal."""
    if ctx._function_index is None:
        return None
    owner, reason = ctx._function_index.lookup(pc)
    if reason is not None or owner['entry_pc'] != pc:
        return None
    return owner['module_address'], owner['index']
