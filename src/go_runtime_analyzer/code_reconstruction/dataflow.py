"""Run the original byte-memory/SSA solver without reading captured values."""
from .ir import _owned, _call_targets
from .data_flow import analyze_function
from .data_flow.solver import validate_contract


def solve_function(ctx, code, *, summaries=None, observe_pcs=()):
    _owned(ctx, code)
    if code.ir is None:
        raise ValueError('lift this canonical FunctionCode before solving')
    validate_contract(code.ir, summaries=summaries)
    if code.dataflow is not None and summaries is None and not observe_pcs:
        return code
    if len(code.dataflow_attempts) >= 1 + ctx.budget.limits.max_summary_updates:
        reason = 'dataflow_summary_updates_limit'
        if reason not in code.issues:
            code.issues.append(reason)
            code.budget_events.append(dict(stage='dataflow', reason=reason,
                                           limit=ctx.budget.limits.max_summary_updates))
        return code
    code.ir.call_targets = _call_targets(code)
    result = analyze_function(code.ir, budget=ctx.engine_for(code), summaries=summaries, observe_pcs=observe_pcs)
    code.dataflow_attempts.append(result)
    # A failed reanalysis cannot erase a previously converged set of facts.
    if code.dataflow is None or result.status.convergence or not code.dataflow.status.convergence:
        code.dataflow = result
    return code
