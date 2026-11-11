"""Code reconstruction APIs; no command-line entry point or implicit output."""
from .models import Block, CallSite, CodeBudget, CodeContext, CodeLimits, ControlEdge, FunctionCode, Instruction
from .decode import decode_function
from .cfg import build_cfg, reconcile_calls

__all__ = ['CodeBudget', 'CodeContext', 'CodeLimits', 'FunctionCode', 'Instruction',
           'decode_function', 'build_cfg', 'reconcile_calls', 'Block', 'ControlEdge', 'CallSite']

from .ir import lift_function
from .dataflow import solve_function
__all__ += ['lift_function', 'solve_function']

from .calls import analyze_calls
__all__ += ['analyze_calls']

from .observations import link_observations
__all__ += ['link_observations']

from .pseudocode import render_function
from .models import CodeRecoveryReport
from .output import save_code_report
from .analysis import StageStatus
from go_runtime_analyzer.memory_input.errors import InputChangedError

__all__ += ['render_function', 'recover_code', 'CodeRecoveryReport', 'save_code_report']


def recover_code(prepared, runtime_report, *, limits=None) -> CodeRecoveryReport:
    """Compose existing results once; retain failures without rerunning prior layers."""
    ctx = CodeContext(prepared, runtime_report, CodeBudget(limits or CodeLimits()))
    report = CodeRecoveryReport(prepared.routing.version, 'partial', runtime_report.status,
                                budget=ctx.budget, evidence=ctx.evidence.records,
                                source_runtime=runtime_report)
    observed = {tuple(frame['function']) for g in runtime_report.goroutines.records
                for frame in g.frames if frame.get('function') is not None}

    def priority(key):
        function = ctx.functions[key][0][1]
        return (key not in observed, not (function.name or '').startswith('main.'),
                function.entry_address if function.entry_address is not None else 1 << 64,
                key[1], key[0] if key[0] is not None else -1)

    def run(stage, worker, *args, code=None):
        try:
            return worker(*args)
        except InputChangedError:
            raise
        except Exception as exc:
            # Closed/changed input and ownership are session errors, not partial work.
            prepared.memory.verify_unchanged()
            if runtime_report.source_memory is not prepared.memory:
                raise ValueError('runtime report input ownership changed') from exc
            failure = dict(stage=stage, reason=f'{type(exc).__name__}: {exc}')
            (code.failures if code is not None else report.failures).append(failure)
        return None

    for key in sorted(ctx.functions, key=priority):
        code = run('decode', decode_function, ctx, key)
        if code is None:
            code = ctx.decoded.get(key)
            if code is None:
                matches = ctx.functions[key]
                f = matches[0][1] if len(matches) == 1 else None
                code = FunctionCode(key[0], dict(index=key[1], name=f.name if f else None,
                    entry_pc=f.entry_address if f else None,
                    end_address_upper_bound=f.end_address_upper_bound if f else None,
                    code_ranges=list(f.code_ranges) if f else []), f)
                ctx.decoded[key] = code
            code.failures.append(report.failures.pop())
        report.functions.append(code)
        run('cfg', build_cfg, ctx, code, code=code)
    reconcile_calls(ctx)
    canonical = tuple(code for code in report.functions if ctx.cfg.get(code.key) is code)
    run('call_analysis', analyze_calls, ctx, canonical)
    report.call_analysis = ctx.call_analysis
    run('observations', link_observations, ctx, canonical)
    report.observations = ctx.observations
    for code in canonical:
        if code.anchor_status != 'accepted' or code.function['entry_pc'] is None:
            code.expression_status = StageStatus(issues=['function_presentation_prerequisites_unavailable'])
        elif code.summary is not None and code.dataflow is not None and code.summary.revision != code.dataflow.revision:
            code.expression_status = StageStatus(issues=['matching_summary_revision_unavailable'])
        elif code.ir is not None and code.dataflow is not None:
            run('expression', render_function, ctx, code, code=code)
    prepared.memory.verify_unchanged()
    report.issues = list(ctx.budget.issues)
    if ctx.call_analysis is not None: report.issues.extend(ctx.call_analysis.issues)
    if ctx.observations is not None: report.issues.extend(ctx.observations.status.issues)
    codes = report.functions
    report.stages = dict(
        instructions=all(c.processing_complete for c in codes) and bool(codes),
        cfg=all(c.cfg_closed for c in codes) and bool(codes),
        ir=all(c.ir is not None and c.ir.status.complete for c in codes) and bool(codes),
        dataflow=all(c.dataflow is not None and c.dataflow.status.complete and c.dataflow.bindings_status.complete for c in codes) and bool(codes),
        calls=bool(ctx.call_analysis and ctx.call_analysis.converged and not ctx.call_analysis.issues),
        observations=bool(ctx.observations and ctx.observations.status.complete),
        expression=all(c.expression_status is not None and c.expression_status.complete for c in codes) and bool(codes))
    if report.failures or any(c.failures for c in codes): report.status = 'failed'
    elif not codes: report.status = 'unsupported' if runtime_report.status == 'unsupported' else 'partial'
    elif all(report.stages.values()) and runtime_report.status == 'complete': report.status = 'complete'
    return report
