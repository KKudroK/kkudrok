"""Bounded interprocedural machine effects over canonical in-memory results."""
from dataclasses import dataclass, field
from go_runtime_analyzer.memory_input.errors import InputChangedError
from .analysis import AdvancedLimit
from .abi import normal_abi, resolve_signatures
from .ir import _owned, _call_targets, lift_function
from .dataflow import solve_function
from .call_context.effects import CallEffects
from .call_context.summaries import summarize
from go_runtime_analyzer.runtime_state.profiles import select_runtime_profile


def candidate_target(ctx, target):
    """Classify a separate candidate; never repair a canonical call or CFG edge."""
    if type(target) is not int or not 0 <= target < 1 << 64:
        return dict(status='unresolved', reason='invalid_machine_target', callee=None)
    owner, reason = (ctx._function_index.lookup(target) if ctx._function_index is not None
                     else (None, 'unknown_function_owner'))
    if reason is not None:
        return dict(status='unresolved', reason=reason, callee=None)
    if owner['entry_pc'] != target:
        return dict(status='unresolved', reason='interior_function_target', callee=None)
    key = owner['module_address'], owner['index']
    code = ctx.decoded.get(key)
    index = ctx._instruction_indexes.get(key)
    if code is None or code.anchor_status != 'accepted' or index is None:
        return dict(status='unresolved', reason='target_not_decoded', callee=None)
    boundary = index.boundary(target)
    if boundary != 'verified':
        return dict(status='unresolved', reason='target_'+boundary, callee=None)
    return dict(status='resolved', reason=None, callee=owner)


@dataclass
class CallAnalysis:
    identities: tuple
    revision: int = 0
    converged: bool = False
    issues: list = field(default_factory=list)
    signatures: object = None
    summaries: dict = field(default_factory=dict)
    analysis_counts: dict = field(default_factory=dict)
    call_context: list = field(default_factory=list)
    helper_proofs: dict = field(default_factory=dict)


def analyze_calls(ctx, functions):
    functions=tuple(functions)
    if len({code.key for code in functions}) != len(functions):
        raise ValueError('duplicate function identity')
    for code in functions:
        _owned(ctx,code)
    identities=tuple(code.key for code in functions)
    if ctx.call_analysis is not None:
        if ctx.call_analysis.identities != identities:
            raise ValueError('call analysis already bound to a different function set')
        return functions
    report=CallAnalysis(identities)
    ctx.call_analysis=report
    decision=select_runtime_profile(ctx.prepared)
    report.signatures=resolve_signatures(ctx,functions,decision=decision)
    abi={code.key for code in functions if normal_abi(ctx,code,decision=decision)}
    for code in functions:
        code.call_analysis=report;code.signature=report.signatures.records.get(code.key)
    if report.signatures.issues:
        report.issues.extend(report.signatures.issues)
    previous={}
    stopped=set()
    def stop(code, exc):
        reason=str(exc)
        stopped.add(code.key)
        if reason not in code.issues:code.issues.append(reason)
        report.issues.append(dict(identity=list(code.key),reason=reason))
    def retain_pair(code, summary):
        if summary.revision != code.dataflow.revision:
            code.dataflow=next(attempt for attempt in code.dataflow_attempts
                               if attempt.revision==summary.revision)
    try:
        # Initial local result is revision zero. Reanalysis never resets counters.
        for code in functions:
            try:
                lift_function(ctx,code);solve_function(ctx,code)
                previous[code.key]=summarize(code.ir,code.dataflow,code.key in abi,ctx.engine_for(code))
                report.summaries[code.key]=previous[code.key]
            except InputChangedError:
                raise
            except AdvancedLimit as exc:
                stop(code,exc)
                if ctx.budget.global_exhausted:raise
            except Exception as exc:
                ctx.prepared.memory.verify_unchanged()
                failure=dict(stage='local_semantics',reason=f'{type(exc).__name__}: {exc}')
                code.failures.append(failure)
                report.issues.append('function_semantics_failed')
        report.summaries=previous
        from .runtime_models import call_models
        models,proofs=call_models(ctx,functions,decision)
        report.helper_proofs=proofs
        changed_identities=set()
        for revision in range(1,min(4,ctx.budget.limits.max_summary_updates)+1):
            report.revision=revision
            report.summaries=dict(previous)
            updated=dict(previous);all_current=not stopped;unchanged=True
            next_changed=set()
            for code in functions:
                if code.key not in previous or code.key in stopped:
                    all_current=False
                    continue
                targets=_call_targets(code)
                if revision == 1:
                    needs_run=any(previous.get(t['identity']) is not None for t in targets.values()) or bool(models.get(code.key))
                else:
                    callees={t['identity'] for t in targets.values()}
                    needs_run=bool(callees & changed_identities)
                if not needs_run:
                    if code.dataflow is None or not code.dataflow.status.convergence:
                        all_current=False
                    continue
                budget=ctx.engine_for(code)
                stage='call_reanalysis'
                try:
                    budget.take('summary_nodes',len(code.calls)+1)
                    bindings={pc:previous.get(target['identity']) for pc,target in targets.items()}
                    effects=CallEffects(ctx._session_token,code.key,revision,bindings,models.get(code.key,{}))
                    count=len(code.dataflow_attempts)
                    solve_function(ctx,code,summaries=effects)
                    stage='call_summary'
                    if len(code.dataflow_attempts)==count or code.dataflow.revision!=revision or not code.dataflow.status.convergence:
                        all_current=False
                    if not all_current and code.dataflow.revision!=revision:
                        # Preserve the old report AND its matching summary revision.
                        updated[code.key]=previous[code.key]
                    else:
                        updated[code.key]=summarize(code.ir,code.dataflow,code.key in abi,budget)
                    report.summaries[code.key]=updated[code.key]
                    if updated[code.key].digest()!=previous[code.key].digest():
                        unchanged=False
                        next_changed.add(code.key)
                except InputChangedError:
                    raise
                except AdvancedLimit as exc:
                    stop(code,exc);all_current=False;unchanged=False;next_changed.add(code.key)
                    # Preserve the last matching pair; newer attempts stay as evidence.
                    retain_pair(code,updated[code.key])
                    if ctx.budget.global_exhausted:raise
                except Exception as exc:
                    ctx.prepared.memory.verify_unchanged()
                    code.failures.append(dict(stage=stage,reason=f'{type(exc).__name__}: {exc}'))
                    report.issues.append('function_'+stage+'_failed')
                    updated[code.key]=previous[code.key]
                    retain_pair(code,updated[code.key])
                    report.summaries[code.key]=updated[code.key]
                    stopped.add(code.key)
                    all_current=False

            changed_identities=next_changed
            report.summaries=updated
            if all_current and unchanged:
                report.converged=True;break
            previous=updated
            if not all_current:
                reason='retained_or_incomplete_dataflow_revision'
                if reason not in report.issues:report.issues.append(reason)
                if unchanged:break
        else:
            report.issues.append('summary_updates_limit')
    except AdvancedLimit as exc:
        report.issues.append(str(exc))
    finally:
        for code in functions:
            code.summary=report.summaries.get(code.key)
            report.analysis_counts[code.key]=len(code.dataflow_attempts)
            if code.dataflow is not None:
                for call in code.dataflow.calls:
                    report.call_context.append(dict(identity=list(code.key),dataflow_revision=code.dataflow.revision,**call))
    return functions
