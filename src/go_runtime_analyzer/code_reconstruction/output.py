"""Pure, explicit projections of admitted artifacts and exclusive JSON output.

Expression IDs are traversal-stable DAG references, scoped to this report.
Machine instruction/effect IDs are scoped to their owning function; dataflow
IDs additionally require the retained attempt/revision. No input reader or
analysis budget is consulted by this module.
"""
import json
from dataclasses import asdict
from .instruction_ir.models import Expr


_ADDRESSES = frozenset(('address', 'pc', 'entry_pc', 'module_address', 'start', 'end',
    'end_address_upper_bound', 'source_block', 'destination_block', 'instruction',
    'target', 'possible_continuation', 'instruction_pc', 'block', 'predecessor',
    'raw_pc', 'lookup_pc', 'sp', 'fp', 'argp', 'varp', 'return_address_at', 'return_pc',
    'stackmap_pc', 'call_pc', 'slot_address', 'goroutine_address', 'funcval_address',
    'raw_target', 'type_word', 'itab_address', 'source_address', 'target_address',
    'header', 'exit', 'join', 'rip', 'rsp', 'definition_pc', 'fallthrough',
    'then_block', 'else_block', 'body'))
_PC_LISTS = frozenset(('pcs', 'instructions', 'unreachable_instructions', 'excluded_instructions', 'blocks', 'use_pcs'))
_PC_MAPS = frozenset(('block_inputs', 'block_outputs', 'observed_states', 'block_updates', 'call_targets'))
_IDENTITIES = frozenset(('identity', 'caller', 'callee_identity', 'summary_identity', 'function', 'frame_identity'))
_TYPE_IDENTITIES = frozenset(('type_id', 'type_address', 'target_type', 'interface_type', 'concrete_type', 'field_type', 'owner_type', 'interface', 'concrete'))


def _hex(value):
    return hex(value) if type(value) is int else value


def function_id(key):
    return f'fn_{"none" if key[0] is None else format(key[0],"x")}_{key[1]}'


def _plain(value, name=''):
    """Normalize already-public plain data, preserving scalar and offset numbers."""
    if isinstance(value, dict):
        if name in ('dominators', 'loops'):return {_hex(k):[_hex(v) for v in vs] for k,vs in value.items()}
        if any(not isinstance(k, (str, int)) for k in value):
            return [dict(key=_plain(k), value=_plain(v)) for k,v in value.items()]
        return {(_hex(k) if name in _PC_MAPS else str(k)): _plain(v, str(k))
                for k,v in value.items()}
    if isinstance(value, (list, tuple)):
        if name == 'identities':return [_plain(v, 'identity') for v in value]
        if name == 'root_id' and len(value)==6:
            return [_plain(value[0]),_hex(value[1]),value[2],_hex(value[3]),
                    _plain(value[4],'identity'),_hex(value[5])]
        if name in _IDENTITIES and len(value)==2 and (value[0] is None or type(value[0]) is int):
            return [_hex(value[0]), _plain(value[1])]
        if name in _TYPE_IDENTITIES and len(value)==2:
            return [_hex(v) for v in value]
        if name == 'code_ranges': return [[_hex(a),_hex(b)] for a,b in value]
        if name in _PC_LISTS and all(type(v) is int for v in value):return [_hex(v) for v in value]
        return [_plain(v) for v in value]
    if value is None or isinstance(value, (str, bool, float, int)):
        return _hex(value) if name in _ADDRESSES else value
    raise TypeError(f'non-public value in code report: {type(value).__name__}')


class _Expressions:
    def __init__(self):
        self.ids = {}
        self.nodes = {}

    def reference(self, root):
        if root is None:return None
        pending = []
        def admit(expr):
            key = id(expr)
            if key not in self.ids:
                self.ids[key] = 'expr_'+str(len(self.ids))
                pending.append(expr)
            return self.ids[key]
        result = admit(root)
        while pending:
            expr = pending.pop()
            self.nodes[self.ids[id(expr)]] = dict(op=expr.op, width=expr.width,
                args=[admit(child) for child in expr.args], value=expr.value, name=expr.name)
        return result

    def project(self, value):
        if isinstance(value, Expr):return dict(expression_ref=self.reference(value))
        if isinstance(value, dict):return {k:self.project(v) for k,v in value.items()}
        if isinstance(value, (tuple,list)):return [self.project(v) for v in value]
        return value


def _summary(summary, expressions):
    if summary is None:return None
    return dict(identity=summary.identity, revision=summary.revision, issues=summary.issues,
        registers={k:expressions.reference(v) for k,v in summary.registers.items()},
        writes=[dict(address_ref=expressions.reference(a), value_ref=expressions.reference(v),width=w)
                for a,v,w in summary.writes], memory_unknown=summary.memory_unknown,
        normal_stack=summary.normal_stack, stored_input_registers=summary.stored_input_registers,
        status=summary.status)


def _ir(ir, expressions):
    if ir is None:return None
    instructions=[]
    for ins in ir.instructions:
        effects=[dict(id=f'op_{ins.pc:x}_{j}',ordinal=j,kind=e.kind,target=e.target,
            expression_ref=expressions.reference(e.expr),address_ref=expressions.reference(e.address),
            width=e.width,extra=expressions.project(e.extra)) for j,e in enumerate(ins.effects)]
        instructions.append(dict(id=f'ins_{ins.pc:x}',pc=ins.pc,size=ins.size,mnemonic=ins.mnemonic,
            effects=effects,noop_id=f'op_{ins.pc:x}_nop' if not effects else None,evidence=ins.evidence,
            supported=ins.supported,reason=ins.reason,assumptions=ins.assumptions))
    return dict(identity=ir.identity,function=ir.function,instructions=instructions,blocks=ir.blocks,
        edges=ir.edges,status=ir.status.to_dict(),excluded_instructions=ir.excluded_instructions,
        source_status=ir.source_status,call_targets=ir.call_targets)


def _function(code, expressions, budget):
    # Explicit boundary: metadata, context ownership and private caches never escape.
    row={name:getattr(code,name) for name in ('module_address','function','code_evidence',
        'anchor_status','structured_complete','processing_complete','issues','unexplored_instructions',
        'unexplored_targets','unreachable_instructions','cfg_closed','budget_events',
        'runtime_observations','indirect_targets','source_map','failures')}
    kept_attempts=[a for j,a in enumerate(code.dataflow_attempts) if a is code.dataflow or j == 0]
    row.update(id=function_id(code.key),identity=code.key,budget=budget.function_report(code.key),
        instructions=[dict(i.to_dict(),id=f'ins_{i.address:x}') for i in code.instructions],
        blocks=[dict(b.to_dict(),id=f'block_{b.start:x}') for b in code.blocks],
        edges=[dict(e.to_dict(),index=j) for j,e in enumerate(code.edges)],
        calls=[dict(c.to_dict(),id=f'call_{c.address:x}_{j}') for j,c in enumerate(code.calls)],
        fragments=[dict(index=j,address=f.address,file_offset=f.file_offset,size=len(f.data),bytes_hex=f.data.hex())
                   for j,f in enumerate(code.fragments)],
        gaps=[dict(start=g.start,end=g.end,reason=g.reason,errno=g.errno) for g in code.gaps],
        ir=_ir(code.ir,expressions),
        dataflow=None if code.dataflow is None else code.dataflow.to_dict(),
        canonical_attempt=next((j for j,a in enumerate(kept_attempts) if a is code.dataflow),None),
        dataflow_attempts=[dict(attempt=j,**a.to_dict()) for j,a in enumerate(kept_attempts)],
        signature=None if code.signature is None else code.signature.to_dict(),
        summary=_summary(code.summary,expressions),
        pseudocode=None if code.pseudocode is None else code.pseudocode.to_dict(),
        expression_status=None if code.expression_status is None else code.expression_status.to_dict())
    return row


def code_report_dict(report):
    expressions = _Expressions()
    functions = [_function(code,expressions,report.budget) for code in report.functions]
    calls = report.call_analysis
    call_analysis = None if calls is None else dict(
        identities=[dict(identity=key,function_id=function_id(key)) for key in calls.identities],
        revision=calls.revision,converged=calls.converged,issues=calls.issues,
        signatures=None if calls.signatures is None else calls.signatures.to_dict(),
        summaries=[dict(function_id=function_id(key),summary=_summary(value,expressions)) for key,value in calls.summaries.items()],
        analysis_counts=[dict(identity=key,count=value) for key,value in calls.analysis_counts.items()],
        call_context=calls.call_context,
        helper_proofs=[dict(identity=key[0],pc=key[1],proof=value) for key,value in calls.helper_proofs.items()])
    known={code.key for code in report.functions}
    graph=[]
    for code in report.functions:
        for j,call in enumerate(code.calls):
            target=None if call.callee is None else (call.callee['module_address'],call.callee['index'])
            graph.append(dict(caller_id=function_id(code.key),call_id=f'call_{call.address:x}_{j}',
                call_pc=call.address,callee_id=function_id(target) if target in known else None,
                target=call.target,status=call.status,reason=call.reason,kind=call.kind))
    return _plain(dict(go_version=report.go_version,status=report.status,input_status=report.input_status,
        functions=functions,budget=report.budget.to_dict(),evidence=report.evidence,
        call_analysis=call_analysis,call_graph=graph,
        observations=None if report.observations is None else report.observations.to_dict(),
        expressions=expressions.nodes,stages=report.stages,issues=report.issues,failures=report.failures,
        original_source=False,execution_history=False,executable_source=False))


def save_code_report(report, path) -> None:
    """Create a new UTF-8 JSON file; preserve existing files and propagate I/O errors."""
    with open(path, 'x', encoding='utf-8') as stream:
        json.dump(report.to_dict(), stream, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
