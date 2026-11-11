"""Conservative expression DAG: loads remain scheduled statements, never inline."""
from collections import Counter
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from .liveness import live_values

PURE={'const','add','sub','and','or','xor','not','extract','insert','zext','trunc','sext','eq','ult','slt','parity','shl','shr','sar','shift_cf','ite','assemble_le'}


def simplify(function,*,budget):
    if function.mode=='machine_fallback':return function
    function.expressions={};function.live_values=[]
    try:
        live=live_values(function,budget=budget);function.live_values=sorted(live)
        full=live_values(function,budget=budget,full_state=True) if function.presentation else live
        for ident,value in function.values.items():
            if ident not in live:continue
            budget.take('go_rewrite_steps');budget.take('go_nodes')
            operands=list(value.get('operands',[]));kind=value['kind']
            # Preserve final operand order, including repeated arguments.
            op='alias' if kind=='definition' and len(operands)==1 and not (value.get('detail') or {}).get('call_output') else kind
            if kind=='phi' and len(set(operands))==1 and operands[0]!=ident:op='alias'
            if (kind in PURE or (function.presentation and kind in ('definition','phi'))) and value.get('constant') is not None:
                op='const';operands=[]
                function.transformations.append(dict(rule='constant_fold',source_origins=[dict(pc=value.get('pc'),evidence=value.get('evidence'))],target_nodes=[ident],preconditions=['converged_fixed_width_value','all_actual_reads_retained']))
            function.expressions[ident]=dict(op=op,width=value['width'],args=operands,constant=value.get('constant'),
                detail=value.get('detail') or {},source_value=ident,pc=value.get('pc'),evidence=value.get('evidence'))
        for node in function.nodes:
            budget.take('go_rewrite_steps')
            if node.effects:continue
            outputs=list(node.data.get('outputs',{}).values())
            reason='dead_pure' if outputs and not any(v in live for v in outputs) else 'expression_definition'
            if reason=='dead_pure' and any(v in full for v in outputs):reason='machine_checkpoint'
            if node.kind in ('set_register','set_flag','nop'):
                node.data['suppressed']=reason
                function.transformations.append(dict(rule=reason,source_origins=list(node.origins),target_nodes=list(outputs),
                    preconditions=['pure_effect','final_ordered_operands','loads_materialized_separately']))
        # A single-use DAG is expanded by the renderer under depth/work bounds.
        function.uses=dict(Counter(a for e in function.expressions.values() for a in e['args']))
    except AdvancedLimit as exc:return function.fallback(str(exc))
    return function
