"""Build ordered statements from explicit final effect bindings, never union deps."""
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from .models import GoFunction,GoNode


def build_function(ir,df,*,budget):
    if ir.identity!=df.identity or ir.session_token!=df.session_token:raise ValueError('Go builder input/session mismatch')
    result=GoFunction(ir.identity,ir.session_token,df.revision,ir.function['name'],ir.function['entry_pc'])
    budget.take('preflight',len(ir.instructions)+len(ir.blocks)+len(ir.edges)+len(df.values)+len(df.effect_bindings))
    budget.take('preflight',sum(max(1,len(i.effects)) for i in ir.instructions))
    result.source_status=budget.copy(ir.source_status)
    result.source_cfg=budget.copy(dict(blocks=ir.blocks,edges=ir.edges));result.presentation_cfg=budget.copy(result.source_cfg)
    result.status.convergence=df.status.convergence
    if ir.source_status.get('budget_events'):return result.fallback('cfg_budget_exceeded')
    if df.status.convergence is not True:
        return result.fallback('dataflow_not_converged' if df.iterations else 'dataflow_not_started')
    partial=call_only_partial(ir,df,budget)
    if not (ir.status.processing and df.status.processing) and not partial:return result.fallback('incomplete_instruction_or_control_flow')
    if not df.bindings_status.complete and not partial:return result.fallback('incomplete_effect_or_phi_bindings')
    active=set(df.block_inputs);instructions={i.pc:i for i in ir.instructions}
    if any(pc not in instructions for b in ir.blocks for pc in b['instructions']):return result.fallback('missing_selected_instruction')
    expected={(pc,j) for b in ir.blocks if b['start'] in active for pc in b['instructions'] if pc in instructions for j in range(len(instructions[pc].effects))}
    if not expected<=set(df.effect_bindings):return result.fallback('missing_effect_binding')
    for pc,ordinal in expected:
        budget.take('binding_check');binding=df.effect_bindings[pc,ordinal];effect=instructions[pc].effects[ordinal]
        if binding['pc']!=pc or binding['ordinal']!=ordinal or binding['kind']!=effect.kind:return result.fallback('conflicting_effect_binding')
        refs=[binding.get('expression'),binding.get('address')]+list(binding.get('outputs',{}).values())+binding.get('loads',[])
        if any(v is not None and v not in df.values for v in refs):return result.fallback('missing_binding_value')
    if not phi_owners_valid(ir,df,budget):return result.fallback('conflicting_phi_owner')
    if any(v['kind']=='phi' and v['id'] not in df.phi_inputs for v in df.values.values()):return result.fallback('missing_phi_binding')
    if any(child not in df.values for value in df.values.values() for child in value.get('operands',[])):return result.fallback('missing_value_child')
    try:
        # Canonical SSA facts are read-only inputs to every presentation pass.
        # Preflight/validation already charge their traversal; do not clone the DAG.
        result.values=df.values
        result.phi_inputs=df.phi_inputs;result.pruned_edges=df.pruned_edges
        for block in ir.blocks:
            if block['start'] not in active:
                result.omitted.append(dict(block=block['start'],reason='not_reached_by_final_dataflow'));continue
            for pc in block['instructions']:
                ins=instructions[pc];bindings=[df.effect_bindings[pc,j] for j in range(len(ins.effects))]
                # Do not hoist a newly encountered faultable read over a prior
                # committed effect. Such shapes retain the explicit machine IR.
                seen_loads=set();committed=False
                for binding in bindings:
                    if committed and set(binding['loads'])-seen_loads:return result.fallback('intra_instruction_memory_order_unmodeled')
                    seen_loads.update(binding['loads'])
                    if binding['kind'] in ('write_memory','call','call_resume','barrier'):committed=True
                origins=[dict(pc=pc,ordinal=b['ordinal'],evidence=ins.evidence) for b in bindings]
                # Materialize all real IR load events before any instruction commit.
                loads=list(dict.fromkeys(v for b in bindings for v in b['loads']))
                for ident in loads:
                    budget.take('go_nodes');v=df.values[ident]
                    result.nodes.append(GoNode('load','load_'+ident,v['width'],children=list(v['operands'][:1]),
                        origins=budget.copy(origins),effects=['memory_read'],data=dict(value=ident,pc=pc,block=block['start'])))
                for b in bindings:
                    budget.take('go_nodes');kind=b['kind'];children=[v for v in (b['expression'],b['address']) if v is not None]
                    effects=[] if kind in ('set_register','set_flag','nop') else [kind]
                    budget.take('binding_fields',len(b)+2)
                    result.nodes.append(GoNode(kind,f'op_{pc:x}_{b["ordinal"]}',b['width'],children=children,
                        origins=[dict(pc=pc,ordinal=b['ordinal'],evidence=ins.evidence)],effects=effects,data=dict(b,block=block['start'],mnemonic=ins.mnemonic)))
                if not bindings:
                    budget.take('go_nodes');result.nodes.append(GoNode('nop',f'op_{pc:x}_nop',origins=[dict(pc=pc,ordinal=-1,evidence=ins.evidence)],data=dict(pc=pc,block=block['start'])))
        result.status.processing=ir.status.processing and df.status.processing;result.status.coverage=ir.status.coverage and df.status.coverage
    except AdvancedLimit as exc:return result.fallback(str(exc))
    return result


def call_only_partial(ir,df,budget):
    """Prove presentation eligibility without repairing canonical closure/status."""
    source=ir.source_status
    if not source.get('structured_complete') or not source.get('processing_complete'):return False
    if source.get('budget_events') or source.get('unexplored_instructions') or source.get('unexplored_targets'):return False
    if df.status.convergence is not True or df.status.issues or not df.bindings_status.coverage or df.bindings_status.issues:return False
    if set(ir.status.issues)-{'cfg_boundary_incomplete'}:return False
    pcs={i.pc for i in ir.instructions};blocks={b['start'] for b in ir.blocks}
    if pcs!={pc for b in ir.blocks for pc in b['instructions']}:return False
    calls={i.pc for i in ir.instructions if any(e.kind=='call' for e in i.effects)}
    failed=False
    for edge in ir.edges:
        budget.take('eligibility')
        if edge['kind']=='call':
            if edge['instruction'] not in calls:return False
            failed |= edge['status']!='resolved'
        elif edge['kind'] in ('return','trap'):
            if edge['status']!='resolved':return False
        elif edge['status']!='resolved' or edge['destination_block'] not in blocks:return False
    if not failed:return False
    return failed and phi_owners_valid(ir,df,budget)


def phi_owners_valid(ir,df,budget):
    for ident,incoming in df.phi_inputs.items():
        for row in incoming:
            budget.take('eligibility')
            if row['value'] not in df.values:return False
            value=df.values.get(ident,{})
            ops=value.get('operands',[]);ordinal=row.get('operand_index',-1)
            if ordinal<0 or ordinal>=len(ops) or ops[ordinal]!=row['value']:return False
            if row['kind']=='entry_seed':
                if row.get('predecessor') is not None or row.get('edge') is not None or value.get('pc')!=ir.function['entry_pc']:return False
            elif row['kind']=='edge':
                edge=row['edge']
                if edge not in ir.edges or edge['kind'] in ('call','return','trap') or edge['source_block']!=row['predecessor'] or edge['destination_block']!=value.get('pc'):return False
            else:return False
    return True
