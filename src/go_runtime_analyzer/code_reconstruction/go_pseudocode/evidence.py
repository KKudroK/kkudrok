"""Emit-time provenance closure over canonical instruction/effect/CFG identities."""
from collections import defaultdict
from go_runtime_analyzer.code_reconstruction.analysis import StageStatus


def connect(function,ir,df,*,budget):
    budget.take('source_map_prepass',len(function.nodes)+len(ir.instructions)+len(ir.edges)+len(function.line_map))
    nodes={n.id:n for n in function.nodes};byblock=defaultdict(list);by_pc=defaultdict(list);producer=defaultdict(set)
    for node in function.nodes:
        byblock[node.data.get('block')].append(node);by_pc[node.data.get('pc')].append(node)
        for value in node.data.get('outputs',{}).values():producer[value].add(node.id)
    instructions={i.pc:i for i in ir.instructions}
    budget.take('source_map_instruction_prepass',sum(len(b['instructions']) for b in ir.blocks))
    unavailable_pcs=({pc for b in ir.blocks for pc in b['instructions']}|{e['instruction'] for e in ir.edges})-instructions.keys()
    unavailable_lines=defaultdict(set)
    budget.take('source_map_effect_prepass',sum(max(1,len(i.effects)) for i in ir.instructions))
    control_edges=defaultdict(list)
    for i,e in enumerate(ir.edges):
        if e['kind'] in ('taken','fallthrough','not_taken'):control_edges[e['source_block']].append(i)
    effect_ids={f'op_{i.pc:x}_{j}' if j>=0 else f'op_{i.pc:x}_nop' for i in ir.instructions for j in (range(len(i.effects)) if i.effects else (-1,))}
    effect_lines=defaultdict(set);edge_lines=defaultdict(set);call_lines=defaultdict(set);terminal_lines=defaultdict(set)
    fallback=function.mode=='machine_fallback'
    for row in function.line_map:
        budget.take('source_map_line');selected=set();pcs=set();edges=set();pending=[];effects=set()
        if row.get('node') in nodes:selected.add(row['node'])
        for origin in row.get('origins',[]):
            budget.take('source_map_origin');pc=origin.get('pc')
            if pc is not None:pcs.add(pc)
            if pc in instructions:
                if 'ordinal' in origin:
                    ordinal=origin['ordinal'];key=f'op_{pc:x}_{ordinal}' if ordinal>=0 else f'op_{pc:x}_nop'
                    effects.add(key);selected.add(key)
                    binding=df.effect_bindings.get((pc,ordinal),{})
                    pending.extend(v for v in (binding.get('expression'),binding.get('address')) if v)
                    pending.extend(binding.get('outputs',{}).values())
                    if ordinal>=0:
                        kind=instructions[pc].effects[ordinal].kind
                        if kind=='call':call_lines[pc].add(row['line'])
                        if kind in ('return','barrier'):terminal_lines[pc].add(row['line'])
            if 'block' in origin:
                selected.update(n.id for n in byblock[origin['block']] if n.kind in ('branch','jump'))
                # A structured condition owns its outgoing transfer partition.
                budget.take('source_map_controls',len(control_edges[origin['block']]))
                edges.update(control_edges[origin['block']])
            if 'source_edge' in origin:
                index=origin['source_edge'];edges.add(index);edge=ir.edges[index];pcs.add(edge['instruction'])
                selected.update(n.id for n in by_pc[edge['instruction']] if n.kind in ('branch','jump'))
                pending.extend(c['source'] for c in function.presentation_cfg.get('edge_copies',{}).get(index,{}).get('copies',[]))
            if origin.get('kind')=='entry_seed':pending.extend(c['source'] for c in function.presentation_cfg.get('entry_copies',[]))
        for key in selected:
            node=nodes.get(key)
            if node is None:continue
            if key in effect_ids:effects.add(key)
            pcs.add(node.data['pc']);pending.extend(node.children);pending.extend(node.data.get('outputs',{}).values())
            if node.kind=='load':pending.append(node.data['value'])
            if node.kind=='call':
                pc=node.data['pc'];call_lines[pc].add(row['line'])
                effects.update(n.id for n in by_pc[pc] if n.kind=='call_resume')
                pending.extend(node.data.get('raw_state',{}).get('registers',{}).values())
            if node.kind=='return':
                terminal_lines[node.data['pc']].add(row['line'])
                pending.extend(v for v in (node.data.get('return_pc'),node.data.get('caller_sp')) if v)
                pending.extend(node.data.get('raw_outputs',{}).values())
                pending.extend(c['value'] for r in node.data.get('results',[]) for c in r['components'] if c.get('value'))
                protocol=function.return_protocols.get(node.id)
                if protocol:
                    for load in by_pc[node.data['pc']]:
                        if load.kind=='load' and load.data['value']==protocol:
                            for origin in load.origins:effects.add(f'op_{origin["pc"]:x}_{origin["ordinal"]}')
        values=set()
        while pending:
            ident=pending.pop()
            if ident in values or ident not in df.values:continue
            budget.take('source_map_value');values.add(ident);value=df.values[ident]
            effects.update(producer[ident]);pc=value.get('pc')
            if pc is not None:pcs.add(pc)
            if ident in function.value_variables or value['kind'] in ('load','phi','entry_memory','memory_write','memory_byte','unknown_memory'):continue
            if value['width']>0 or value['kind']=='unknown_effect':pending.extend(value.get('operands',[]))
        missing=pcs-instructions.keys()
        unavailable_pcs.update(missing)
        for pc in missing:unavailable_lines[pc].add(row['line'])
        pcs.difference_update(missing)
        effects &= effect_ids
        for key in effects:effect_lines[key].add(row['line'])
        for index in edges:edge_lines[index].add(row['line'])
        row.update(pcs=sorted(pcs),ir_effects=sorted(effects),ssa_values=sorted(values),source_edges=sorted(edges),
            evidence=sorted({instructions[pc].evidence for pc in pcs}),identity=list(ir.identity),dataflow_revision=df.revision,
            unavailable_ir=[dict(pc=pc,reason='instruction_ir_unavailable') for pc in sorted(missing)],
            relation='static_provenance_not_execution_trace')
    budget.take('unavailable_ir_records',len(unavailable_pcs))
    result=dict(unavailable_ir=[dict(pc=pc,reason='instruction_ir_unavailable',lines=sorted(unavailable_lines[pc])) for pc in sorted(unavailable_pcs)],
        identity=list(ir.identity),dataflow_revision=df.revision,effects=[],edges=[],
        relation='static_provenance_not_execution_trace',original_source=False,execution_history=False)
    complete=df.status.convergence is True and df.status.processing
    inactive={pc for b in ir.blocks if b['start'] not in df.block_inputs for pc in b['instructions']} if complete else set()
    folded={key for group in function.runtime_folds for key in group['nodes']} if not fallback else set()
    for ins in ir.instructions:
        for ordinal in range(len(ins.effects)) if ins.effects else (-1,):
            budget.take('source_map_effect');key=f'op_{ins.pc:x}_{ordinal}' if ordinal>=0 else f'op_{ins.pc:x}_nop'
            node=nodes.get(key);kind=ins.effects[ordinal].kind if ordinal>=0 else 'nop';mapped=sorted(effect_lines[key])
            representation=('pruned_unreachable' if ins.pc in inactive else 'runtime_fold' if key in folded else
                'represented_or_referenced' if mapped else 'omitted_noop' if kind=='nop' else
                'omitted_dead_pure' if not fallback and node and node.data.get('suppressed')=='dead_pure' else
                'expression_definition' if not fallback and node and node.data.get('suppressed')=='expression_definition' else
                'structured_transfer' if not fallback and kind in ('branch','jump') and function.regions else 'unmapped')
            result['effects'].append(dict(id=key,pc=ins.pc,ordinal=ordinal,kind=kind,evidence=ins.evidence,lines=mapped,representation=representation))
    retained=set(function.regions.get('edge_coverage',[]))
    for index,edge in enumerate(ir.edges):
        budget.take('source_map_edge');lines=edge_lines[index]
        if edge['kind']=='call':lines=call_lines[edge['instruction']];representation='call_target_evidence' if lines else 'unmapped'
        elif edge['kind'] in ('return','trap'):lines=terminal_lines[edge['instruction']];representation='terminal_evidence' if lines else 'unmapped'
        elif lines:representation='machine_transfer' if fallback else 'represented_transfer'
        elif index in retained:representation='machine_transfer' if fallback else 'structured_transfer'
        elif complete and (edge['source_block'] not in df.block_inputs or edge in df.pruned_edges):representation='pruned'
        else:representation='unmapped'
        # Never borrow dependency PC lines: call and taken/fallthrough are distinct.
        result['edges'].append(dict(source_edge=index,edge=budget.copy(edge),lines=sorted(lines),representation=representation,
            instruction_ir_reason='instruction_ir_unavailable' if edge['instruction'] not in instructions else None))
        for line in lines:
            mapped=function.line_map[line-1]['source_edges']
            if index not in mapped:mapped.append(index);mapped.sort()
    status=StageStatus(processing=True,coverage=not any(r['representation']=='unmapped' for r in result['effects']+result['edges']),convergence=df.status.convergence)
    if not status.coverage:status.issues.append('unmapped_source_operations')
    if unavailable_pcs:status.coverage=False;status.issues.append('instruction_ir_unavailable')
    result['status']=status.to_dict();result['unprocessed_effects']=None if unavailable_pcs else 0;result['unprocessed_edges']=0
    result['unprocessed_instructions']=len(unavailable_pcs)
    function.source_map=result
    if not status.complete:
        function.status.coverage=False;function.status.issues.extend(status.issues)
