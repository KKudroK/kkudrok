"""Generated SSA variables and edge-local parallel copies; no source-name claims."""
from collections import Counter,defaultdict
import json
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit


def parallel_copies(copies,*,prefix,budget):
    reads=[];writes=[]
    for i,c in enumerate(copies):
        if c['target']==c['source']:continue
        budget.take('go_nodes',2);temp=f'tmp_{prefix}_{i}'
        reads.append(dict(target=temp,source=c['source'],phase='read'))
        writes.append(dict(target=c['target'],source=temp,phase='commit'))
    return reads+writes


def recover_variables(function,df,*,budget):
    if (function.identity,function.session_token,function.revision)!=(df.identity,df.session_token,df.revision):raise ValueError('variable input/session/revision mismatch')
    if function.mode=='machine_fallback':return function
    try:
        budget.take('variable_prepass',len(function.nodes)+len(function.values))
        values=function.values;exprs=function.expressions;live=set(function.live_values);uses=defaultdict(list)
        for ident,e in exprs.items():
            budget.take('go_rewrite_steps')
            for operand in e['args']:uses[operand].append(dict(value=ident,pc=e['pc']))
        defs=[n for n in function.nodes if n.kind in ('set_register','set_flag')]
        reused=Counter(n.data['target'] for n in defs);phi_operands={v for ident,e in exprs.items() if values[ident]['kind']=='phi' for v in e['args']}
        def variable(ident,role='local'):
            if ident in function.value_variables:return function.value_variables[ident]
            budget.take('go_nodes');name=f'local{len(function.value_variables)}';v=values[ident]
            function.variables[name]=dict(name=name,role=role,width=v['width'],type_ref=None,basis='generated_ssa_definition',
                definitions=[dict(value=ident,pc=v['pc'],evidence=v['evidence'])],uses=budget.copy(uses[ident]),
                lifetime=dict(kind='cfg_def_use',definition_pc=v['pc'],use_pcs=sorted({u['pc'] for u in uses[ident] if u['pc'] is not None})))
            function.value_variables[ident]=name;return name
        for ident,e in exprs.items():
            if e['op']=='phi' and e['width']>0:variable(ident,'phi')
        for n in defs:
            for ident in n.data['outputs'].values():
                compact=bool(function.presentation)
                constant=values[ident].get('constant') is not None
                if compact and exprs.get(ident,{}).get('op')=='alias':continue
                if ident in live and not (compact and constant) and ((not compact and reused[n.data['target']]>1) or len(uses[ident])>1 or ident in phi_operands):
                    variable(ident);n.data['materialize']=ident
        copies=defaultdict(list);entry=[];source_edges=function.source_cfg['edges']
        edge_index=defaultdict(list)
        for i,e in enumerate(source_edges):
            budget.take('go_region_steps');edge_index[json.dumps(e,sort_keys=True)].append(i)
        for ident,name in list(function.value_variables.items()):
            if values[ident]['kind']!='phi':continue
            for incoming in function.phi_inputs[ident]:
                budget.take('go_rewrite_steps');row=dict(target=name,source=incoming['value'],phi_value=ident,origin=incoming)
                if incoming['kind']=='entry_seed':entry.append(row);continue
                matched=edge_index.get(json.dumps(incoming['edge'],sort_keys=True),[])
                if not matched:return function.fallback('phi_edge_owner_missing')
                for i in matched:
                    old=[r for r in copies[i] if r['target']==name]
                    if old and any(r['source']!=row['source'] for r in old):return function.fallback('conflicting_phi_edge_copy')
                    if not old:copies[i].append(row)
        active=set(df.block_inputs);blocks=[budget.copy(b) for b in function.source_cfg['blocks'] if b['start'] in active]
        # Match the solver's edge identity, excluding diagnostic annotations.
        def edge_key(e):return tuple(e.get(k) for k in ('source_block','instruction','kind','destination_block'))
        pruned=set()
        for record in function.pruned_edges:
            budget.take('go_region_steps');pruned.add(edge_key(record.get('edge',record)))
        edges=[];logical=[];edge_rows={}
        for i,e in enumerate(source_edges):
            budget.take('go_region_steps')
            if e['kind'] in ('call','return','trap'):continue
            if e['source_block'] not in active or edge_key(e) in pruned:continue
            le=dict(budget.copy(e),source_edge=i);logical.append(le)
            row=dict(source_edge=i,copies=copies[i],steps=parallel_copies(copies[i],prefix='edge'+str(i),budget=budget),edge_block=None)
            if copies[i]:
                key='edge_'+str(i);row['edge_block']=key
                blocks.append(dict(start=key,instructions=[],source_edge=i,parallel_copies=copies[i]))
                edges.extend([dict(le,destination_block=key),dict(source_block=key,destination_block=e['destination_block'],kind='copy_exit',status=e['status'],source_edge=i)])
            else:edges.append(le)
            edge_rows[i]=row
        function.presentation_cfg=dict(blocks=blocks,edges=edges,logical_edges=logical,edge_copies=edge_rows,entry_copies=entry,
            entry_steps=parallel_copies(entry,prefix='entry',budget=budget))
        function.transformations.append(dict(rule='ssa_edge_parallel_copies',source_origins=[dict(source_edge=i,edge=budget.copy(source_edges[i])) for i in copies],
            target_nodes=[r['edge_block'] for r in edge_rows.values() if r['edge_block']],preconditions=['explicit_predecessor_ownership','all_rhs_before_commits','no_register_based_coalescing']))
        _stack_slots(function,budget)
        function.variables_complete=True
    except AdvancedLimit as exc:function.fallback(str(exc))
    return function


def _stack_slots(function,budget):
    values=function.values
    def addr(v):return (values.get(v) or {}).get('address')
    stores=[n for n in function.nodes if n.kind=='write_memory'];loads=[n for n in function.nodes if n.kind=='load']
    # Calls/opaque writes or a stored stack pointer may escape the frame.
    escaped=any(n.kind in ('call','call_resume','barrier') for n in function.nodes)
    escaped |= any(addr(n.data['expression']) and addr(n.data['expression'])['base']=='entry_sp' for n in stores)
    escaped |= any(not addr(n.data['address']) for n in stores)
    if escaped:return
    for n in stores:
        address=addr(n.data['address']);budget.take('go_rewrite_steps')
        if address is None or address['base']!='entry_sp' or n.width not in (8,16,32,64):continue
        offset=address['offset']
        if offset<8 and offset+n.width//8>0:continue  # return PC, not a local
        def from_store(cell,bit):
            pending=[cell];seen=set();proven=False
            while pending:
                ident=pending.pop();budget.take('go_rewrite_steps')
                if ident in seen:continue
                seen.add(ident);v=values.get(ident,{})
                if v.get('kind')=='phi':pending.extend(v.get('operands',[]))
                else:
                    detail=v.get('detail') or {}
                    if (v.get('kind')!='memory_byte' or not detail.get('store_memory')
                        or detail['store_memory']!=n.data['memory_after'] or detail.get('source_bit')!=bit):return False
                    proven=True
            return proven
        matched=[]
        for load in loads:
            budget.take('go_rewrite_steps')
            detail=values[load.data['value']].get('detail') or {};cells=detail.get('load_cells',[])
            if (load.width==n.width and addr(load.children[0])==address and len(cells)==n.width//8
                and all(c is not None and from_store(c,i*8) for i,c in enumerate(cells))):
                matched.append(load.id)
        budget.take('go_nodes');name='stackLocal'+str(len(function.stack_slots))
        function.stack_slots.append(dict(name=name,offset=offset,width=n.width,definition=n.id,loads=matched,
            basis='entry_relative_non_escaping_memory_definition',memory_effects_retained=True))
        n.data['stack_variable']=name
