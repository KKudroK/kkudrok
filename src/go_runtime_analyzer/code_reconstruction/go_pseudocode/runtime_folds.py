"""Evidence-preserving presentation groups for verified frame/retry operations."""
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit


def fold_runtime(function,call_report,*,budget):
    if function.mode=='machine_fallback':return function
    try:
        # Task4 has no full morestack retry or panic protocol proof. A helper
        # name/hash alone never licenses suppressing its state/control effects.
        budget.take('helper_context',len(call_report.call_context))
        contexts={row['pc']:row for row in call_report.call_context if tuple(row['identity'])==function.identity and row['dataflow_revision']==function.revision}
        for node in function.nodes:
            budget.take('helper_proof')
            if node.kind!='call':continue
            proof=call_report.helper_proofs.get((function.identity,node.data['pc']))
            if proof is None or proof.get('verified') is not True:continue
            row=contexts.get(node.data['pc'],{})
            applied=(row.get('runtime_model')==proof['kind'] and row.get('model_evidence')==proof and row.get('modeled_bytes') is not None)
            node.data['runtime_helper']=dict(proof=budget.copy(proof),effect_status='applied' if applied else 'not_applied',
                modeled_bytes=row.get('modeled_bytes') if applied else None,source_level_fold=False)
        _frames(function,budget)
    except AdvancedLimit as exc:function.fallback(str(exc))
    return function


def _frames(f,budget):
    budget.take('frame_prepass',len(f.nodes))
    nodes=f.nodes;values=f.values
    if any(n.kind in ('call','call_resume','barrier') for n in nodes):return
    groups={}
    for n in nodes:
        budget.take('go_region_steps');groups.setdefault(n.data['pc'],[]).append(n)
    pcs=sorted(groups)
    def canonical(v):
        seen=set()
        while v not in seen:
            seen.add(v);budget.take('go_rewrite_steps');r=values[v];ops=r.get('operands',[])
            if r['kind'] in ('definition','phi') and len(set(ops))==1:v=ops[0]
            else:return r
        return {}
    def address(v):return values.get(v,{}).get('address')
    def relative(v,offset):return address(v)==dict(base='entry_sp',offset=offset)
    if len(pcs)<4 or groups[pcs[0]][-1].data.get('mnemonic')!='push' or groups[pcs[1]][-1].data.get('mnemonic')!='mov':return
    saved=[n for n in groups[pcs[0]] if n.kind=='write_memory' and n.width==64 and relative(n.data['address'],-8)
           and canonical(n.data['expression']).get('kind')=='entry' and canonical(n.data['expression']).get('detail',{}).get('machine_register')=='rbp']
    if len(saved)!=1:return
    fp=[n for n in groups[pcs[1]] if n.data.get('target')=='rbp' and relative(n.data['expression'],-8)]
    returns=[n for n in nodes if n.kind=='return']
    if len(fp)!=1 or len(returns)!=1 or returns[0].data['pc']!=pcs[-1]:return
    pop=groups[pcs[-2]]
    if pop[-1].data.get('mnemonic')!='pop':return
    restored=[n for n in pop if n.kind=='load' and relative(n.children[0],-8) and n.width==64]
    if len(restored)!=1:return
    source=(values[restored[0].data['value']].get('detail') or {}).get('passthrough')
    if source is None or canonical(source)!=canonical(saved[0].data['expression']):return
    setup={pcs[0],pcs[1]};restore={pcs[-2]}
    if len(pcs)>5 and groups[pcs[2]][-1].data.get('mnemonic')=='sub' and groups[pcs[-3]][-1].data.get('mnemonic')=='add':
        sub=[n for n in groups[pcs[2]] if n.data.get('target')=='rsp'];add=[n for n in groups[pcs[-3]] if n.data.get('target')=='rsp']
        if len(sub)!=1 or len(add)!=1 or not relative(add[0].data['expression'],-8):return
        a=address(sub[0].data['expression'])
        if not a or a['base']!='entry_sp' or a['offset']>=-8:return
        setup.add(pcs[2]);restore.add(pcs[-3])
    allowed=setup|restore
    for n in nodes:
        budget.take('go_region_steps')
        if n.kind=='write_memory':
            a=address(n.data['address']);v=address(n.data['expression'])
            if v and v['base']=='entry_sp':return  # escaped stack
            if not a or a['base']!='entry_sp':return
            if a['offset']<-0x100000 or a['offset']+n.width//8>0:return
            if n.id!=saved[0].id and a['offset']<-0 and a['offset']+n.width//8>-8:return
        if n.kind=='load' and n.data['pc'] not in restore and n.data['pc']!=pcs[-1] and relative(n.children[0],-8):return
        if n.data.get('target') in ('rsp','rbp') and n.data['pc'] not in allowed:return
    for kind,points in (('frame_setup',setup),('frame_restore',restore)):
        selected=[n for n in nodes if n.data['pc'] in points]
        blocks={n.data['block'] for n in selected}
        if len(blocks)!=1:return
        # A live flag or saved-frame value observed outside the group cannot be
        # silently hidden. Such effects remain exposed as intrinsic outputs.
        record=dict(kind=kind,nodes=[n.id for n in selected],origins=[o for n in selected for o in n.origins],
            proof=dict(saved_rbp=saved[0].id,restored_rbp=restored[0].id,entry_relative_slot=-8,stack_not_escaped=True),effects_retained=True)
        for n in selected:n.data['frame_fold']=kind
        f.runtime_folds.append(record)
