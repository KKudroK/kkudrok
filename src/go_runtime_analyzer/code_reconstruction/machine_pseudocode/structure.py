"""Recognize only small, closed regions proved by dominance and postdominance."""
def recognize(ir,budget):
    blocks={b['start']:b for b in ir.blocks};nodes=set(blocks);entry=ir.function['entry_pc']
    fallback=dict(kind='labels',reason='unproved_or_nontrivial_region')
    if entry not in nodes or not nodes:return fallback
    succ={n:set() for n in nodes};pred={n:set() for n in nodes}
    for e in ir.edges:
        if e['kind'] in ('call','return','trap'):continue
        budget.take('pseudocode_nodes')
        a=e['source_block'];b=e['destination_block']
        if e['status']!='resolved' or a not in nodes or b not in nodes:return dict(kind='labels',reason='open_cfg_boundary')
        succ[a].add(b);pred[b].add(a)
    # Structure only canonical whole-function diamonds/loops. General CFG keeps labels.
    if len(nodes) not in (3,4):return fallback
    exits={n for n in nodes if not succ[n]}
    if len(exits)!=1:return fallback
    end=next(iter(exits));dom={n:({n} if n==entry else set(nodes)) for n in nodes}
    post={n:({n} if n==end else set(nodes)) for n in nodes}
    changed=True
    while changed:
        changed=False
        for n in sorted(nodes):
            budget.take('pseudocode_nodes',len(nodes))
            if n!=entry:
                d={n}|(set.intersection(*(dom[p] for p in pred[n])) if pred[n] else set())
                if d!=dom[n]:dom[n]=d;changed=True
            if n!=end:
                d={n}|(set.intersection(*(post[s] for s in succ[n])) if succ[n] else set())
                if d!=post[n]:post[n]=d;changed=True
    bypc={i.pc:i for i in ir.instructions};last=bypc.get(blocks[entry]['instructions'][-1])
    branch=next((e for e in last.effects if e.kind=='branch'),None) if last else None
    if branch is None or len(succ[entry])!=2:return fallback
    yes=branch.extra.get('target');no=branch.extra.get('fallthrough')
    if {yes,no}!=succ[entry] or yes==no:return fallback
    proof=dict(dominators={n:sorted(d) for n,d in dom.items()},postdominators={n:sorted(d) for n,d in post.items()})
    if len(nodes)==4 and {yes,no,end,entry}==nodes and succ[yes]==succ[no]=={end} and pred[yes]==pred[no]=={entry} and entry in dom[end] and end in post[entry]:
        return dict(kind='if_else',header=entry,then_block=yes,else_block=no,exit=end,proof=proof)
    body=no if yes==end else yes
    if len(nodes)==3 and end in (yes,no) and succ[body]=={entry} and pred[body]=={entry} and entry in dom[body] and end in post[entry]:
        return dict(kind='loop',header=entry,body=body,exit=end,exit_on_true=yes==end,proof=proof)
    return fallback
