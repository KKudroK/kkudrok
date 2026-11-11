"""Bounded region formation over logical edges; every transfer retains its copies."""
from collections import defaultdict
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit

class Unstructured(Exception):pass


def structure(function,*,budget):
    if function.mode=='machine_fallback':return function
    cfg=function.presentation_cfg;edges=cfg.get('logical_edges',[])
    blocks={b['start']:b for b in cfg.get('blocks',[]) if 'source_edge' not in b}
    succ=defaultdict(list);pred=defaultdict(set);covered=[];emitted=set()
    def spend(n=1):budget.take('go_region_steps',n)
    def labels(reason,limited=False):
        function.regions=dict(kind='labels',reason=reason,blocks=list(blocks),edge_coverage=[e['source_edge'] for e in edges],
            unprocessed_edges=[e['source_edge'] for e in edges] if limited else [],body=[])
        if limited or reason in ('open_control_flow_boundary','entry_missing'):
            function.status.coverage=False;function.status.issues.append(reason)
        return function
    try:
        for e in edges:
            spend();a=e['source_block'];b=e['destination_block']
            if b not in blocks or e['status']!='resolved':raise Unstructured('open_control_flow_boundary')
            succ[a].append(e);pred[b].add(a)
        entry=function.entry_pc
        if entry not in blocks:raise Unstructured('entry_missing')
        spend(len(blocks)*len(blocks))
        allnodes=set(blocks);dom={n:({n} if n==entry else set(allnodes)) for n in blocks}
        changed=True
        while changed:
            changed=False
            for n in blocks:
                spend()
                if n==entry:continue
                spend(len(blocks)+len(pred[n]));parents=pred[n];new={n}|(set.intersection(*(dom[p] for p in parents)) if parents else set())
                if new!=dom[n]:dom[n]=new;changed=True
        # Natural loops are unions of all latches sharing a dominating header.
        loops={}
        for e in edges:
            a,b=e['source_block'],e['destination_block'];spend()
            if b not in dom[a]:continue
            members={b,a};todo=[] if a==b else [a]
            while todo:
                n=todo.pop();spend()
                for p in pred[n]:
                    if p not in members:members.add(p);todo.append(p)
            loops.setdefault(b,set()).update(members)
        for head,members in loops.items():
            if any(p not in members for n in members-{head} for p in pred[n]):raise Unstructured('multi_entry_loop')
        # Removing natural back edges must leave a DAG; otherwise an irreducible
        # cycle would be hidden by a tempting if/loop shape.
        indegree={n:0 for n in blocks};forward=defaultdict(list)
        for e in edges:
            a,b=e['source_block'],e['destination_block']
            if b in dom[a]:continue
            forward[a].append(b);indegree[b]+=1
        queue=[n for n,d in indegree.items() if d==0];visited=0
        while queue:
            n=queue.pop();visited+=1;spend()
            for b in forward[n]:
                indegree[b]-=1
                if indegree[b]==0:queue.append(b)
        if visited!=len(blocks):raise Unstructured('irreducible_cfg')
        EXIT='exit';exits={n for n in blocks if not succ[n]};reaches=set(exits);todo=list(exits)
        while todo:
            n=todo.pop();spend()
            for p in pred[n]:
                if p not in reaches:reaches.add(p);todo.append(p)
        spend(len(reaches)*len(reaches))
        universe=reaches|{EXIT};post={n:set(universe) for n in reaches};post[EXIT]={EXIT};changed=True
        while changed:
            changed=False
            for n in reaches:
                spend(len(reaches)+len(succ[n]));targets=[e['destination_block'] for e in succ[n]] or [EXIT]
                if any(t not in post for t in targets):new={n}
                else:new={n}|set.intersection(*(post[t] for t in targets))
                if new!=post[n]:post[n]=new;changed=True
        spend(len(blocks)*len(function.nodes))
        terminal={n for n in blocks if any(x.kind=='return' and x.data.get('block')==n for x in function.nodes) and not succ[n]}
        def join(a,b):
            spend(len(post.get(a,()))+len(post.get(b,())));common=post.get(a,set())&post.get(b,set())
            if not common:return None
            return max(common,key=lambda n:len(post[n]))
        def edge(e):
            spend();covered.append(e['source_edge']);return dict(kind='edge',source_edge=e['source_edge'])
        def walk(start,stop=None,context=None,enter_loop=False,depth=0):
            if depth>128:raise Unstructured('region_depth_limit')
            out=[];n=start
            while n!=stop and n!=EXIT:
                spend()
                if context and not enter_loop:
                    head,members,exit_node=context
                    if n==head:out.append(dict(kind='continue',header=head));return out
                    if n not in members:
                        if n==exit_node:out.append(dict(kind='break',header=head));return out
                        if n in terminal:out.extend(walk(n,context=None,depth=depth+1));return out
                        raise Unstructured('unstructured_loop_exit')
                enter_loop=False
                if n in loops and (context is None or n!=context[0]):
                    members=loops[n];outside={e['destination_block'] for x in members for e in succ[x] if e['destination_block'] not in members}
                    if len(outside)==1:exit_node=next(iter(outside))
                    else:
                        candidates=outside-terminal
                        if len(candidates)>1:raise Unstructured('multiple_loop_exits')
                        exit_node=next(iter(candidates),None)
                    body=walk(n,context=(n,members,exit_node),enter_loop=True,depth=depth+1)
                    out.append(dict(kind='loop',header=n,body=body,exit=exit_node))
                    if exit_node is None:return out
                    n=exit_node;continue
                if n in emitted:raise Unstructured('shared_region_requires_labels')
                emitted.add(n);out.append(dict(kind='block',block=n))
                es=succ[n]
                if not es:return out
                if len(es)==1:
                    out.append(edge(es[0]));n=es[0]['destination_block'];continue
                taken=[e for e in es if e['kind']=='taken'];other=[e for e in es if e['kind'] in ('fallthrough','not_taken')]
                if len(es)!=2 or len(taken)!=1 or len(other)!=1:raise Unstructured('unknown_branch_partition')
                a,b=taken[0],other[0];merge=join(a['destination_block'],b['destination_block'])
                if context and (merge not in context[1] or merge==context[0]):merge=None
                # A shared stop remains outside both arms; transfers to it still
                # execute edge copies before the parent resumes at that block.
                left=[edge(a)]+walk(a['destination_block'],merge,context,depth=depth+1)
                right=[edge(b)]+walk(b['destination_block'],merge,context,depth=depth+1)
                out.append(dict(kind='if',block=n,then=left,otherwise=right,join=merge))
                if merge is None or merge==EXIT:return out
                n=merge
            return out
        body=walk(entry)
        if emitted!=set(blocks) or sorted(covered)!=sorted(e['source_edge'] for e in edges):raise Unstructured('region_coverage_mismatch')
        function.regions=dict(kind='structured',body=body,edge_coverage=covered,unprocessed_edges=[],
            dominators={n:sorted(d) for n,d in dom.items()},loops={n:sorted(v) for n,v in loops.items()})
        function.transformations.append(dict(rule='region_control_flow',source_origins=[dict(source_edge=e['source_edge'],edge=e) for e in edges],
            target_nodes=[],preconditions=['dominating_loop_headers','single_entry_regions','exact_edge_coverage']))
    except Unstructured as exc:return labels(str(exc))
    except (AdvancedLimit,RecursionError) as exc:return labels(str(exc),True)
    return function
