"""Bounded typed storage identities with alias, ancestry and partial propagation."""
from bisect import bisect_right
from collections import deque
from dataclasses import replace

from .models import ObjectGraph, ObjectView, ReferenceEdge
from .values import decode_value, extent_ok


def _allocation_index(heap):
    rows=sorted((a['address'],a['end'],i,a) for i,a in enumerate(heap.allocations)
                if isinstance(a,dict) and extent_ok(a.get('address'),a.get('slot_extent'))
                and a.get('end')==a['address']+a['slot_extent'])
    starts=[]; maxima=[]; maximum=0
    for start,end,_,_ in rows:
        starts.append(start); maximum=max(maximum,end); maxima.append(maximum)
    return rows,starts,maxima


def _allocation(index, address, extent, budget):
    rows,starts,maxima=index; found=[]; i=bisect_right(starts,address)-1
    while i>=0 and maxima[i]>address:
        if not budget.consume('slots',1): return 'unknown_budget',tuple(found)
        _,end,_,row=rows[i]
        if address<end:
            found.append(row)
            if len(found)==2: return 'ambiguous',tuple(found)
        i-=1
    if not found: return 'not_in_heap_catalog',()
    row=found[0]; payload=row.get('payload_address'); size=row.get('payload_size')
    if not extent_ok(payload,size) or address<payload or address+extent>payload+size:
        return 'outside_payload',(row,)
    return row.get('occupancy','unknown')+'_'+row.get('initialization','unknown'),(row,)


def build_graph(reader, seeds, types, heap, roots, profile):
    """Consume only supplied typed seeds; root observations outlive graph failure.

    max_views reserves identities when queued, including pending children. Repeated
    identities reuse admission; producer attempts still charge slots/edges. Heap
    containment annotates allocation state, never supplies or promotes a type.
    """
    pending=deque(); admitted={}; views={}; edges=[]; local_complete={}; issues=[]
    candidate=set(); root_links=set()
    root_ids={id(record) for record in roots.records}
    def issue(reason):
        if reason not in issues: issues.append(reason)
    def admit(seed, depth):
        identity=(seed.address,seed.type_id,seed.extent)
        if seed.status=='candidate': candidate.add(identity)
        if identity in admitted: return True
        if depth>reader.budget.limits.max_depth:
            issue('graph depth limit'); return False
        if not reader.budget.consume('views',1): issue('views budget exhausted'); return False
        admitted[identity]=seed; pending.append((identity,depth)); return True
    # Iterate without first copying/materializing a producer-supplied iterable.
    for seed in seeds:
        if not reader.budget.consume('slots',1):
            issue('initial seed work budget exhausted'); break
        if not admit(seed,0):
            if not reader.budget.remaining('views'): break
            continue
        identity=(seed.address,seed.type_id,seed.extent)
        # Distinct seeds can associate distinct roots with the same view.
        for record in seed.evidence:
            if not isinstance(record,dict) or id(record) not in root_ids or record.get('value')!=seed.address: continue
            link=(identity,id(record))
            if link in root_links: continue
            if not reader.budget.consume('edges',1): issue('edges budget exhausted'); break
            root_links.add(link)
            slot=record.get('slot_address')
            edges.append(ReferenceEdge('root:'+str(slot),ObjectView(*identity).id,slot,seed.address,'root',
                'candidate' if seed.status=='candidate' or record.get('status')=='candidate' else 'observed',
                (record,),('root association, not GC liveness',)))
    index=_allocation_index(heap) if pending else ([],[],[])
    while pending:
        identity,depth=pending.popleft(); seed=admitted[identity]
        allocation_status,evidence=_allocation(index,seed.address,seed.extent,reader.budget) if extent_ok(seed.address,seed.extent) else ('unknown',())
        view=ObjectView(seed.address,seed.type_id,seed.extent,allocation_status,
            'candidate' if identity in candidate else seed.status,evidence=seed.evidence+evidence)
        if allocation_status=='unknown_budget':
            view=replace(view,issues=('allocation lookup budget exhausted',))
            issue('allocation lookup budget exhausted')
        decoded=decode_value(reader,view,types,profile,_admitted=admitted)
        views[identity]=decoded.view; local_complete[view.id]=decoded.completion and allocation_status!='unknown_budget'
        edges.extend(decoded.edges)
        children={}
        for child in decoded.child_seeds:
            key=(child.address,child.type_id,child.extent)
            if identity in candidate: child=replace(child,status='candidate')
            if admit(child,depth+1): children[ObjectView(*key).id]=True
            else:
                local_complete[view.id]=False
                children[ObjectView(*key).id]=False
        # Keep denied/unreadable target addresses as unresolved reference evidence.
        if any(not ok for ok in children.values()):
            def unresolved(value):
                if isinstance(value,dict):
                    if value.get('view_id') in children and not children[value['view_id']]:
                        return {**value,'view_id':None,'status':'unresolved','reason':'graph admission denied'}
                    return {k:unresolved(v) for k,v in value.items()}
                if isinstance(value,list): return [unresolved(v) for v in value]
                return value
            views[identity]=replace(views[identity],fields=unresolved(views[identity].fields),
                issues=views[identity].issues+('graph admission denied',))
            for i in range(len(edges)-len(decoded.edges),len(edges)):
                if edges[i].target in children and not children[edges[i].target]:
                    edges[i]=replace(edges[i],target=None,issues=edges[i].issues+('graph admission denied',))
    by_id={v.id:k for k,v in views.items()}; outgoing={}; incoming={}
    for i,edge in enumerate(edges):
        outgoing.setdefault(edge.source,[]).append(i)
        if edge.target is not None: incoming.setdefault(edge.target,[]).append(edge.source)
    # A candidate alias found after an observed decode taints its whole ancestry path.
    queue=deque(views[k].id for k in candidate if k in views); visited=set()
    while queue:
        ident=queue.popleft()
        if ident in visited: continue
        visited.add(ident)
        if ident in by_id:
            k=by_id[ident]; views[k]=replace(views[k],status='candidate')
        for i in outgoing.get(ident,()):
            edges[i]=replace(edges[i],status='candidate')
            if edges[i].target is not None: queue.append(edges[i].target)
    failed=deque(ident for ident,complete in local_complete.items() if not complete); partial=set(failed)
    while failed:
        ident=failed.popleft()
        for parent in incoming.get(ident,()):
            if parent in by_id and parent not in partial:
                partial.add(parent); failed.append(parent)
    for ident in partial:
        k=by_id[ident]; v=views[k]
        if local_complete.get(ident):
            views[k]=replace(v,issues=v.issues+('descendant decode incomplete',),status=v.status if v.status=='candidate' else 'partial')
    if partial: issue('object decode incomplete')
    return ObjectGraph(tuple(views.values()),tuple(edges),not issues,tuple(issues),reader.budget)
