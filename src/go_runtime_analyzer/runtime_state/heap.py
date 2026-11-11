"""Candidate heap spans and allocation slots; never a GC liveness census.

Slot identity is (span_address,index). Header/largeType are repeated element
layout evidence, not proof of one source-language object or source variable.
"""
from .discovery import discover_allspans
from .models import HeapReport


def _byte(read, address):
    if read is not None:
        for fragment in read.fragments:
            offset=address-fragment.address
            if 0<=offset<len(fragment.data): return fragment.data[offset]
    return None


def _bitmap(reader, pointer, n, label):
    size=(n+7)//8
    if not pointer: return None,(label+' bitmap unavailable',)
    if pointer+size>1<<64: return None,(label+' bitmap overflow',)
    amount=min(size,reader.budget.remaining('decode_bytes'))
    if not amount:
        reader.budget.consume('decode_bytes',1)
        return None,(label+' bitmap decode budget exhausted',)
    read=reader.read(pointer,amount)
    issues=[]
    if not read.complete: issues.append(label+' bitmap partially captured')
    if amount<size: issues.append(label+' bitmap decode budget exhausted')
    return read,tuple(issues)


def _sweep(span, contexts):
    observation=span['fields'].get('sweepgen')
    generation=observation.value if observation is not None else None
    values=[]
    for context in contexts:
        observed=context.get('sweepgen')
        heapgen=observed.value if observed is not None else None
        delta=None if generation is None or heapgen is None else (generation-heapgen)&0xffffffff
        # Heap generation is even; an arbitrary odd neighboring global cannot
        # establish a usable relation, but its raw observation remains retained.
        state={0:'swept',1:'cached_unswept',3:'cached_swept',0xfffffffe:'unswept',0xffffffff:'sweeping'}.get(delta,'unknown') if heapgen is not None and heapgen%2==0 else 'unknown'
        values.append({**context,'span_sweepgen':generation,'sweep_state':state})
    states={v['sweep_state'] for v in values}
    return (next(iter(states)) if len(states)==1 else 'unknown'),tuple(values)


def _overlap(spans):
    """A maximal prior end catches nested intervals as well as neighbors."""
    owner=None; end=0; bad=set()
    for span in sorted((s for s in spans if s['geometry_status']=='valid' and s['state'] in ('inuse','manual')),
                       key=lambda s:(s['start'],s['end'],s['address'])):
        if span['start']<end: bad.update((owner['address'],span['address']))
        if span['end']>end: owner=span; end=span['end']
    for span in spans:
        if span['address'] in bad:
            span.update(status='invalid',geometry_status='invalid',completion=False,
                        issues=span['issues']+('overlapping live span ownership',))


def _payload(reader, slot, span, types, modules, profile):
    fields=span['fields']; size=slot['slot_extent']; cls=fields['spanclass'].value>>1
    noscan=bool(fields['spanclass'].value&1); gc=profile.constants['gc']
    if cls==0: size=fields['limit'].value-slot['address']
    slot.update(payload_address=slot['address'],payload_size=size,object_kind='untyped_slot',
                type_address=None,type_id=None,type_status='unknown',type_basis=None,object_size=None,type_candidates=())
    if noscan:
        if cls==gc['TinySizeClass'] and size==gc['TinySize']: slot['object_kind']='tiny_block'
        return
    if size<=gc['MinSizeForMallocHeader']: return
    if cls:
        slot['payload_address']+=gc['MallocHeaderSize']; slot['payload_size']-=gc['MallocHeaderSize']
        slot['type_basis']='malloc_header'
    else: slot['type_basis']='largeType'
    observation=reader.field(slot['address'],8) if cls else fields['largeType']
    slot['type_address']=observation.value; slot['evidence']+=(observation,)
    pointer=observation.value
    if pointer is None: slot['type_status']='missing'; return
    if not pointer: slot['type_status']='nil'; return
    matches=types.get(pointer,())
    slot['type_candidates']=tuple(t.id for t in matches)
    if slot['occupancy']!='occupied' or slot['initialization']!='initialized':
        slot['type_status']='unproven_allocation'; return
    if len(matches)!=1:
        slot['type_status']='ambiguous' if matches else 'unresolved'; return
    typ=matches[0]; ptrbytes=typ.fields.get('PtrBytes'); ptrbytes=ptrbytes.value if ptrbytes is not None else None
    inside=any(m.module_address==typ.module_address and m.checks.get('selected_image')=='pass'
               and m.ranges.get('types',(1,0))[0]<=pointer<m.ranges.get('types',(1,0))[1] for m in modules)
    if typ.status!='valid' or not inside:
        slot['type_status']='invalid_descriptor'; return
    if typ.size is None or not 0<typ.size<=slot['payload_size'] or ptrbytes is None or not 0<ptrbytes<=typ.size:
        slot['type_status']='incompatible_extent_or_pointer_layout'; return
    slot.update(type_id=typ.id,type_status='associated',object_size=typ.size,object_kind='typed_payload')


def _slots(reader, span, types, modules, profile):
    fields=span['fields']; value=lambda key:fields[key].value
    n=value('nelems'); frontier=value('freeindex'); scan=value('freeIndexForScan')
    admitted=min(n,reader.budget.remaining('slots'))
    reader.budget.consume('slots',admitted)
    if admitted<n:
        reader.budget.consume('slots',reader.budget.remaining('slots')+1)
        span['issues']+=('slots budget exhausted','allocation counter comparison incomplete')
        span['completion']=False
        if span['status']=='valid': span['status']='partial'
    if not admitted: return
    bits,issues=_bitmap(reader,value('allocBits'),admitted,'allocation')
    marks,mark_issues=_bitmap(reader,value('gcmarkBits'),admitted,'GC mark')
    span['evidence']+=(bits,marks); span['issues']+=issues+mark_issues
    raw=[]
    for index in range(admitted):
        byte=_byte(bits,(value('allocBits') or 0)+index//8)
        bit=None if byte is None else bool(byte&(1<<(index%8)))
        occupied=True if frontier is not None and index<frontier else (True if bit else False if bit is False and frontier is not None else None)
        initialized=True if scan is not None and index<scan else (True if bit else False if bit is False and scan is not None else None)
        raw.append((occupied,initialized,bit))
    known=sum(v[0] is True for v in raw); unknown=sum(v[0] is None for v in raw)
    count=value('allocCount'); conflict=count is not None and not known<=count<=known+unknown+(n-admitted)
    if conflict: span['issues']+=('allocation counter conflicts with observed occupancy',)
    sweep=span['sweep_state']; stable=sweep in ('swept','cached_swept')
    unstable=conflict or sweep in ('sweeping','unknown')
    if not stable: span['issues']+=('allocation initialization lacks stable sweep context',)
    complete=admitted==n and not (issues or mark_issues or conflict or not stable)
    for index,(occupied,initialized,bit) in enumerate(raw):
        start=span['start']+index*value('elemsize'); size=value('elemsize')
        occupancy='unknown' if unstable or occupied is None else ('occupied' if occupied else 'free')
        initialization=('initialized' if initialized else 'unproven') if stable and not conflict and occupancy=='occupied' and initialized is not None else 'unknown'
        initialization_basis='freeIndexForScan' if scan is not None and index<scan else 'allocBits' if bit else 'unproven'
        if value('spanclass')>>1==0:
            # mallocgcLarge advances scan/frontiers before preemptible zeroing.
            # Only scanned largeType publication witnesses initialized payload;
            # large noscan allocations have no equivalent captured witness.
            noscan=bool(value('spanclass')&1)
            initialization_basis='no_publication_witness' if noscan else 'largeType'
            initialization='unknown'
            if stable and not conflict and occupancy=='occupied':
                publication=None if noscan else value('largeType')
                initialization='initialized' if publication else 'unproven' if noscan or publication==0 else 'unknown'
        mark=_byte(marks,(value('gcmarkBits') or 0)+index//8)
        slot=dict(span_address=span['address'],index=index,address=start,end=start+size,slot_extent=size,
                  occupancy=occupancy,raw_occupied=occupied,occupancy_basis='freeindex' if frontier is not None and index<frontier else 'allocBits' if bit is not None else 'unknown',
                  initialization=initialization,raw_initialized=initialized,initialization_basis=initialization_basis,
                  alloc_bit=bit,gc_mark=None if mark is None else bool(mark&(1<<(index%8))),gc_liveness='unknown',
                  sweep_state=sweep,candidate_headers=span['candidate_headers'],membership_status=span['membership_status'],
                  status='candidate',issues=(),evidence=tuple(x for x in (bits,marks) if x is not None))
        _payload(reader,slot,span,types,modules,profile)
        yield slot
    if not complete:
        span['completion']=False
        if span['status']=='valid': span['status']='partial'


def recover_heap(reader, modules, types, profile):
    candidates=discover_allspans(reader,modules,profile); spans={}; contexts={}
    by_address={}
    for typ in types.records.values(): by_address.setdefault(typ.address,[]).append(typ)
    for candidate in candidates:
        for item in candidate.records:
            if item['address'] is None: continue
            address=item['address']
            if address not in spans:
                # Pointer/index belong to the candidate membership, not mspan.
                spans[address]={k:v for k,v in item.items() if k not in ('pointer','index')}
                spans[address]['candidate_headers']=()
            span=spans[address]
            span['candidate_headers']+=((candidate.header,) if candidate.header not in span['candidate_headers'] else ())
            span['membership_status']=candidate.membership_status
            context=next((e for e in candidate.evidence if isinstance(e,dict) and e.get('basis')=='inferred_from_slice_header'),{})
            contexts.setdefault(address,[]).append({**context,'header':candidate.header})
    spans=tuple(spans.values()); _overlap(spans); allocations=[]
    for span in spans:
        span['sweep_state'],span['sweep_contexts']=_sweep(span,contexts[span['address']])
        if span['state']=='inuse' and span['geometry_status']=='valid':
            allocations.extend(_slots(reader,span,by_address,modules,profile))
    issues=tuple(dict.fromkeys(i for c in candidates for i in c.issues))+tuple(reader.budget.issues)
    # Structural completion is exposed per candidate/span. Heap completion needs
    # an independently identified global; none is inferred from uniqueness.
    issues=tuple(dict.fromkeys(issues+('allspans membership is structural candidate evidence; no heap census',)))
    return HeapReport(spans,tuple(allocations),candidates,'partial' if spans else 'unavailable',False,issues)
