"""Bounded allgs discovery from decoded runtime code and selected globals.

Static references establish candidate identity, not an execution history. Only
semantic globals authorized by extend_modules(image=...) may be searched.
"""
from dataclasses import replace
from .models import RuntimeSliceCandidate, FieldObservation
from .modules import image_contains

_GLOBALS = ('data', 'bss', 'noptrdata', 'noptrbss')


def semantic_global_ranges(reader, modules):
    """Merged half-open writable/captured intersections, never image envelopes.

    Task4 may reuse this scope helper; callers still charge all reads and their
    own candidate budgets. Mapping selection is enforced by StateReader too.
    """
    intervals=[]
    for module in modules:
        if module.checks.get('selected_image')!='pass': continue
        for key in _GLOBALS:
            start,end=module.ranges.get(key,(None,None))
            if start is None or end is None: continue
            for mapping in reader.memory.mappings:
                if not (mapping.readable and mapping.writable and mapping.selected): continue
                for capture in reader.memory.captured_ranges:
                    lo=max(start,mapping.start,capture.start); hi=min(end,mapping.end,capture.end)
                    if lo<hi: intervals.append((lo,hi))
    merged=[]
    for lo,hi in sorted(intervals):
        if merged and lo<=merged[-1][1]: merged[-1]=(merged[-1][0],max(hi,merged[-1][1]))
        else: merged.append((lo,hi))
    return tuple(merged)


def _decoder():
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    except ImportError:
        return None
    decoder=Cs(CS_ARCH_X86,CS_MODE_64); decoder.detail=True
    return decoder


def _code_headers(reader, modules, metadata):
    decoder=_decoder(); headers={}; issues=[]
    if decoder is None: return headers, ('code decoder unavailable',)
    from capstone import CS_AC_READ, CS_AC_WRITE
    from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_INS_MOV
    module_ids={m.module_address for m in modules if m.checks.get('selected_image')=='pass'}
    found=set()
    for result in metadata.modules:
        if result.module.address not in module_ids: continue
        for function in result.functions:
            if function.name not in ('runtime.forEachG','runtime.allgadd'): continue
            found.add(function.name)
            reads={}; writes=set(); indexed=set(); evidence=[]; complete=True
            if not function.code_ranges: complete=False
            for start,end in function.code_ranges:
                if end<=start or end-start>1<<20:
                    complete=False; continue
                read=reader.read(start,end-start); evidence.append(read)
                if not read.complete:
                    complete=False; continue
                data=b''.join(f.data for f in read.fragments)
                instructions=list(decoder.disasm(data,start))
                if sum(i.size for i in instructions)!=len(data): complete=False
                for ins in instructions:
                    if ins.id!=X86_INS_MOV: continue # LEA is address-only
                    for index,op in enumerate(ins.operands):
                        if op.type!=X86_OP_MEM or op.size!=8: continue
                        mem=op.mem
                        if mem.base!=X86_REG_RIP:
                            if op.access & CS_AC_READ and mem.index and mem.scale==8:
                                indexed.add(mem.base)
                            continue
                        target=ins.address+ins.size+mem.disp
                        if not 0<=target<(1<<64): continue
                        if index==1 and op.access & CS_AC_READ and ins.operands[0].type==X86_OP_REG:
                            reads.setdefault(target,set()).add(ins.operands[0].reg)
                        if index==0 and op.access & CS_AC_WRITE and ins.operands[1].type==X86_OP_REG:
                            writes.add(target)
            eligible=[]
            for header,regs in reads.items():
                if header%8: continue
                if function.name=='runtime.forEachG':
                    if header+8 in reads and regs & indexed: eligible.append(header)
                elif all(header+i in reads and header+i in writes for i in (0,8,16)):
                    eligible.append(header)
            # Partial decode can corroborate structure, but cannot identify the
            # whole function's access relationship without complete boundaries.
            if complete:
                for header in eligible:
                    basis='code:'+function.name
                    item=headers.setdefault(header,{'basis':[],'evidence':[]})
                    if basis not in item['basis']: item['basis'].append(basis)
                    item['evidence'].extend(evidence)
            if not complete: issues.append(function.name+' code partial or undecodable')
            elif not eligible: issues.append(function.name+' has no eligible allgs relationship')
    if not found: issues.append('allgs discovery functions unavailable')
    return headers,tuple(issues)


def observe_g(reader, address, profile):
    """Independent g prefix observations; no identity merge by goid."""
    fields={}; issues=[]
    if not address or address%8 or address+profile.sizes['g']>=1<<64:
        return dict(address=address,fields=fields,status='invalid',issues=('invalid g pointer',))
    for key in ('m','atomicstatus','goid','waitreason','syscallsp','syscallpc','syscallbp','stktopsp','asyncSafePoint'):
        offset,size=profile.layouts['g'][key]; fields[key]=reader.field(address+offset,size)
    for key in ('lo','hi'):
        offset,size=profile.layouts['stack'][key]; fields['stack.'+key]=reader.field(address+offset,size)
    sched=address+profile.layouts['g']['sched'][0]
    for key in ('sp','pc','g','bp','ctxt','lr'):
        offset,size=profile.layouts['gobuf'][key]; fields['sched.'+key]=reader.field(sched+offset,size)
    required=('atomicstatus','goid','stack.lo','stack.hi')
    if any(fields[k].value is None for k in required): status='partial'; issues.append('g identity/stack fields unavailable')
    else:
        state=fields['atomicstatus'].value & ~profile.constants['runtime']['_Gscan']
        lo,hi=fields['stack.lo'].value,fields['stack.hi'].value
        if state not in (0,1,2,3,4,6,8,9,10,11) or fields['goid'].value==0:
            status='invalid'; issues.append('invalid g state/goid')
        elif not ((lo==hi==0 and state in (0,6,11)) or (0<lo<hi and lo%8==hi%8==0)):
            status='invalid'; issues.append('invalid g stack bounds')
        else: status='valid'
    if status=='valid' and any(f.value is None for f in fields.values()):
        status='partial'; issues.append('g fields partially captured')
    return dict(address=address,fields=fields,status=status,issues=tuple(issues))


def _validate(reader, header, profile, basis, observe, evidence=()):
    data=reader.field(header,8); length=reader.field(header+8,8,signed=True); capacity=reader.field(header+16,8,signed=True)
    issues=[]; records=[]; status='valid'; complete=True
    if any(x.value is None for x in (data,length,capacity)):
        status='partial'; complete=False; issues.append('slice header unavailable')
    elif not (0<=length.value<=capacity.value and (capacity.value==0 or data.value!=0)
              and data.value%8==0 and data.value+capacity.value*8<1<<64):
        status='invalid'; complete=False; issues.append('invalid slice header')
    else:
        if capacity.value and not _mapped_extent(reader,data.value,data.value+capacity.value*8):
            return RuntimeSliceCandidate(header,data,length,capacity,(),tuple(basis),'candidate',False,
                ('slice capacity outside manifest mappings',),tuple(evidence)+(data,length,capacity),'invalid')
        policy_issue=_unavailable_member_prefix(reader,data.value,length.value,'goroutines')
        if policy_issue:
            return RuntimeSliceCandidate(header,data,length,capacity,(),tuple(basis),'candidate',False,
                (policy_issue,),tuple(evidence)+(data,length,capacity),'partial')
        limit=min(length.value,reader.budget.limits.max_goroutines)
        for index in range(limit):
            if reader.budget.remaining('decode_bytes')<8:
                issues.append('g slot decode budget exhausted'); complete=False; break
            if not reader.budget.consume('goroutines',1):
                issues.append('goroutine member budget exhausted'); complete=False; break
            pointer=reader.field(data.value+index*8,8)
            if pointer.value is None:
                item=dict(address=None,fields={},status='partial',issues=('g slot unavailable',))
            else:
                observed=observe(pointer.value)
                if observed is None:
                    issues.append('goroutine visit budget exhausted'); complete=False; break
                item=dict(observed)
            item.update(index=index,pointer=pointer)
            records.append(item)
            if item['status']!='valid': complete=False
        if limit<length.value: issues.append('goroutine slice length limit'); complete=False
        if length.value and not any(r['status']=='valid' for r in records):
            status='partial' if issues or any(r['status']=='partial' for r in records) else 'invalid'
        elif not complete: status='partial'
        pointers=[r['address'] for r in records if r['address'] is not None]
        if len(set(pointers))!=len(pointers): issues.append('duplicate g pointer in slice'); complete=False; status='partial'
    return RuntimeSliceCandidate(header,data,length,capacity,tuple(records),tuple(basis),'candidate',complete,
                                 tuple(issues),tuple(evidence)+(data,length,capacity),status)


def discover_allgs(reader, modules, metadata, profile):
    scopes=semantic_global_ranges(reader,modules)
    cache={}
    def observe(address):
        if address not in cache:
            cache[address]=observe_g(reader,address,profile)
        return cache[address]
    def scoped(header): return any(lo<=header and header+24<=hi for lo,hi in scopes)
    headers,code_issues=_code_headers(reader,modules,metadata); candidates={}
    for header,item in headers.items():
        if not scoped(header): continue
        if not reader.budget.consume('candidates',1): break
        candidates[header]=_validate(reader,header,profile,item['basis'],observe,item['evidence'])
    viable=[c for c in candidates.values() if c.status!='invalid']
    fallback=bool(code_issues) or len(viable)!=1 or not viable[0].completion
    scan_issues=[]
    if fallback:
        for start,end in scopes:
            cursor=start; carry=b''; carry_end=None
            while cursor<end:
                amount=min(65536,end-cursor,reader.budget.remaining('scan_bytes'))
                if not amount:
                    reader.budget.consume('scan_bytes',1); scan_issues.append('global scan budget exhausted'); break
                result=reader.read(cursor,amount,purpose='scan'); cursor+=amount
                if not result.complete: scan_issues.append('global scan partial')
                for fragment in result.fragments:
                    prefix=carry if carry_end==fragment.address else b''
                    blob=prefix+fragment.data; origin=fragment.address-len(prefix)
                    for offset in range((-origin)%8,len(blob)-23,8):
                        header=origin+offset
                        if not scoped(header): continue
                        data=int.from_bytes(blob[offset:offset+8],'little')
                        n=int.from_bytes(blob[offset+8:offset+16],'little',signed=True)
                        cap=int.from_bytes(blob[offset+16:offset+24],'little',signed=True)
                        if not (data>0 and data%8==0 and 0<n<=cap and data+cap*8<1<<64): continue
                        if not _mapped_extent(reader,data,data+cap*8): continue
                        if header in candidates:
                            c=candidates[header]
                            candidates[header]=replace(c,discovery_basis=tuple(dict.fromkeys(c.discovery_basis+('module_global',))))
                            continue
                        # Charge every structural proposal before dereferencing;
                        # common validation retains capture gaps and the permitted
                        # member prefix, rejecting only observed contradictions.
                        if not reader.budget.consume('candidates',1): break
                        c=_validate(reader,header,profile,('module_global',),observe,(result,))
                        if c.status!='invalid': candidates[header]=c
                    carry=blob[-16:]; carry_end=fragment.address+len(fragment.data)
                if reader.budget.remaining('candidates')==0: scan_issues.append('candidate budget exhausted'); break
    diagnostics=tuple(dict.fromkeys(code_issues+tuple(scan_issues)+tuple(reader.budget.issues)))
    viable=[c for c in candidates.values() if c.status!='invalid']
    output=[]
    for c in candidates.values():
        code=any(s.startswith('code:') for s in c.discovery_basis)
        membership='confirmed' if code and len(viable)==1 else ('ambiguous' if len(viable)>1 else 'candidate')
        output.append(replace(c,membership_status=membership,issues=c.issues+diagnostics+(('structural fallback used',) if fallback else ())))
    if not output:
        output.append(RuntimeSliceCandidate(issues=diagnostics+('allgs unavailable',),membership_status='unknown',status='unavailable'))
    return tuple(sorted(output,key=lambda c:c.header or 0))


def observe_span(reader, address, profile):
    """Observe each native field independently; geometry does not require bitmaps."""
    item=dict(address=address,fields={},start=None,end=None,state=None,status='partial',
              geometry_status='partial',completion=False,issues=(),evidence=())
    if not address or address%8 or address+profile.sizes['mspan']>1<<64:
        return {**item,'status':'invalid','geometry_status':'invalid','issues':('invalid mspan pointer',)}
    fields={name:reader.field(address+offset,size) for name,(offset,size) in profile.layouts['mspan'].items()}
    item['fields']=fields; item['evidence']=tuple(fields.values()); issues=[]
    value=lambda name:fields[name].value
    state=value('state'); item['state']={0:'dead',1:'inuse',2:'manual'}.get(state)
    def invalid(reason):
        return {**item,'status':'invalid','geometry_status':'invalid','issues':tuple(issues+[reason])}
    if state is None: return {**item,'issues':('span state unavailable',)}
    if state not in (0,1,2): return invalid('invalid span state')
    if state==0:
        return {**item,'status':'valid','geometry_status':'not_applicable','completion':True}
    start,pages=value('startAddr'),value('npages'); item['start']=start
    if start is None or pages is None: return {**item,'issues':('span extent unavailable',)}
    end=start+pages*profile.constants['gc']['PageSize']; item['end']=end
    if not start or start%profile.constants['gc']['PageSize'] or not pages or end>1<<64: return invalid('invalid span extent')
    if not _mapped_extent(reader,start,end): return invalid('unmapped span extent')
    if state==2:
        return {**item,'status':'valid','geometry_status':'valid','completion':True}
    if value('isUserArenaChunk') is None:
        return {**item,'issues':('user arena flag unavailable',)}
    if value('isUserArenaChunk'):
        return {**item,'status':'unsupported','issues':('user arena span unsupported',)}
    required=('nelems','elemsize','spanclass','limit')
    if any(value(k) is None for k in required): return {**item,'issues':('slot geometry unavailable',)}
    n,size,spanclass,limit=(value(k) for k in required); cls=spanclass>>1; gc=profile.constants['gc']
    if not n or not size or n*size>end-start or not start<limit<=end or (cls and limit!=start+n*size): return invalid('invalid slot geometry/limit')
    if cls>=len(gc['SizeClassToSize']): return invalid('invalid size class')
    if cls==0:
        if n!=1 or size!=end-start: return invalid('invalid large span geometry')
    else:
        if size!=gc['SizeClassToSize'][cls] or pages!=gc['SizeClassToNPages'][cls]:
            return invalid('size class geometry mismatch')
        # Exact 126/127 initSpan: baseline Green Tea inline bits are 128 bytes
        # (63+1+63+1) for 16..512-byte slots, plus small scanned pointer bits.
        reserve=128 if profile.constants['experiments']['GreenTeaGC'] and 16<=size<=gc['MinSizeForMallocHeader'] else 0
        if not spanclass&1 and size<=gc['MinSizeForMallocHeader']: reserve+=(end-start)//64
        if n!=(end-start-reserve)//size: return invalid('size class nelems mismatch')
    for name in ('freeindex','freeIndexForScan','allocCount'):
        if value(name) is not None and value(name)>n: return invalid('invalid '+name)
    if value('freeindex') is not None and value('freeIndexForScan') is not None and value('freeIndexForScan')>value('freeindex'):
        return invalid('scan frontier exceeds allocation frontier')
    for name in ('allocBits','gcmarkBits'):
        pointer=value(name)
        if pointer and (pointer%8 or pointer+(n+7)//8>1<<64): return invalid('invalid '+name+' extent/alignment')
    item['geometry_status']='valid'
    if any(f.value is None for f in fields.values()): issues.append('span fields partially captured')
    return {**item,'status':'partial' if issues else 'valid','completion':not issues,'issues':tuple(issues)}


def _mapped_extent(reader, start, end):
    """Manifest VMA coverage only: selection, readability and capture are separate.

    ProcessMemory validates this ordered mapping inventory and its coverage ledger.
    A selected/capture-complete flag is not a separate VMA-census guarantee.
    """
    return reader.memory.is_mapped(start,end-start)


def _unavailable_member_prefix(reader, data, length, kind):
    """Skip materialization only when NO permitted pointer slot is eligible.

    Mixed-policy prefixes still visit every permitted missing/readable member.
    Readable selected capture holes remain eligible, preserving their prefix.
    """
    count=min(length,reader.budget.remaining(kind))
    if not count: return None
    end=data+count*8
    for mapping in reader.memory.mappings:
        if not (mapping.selected and mapping.readable): continue
        lo=max(data,mapping.start); hi=min(end,mapping.end)
        first=data+max(0,(lo-data+7)//8)*8
        if first+8<=hi: return None
    return f'member prefix unavailable by mapping policy: {data:#x}..{end:#x}'


def _possible_mheap_global(header, modules, profile):
    # Exact both SDKs mheap.go: allspans is an inline field of static mheap_.
    # The entire inferred struct must fit an authorized semantic image global;
    # bytes at its tail need not have been captured. This is only a negative
    # geometry check, never identification of runtime.mheap_ by subtraction.
    base=header-profile.layouts['mheap']['allspans'][0]; size=profile.sizes['mheap']
    if not 0<=base<base+size<=1<<64: return False
    return any(m.checks.get('selected_image')=='pass' and image_contains(m,base,size)
               and any(lo is not None and hi is not None and lo<=base and base+size<=hi
                       for key in _GLOBALS for lo,hi in (m.ranges.get(key,(None,None)),))
               for m in modules)


def discover_allspans(reader, modules, profile):
    """Structural proposals in semantic globals, with explicit inferred heap basis.

    A unique candidate is still unnamed: neither the header nor header-offset
    arithmetic independently identifies runtime.mheap_. No goroutine dependency.
    """
    scopes=semantic_global_ranges(reader,modules); candidates={}; cache={}; diagnostics=[]
    def observe(pointer):
        if pointer not in cache:
            cache[pointer]=observe_span(reader,pointer,profile)
        return cache[pointer]
    stop=False
    for start,end in scopes:
        cursor=start; carry=b''; carry_end=None
        while cursor<end and not stop:
            amount=min(65536,end-cursor,reader.budget.remaining('scan_bytes'))
            if not amount:
                reader.budget.consume('scan_bytes',1); diagnostics.append('global scan budget exhausted'); stop=True; break
            result=reader.read(cursor,amount,purpose='scan'); cursor+=amount
            if not result.complete: diagnostics.append('global scan partial')
            for fragment in result.fragments:
                prefix=carry if carry_end==fragment.address else b''
                blob=prefix+fragment.data; origin=fragment.address-len(prefix)
                for offset in range((-origin)%8,len(blob)-23,8):
                    header=origin+offset
                    if header in candidates or not any(lo<=header and header+24<=hi for lo,hi in scopes): continue
                    data=int.from_bytes(blob[offset:offset+8],'little')
                    n=int.from_bytes(blob[offset+8:offset+16],'little',signed=True)
                    cap=int.from_bytes(blob[offset+16:offset+24],'little',signed=True)
                    if not (data>0 and data%8==0 and 0<n<=cap and data+cap*8<=1<<64): continue
                    if not _mapped_extent(reader,data,data+cap*8): continue
                    if not _possible_mheap_global(header,modules,profile): continue
                    if not reader.budget.consume('candidates',1): stop=True; break
                    fields=[reader.field(header+i,8,signed=i!=0) for i in (0,8,16)]
                    # Immutable scan bytes already established these scalars; a
                    # denied redundant decode must not erase that observation.
                    fields=[f if f.value is not None else FieldObservation(header+i,v,result,f.issues)
                            for i,v,f in zip((0,8,16),(data,n,cap),fields)]
                    records=[]; issues=[]; complete=True
                    policy_issue=_unavailable_member_prefix(reader,data,n,'spans')
                    if policy_issue: issues.append(policy_issue); complete=False
                    # Bound actual visits/missing rows, not the native length.
                    for index in range(0 if policy_issue else n):
                        if reader.budget.remaining('decode_bytes')<8:
                            issues.append('span slot decode budget exhausted'); complete=False; break
                        if not reader.budget.consume('spans',1):
                            issues.append('span visit budget exhausted'); complete=False; break
                        pointer=reader.field(data+index*8,8)
                        if pointer.value is None:
                            item=dict(address=None,fields={},status='partial',geometry_status='partial',issues=('span pointer unavailable',))
                        else:
                            item=observe(pointer.value)
                            item=dict(item)
                        records.append({**item,'index':index,'pointer':pointer})
                        if item['status']!='valid': complete=False
                    if records and all(r['status']=='invalid' for r in records) and len(records)==n: continue
                    if len(records)<n: complete=False
                    pointers=[r['address'] for r in records if r['address'] is not None]
                    if len(set(pointers))!=len(pointers): complete=False; issues.append('duplicate span pointer')
                    base=header-profile.layouts['mheap']['allspans'][0]
                    sweep_at=base+profile.layouts['mheap']['sweepgen'][0]
                    sweep=reader.field(sweep_at,4) if base>=0 and any(lo<=sweep_at and sweep_at+4<=hi for lo,hi in scopes) else None
                    context=dict(mheap_address=base if base>=0 else None,sweepgen=sweep,basis='inferred_from_slice_header')
                    evidence=(result,*fields,context)
                    candidates[header]=RuntimeSliceCandidate(header,*fields,tuple(records),('module_global','mheap_offset_inference'),
                        'candidate',complete,tuple(issues),evidence,'valid' if complete else 'partial')
                carry=blob[-16:]; carry_end=fragment.address+len(fragment.data)
                if stop: break
    diagnostics=tuple(dict.fromkeys(diagnostics+reader.budget.issues))
    if not candidates:
        return (RuntimeSliceCandidate(status='unavailable',membership_status='unknown',issues=diagnostics+('allspans unavailable',)),)
    membership='ambiguous' if len(candidates)>1 else 'candidate'
    return tuple(replace(c,membership_status=membership,issues=c.issues+diagnostics) for _,c in sorted(candidates.items()))
