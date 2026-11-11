"""Thread anchors, saved g contexts and bounded ordinary amd64 frames.

No stack switching, panic/defer continuation, cgo or injected-frame liveness is
inferred. Missing outer frames preserve the observed physical prefix.
"""
from dataclasses import replace
from .models import GoroutineRecord, GoroutineReport, FieldObservation
from .discovery import discover_allgs, observe_g
from .pcdata import lookup_pc

# Exact both SDKs internal/abi/symtab.go. Only boundaries actually used here.
_TOP_FRAME=1
_SP_WRITE=2
_SPECIAL_IDS=frozenset((2,3,4,6,9,12,13,20,21,22))


def unwind_frames(reader, pc_metadata, profile, pc, sp, bounds, *, return_pc=False):
    """Return (physical-prefix, completion, issues); raw PC selects SP metadata.

    Frame dictionaries keep integer physical addresses for root consumers.
    source lookup is separate; stackmap continuation policy is recorded only
    for supported ordinary suspended calls, not arbitrary thread interruption.
    """
    frames=[]; issues=[]; seen=set(); lo,hi=bounds
    for _ in range(reader.budget.limits.max_frames_per_goroutine):
        if None in (lo,hi,pc,sp) or not (0<lo<=sp<hi<1<<64) or sp%8:
            issues.append('stack seed or SP outside bounds'); break
        if (pc,sp) in seen: issues.append('stack cycle'); break
        seen.add((pc,sp))
        if reader.budget.remaining('frames')==0:
            reader.budget.consume('frames',1); issues.append('frame budget exhausted'); break
        query=lookup_pc(pc_metadata,pc,return_pc=return_pc)
        if query['function'] is None:
            issues.append('frame function '+query['status']); break
        if not reader.budget.consume('frames',1): issues.append('frame budget exhausted'); break
        fn=pc_metadata.records[query['function']]
        flag=fn.scalar('flag'); funcid=fn.scalar('funcID')
        frame=dict(query,pc=pc,sp=sp,name=fn.function.name,flag=flag,funcID=funcid,
                   fp=None,argp=None,varp=None,return_address_at=None,return_pc=None,
                   stackmap_pc=None,stackmap_logical_pc=None,stackmap_policy='unsupported',
                   status='partial',completion=False,issues=(),evidence=())
        frames.append(frame)
        if flag is None or funcid is None:
            issues.append('frame flag/function ID unavailable'); break
        delta=query.get('pcsp',{}).get('value')
        if delta is None or delta<0:
            issues.append('ordinary pcsp unavailable or invalid'); break
        fp=sp+delta+8
        if not (sp<fp<=hi and fp<1<<64):
            issues.append('ordinary frame outside stack bounds'); break
        frame.update(fp=fp,argp=fp,varp=fp-16 if fp-8>sp else fp-8,return_address_at=fp-8)
        if flag & _TOP_FRAME:
            frame.update(status='valid',completion=True,stop_reason='TopFrame')
            return tuple(frames),True,()
        if flag & _SP_WRITE:
            issues.append('unsupported SPWrite boundary'); break
        if funcid in _SPECIAL_IDS:
            issues.append('unsupported special stack transition or injected frame'); break
        if return_pc:
            entry=fn.function.entry_address
            map_pc=pc if pc==entry else pc-1
            frame.update(stackmap_pc=map_pc,stackmap_logical_pc=fn.logical_pc(map_pc),
                         stackmap_policy='entry_index_zero' if pc==entry else 'continuation_minus_one')
        ret=reader.field(fp-8,8); frame['evidence']=(ret,); frame['return_pc']=ret.value
        if ret.value is None:
            issues.append('return slot unavailable'); break
        frame.update(status='valid',completion=True)
        if ret.value==0:
            issues.append('zero return PC without TopFrame'); break
        pc,sp,return_pc=ret.value,fp,True
    else: issues.append('per-goroutine frame limit')
    if frames and issues:
        frames[-1]['issues']=tuple(issues)
    return tuple(frames),False,tuple(issues)


def _anchors(reader, profile):
    anchors=[]
    for thread in reader.memory.threads:
        registers=thread.registers
        r14=registers.get('r14'); fs=registers.get('fs_base'); tls=None
        # Both exact Linux amd64 linkers: ld/sym.go Tlsoffset=-PtrSize;
        # runtime/go_tls.h g(r)=0(r)(TLS*1). This is independent of R14.
        if fs is not None and 8<=fs<1<<64: tls=reader.field(fs-8,8)
        values=tuple(dict.fromkeys(v for v in (r14,tls.value if tls else None) if v))
        for address in values:
            if address%8 or address+profile.sizes['g']>=1<<64: continue
            g_m=reader.field(address+profile.layouts['g']['m'][0],8)
            m=g_m.value; curg=procid=g0=FieldObservation()
            if m and m%8==0 and m+profile.sizes['m']<1<<64:
                curg=reader.field(m+profile.layouts['m']['curg'][0],8)
                procid=reader.field(m+profile.layouts['m']['procid'][0],8)
                g0=reader.field(m+profile.layouts['m']['g0'][0],8)
            anchors.append(dict(address=address,thread=thread,r14=r14,fs_g=tls,g_m=g_m,
                                m_curg=curg,m_g0=g0,m_procid=procid,
                                tid_relation='namespace TID not equated to PT_NOTE host TID'))
    return anchors


def _context(reader, fields, address, anchors, profile):
    state=fields['atomicstatus'].value
    if state is None: return None,None,None,False,('g scheduling state unavailable',)
    state &= ~profile.constants['runtime']['_Gscan']
    matching=[a for a in anchors if a['address']==address]
    if state==profile.constants['runtime']['_Grunning']:
        valid=[]; conflicts=[]
        lo,hi=fields['stack.lo'].value,fields['stack.hi'].value
        for a in matching:
            regs=a['thread'].registers; tls=a['fs_g']
            bad=(a['r14']!=address or (tls is not None and tls.value is not None and tls.value!=address)
                 or a['m_curg'].value!=address or a['g_m'].value!=fields['m'].value)
            if bad: conflicts.append('thread R14/FS/g.m/m.curg anchor conflict'); continue
            pc,sp=regs.get('rip'),regs.get('rsp')
            if None not in (pc,sp,lo,hi) and lo<=sp<hi: valid.append((pc,sp,a['thread'].tid))
        if len(valid)==1 and not conflicts:
            return 'thread.registers',valid[0][0],valid[0][1],False,()
        return None,None,None,False,tuple(conflicts or ['running g has no unique current register context'])
    if state in (profile.constants['runtime']['_Gdead'],profile.constants['runtime']['_Gdeadextra'],profile.constants['runtime']['_Gidle']):
        return None,None,None,False,('g has no supported active stack context',)
    syscallsp=fields['syscallsp'].value
    if syscallsp is None: return None,None,None,False,('syscall seed unavailable',)
    if syscallsp:
        return 'g.syscall',fields['syscallpc'].value,syscallsp,True,()
    if state==profile.constants['runtime']['_Gsyscall']:
        return None,None,None,False,('syscall g has zero syscall SP',)
    if state not in (1,4,9,10):
        return None,None,None,False,('unsupported transitional g state',)
    if fields['sched.g'].value not in (0,address,None):
        return None,None,None,False,('saved gobuf.g conflict',)
    return 'g.sched',fields['sched.pc'].value,fields['sched.sp'].value,True,()


def recover_goroutines(reader, modules, metadata, pc_metadata, profile):
    candidates=discover_allgs(reader,modules,metadata,profile); anchors=_anchors(reader,profile)
    by_address={}; memberships={}; issues=[]
    for c in candidates:
        for item in c.records:
            address=item['address']
            if not address or item['status']=='invalid': continue
            by_address.setdefault(address,item)
            memberships.setdefault(address,[]).append(dict(header=hex(c.header),index=item['index'],status=c.membership_status))
    # Anchors can recover a g absent from a partial allgs slice, while never
    # upgrading their individual relationship to allgs membership/census.
    for anchor in anchors:
        for address in (anchor['address'],anchor['m_curg'].value):
            if not address or address in by_address: continue
            if not reader.budget.consume('goroutines',1):
                issues.append('goroutine budget exhausted'); break
            item=observe_g(reader,address,profile)
            if item['status']!='invalid': by_address[address]=item
    records=[]; goids={}
    for address,item in by_address.items():
        fields=item['fields']; local=list(item['issues'])
        goid=fields.get('goid',FieldObservation()).value
        source,pc,sp,return_pc,context_issues=_context(reader,fields,address,anchors,profile)
        local.extend(context_issues)
        if source and None not in (pc,sp):
            # Runtime's explicit nil-PC saved-context startup case.
            if pc==0 and return_pc:
                lo,hi=fields['stack.lo'].value,fields['stack.hi'].value
                if None not in (lo,hi) and lo<=sp and sp+8<=hi:
                    startup=reader.field(sp,8); pc=startup.value; sp+=8
                else: pc=None
            frames,complete,frame_issues=unwind_frames(reader,pc_metadata,profile,pc,sp,
                (fields['stack.lo'].value,fields['stack.hi'].value),return_pc=return_pc)
            local.extend(frame_issues)
        else: frames=(); complete=False
        if complete and frames and frames[-1]['sp']!=fields['stktopsp'].value:
            complete=False; local.append('TopFrame SP does not match observed g.stktopsp')
        rawstate=fields.get('atomicstatus',FieldObservation()).value
        state=rawstate & ~profile.constants['runtime']['_Gscan'] if rawstate is not None else None
        state_names={v:k for k,v in profile.constants['runtime'].items() if k.startswith('_G') and not k.startswith('_Gscan')}
        wait=fields.get('waitreason',FieldObservation()).value
        wait_names={v:k for k,v in profile.constants['runtime'].items() if k.startswith('waitReason')}
        related=tuple(a for a in anchors if a['address']==address or a['m_curg'].value==address)
        public=dict(atomicstatus=rawstate,state=state,state_name=state_names.get(state),
                    waitreason=wait,waitreason_name=wait_names.get(wait),membership=tuple(memberships.get(address,())),
                    context=dict(pc=hex(pc) if pc is not None else None,sp=hex(sp) if sp is not None else None,
                                 source=source,pc_kind='return_pc' if return_pc else 'instruction_pc'),
                    thread_anchors=tuple(dict(tid=a['thread'].tid,r14=hex(a['r14']) if a['r14'] is not None else None,
                        fs_g=hex(a['fs_g'].value) if a['fs_g'] and a['fs_g'].value is not None else None,
                        g_m=hex(a['g_m'].value) if a['g_m'].value is not None else None,
                        m_curg=hex(a['m_curg'].value) if a['m_curg'].value is not None else None,
                        m_g0=hex(a['m_g0'].value) if a['m_g0'].value is not None else None,
                        m_procid=a['m_procid'].value,tid_relation=a['tid_relation']) for a in related))
        complete=complete and item['status']=='valid' and not context_issues
        record=GoroutineRecord(address,goid,'valid' if complete else 'partial',source,frames,public,complete,tuple(local),tuple(fields.values())+related,fields)
        records.append(record)
        if goid is not None: goids.setdefault(goid,[]).append(address)
    collisions={gid:values for gid,values in goids.items() if len(values)>1}
    if collisions:
        issues.append('duplicate goid on distinct g pointers')
        records=[replace(g,completion=False,status='partial',issues=g.issues+('duplicate goid identity conflict',)) if g.goid in collisions else g for g in records]
    real=[c for c in candidates if c.header is not None and c.status!='invalid']
    membership_complete=len(real)==1 and real[0].membership_status=='confirmed' and real[0].completion
    complete=membership_complete and all(g.completion for g in records) and not issues and not reader.budget.issues
    issues.extend(s for c in candidates for s in c.issues)
    return GoroutineReport(tuple(records),candidates,'complete' if complete else ('partial' if records else 'unavailable'),
                           complete,tuple(dict.fromkeys(issues+reader.budget.issues)))
