"""Observed channel storage and wait relationships, not message history."""
from .values import extent_ok, usable


def _waiting(d, goroutine, node):
    offset,size=d.profile.layouts['g']['waiting']
    current=d.field(goroutine+offset,size); seen=set()
    for _ in range(d.reader.budget.limits.max_collection_elements):
        if current is None: return False
        if current==node: return True
        if not current or current in seen: break
        if not d.work(): return False
        seen.add(current)
        offset,size=d.profile.layouts['sudog']['waitlink']
        current=d.field(current+offset,size)
    d.issue('goroutine waiting chain does not establish sudog membership')
    return False


def _queue(d, channel, address, name):
    first,last=d.field(address,8),d.field(address+8,8)
    result={'first':hex(first) if first is not None else None,'last':hex(last) if last is not None else None,'nodes':[]}
    if first is None: return result
    if not first and last in (None,0): return result
    if not first or last==0:
        d.issue('inconsistent wait queue endpoints')
    current,previous=first,0; seen=set(); terminal=None
    for _ in range(d.reader.budget.limits.max_collection_elements):
        if not current: break
        if current in seen:
            d.issue('wait queue cycle'); break
        if not d.work(): break
        seen.add(current)
        h=d.layout(current,'sudog',('g','next','prev','isSelect','success','waitlink'))
        for field in ('elem','c'):
            offset,_=d.profile.layouts['sudog'][field]
            h[field+'_vp']=d.field(current+offset,8)
            h[field+'_vu']=d.field(current+offset+8,8)
        public={k:hex(v) if v is not None else None for k,v in h.items() if k not in ('isSelect','success')}
        public.update(is_select=h['isSelect'],success=h['success'])
        node={'address':hex(current),**public,'channel_address':hex(h['c_vu']) if h['c_vu'] is not None else None,
              'element_address':hex(h['elem_vu']) if h['elem_vu'] is not None else None}
        result['nodes'].append(node)
        if h['prev']!=previous: d.issue('wait queue prev conflict')
        if h['c_vu']!=channel: d.issue('wait queue channel backreference unavailable or unequal')
        if h['c_vp'] not in (0,channel,None): d.issue('conflicting tracked channel pointer')
        if h['isSelect'] not in (0,1) or h['success'] not in (0,1): d.issue('invalid sudog Boolean')
        if h['g']:
            d.edge(current,h['g'],'wait_goroutine',issues=('relationship only',))
            node['goroutine_fields']=d.layout(h['g'],'g',('atomicstatus','goid','waitreason'))
            node['waiting_membership']=_waiting(d,h['g'],current)
            if not node['waiting_membership']: d.issue('unproven goroutine wait membership')
        else: d.issue('missing or nil waiting goroutine')
        # elem.vu is storage, never automatically typed as a pending message.
        if h['elem_vu']:
            d.edge(current+d.profile.layouts['sudog']['elem'][0]+8,h['elem_vu'],'wait_storage',issues=('not a queued message',))
        terminal=current; previous,current=current,h['next']
    if current not in (0,): d.issue('wait queue preview incomplete')
    if last is not None and terminal!=last: d.issue('wait queue last conflict')
    return result


def decode_channel(d, record, address):
    pointer=d.field(address,8); d.fields.update(value=hex(pointer) if pointer is not None else None,
        nil=pointer==0 if pointer is not None else None,queue=[])
    if not pointer: return
    h=d.layout(pointer,'hchan',('qcount','dataqsiz','buf','elemsize','closed','timer','elemtype','sendx','recvx'))
    d.fields.update(header_address=hex(pointer),raw_qcount=h['qcount'],raw_dataqsiz=h['dataqsiz'],
                    closed=bool(h['closed']) if h['closed'] in (0,1) else None,
                    buffer_address=hex(h['buf']) if h['buf'] is not None else None,
                    send_index=h['sendx'],receive_index=h['recvx'])
    if h['closed'] not in (0,1): d.issue('invalid or missing channel closed flag')
    if h['timer'] is None or h['timer']:
        d.issue('timer channel public length/capacity semantics unsupported')
    else: d.fields.update(length=h['qcount'],capacity=h['dataqsiz'])
    elem=d.types.records.get(record.references.get('Elem'))
    valid=(usable(elem)
           and 0<=elem.size<65536 and h['elemsize']==elem.size and h['elemtype']==elem.address)
    if not valid: d.issue('channel element descriptor or size conflict')
    count,cap,buf,send,recv=(h[n] for n in ('qcount','dataqsiz','buf','sendx','recvx'))
    ring=False
    if None not in (count,cap,send,recv):
        ring=count<=cap and (count==0 and send==recv==0 if cap==0 else send<cap and recv<cap and send==(recv+count)%cap)
        if not ring: d.issue('inconsistent channel ring')
    buffer_valid=True
    if valid and None not in (cap,buf) and cap and elem.size and (not buf or not extent_ok(buf,cap*elem.size)):
        buffer_valid=False; d.issue('invalid channel buffer extent')
    if valid and buffer_valid and None not in (count,cap,buf,recv) and count<=cap and cap and recv<cap:
        for index in range(min(count,d.reader.budget.limits.max_collection_elements)):
            if not d.reader.budget.remaining('slots') or not d.reader.budget.remaining('edges'):
                d.issue('channel queue work budget exhausted'); break
            physical=(recv+index)%cap; slot=buf+physical*elem.size
            d.fields['queue'].append({'index':index,'physical_index':physical,**d.link(slot,elem.id,'channel_element',slot)})
            if d.fields['queue'][-1]['view_id'] is None: break
        if len(d.fields['queue'])!=count: d.issue('channel queue preview incomplete')
    for name in ('recvq','sendq'):
        offset,_=d.profile.layouts['hchan'][name]
        d.fields[name]=_queue(d,pointer,pointer+offset,name)
    recv_nonempty=d.fields['recvq']['first'] not in (None,'0x0')
    send_nonempty=d.fields['sendq']['first'] not in (None,'0x0')
    if count is not None and cap is not None:
        if count>0 and recv_nonempty: d.issue('buffered values conflict with receiver queue')
        if count<cap and send_nonempty: d.issue('buffer space conflicts with sender queue')
        if cap>0 and recv_nonempty and send_nonempty: d.issue('buffered channel has both wait queues')
