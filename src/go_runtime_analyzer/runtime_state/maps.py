"""Swiss map observations using each release's native descriptor geometry."""
from .values import native, extent_ok, usable


def _geometry(d, record):
    key=d.types.records.get(record.references.get('Key'))
    elem=d.types.records.get(record.references.get('Elem'))
    group=d.types.records.get(record.references.get('Group'))
    size,flags=native(record,'GroupSize'),native(record,'Flags')
    if any(not usable(t) for t in (key,elem,group)) or size is None or flags is None:
        d.issue('unavailable map descriptor geometry'); return None
    if 'KeysOff' in d.profile.layouts['MapType']:
        ko,ks,eo,es=(native(record,n) for n in ('KeysOff','KeyStride','ElemsOff','ElemStride'))
    else:
        ks=native(record,'SlotSize'); off=native(record,'ElemOff')
        ko,eo,es=8,None if off is None else 8+off,ks
    kw,ew=8 if flags&4 else key.size,8 if flags&8 else elem.size
    if (None in (ko,ks,eo,es) or group.size!=size or size<8
            or ko<8 or eo<8 or min(ks,es)<0 or (kw and ks<kw) or (ew and es<ew)
            or ko+7*ks+kw>size or eo+7*es+ew>size):
        d.issue('inconsistent map group geometry'); return None
    return key,elem,size,flags,ko,ks,eo,es


def _slot(d, descriptor, slot, indirect, relation):
    if not indirect: return d.link(slot,descriptor.id,relation,slot)
    target=d.field(slot,8)
    result={'storage_address':hex(slot),'storage_pointer':hex(target) if target is not None else None}
    if not target:
        d.issue('unavailable or nil indirect map storage')
        result.update(view_id=None,status='unresolved',reason='nil or missing storage pointer')
        d.edge(slot,target,relation,issues=('unavailable indirect map storage',))
    else: result.update(d.link(target,descriptor.id,relation,slot))
    return result


def _groups(d, data, count, geometry, *, small, entries):
    key,elem,size,flags,ko,ks,eo,es=geometry
    occupied=deleted=visited=0
    if not extent_ok(data,count*size) or (not data and count):
        d.issue('invalid map groups extent'); return occupied,deleted,False
    limit=d.reader.budget.limits.max_collection_elements
    for gi in range(min(count,limit)):
        if not d.work(): break
        group=data+gi*size
        for si in range(8):
            if not d.work(): break
            control=d.field(group+si,1)
            if control is None: continue
            visited+=1
            if control==0x80: continue
            if control==0xfe:
                deleted+=1
                if small: d.issue('tombstone in small map')
                continue
            if control&0x80:
                d.issue('invalid Swiss control byte'); continue
            occupied+=1
            if len(entries)>=limit:
                d.issue('map entry preview incomplete'); continue
            if not d.work(): break
            # Preserve each logical entry even when zero-width addresses coincide.
            entry={'group_address':hex(group),'group_index':gi,'slot_index':si,'control':control,
                   'key_address':hex(group+ko+si*ks),'element_address':hex(group+eo+si*es)}
            entry['key']=_slot(d,key,group+ko+si*ks,flags&4,'map_key')
            entry['value']=_slot(d,elem,group+eo+si*es,flags&8,'map_value')
            entries.append(entry)
    complete=visited==count*8
    if not complete: d.issue('map groups preview incomplete')
    return occupied,deleted,complete


def decode_map(d, record, address):
    pointer=d.field(address,8); d.fields.update(value=hex(pointer) if pointer is not None else None,
        nil=pointer==0 if pointer is not None else None,entries=[],tables=[])
    if not pointer: return
    geometry=_geometry(d,record)
    if geometry is None: return
    h=d.layout(pointer,'Map',('used','dirPtr','dirLen','globalDepth','globalShift','writing','tombstonePossible'))
    d.fields.update(used=h['used'],header_address=hex(pointer),writing=h['writing'],
                    directory_length=h['dirLen'],tombstone_possible=h['tombstonePossible'])
    if h['writing']!=0: d.issue('map mutation flag unavailable or nonzero')
    if h['tombstonePossible'] not in (0,1): d.issue('invalid tombstonePossible')
    used,data,n=h['used'],h['dirPtr'],h['dirLen']
    if None in (used,data,n): return
    if n==0:
        if not data:
            if used: d.issue('nonempty map without group')
            return
        occupied,deleted,full=_groups(d,data,1,geometry,small=True,entries=d.fields['entries'])
        if occupied>used or (full and occupied!=used): d.issue('map used count conflict')
        return
    depth=h['globalDepth']
    if depth is None or depth>63 or n!=1<<depth or h['globalShift']!=64-depth or not extent_ok(data,n*8) or not data:
        d.issue('invalid map directory geometry'); return
    tables={}; directory=[]; d.fields['directory']=directory
    limit=d.reader.budget.limits.max_collection_elements
    for index in range(min(n,limit)):
        if not d.work(): break
        pointer=d.field(data+index*8,8)
        directory.append({'index':index,'slot_address':hex(data+index*8),'table_address':hex(pointer) if pointer is not None else None})
        if not pointer:
            d.issue('missing or nil map table'); continue
        if pointer in tables:
            tables[pointer]['directory_indices'].append(index); continue
        table={'address':hex(pointer),'directory_indices':[index]}; tables[pointer]=table
        d.fields['tables'].append(table)
        if not d.work(): continue
        t=d.layout(pointer,'table',('used','capacity','growthLeft','localDepth','index'))
        off=d.profile.layouts['table']['groups'][0]
        t.update(data=d.field(pointer+off,8),lengthMask=d.field(pointer+off+8,8)); table.update({**t,'data':hex(t['data']) if t['data'] is not None else None})
        if any(v is None for v in t.values()): continue
        cap,mask=t['capacity'],t['lengthMask']
        if (cap<8 or cap>1024 or cap&(cap-1) or cap!=8*(mask+1)
                or t['localDepth']>depth or t['index']!=index or t['used']>cap
                or t['growthLeft']>(cap-1 if cap==8 else 7*cap//8)):
            d.issue('invalid map table geometry or counters'); continue
        occupied,deleted,full=_groups(d,t['data'],mask+1,geometry,small=False,entries=d.fields['entries'])
        table.update(observed_occupied=occupied,observed_deleted=deleted,completion=full)
        tombstones=7*cap//8-t['used']-t['growthLeft']
        if tombstones<0 or occupied>t['used'] or deleted>tombstones or (full and (occupied!=t['used'] or deleted!=tombstones)):
            d.issue('map table count conflict')
        if deleted and h['tombstonePossible']==0: d.issue('unexpected map tombstone')
    for table in tables.values():
        local=table.get('localDepth'); first=table.get('index')
        if local is None or first is None or local>depth: continue
        width=1<<(depth-local); positions=table['directory_indices']
        if first<0 or first%width or any(i<first or i>=first+width for i in positions) or (len(directory)==n and len(positions)!=width):
            d.issue('map directory alias group conflict')
    full=len(directory)==n and all(t.get('completion',False) for t in tables.values())
    if not full: d.issue('map directory incomplete')
    total=sum(t['used'] for t in tables.values() if t.get('used') is not None)
    if total>used or (full and total!=used): d.issue('map used count conflict')
