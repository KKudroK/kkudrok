"""Static ABI type recovery from version-native roots and bounded references.

Go 1.26 roots are signed typelinks; Go 1.27 walks DescriptorSize from types+8.
Names use [types,etypes), independently of the descriptor enumeration extent.
Dynamic reflect descriptors and typemap substitution are intentionally unresolved.
"""
from collections import deque
from dataclasses import replace
from .models import FieldObservation, TypeCatalog, TypeRecord
from .modules import contains, image_contains, slice_range

_KIND_STRUCT = {17:'ArrayType',18:'ChanType',19:'FuncType',20:'InterfaceType',
                21:'MapType',22:'PtrType',23:'SliceType',25:'StructType'}


def _typeoff_status(value):
    # Both exact SDK runtime/type.go:resolveTypeOff interpret 0/-1 as nil.
    return 'missing' if value is None else 'nil' if value==0 else 'unreachable' if value==-1 else 'reference'


class _Unavailable(ValueError):
    def __init__(self, reason, invalid=False):
        super().__init__(reason)
        self.invalid = invalid


def _need(condition, reason, invalid=True):
    if not condition: raise _Unavailable(reason, invalid)


class _Decoder:
    def __init__(self, reader, profile):
        self.reader, self.profile = reader, profile
        self.evidence = []

    def observe(self, address, size, bounds, signed=False):
        if not contains(bounds, address, size):
            return FieldObservation(address, issues=('outside module type data',))
        obs = self.reader.field(address, size, signed=signed)
        if obs.read: self.evidence.append(obs.read)
        return obs

    def integer(self, address, size, bounds, signed=False):
        obs = self.observe(address, size, bounds, signed)
        _need(obs.value is not None, 'type bytes unavailable: '+','.join(obs.issues), False)
        return obs.value

    def name(self, address, bounds):
        """abi.Name flags,varint name[,varint tag][,pkgPathOff]."""
        _need(contains(bounds, address), 'name outside type data')
        flags = self.integer(address,1,bounds); cursor = address+1
        def text():
            nonlocal cursor
            n=0
            for i in range(5):
                b=self.integer(cursor,1,bounds); cursor+=1
                _need(i < 4 or b <= 15, 'name varint overflow')
                n |= (b&127)<<(7*i)
                if b < 128: break
            else: raise _Unavailable('name varint overflow',True)
            _need(n <= self.reader.budget.limits.max_string_preview_bytes,'name length limit',False)
            _need(contains(bounds,cursor,n),'name bytes outside type data')
            raw=self.reader.read(cursor,n); self.evidence.append(raw); cursor+=n
            _need(raw.complete,'name bytes unavailable',False)
            try: return b''.join(f.data for f in raw.fragments).decode('utf-8')
            except UnicodeDecodeError: raise _Unavailable('name invalid UTF-8',True)
        name=text(); tag=text() if flags&2 else None
        pkg=self.observe(cursor,4,bounds,True) if flags&4 else None
        return {'name':name,'tag':tag,'flags':flags,'package_offset':pkg,'address':address}

    def package(self, fields, kind, tflag, bounds):
        """Package names authorized by descriptors, never the display name.

        Struct PkgPath describes unexported fields; a named type must also
        have its defining UncommonType path before confirming its identity.
        """
        paths={}; issues=[]
        sources=[]
        if kind in (20,25): sources.append(('native',fields.get('PkgPath'),False))
        named=tflag is not None and bool(tflag&4)
        if named: sources.append(('uncommon',fields.get('uncommon',{}).get('PkgPath'),True))
        for label,observation,relative in sources:
            try:
                value=observation.value if observation is not None else None
                _need(value is not None,label+' package pointer/offset unavailable',False)
                if value==0: continue  # nil abi.Name / zero nameOff means no name.
                path=self.name(bounds[0]+value if relative else value,bounds)['name']
                if path: paths[label]=path
            except _Unavailable as exc: issues.append(label+': '+str(exc))
        if len(set(paths.values()))>1: issues.append('conflicting package paths')
        elif paths and (not named or 'uncommon' in paths):
            fields['package_path']=next(iter(paths.values()))
        if 'package_path' not in fields: issues.append('package path unavailable')
        if issues: fields['package_issues']=tuple(dict.fromkeys(issues))

    def record(self, module, address, descriptor_bounds=None):
        self.evidence=[]; fields={}; refs={}; issues=[]; invalid=False
        bounds=module.ranges.get('types',(None,None))
        descriptor_bounds=descriptor_bounds or bounds
        layout=self.profile.layouts
        for key,(off,width) in layout['Type'].items():
            fields[key]=self.observe(address+off,width,descriptor_bounds,key in ('Str','PtrToThis'))
        def val(key): return fields[key].value
        raw_kind=val('Kind_'); kind=(raw_kind&31) if raw_kind is not None else None
        if raw_kind is not None:
            if raw_kind != kind: issues.append('invalid kind flags'); invalid=True
            if not 1 <= kind <= 26: issues.append('invalid type kind'); invalid=True
        if val('PtrBytes') is not None and val('Size_') is not None and val('PtrBytes') > val('Size_'):
            issues.append('pointer prefix exceeds size'); invalid=True
        for key in ('Align_','FieldAlign_'):
            if val(key) is not None and val(key) not in (1,2,4,8): issues.append(key+': invalid alignment'); invalid=True
        if val('TFlag') is not None and val('TFlag') & ~63: issues.append('unknown TFlag'); invalid=True
        shape=_KIND_STRUCT.get(kind,'Type'); base=self.profile.sizes[shape]
        for key,(off,width) in layout[shape].items():
            if shape=='Type' or key in ('Type','Methods','Fields'): continue
            fields[key]=self.observe(address+off,width,descriptor_bounds)
        tflag=val('TFlag'); uncommon=0; count=0; extension=0; size=None
        try:
            _need(kind is not None and 1<=kind<=26 and tflag is not None,'descriptor geometry unavailable',False)
            _need(not invalid,'invalid descriptor geometry')
            _need(contains(descriptor_bounds,address,base),'kind header outside type data')
            if tflag & 1:
                uncommon=16; u={key:self.observe(address+base+off,width,descriptor_bounds,key=='PkgPath')
                              for key,(off,width) in layout['UncommonType'].items()}
                fields['uncommon']=u
                _need(all(u[k].value is not None for k in ('Mcount','Xcount','Moff')),'uncommon bytes unavailable',False)
                count=u['Mcount'].value
                _need(u['Xcount'].value<=count,'exported method count exceeds count')
            extension_at=address+base+uncommon
            if kind == 19:
                n_in,n_out=val('InCount'),val('OutCount')
                _need(None not in (n_in,n_out),'function counts unavailable',False)
                fields['variadic']=bool(n_out&0x8000); extension=(n_in+(n_out&0x7fff))*8
            elif kind in (20,25):
                key='Methods' if kind==20 else 'Fields'; off=layout[shape][key][0]
                data,n,cap=(self.observe(address+off+i,8,descriptor_bounds,signed=i!=0) for i in (0,8,16))
                fields[key]={'data':data,'length':n,'capacity':cap}
                _need(None not in (data.value,n.value,cap.value),'member slice unavailable',False)
                _need(0<=n.value<=cap.value,'invalid member slice length')
                extension=n.value*(8 if kind==20 else 24)
                if self.profile.release=='go1.27.3':
                    _need(n.value==0 or data.value==extension_at,'noncontiguous kind extension')
            size=base+uncommon+extension+count*16
            _need(contains(descriptor_bounds,address,size),'descriptor extent outside type data')
            # 1.27 requires every contiguous descriptor byte before walking onward.
            if self.profile.release=='go1.27.3':
                raw=self.reader.read(address,size); self.evidence.append(raw)
                _need(raw.complete,'contiguous descriptor bytes unavailable',False)
            fields['descriptor_size']=size
            if kind==19:
                n_in,n_out=val('InCount'),val('OutCount')&0x7fff
                _need(n_in+n_out<=self.reader.budget.limits.max_collection_elements,'function param limit',False)
                args=tuple(self.observe(extension_at+i*8,8,bounds) for i in range(n_in+n_out))
                fields['inputs']=args[:n_in]; fields['outputs']=args[n_in:]
            if kind in (20,25):
                container=fields['Methods' if kind==20 else 'Fields']; n=container['length'].value
                _need(n<=self.reader.budget.limits.max_collection_elements,'member count limit',False)
                entries=[]; key='interface_methods' if kind==20 else 'struct_fields'
                fields[key]=entries
                for i in range(n):
                    at=container['data'].value+i*(8 if kind==20 else 24)
                    item={k:self.observe(at+off,width,bounds,kind==20)
                          for k,(off,width) in layout['Imethod' if kind==20 else 'StructField'].items()}
                    entries.append(item)
                    try:
                        no=item['Name'].value
                        _need(no is not None,'member name unavailable',False)
                        item.update(self.name(bounds[0]+no if kind==20 else no,bounds))
                    except _Unavailable as exc: item['issues']=(str(exc),); issues.append(str(exc))
            if count:
                _need(count<=self.reader.budget.limits.max_collection_elements,'method count limit',False)
                at=address+base+fields['uncommon']['Moff'].value
                _need(contains(descriptor_bounds,at,count*16),'method records outside type data')
                if self.profile.release=='go1.27.3': _need(at==extension_at+extension,'noncontiguous methods')
                fields['methods']=tuple({k:self.observe(at+i*16+off,width,bounds,True)
                    for k,(off,width) in layout['Method'].items()} for i in range(count))
        except _Unavailable as exc:
            issues.append(str(exc)); invalid |= exc.invalid
            if 'descriptor_size' not in fields: size=None
        name=None
        try:
            no=val('Str'); _need(no is not None,'type name offset unavailable',False)
            named=self.name(bounds[0]+no,bounds); fields['name']=named; name=named['name']
            if tflag is not None and tflag&2:
                _need(name.startswith('*'),'ExtraStar missing star'); name=name[1:]
        except _Unavailable as exc: issues.append(str(exc)); invalid |= exc.invalid
        self.package(fields,kind,tflag,bounds)
        def missing(item):
            if isinstance(item,FieldObservation): return item.value is None
            if isinstance(item,dict): return any(missing(v) for k,v in item.items() if k!='PkgPath')
            if isinstance(item,(tuple,list)): return any(missing(v) for v in item)
            return False
        if missing(fields): issues.append('type fields unavailable')
        for key in ('Elem','Key','Group','Slice'):
            if key in fields: refs[key]=fields[key].value
        fields['PtrToThis_status']=_typeoff_status(val('PtrToThis'))
        if val('PtrToThis') not in (None,0,-1): refs['PtrToThis']=bounds[0]+val('PtrToThis')
        for key in ('inputs','outputs'):
            if key in fields: refs[key]=tuple(o.value for o in fields[key])
        if 'struct_fields' in fields: refs['struct_fields']=tuple(i['Typ'].value for i in fields['struct_fields'])
        for label,offset in (('interface_methods','Typ'),('methods','Mtyp')):
            for item in fields.get(label,()): item['type_status']=_typeoff_status(item[offset].value)
        if 'interface_methods' in fields: refs['interface_methods']=tuple(bounds[0]+i['Typ'].value if i['Typ'].value not in (None,0,-1) else None for i in fields['interface_methods'])
        if 'methods' in fields: refs['methods']=tuple(bounds[0]+i['Mtyp'].value if i['Mtyp'].value not in (None,0,-1) else None for i in fields['methods'])
        status='invalid' if invalid else 'partial' if issues else 'valid'
        return TypeRecord(module.module_address,address,name,kind,val('Size_'),fields,refs,status,tuple(dict.fromkeys(issues)),tuple(self.evidence)),size


def recover_types(reader, modules, profile):
    decoder=_Decoder(reader,profile); records={}; invalid=[]; unresolved=[]; issues=[]; pending=deque(); seen=set(); complete=True; itabs=[]
    def add(module,address,bounds=None):
        nonlocal complete
        key=(module.module_address,address)
        if key in seen: return records.get(key), None
        seen.add(key)
        if not contains(module.ranges.get('types',(None,None)),address,48):
            invalid.append((key,'type reference outside selected module')); complete=False; return None,None
        if not reader.budget.consume('types',1):
            unresolved.append((key,'types budget exhausted')); complete=False; return None,None
        record,size=decoder.record(module,address,bounds); records[key]=record
        if record.status!='valid':
            complete=False
            (invalid if record.status=='invalid' else unresolved).append((key,record.issues))
        pending.append((module,key))
        return record,size
    for module in modules:
        if 'typemap' in module.fields and module.fields['typemap'].value != 0:
            issues.append('typemap substitution unsupported/unavailable; references are encoded static targets'); complete=False
        if not contains(module.ranges.get('types',(None,None)),module.ranges.get('types',(None,None))[0],0):
            unresolved.append((module.module_address,'module type range unavailable')); complete=False; continue
        bounds=module.ranges.get('type_descriptors',(None,None))
        if profile.release=='go1.27.3':
            if not contains(bounds,bounds[0],8):
                invalid.append((module.module_address,'invalid descriptor bounds')); complete=False; continue
            cursor=bounds[0]+8
            while cursor<bounds[1]:
                cursor=(cursor+7)&~7
                if cursor==bounds[1]: break
                record,size=add(module,cursor,bounds)
                if size is None or record is None or record.status=='invalid': complete=False; break
                cursor+=size
        else:
            links=module.slices.get('typelinks'); region=slice_range(links,4)
            if region[0] is None or not image_contains(module,region[0],region[1]-region[0]):
                unresolved.append((module.module_address,'typelinks unavailable/outside selected image')); complete=False; continue
            count=links.length.value
            for i in range(count):
                if i>=reader.budget.limits.max_types:
                    unresolved.append((module.module_address,'typelink count limit')); complete=False; break
                obs=reader.field(region[0]+i*4,4,signed=True)
                if obs.value is None:
                    unresolved.append((obs.address,obs.issues)); complete=False; continue
                record,_=add(module,module.ranges['types'][0]+obs.value)
                if record is not None:
                    fields={**record.fields,'typelinks':record.fields.get('typelinks',())+(obs,)}
                    records[record.id]=replace(record,fields=fields,evidence=record.evidence+(obs,))
    # Static ITabs can introduce interface descriptors absent from typelinks.
    for module in modules:
        region=module.ranges.get('itabs',(None,None))
        links=module.slices.get('itablinks')
        if profile.release=='go1.26.10':
            link_range=slice_range(links,8)
            if links is None: continue
            if link_range[0] is None or not image_contains(module,link_range[0],link_range[1]-link_range[0]):
                unresolved.append((module.module_address,'itablinks unavailable/outside selected image')); complete=False; continue
            addresses=[]
            for i in range(min(links.length.value,reader.budget.limits.max_collection_elements)):
                item=reader.field(link_range[0]+8*i,8)
                if item.value is None:
                    unresolved.append((module.module_address,'itab link unavailable',item)); complete=False
                else: addresses.append((item.value,item))
            if len(addresses)<links.length.value: complete=False
        else:
            addresses=None
            if region[0] is None:
                unresolved.append((module.module_address,'itab range unavailable')); complete=False; continue
        cursor=region[0] if addresses is None else 0
        count=0
        while (cursor<region[1] if addresses is None else count<len(addresses)):
            if count>=reader.budget.limits.max_collection_elements:
                unresolved.append((module.module_address,'itab count limit')); complete=False; break
            at=cursor if addresses is None else addresses[count][0]
            link=None if addresses is None else addresses[count][1]; count+=1
            evidence=[]; entry={'address':at,'module_address':module.module_address,'status':'partial','issues':(),'functions':()}
            if link is not None: entry['link']=link; evidence.append(link)
            try:
                _need(image_contains(module,at,32),'itab header outside selected image')
                if addresses is not None:
                    # Individual reads remain positioned; union membership is
                    # checked again after the variable function extent is known.
                    bounds=(0,1<<64)
                else: bounds=region
                _need(contains(bounds,at,32),'itab header outside bounds')
                observed={k:reader.field(at+off,width) for k,(off,width) in profile.layouts['ITab'].items()}
                evidence.extend(observed.values()); entry['fields']=observed
                inter=observed['Inter'].value; concrete=observed['Type'].value; fun=observed['Fun'].value
                _need(None not in (inter,concrete,fun),'itab bytes unavailable',False)
                ir,_=add(module,inter); tr,_=add(module,concrete)
                entry['Inter']=ir.id if ir else None; entry['Type']=tr.id if tr else None
                _need(ir is not None and tr is not None,'itab types outside supported module',False)
                _need(ir.kind==20,'itab Inter is not interface')
                methods=ir.fields.get('Methods',{}).get('length',FieldObservation()).value
                _need(methods is not None,'interface method count unavailable',False)
                _need(methods<=reader.budget.limits.max_collection_elements,'itab methods limit',False)
                _need(fun==0 or methods>0,'itab implementation with empty interface')
                n=1 if fun==0 else methods; size=24+8*n
                _need(contains(bounds,at,size) and image_contains(module,at,size),'itab function extent outside selected image/bounds')
                functions=tuple(reader.field(at+24+8*i,8) for i in range(n)); evidence.extend(functions)
                entry['functions']=functions; entry['size']=size
                _need(all(f.value is not None for f in functions),'itab functions unavailable',False)
                _need(observed['Hash'].value is not None and tr.fields['Hash'].value is not None,'itab hash unavailable',False)
                _need(observed['Hash'].value==tr.fields['Hash'].value,'itab concrete hash mismatch')
                entry['status']='valid'
                if addresses is None: cursor+=size
            except _Unavailable as exc:
                entry['status']='invalid' if exc.invalid else 'partial'; entry['issues']=(str(exc),)
                complete=False
                (invalid if exc.invalid else unresolved).append((module.module_address,'itab',at,str(exc)))
                if addresses is None:
                    entry['evidence']=tuple(evidence); itabs.append(entry); break
            entry['evidence']=tuple(evidence); itabs.append(entry)
    # Resolve only inside the originating selected module, never across images.
    while pending:
        module,key=pending.popleft(); record=records[key]; resolved={}
        def link(address,label):
            nonlocal complete
            if address is None or address==0:
                unresolved.append((key,label,address,'type pointer unavailable/nil')); complete=False; return None
            ident=(module.module_address,address)
            if not contains(module.ranges['types'],address,48):
                unresolved.append((key,label,address,'outside selected module; dynamic/other module unsupported')); complete=False; return None
            add(module,address)
            return ident if ident in records else None
        for label,target in record.references.items():
            if isinstance(target,tuple):
                source=record.fields.get(label,())
                resolved[label]=tuple(None if label in ('methods','interface_methods') and source[i]['type_status'] in ('nil','unreachable') else link(a,label) for i,a in enumerate(target))
            else: resolved[label]=link(target,label)
        records[key]=replace(record,references=resolved)
    # A record with unresolved references is partial even if all scalar bytes read.
    for item in unresolved:
        key=item[0]
        if key in records and records[key].status=='valid':
            records[key]=replace(records[key],status='partial',issues=records[key].issues+('type reference unresolved',))
    if not modules: complete=False; issues.append('no selected modules')
    return TypeCatalog(records,tuple(itabs),complete,tuple(unresolved),tuple(invalid),'complete' if complete else 'partial',tuple(issues))
