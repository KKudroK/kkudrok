"""Descriptor-authorized values. Storage association and decode success are separate."""
import math
import struct
from dataclasses import replace

from .models import DecodedValue, ObjectSeed, ObjectView, ReferenceEdge

_LIMIT = 1 << 64
_SIGNED = {2:8, 3:1, 4:2, 5:4, 6:8}
_UNSIGNED = {7:8, 8:1, 9:2, 10:4, 11:8, 12:8}


def native(record, name):
    value = record.fields.get(name)
    return getattr(value, 'value', None)


def extent_ok(address, size):
    return (type(address) is int and type(size) is int and 0 <= address < _LIMIT
            and 0 <= size <= _LIMIT-address)


def usable(record):
    return (record is not None and type(record.kind) is int and 1<=record.kind<=26
            and type(record.size) is int and 0<=record.size<_LIMIT
            and (record.status=='valid' or (record.status=='partial'
                 and type(record.fields.get('descriptor_size')) is int
                 and record.fields['descriptor_size']>=48)))


class _Value:
    """One value's small accumulator, shared by the two container decoders."""
    def __init__(self, reader, view, types, profile, admitted=None):
        self.reader, self.view, self.types, self.profile = reader, view, types, profile
        self.fields, self.issues, self.evidence, self.children, self.edges = {}, [], [], [], []
        self.admitted = admitted if admitted is not None else {}
        self.proposed = set()
        self.observations = {}

    def issue(self, message):
        if message not in self.issues: self.issues.append(message)

    def field(self, address, size, *, signed=False):
        if not extent_ok(address, size) or size <= 0:
            self.issue('invalid field extent'); return None
        observation = self.reader.field(address, size, signed=signed)
        self.evidence.append(observation)
        self.observations[address]=observation
        if observation.value is None: self.issue('unavailable field at '+hex(address))
        return observation.value

    def layout(self, address, name, fields):
        result = {}
        for key in fields:
            offset, size = self.profile.layouts[name][key]
            result[key] = self.field(address+offset, size, signed=(name=='table' and key=='index'))
        return result

    def work(self):
        if self.reader.budget.consume('slots', 1): return True
        self.issue('slots budget exhausted'); return False

    def edge(self, address, target_address, relation, target=None, *, issues=()):
        if not self.reader.budget.consume('edges', 1):
            self.issue('edges budget exhausted'); return None
        observation=self.observations.get(address)
        evidence=(self.view,)+((observation,) if observation is not None else tuple(self.evidence[-1:]))
        edge = ReferenceEdge(self.view.id, target, address, target_address, relation,
            'candidate' if self.view.status=='candidate' else ('unresolved' if target is None else 'observed'),
            evidence, tuple(issues))
        self.edges.append(edge)
        return edge

    def child(self, address, type_id, relation, source_address=None):
        """Admit work before allocating a seed/link, even for aliases and zero size."""
        if not self.work(): return None
        record = self.types.records.get(type_id)
        if not usable(record) or not extent_ok(address, record.size):
            self.issue('unresolved child descriptor or extent')
            self.edge(source_address, address, relation, issues=('unresolved descriptor or extent',))
            return None
        identity=(address,type_id,record.size)
        if identity not in self.admitted and identity not in self.proposed and len(self.proposed) >= self.reader.budget.remaining('views'):
            self.issue('views budget limits child expansion')
            self.edge(source_address, address, relation, issues=('view limit',))
            return None
        child_view = ObjectView(address, type_id, record.size)
        edge=self.edge(source_address, address, relation, child_view.id)
        if edge is None: return None
        if identity not in self.admitted: self.proposed.add(identity)
        self.children.append(ObjectSeed(address, type_id, record.size,
            (relation,), 'candidate' if self.view.status=='candidate' else 'observed',
            (record,edge)))
        return child_view.id

    def link(self, address, type_id, relation, source_address=None):
        ident = self.child(address, type_id, relation, source_address)
        return {'address':hex(address) if address is not None else None, 'view_id':ident,
                'status': 'candidate' if ident and self.view.status=='candidate' else 'observed' if ident else 'unresolved',
                'reason':None if ident else 'descriptor, extent or work unavailable'}

    def sequence(self, data, count, element, relation):
        result = []
        record = self.types.records.get(element)
        if not usable(record) or not extent_ok(data, record.size*count):
            self.issue('unresolved element descriptor or sequence extent'); return result
        permitted = min(count, self.reader.budget.limits.max_collection_elements)
        for index in range(permitted):
            if not self.reader.budget.remaining('slots') or not self.reader.budget.remaining('edges'):
                self.issue('sequence work budget exhausted'); break
            address = data+index*record.size
            result.append({'index':index, **self.link(address, element, relation, address)})
            if result[-1]['view_id'] is None: break
        if len(result)!=count: self.issue('collection preview incomplete')
        return result

    def finish(self, record):
        result = replace(self.view, fields=self.fields, issues=tuple(self.view.issues)+tuple(self.issues),
            evidence=self.view.evidence+tuple(self.evidence), type_name=record.name if record else None,
            status='candidate' if self.view.status=='candidate' else 'partial' if self.issues else 'observed')
        return DecodedValue(result, tuple(self.children), tuple(self.edges), tuple(self.issues), not self.issues)


def _number(value):
    if math.isfinite(value): return value
    return {'special':'NaN' if math.isnan(value) else 'Infinity' if value>0 else '-Infinity'}


def _string(d, address):
    data, length = d.field(address,8), d.field(address+8,8)
    d.fields.update(data_address=hex(data) if data is not None else None, length=length)
    if data is None or length is None: return
    if not extent_ok(data,length) or (length and not data):
        d.issue('invalid string extent'); return
    size = min(length,d.reader.budget.limits.max_string_preview_bytes,
               d.reader.budget.remaining('preview_bytes'),d.reader.budget.remaining('decode_bytes'))
    d.reader.budget.consume('preview_bytes',size)
    read = d.reader.read(data,size); d.evidence.append(read)
    raw = bytearray(); cursor=data
    for fragment in read.fragments:
        if fragment.address!=cursor: break
        raw.extend(fragment.data); cursor+=len(fragment.data)
    d.fields['raw_bytes']=raw.hex()
    try: d.fields['text']=raw.decode('utf-8')
    except UnicodeDecodeError: d.fields['text']=None
    d.fields['preview_complete']=len(raw)==length
    if len(raw)!=length: d.issue('string preview incomplete')


def _interface(d, record, address):
    word, data = d.field(address,8), d.field(address+8,8)
    d.fields.update(type_word=hex(word) if word is not None else None,
                    data_address=hex(data) if data is not None else None, nil=word==0 if word is not None else None)
    if word is None or word==0: return
    dynamic=None
    methods=record.fields.get('interface_methods')
    if methods is None:
        d.issue('unavailable static interface methods'); return
    if not methods:
        target=d.types.records.get((record.module_address,word))
        if usable(target): dynamic=target.id
    else:
        match=None
        for entry in d.types.references:
            if not d.work(): break
            if entry.get('address')==word and entry.get('status')=='valid' and entry.get('Inter')==record.id:
                if match is not None:
                    match=None; d.issue('ambiguous static itab'); break
                match=entry
        if match is not None: dynamic=match.get('Type')
    target=d.types.records.get(dynamic)
    if not usable(target):
        d.issue('unresolved dynamic interface descriptor or static itab')
        d.edge(address+8,data,'interface',issues=('unresolved dynamic descriptor',)); return
    flags,ptrbytes=native(target,'TFlag'),native(target,'PtrBytes')
    if flags is None or data is None:
        d.issue('missing interface directness or data'); return
    direct=bool(flags&32); d.fields['direct']=direct
    if direct and (target.size!=8 or ptrbytes!=8):
        d.issue('inconsistent direct interface geometry'); return
    if not direct and not data and target.size:
        d.issue('nil indirect interface storage'); return
    storage=address+8 if direct else data
    d.fields['dynamic_value']=d.link(storage,dynamic,'interface',address+8)


def decode_value(reader, view, types, profile, *, _admitted=None):
    """Decode one typed storage view; descendants are admitted seeds plus links.

    Completion describes this decode only. build_graph propagates descendant
    failures; candidate association never becomes an observed association.
    """
    d=_Value(reader,view,types,profile,_admitted); record=types.records.get(view.type_id)
    if not usable(record) or not extent_ok(view.address,view.extent):
        d.issue('unavailable valid descriptor or view extent'); return d.finish(record)
    if record.status!='valid':
        d.issue('partial type descriptor')
        for issue in record.issues: d.issue(issue)
    if view.extent < record.size:
        d.issue('view smaller than descriptor'); return d.finish(record)
    a,k=view.address,record.kind
    width={18:8,19:8,20:16,21:8,22:8,23:24,24:16,26:8}.get(k)
    if width is not None and record.size!=width:
        d.issue('kind storage width conflict'); return d.finish(record)
    if k in _SIGNED or k in _UNSIGNED or k==1:
        size=1 if k==1 else (_SIGNED if k in _SIGNED else _UNSIGNED)[k]
        if record.size!=size: d.issue('scalar descriptor width conflict')
        else:
            value=d.field(a,size,signed=k in _SIGNED)
            if k==1:
                d.fields['bits']=value
                if value not in (None,0,1): d.issue('corrupt bool byte')
                d.fields['value']=bool(value) if value in (0,1) else None
            else: d.fields['value']=value
    elif k in (13,14,15,16):
        size={13:4,14:8,15:8,16:16}[k]
        if record.size!=size: d.issue('float descriptor width conflict')
        else:
            bits=d.field(a,size)
            if bits is not None:
                raw=bits.to_bytes(size,'little'); d.fields['raw_bytes']=raw.hex()
                values=struct.unpack('<'+{13:'f',14:'d',15:'ff',16:'dd'}[k],raw)
                d.fields['value']=_number(values[0]) if k in (13,14) else {'real':_number(values[0]),'imag':_number(values[1])}
    elif k==24: _string(d,a)
    elif k in (22,26,19):
        target=d.field(a,8); d.fields.update(value=hex(target) if target is not None else None,nil=target==0 if target is not None else None)
        if target:
            if k==22: d.fields['pointee']=d.link(target,record.references.get('Elem'),'pointer',a)
            elif k==26: d.edge(a,target,'unsafe_pointer',issues=('no automatic unsafe.Pointer traversal',))
            else:
                code=d.field(target,8); d.fields['code_address']=hex(code) if code is not None else None
    elif k==20: _interface(d,record,a)
    elif k in (17,23):
        if k==23:
            data,length,capacity=d.field(a,8),d.field(a+8,8),d.field(a+16,8)
            d.fields.update(data_address=hex(data) if data is not None else None,length=length,capacity=capacity,
                            nil=data==0 if data is not None else None)
            if None in (data,length,capacity): return d.finish(record)
            if length>capacity or (data==0 and (length or capacity)):
                d.issue('invalid slice header'); return d.finish(record)
            elem=types.records.get(record.references.get('Elem'))
            if not usable(elem) or not extent_ok(data,capacity*elem.size):
                d.issue('invalid slice capacity extent'); return d.finish(record)
        else:
            data,length=a,native(record,'Len')
            d.fields['length']=length
            elem=types.records.get(record.references.get('Elem'))
            if length is None or not usable(elem) or elem.size*length!=record.size:
                d.issue('invalid array descriptor extent'); return d.finish(record)
        d.fields['elements']=d.sequence(data,length,record.references.get('Elem'),'element')
    elif k==25:
        fields=record.fields.get('struct_fields'); refs=record.references.get('struct_fields',())
        d.fields['members']=members=[]
        if fields is None: d.issue('unavailable struct fields')
        else:
            for i,field in enumerate(fields):
                if i>=reader.budget.limits.max_collection_elements: break
                if not reader.budget.remaining('slots') or not reader.budget.remaining('edges'):
                    d.issue('struct work budget exhausted'); break
                offset=getattr(field.get('Offset'),'value',None); tid=refs[i] if i<len(refs) else None
                child=types.records.get(tid)
                if offset is None or child is None or child.size is None or offset+child.size>record.size:
                    if not d.work(): break
                    members.append({'index':i,'name':field.get('name'),'status':'unresolved','reason':'field descriptor or extent unavailable'})
                    d.issue('invalid or unavailable struct field'); continue
                members.append({'index':i,'name':field.get('name'),**d.link(a+offset,tid,'field',a+offset)})
            if len(members)!=len(fields): d.issue('struct preview incomplete')
    elif k==21:
        from .maps import decode_map
        decode_map(d,record,a)
    elif k==18:
        from .channels import decode_channel
        decode_channel(d,record,a)
    else: d.issue('unsupported value kind')
    return d.finish(record)
