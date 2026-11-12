"""Exact-profile ABI eligibility and evidence-bound TypeCatalog signatures.

ABI geometry reuses the focused Go engine. A layout alone is not signature
proof; associations come only from complete typed funcval or static itab reads.
"""
from .analysis import AdvancedLimit
from .ir import _exact_owner
from .call_context.abi import lower_signature, type_from_hint, SCALARS
from .call_context.models import ABIType, Signature, SignatureEvidence, SignatureIndex
from go_runtime_analyzer.runtime_state.profiles import select_runtime_profile
from go_runtime_analyzer.runtime_metadata.models import FieldObservation

ABI_PROFILES = {
    'go1.26.10':'02084c42584d5d338ecd594c61c48db0a6a24cf2d4e47a2ae15a0276d6ae6e20',
    'go1.27.3':'6cb8b9580af1c442cca487c11ee30db31f61beed5ac8cbafa27246665e90a329',
}

KINDS = {1:'bool',2:'int',3:'int8',4:'int16',5:'int32',6:'int64',7:'uint',8:'uint8',
         9:'uint16',10:'uint32',11:'uint64',12:'uintptr',13:'float32',14:'float64',
         15:'complex64',16:'complex128',17:'array',18:'chan',19:'func',20:'interface',
         21:'map',22:'ptr',23:'slice',24:'string',25:'struct',26:'unsafe.Pointer'}


def observed(value):
    if (not isinstance(value,FieldObservation) or value.read is None or not value.read.complete
            or value.issues or value.value is None or value.address!=value.read.address):
        return False
    cursor=value.address;parts=[]
    for fragment in value.read.fragments:
        if fragment.address!=cursor:return False
        parts.append(fragment.data);cursor+=len(fragment.data)
    return (cursor==value.address+value.read.size and
            int.from_bytes(b''.join(parts),'little',signed=value.value<0)==value.value)


def normal_abi(ctx, code, *, decision=None):
    if code.metadata is None or code.anchor_status != 'accepted':
        return False
    decision = decision or select_runtime_profile(ctx.prepared)
    if (decision.status != 'selected' or decision.go_version not in ABI_PROFILES
            or decision.go_version != ctx.runtime.go_version):
        return False
    fields = code.metadata.fields
    flag, fid = fields.get('flag'), fields.get('funcID')
    if not observed(flag) or not observed(fid) or flag.value & ~1:
        return False
    name = code.function.get('name')
    if not name or code.metadata.name!=name or code.metadata.name_read is None or not code.metadata.name_read.complete:
        return False
    # Names can reject hidden/foreign ABIs; they never establish a signature.
    if any(s in name for s in ('.abi0','[go.shape.','[','_cgo','cgo.')):
        return False
    if fid.value == 0:
        return code.anchor_status == 'accepted'
    # WrapperFuncID alone does not establish receiver/dictionary adaptation.
    return False


class TypeResolver:
    """Finite by-value expansion, retaining (module, descriptor) identities."""
    def __init__(self, catalog, budget):
        self.types, self.budget, self.cache = catalog.records, budget, {}

    def record(self, identity):
        record = self.types.get(identity)
        if record is None or record.kind not in KINDS:
            raise ValueError('unresolved_signature_type')
        if record.status == 'invalid':
            raise ValueError('invalid_signature_type')
        # Unrelated missing names are harmless; all consumed geometry must read.
        for key in ('Kind_', 'Size_', 'Align_'):
            if not observed(record.fields.get(key)):
                raise ValueError('unread_signature_geometry')
        if record.fields['Kind_'].value != record.kind or record.fields['Size_'].value != record.size:
            raise ValueError('conflicting_signature_geometry')
        return record

    def resolve(self, identity, stack=(), count=None):
        if identity in self.cache:
            return self.cache[identity]
        count = [0] if count is None else count
        count[0] += 1
        if identity in stack or len(stack) >= self.budget.limits.max_type_depth or count[0] > self.budget.limits.max_type_nodes:
            raise ValueError('signature_type_expansion_limit')
        self.budget.take('signature_nodes')
        t = self.record(identity)
        kind, alignment = KINDS[t.kind], t.fields['Align_'].value
        fields, element, length, target = (), None, None, None
        if alignment not in (1,2,4,8) or type(t.size) is not int or not 0 <= t.size < 1 << 32:
            raise ValueError('invalid_signature_layout')
        if kind == 'struct':
            members = t.fields.get('struct_fields')
            refs = t.references.get('struct_fields')
            if members is None or refs is None or len(members) != len(refs) or len(members) > self.budget.limits.max_type_nodes:
                raise ValueError('partial_aggregate_type')
            rows, end = [], 0
            for i, (member, ref) in enumerate(zip(members, refs)):
                self.budget.take('signature_nodes')
                off, typ = member.get('Offset'), member.get('Typ')
                if not observed(off) or not observed(typ) or ref is None or typ.value != ref[1]:
                    raise ValueError('unresolved_field_type')
                child = self.resolve(ref, stack+(identity,), count)
                if off.value < end or off.value % child.alignment or off.value+child.size > t.size:
                    raise ValueError('invalid_field_layout')
                end = off.value+child.size
                rows.append((off.value, member.get('name') or 'field_'+str(i), child))
            fields = tuple(rows)
        elif kind == 'array':
            n = t.fields.get('Len'); ref = t.references.get('Elem'); elem = t.fields.get('Elem')
            if not observed(n) or not observed(elem) or ref is None or elem.value != ref[1]:
                raise ValueError('unresolved_element_type')
            element = self.resolve(ref, stack+(identity,), count); length = n.value
            if length < 0 or length*element.size != t.size or alignment != element.alignment:
                raise ValueError('invalid_array_layout')
        elif (t.size, alignment) != SCALARS[kind]:
            raise ValueError('invalid_scalar_type_layout')
        if kind in ('ptr','slice'):
            target = t.references.get('Elem')
        result = ABIType(kind,t.size,alignment,identity,target,fields,element,length)
        self.cache[identity] = result
        return result

    def signature(self, identity, *, receiver=None):
        t = self.record(identity)
        if t.kind != 19:
            raise ValueError('unresolved_function_type')
        groups = []
        for key, count_key in (('inputs','InCount'),('outputs','OutCount')):
            count = t.fields.get(count_key); members = t.fields.get(key); refs = t.references.get(key)
            if not observed(count) or members is None or refs is None:
                raise ValueError('missing_signature_members')
            n = count.value if key == 'inputs' else count.value & 0x7fff
            if n != len(members) or n != len(refs) or n > self.budget.limits.max_type_nodes:
                raise ValueError('conflicting_signature_members')
            out=[]
            for member, ref in zip(members, refs):
                self.budget.take('signature_nodes')
                if not observed(member) or ref is None or member.value != ref[1]:
                    raise ValueError('unresolved_signature_member')
                out.append(self.resolve(ref))
            groups.append(tuple(out))
        return Signature(*groups,receiver=receiver,variadic=bool(t.fields['OutCount'].value & 0x8000))


def _number(value):
    try:
        value = int(value,0) if isinstance(value,str) else value
        return value if type(value) is int and 0 < value < 1 << 64 else None
    except ValueError:
        return None


def _read(view, address, size, expected):
    """Views contain complete positioned ReadResults; no captured data is reread."""
    for read in view.evidence:
        if getattr(read,'address',None) == address and getattr(read,'size',None) == size and getattr(read,'complete',False):
            cursor=address;parts=[]
            for fragment in read.fragments:
                if fragment.address != cursor:
                    break
                cursor += len(fragment.data);parts.append(fragment.data)
            if cursor == address+size and int.from_bytes(b''.join(parts),'little')==expected:
                return True
    return False


def resolve_signatures(ctx, functions, *, decision=None):
    result = SignatureIndex(ctx._session_token)
    resolvers = {}
    owners = {}
    try:
        for code in functions:
            ctx.engine_budget.take('signature_bindings')
            result.records[code.key] = SignatureEvidence(code.key,code.function['entry_pc'])
            if (code.anchor_status == 'accepted' and code.instructions and
                    code.instructions[0].address == code.function['entry_pc']):
                owners.setdefault(code.function['entry_pc'],[]).append(code)
    except AdvancedLimit as exc:
        result.issues.append(dict(reason=str(exc)))
        return result
    candidates = {}
    def bind(pc, type_id, source, context, receiver=None):
        ctx.engine_budget.take('signature_bindings')
        found=owners.get(pc,())
        if len(found) != 1 or _exact_owner(ctx,pc) != found[0].key:
            result.issues.append(dict(reason='binding_code_owner_not_unique_entry',entry_pc=pc));return
        code=found[0]; row=result.records[code.key]
        if code.key not in resolvers:
            resolvers[code.key]=TypeResolver(ctx.runtime.types,ctx.engine_for(code))
        try:
            signature=resolvers[code.key].signature(type_id,receiver=receiver)
        except AdvancedLimit as exc:
            row.issues.append(str(exc))
            if ctx.budget.global_exhausted:raise
            return
        except ValueError as exc:
            row.issues.append(str(exc));return
        proof=dict(kind=source,context=context,identity=list(code.key),entry_pc=pc,type_id=type_id)
        row.evidence.append(proof);result.bindings.append(proof)
        candidates.setdefault(code.key,[]).append(signature)
    try:
        for view in ctx.runtime.objects:
            ctx.engine_budget.take('signature_bindings')
            t=ctx.runtime.types.records.get(view.type_id)
            if t is None or view.status != 'observed':continue
            if t.kind == 19:
                fv,pc=_number(view.fields.get('value')),_number(view.fields.get('code_address'))
                if fv is not None and pc is not None and _read(view,view.address,8,fv) and _read(view,fv,8,pc):
                    bind(pc,t.id,'typed_funcval',dict(view_id=view.id,funcval_address=fv,closure_register='rdx',environment='uninterpreted'))
        # Static itab associations do not claim that a dispatch was executed.
        for itab in ctx.runtime.types.references:
            ctx.engine_budget.take('signature_bindings')
            if itab.get('status') != 'valid':continue
            header=itab.get('fields',{})
            if any(not observed(header.get(key)) for key in ('Inter','Type','Fun')):continue
            methods=itab.get('functions',())
            if (not methods or not observed(methods[0]) or methods[0].value == 0
                    or header['Fun'].value!=methods[0].value):continue
            interface=ctx.runtime.types.records.get(itab.get('Inter'))
            concrete=ctx.runtime.types.records.get(itab.get('Type'))
            if (interface is None or interface.kind != 20 or concrete is None
                    or interface.status=='invalid' or concrete.status=='invalid'):continue
            if header['Inter'].value!=interface.address or header['Type'].value!=concrete.address:continue
            count=interface.fields.get('Methods',{}).get('length')
            if not observed(count) or count.value!=len(methods):continue
            refs=interface.references.get('interface_methods',())
            fields=interface.fields.get('interface_methods',())
            if len(methods) != len(refs) or len(fields) != len(refs):continue
            for i,(method,ref) in enumerate(zip(methods,refs)):
                if not observed(method) or ref is None or not observed(fields[i].get('Typ')):continue
                receiver=ABIType('unsafe.Pointer',8,8,type_address=concrete.id)
                bind(method.value,ref,'itab_method',dict(itab_address=itab.get('address'),interface=interface.id,concrete=concrete.id,slot=i,receiver='interface_data_word'),receiver)
        for code in functions:
            row=result.records[code.key];choices=candidates.get(code.key,())
            if not choices:continue
            if any(signature != choices[0] for signature in choices[1:]):
                row.status='conflicting';row.issues.append('signature_or_abi_conflict');continue
            row.signature=choices[0];row.status='associated'
            if normal_abi(ctx,code,decision=decision):row.abi='go_internal'
            else:row.issues.append('unproven_calling_convention_or_hidden_arguments')
            try:
                row.layout=lower_signature(row.signature,budget=ctx.engine_for(code),abi=row.abi)
            except AdvancedLimit as exc:
                row.issues.append(str(exc))
                if ctx.budget.global_exhausted:raise
    except AdvancedLimit as exc:
        result.issues.append(dict(reason=str(exc)))
    return result
