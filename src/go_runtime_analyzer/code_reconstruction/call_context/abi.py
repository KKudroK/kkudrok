"""Exact Go1.26.10 / Go1.27.3 Linux amd64 ABIInternal layout; stack offsets precede CALL's push.

Primary source: matched SDK src/cmd/compile/abi-internal.md.
"""
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from .models import ABIType,CallLayout

INT_REGS=('rax','rbx','rcx','rdi','rsi','r8','r9','r10','r11')
FP_REGS=tuple('xmm'+str(i) for i in range(15))
SCALARS={'bool':(1,1),'int8':(1,1),'uint8':(1,1),'int16':(2,2),'uint16':(2,2),
 'int32':(4,4),'uint32':(4,4),'int64':(8,8),'uint64':(8,8),'int':(8,8),'uint':(8,8),
 'uintptr':(8,8),'ptr':(8,8),'unsafe.Pointer':(8,8),'map':(8,8),'chan':(8,8),'func':(8,8),
 'float32':(4,4),'float64':(8,8),'complex64':(8,4),'complex128':(16,8),
 'string':(16,8),'slice':(24,8),'interface':(16,8)}
POINTERS={'ptr','unsafe.Pointer','map','chan','func'}
def align(value,alignment):return (value+alignment-1)//alignment*alignment

def type_from_hint(spec,*,depth=0,counter=None):
    counter=[0] if counter is None else counter;counter[0]+=1
    if depth>32 or counter[0]>4096:raise ValueError('signature type expansion limit')
    if not isinstance(spec,dict) or not isinstance(spec.get('kind'),str):raise ValueError('type hint needs kind')
    kind=spec['kind'];allowed={'kind','size','alignment','fields','element','length'}
    if set(spec)-allowed:raise ValueError('unknown type hint fields')
    if kind in SCALARS:result=ABIType(kind,*SCALARS[kind])
    elif kind=='array':
        n=spec.get('length')
        if type(n) is not int or not 0<=n<1<<32:raise ValueError('invalid array length')
        element=type_from_hint(spec.get('element'),depth=depth+1,counter=counter)
        if n*element.size>=1<<32:raise ValueError('array size limit')
        result=ABIType(kind,n*element.size,element.alignment,element=element,length=n)
    elif kind=='struct':
        fields=spec.get('fields')
        if not isinstance(fields,list) or len(fields)>4096:raise ValueError('invalid struct fields')
        offset=0;alignment=1;members=[]
        for i,f in enumerate(fields):
            if not isinstance(f,dict) or set(f)-{'name','type'}:raise ValueError('invalid struct field')
            t=type_from_hint(f.get('type'),depth=depth+1,counter=counter)
            name=f.get('name',f'field_{i}')
            if not isinstance(name,str) or len(name)>4096:raise ValueError('invalid field name')
            offset=align(offset,t.alignment);members.append((offset,name,t));offset+=t.size;alignment=max(alignment,t.alignment)
        if members and offset and members[-1][2].size==0:offset+=1
        result=ABIType(kind,align(offset,alignment),alignment,fields=tuple(members))
    else:raise ValueError('unsupported type hint kind: '+kind)
    for key in ('size','alignment'):
        if key in spec and (type(spec[key]) is not int or spec[key]!=getattr(result,key)):raise ValueError('type '+key+' mismatch')
    if result.size>=1<<32:raise ValueError('type size limit')
    return result

def components(t,*,budget,offset=0,path='',depth=0):
    budget.take('abi_components')
    if depth>32:raise ValueError('ABI aggregate depth limit')
    if t.kind=='struct':
        out=[]
        for off,name,child in t.fields:out.extend(components(child,budget=budget,offset=offset+off,path=path+'.'+name,depth=depth+1))
        return out
    if t.kind=='array':
        if t.length==0:return []
        if t.length!=1:raise ValueError('nontrivial_array_stack_assignment')
        return components(t.element,budget=budget,offset=offset,path=path+'[0]',depth=depth+1)
    if t.size==0:return []
    if t.kind not in SCALARS:raise ValueError('unsupported ABI type')
    shape=(('data',8,'int',True),('len',8,'int',False)) if t.kind=='string' else (
       ('data',8,'int',True),('len',8,'int',False),('cap',8,'int',False)) if t.kind=='slice' else (
       ('metadata',8,'int',True),('data',8,'int',True)) if t.kind=='interface' else (
       ('real',t.size//2,'fp',False),('imag',t.size//2,'fp',False)) if t.kind.startswith('complex') else (
       ('',t.size,'fp' if t.kind.startswith('float') else 'int',t.kind in POINTERS),)
    out=[];cursor=offset
    for name,size,bank,pointer in shape:
        budget.take('abi_components')
        out.append(dict(offset=cursor,size=size,bank=bank,pointer=pointer,path=path+('.'+name if name else ''),
            type_address=t.type_address,target_type=t.target_type,component=name or 'scalar',kind=t.kind))
        cursor+=size
    return out

def lower_signature(signature,*,budget,abi='go_internal'):
    result=CallLayout(abi)
    if abi!='go_internal':result.issues.append('unsupported_calling_convention');return result
    if signature.hidden:result.issues.append('hidden_arguments_unmodeled');return result
    cursor=0;spills=[]
    try:
        for returning,types in ((False,([signature.receiver] if signature.receiver else [])+list(signature.inputs)),(True,list(signature.outputs))):
            integer=floating=0
            rows=result.results if returning else result.arguments
            for index,t in enumerate(types):
                budget.take('abi_components')
                if t.size<0 or t.alignment not in (1,2,4,8):raise ValueError('invalid ABI type layout')
                role='result' if returning else 'receiver' if signature.receiver and index==0 else 'argument'
                row=dict(index=index if returning or not signature.receiver else index-1,role=role,type=t.to_dict(budget=budget),size=t.size,components=[])
                try:parts=components(t,budget=budget)
                except ValueError as exc:
                    if str(exc)!='nontrivial_array_stack_assignment':raise
                    parts=None
                ni=sum(c['bank']=='int' for c in parts or ());nf=sum(c['bank']=='fp' for c in parts or ())
                if t.size and parts is not None and integer+ni<=len(INT_REGS) and floating+nf<=len(FP_REGS):
                    row.update(storage='registers')
                    for part in parts:
                        budget.take('abi_components');c=dict(part)
                        if c['bank']=='int':c['register']=INT_REGS[integer];integer+=1
                        else:c['register']=FP_REGS[floating];floating+=1
                        row['components'].append(c)
                    if not returning:spills.append((row,t))
                else:
                    cursor=align(cursor,t.alignment);row.update(storage='stack',stack_offset=cursor,callee_entry_offset=cursor+8)
                    # Layout of stack aggregates remains in the type; no giant array expansion.
                    cursor+=t.size
                rows.append(row)
            cursor=align(cursor,8)
        for row,t in spills:
            cursor=align(cursor,t.alignment);row['spill_offset']=cursor;row['callee_spill_offset']=cursor+8;cursor+=t.size
        result.stack_size=align(cursor,8);result.complete=True
    except (AdvancedLimit,ValueError) as exc:result.issues.append(str(exc))
    return result
