"""Pure fixed-width expression evaluation, also used for constant folding."""
from .registers import CANONICAL

def mask(width):return (1<<width)-1

def signed(v,width):return v-(1<<width) if v&(1<<(width-1)) else v

def fold(op,width,values,*,value=None,name=None,arg_widths=()):
    if op=='ite':
        c,a,b=values
        return a if c==1 else b if c==0 else a if a is not None and a==b else None
    if any(v is None for v in values):return None
    a=values[0] if values else 0;b=values[1] if len(values)>1 else 0
    if op=='const':r=value
    elif op=='assemble_le':r=sum(v<<(8*i) for i,v in enumerate(values))
    elif op=='add':r=a+b
    elif op=='sub':r=a-b
    elif op=='and':r=a&b
    elif op=='or':r=a|b
    elif op=='xor':r=a^b
    elif op=='not':r=~a
    elif op=='extract':r=a>>value
    elif op=='insert':r=(a&~(mask(arg_widths[1])<<value))|(b<<value)
    elif op in ('zext','trunc'):r=a
    elif op=='sext':r=signed(a,arg_widths[0])
    elif op=='eq':r=int(a==b)
    elif op=='ult':r=int(a<b)
    elif op=='slt':r=int(signed(a,arg_widths[0])<signed(b,arg_widths[1]))
    elif op=='parity':r=int((a&255).bit_count()%2==0)
    elif op=='shl':r=a<<b
    elif op=='shr':r=a>>b
    elif op=='sar':r=signed(a,arg_widths[0])>>b
    elif op=='shift_cf':
        w=arg_widths[0]
        if b==0:return None
        if name in ('shl','shr') and b>=w:return None
        r=((a>>(w-b)) if name=='shl' else a>>(min(b,w)-1))&1
    else:return None
    return r&mask(width) if r is not None else None

def evaluate(expr,registers,memory):
    if expr.op=='reg':return registers.get(expr.name,0)
    if expr.op=='unknown':return None
    if expr.op=='const':return expr.value
    values=[evaluate(a,registers,memory) for a in expr.args]
    if expr.op=='load':
        if values[0] is None:return None
        raw=[memory.get((values[0]+i)&mask(64)) for i in range(expr.width//8)]
        return int.from_bytes(bytes(raw),'little') if all(v is not None for v in raw) else None
    return fold(expr.op,expr.width,values,value=expr.value,name=expr.name,arg_widths=tuple(a.width for a in expr.args))

def execute_instruction(ins,registers,memory):
    before=dict(registers);old=dict(memory);r=dict(registers);m=dict(memory)
    for e in ins.effects:
        if e.kind in ('set_register','set_flag'):r[e.target]=evaluate(e.expr,before,old)
        elif e.kind=='write_memory':
            address=evaluate(e.address,before,old);v=evaluate(e.expr,before,old)
            if address is None:m.clear()
            else:
                for i in range(e.width//8):m[(address+i)&mask(64)]=None if v is None else (v>>(i*8))&255
        elif e.kind in ('barrier','call_resume'):
            keep=('rsp','rbp','r14') if e.kind=='call_resume' and e.extra.get('mode')=='go_internal' else ()
            r.update({k:before.get(k,0) if k in keep else None for k in CANONICAL});m.clear()
            if keep:r['xmm15']=0
        elif e.kind=='return':r['rsp']=evaluate(e.extra['caller_sp'],before,old)
    return r,m
