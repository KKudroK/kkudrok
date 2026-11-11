"""A deliberately bounded instruction-form table; unsupported forms are barriers."""
from .models import Expr,Effect,IRInstruction
from .registers import REGISTERS,FLAGS

class Unsupported(ValueError):pass

class Builder:
    def __init__(self,ins,budget):self.ins=ins;self.budget=budget;self.nodes={};self.effects=[];self.assumptions=[]
    def x(self,op,width,*args,value=None,name=None):
        if not 1<=width<=128:raise Unsupported('unsupported_width')
        expr=Expr(op,width,tuple(args),value,name)
        if expr not in self.nodes:self.budget.take('expression_nodes');self.nodes[expr]=expr
        return self.nodes[expr]
    def c(self,value,width=64):return self.x('const',width,value=value&((1<<width)-1))
    def reg(self,name):
        if name in FLAGS:return self.x('reg',1,name=name)
        if name not in REGISTERS:raise Unsupported('unsupported_register:'+str(name))
        base,w,lsb=REGISTERS[name];whole=self.x('reg',128 if base.startswith('xmm') else 64,name=base)
        return whole if whole.width==w else self.x('extract',w,whole,value=lsb)
    def resize(self,value,width,signed=False):
        if value.width==width:return value
        return self.x('trunc' if value.width>width else 'sext' if signed else 'zext',width,value)
    def emit(self,kind,**kw):self.budget.take('ir_ops');self.effects.append(Effect(kind,**kw))
    def addr(self,operand,*,pop_adjust=0):
        m=operand['memory']
        if m.get('segment'):raise Unsupported('segment_addressing')
        base=m.get('base');idx=m.get('index')
        a=self.c(self.ins.end) if base=='rip' else self.reg(base) if base else self.c(0)
        if a.width!=64:raise Unsupported('non_64bit_address')
        if pop_adjust and base=='rsp':a=self.x('add',64,a,self.c(pop_adjust))
        if idx:
            reg=self.reg(idx)
            if reg.width!=64 or m['scale'] not in (1,2,4,8):raise Unsupported('unsupported_address_index')
            a=self.x('add',64,a,self.x('shl',64,reg,self.c(m['scale'].bit_length()-1)))
        return self.x('add',64,a,self.c(m.get('displacement',0)))
    def read(self,op,*,width=None):
        w=width or op['size']*8
        if op['kind']=='register':return self.resize(self.reg(op['register']),w)
        if op['kind']=='immediate':return self.c(op['immediate'],w)
        if op['kind']=='memory':
            a=self.addr(op);self.emit('read_memory',address=a,width=w)
            self.assumptions.append('normal_completion_of_memory_access')
            return self.x('load',w,a)
        raise Unsupported('unsupported_operand')
    def write(self,op,value,*,pop_adjust=0):
        w=op['size']*8;value=self.resize(value,w)
        if op['kind']=='register':
            name=op['register']
            if name not in REGISTERS:raise Unsupported('unsupported_register')
            base,bits,lsb=REGISTERS[name]
            if bits!=w:raise Unsupported('register_width_mismatch')
            if bits==32:value=self.resize(value,64)
            elif bits<64:
                whole=self.reg(base)
                # POP SP writes into the already incremented RSP. Every IR
                # expression reads pre-state, so encode that increment here.
                if base=='rsp' and pop_adjust:whole=self.x('add',64,whole,self.c(pop_adjust))
                value=self.x('insert',64,whole,value,value=lsb)
            self.emit('set_register',target=base,expr=value,width=value.width)
        elif op['kind']=='memory':
            self.emit('write_memory',address=self.addr(op,pop_adjust=pop_adjust),expr=value,width=w)
            self.assumptions.append('normal_completion_of_memory_access')
        else:raise Unsupported('unsupported_destination')
    def flag(self,name,value):self.emit('set_flag',target=name,expr=value,width=1)
    def arithmetic_flags(self,kind,a,b,res):
        w=a.width;high=lambda v:self.x('extract',1,v,value=w-1)
        self.flag('zf',self.x('eq',1,res,self.c(0,w)));self.flag('sf',high(res));self.flag('pf',self.x('parity',1,res))
        if kind in ('and','or','xor'):
            self.flag('cf',self.c(0,1));self.flag('of',self.c(0,1));self.flag('af',self.x('unknown',1,name='undefined_af'));return
        self.flag('cf',self.x('ult',1,res,a) if kind=='add' else self.x('ult',1,a,b))
        ab=self.x('xor',w,a,b);ar=self.x('xor',w,a,res)
        self.flag('of',high(self.x('and',w,self.x('not',w,ab) if kind=='add' else ab,ar)))
        self.flag('af',self.x('extract',1,self.x('xor',w,ab,res),value=4))
    def condition(self,code):
        code={'z':'e','nz':'ne','c':'b','nae':'b','nc':'ae','nb':'ae','na':'be','nbe':'a',
              'nge':'l','nl':'ge','ng':'le','nle':'g','pe':'p','po':'np'}.get(code,code)
        f={n:self.reg(n) for n in ('cf','zf','sf','of','pf')};inv=lambda x:self.x('xor',1,x,self.c(1,1))
        sl=self.x('xor',1,f['sf'],f['of'])
        table={'e':f['zf'],'ne':inv(f['zf']),'b':f['cf'],'ae':inv(f['cf']),
               'be':self.x('or',1,f['cf'],f['zf']),'a':inv(self.x('or',1,f['cf'],f['zf'])),
               'l':sl,'ge':inv(sl),'le':self.x('or',1,sl,f['zf']),'g':inv(self.x('or',1,sl,f['zf'])),
               's':f['sf'],'ns':inv(f['sf']),'o':f['of'],'no':inv(f['of']),'p':f['pf'],'np':inv(f['pf'])}
        if code not in table:raise Unsupported('unsupported_condition')
        return table[code]


def lift_instruction(ins,*,evidence,budget,call_mode='unknown'):
    b=Builder(ins,budget);m=ins.mnemonic;ops=ins.operands
    ref=evidence.instruction(evidence.identity,ins.address,ins.bytes_hex,ins.provenance)
    supported=True;reason=None
    try:
        raw=bytes.fromhex(ins.bytes_hex);prefix=[]
        for byte in raw:
            if byte in (0x66,0x67,0xf0,0xf2,0xf3,0x26,0x2e,0x36,0x3e,0x64,0x65):prefix.append(byte)
            else:break
        if any(v in prefix for v in (0x67,0xf0,0xf2,0x26,0x2e,0x36,0x3e,0x64,0x65)) or 0xf3 in prefix and m!='movdqu':raise Unsupported('unsupported_prefix')
        if any(op['kind']=='register' and op['register'] not in REGISTERS for op in ops):raise Unsupported('unsupported_register')
        w=ops[0]['size']*8 if ops else 0
        vector=m in ('movups','movdqu','movaps','movdqa','pxor')
        if vector and (w!=128 or any(op['size']*8!=128 for op in ops)):raise Unsupported('unsupported_vector_form')
        if not vector and w and w not in (8,16,32,64):raise Unsupported('unsupported_width')
        if m in ('mov','movabs','movzx','movsx','movsxd','movups','movdqu','movaps','movdqa') and len(ops)==2:
            value=b.read(ops[1],width=w if ops[1]['kind']=='immediate' else None)
            b.write(ops[0],b.resize(value,w,signed=m in ('movsx','movsxd')))
            if m in ('movaps','movdqa') and any(o['kind']=='memory' for o in ops):b.assumptions.append('aligned_16byte_access')
        elif m=='lea' and len(ops)==2 and ops[0]['kind']=='register' and ops[1]['kind']=='memory':b.write(ops[0],b.addr(ops[1]))
        elif m in ('add','sub','and','or','xor','cmp','test','pxor') and len(ops)==2:
            kind={'cmp':'sub','test':'and','pxor':'xor'}.get(m,m);a=b.read(ops[0]);c=b.read(ops[1],width=w);res=b.x(kind,w,a,c)
            if m not in ('cmp','test'):b.write(ops[0],res)
            if m!='pxor':b.arithmetic_flags(kind,a,c,res)
        elif m in ('not','neg') and len(ops)==1:
            a=b.read(ops[0]);res=b.x('not',w,a) if m=='not' else b.x('sub',w,b.c(0,w),a)
            b.write(ops[0],res)
            if m=='neg':b.arithmetic_flags('sub',b.c(0,w),a,res)
        elif m in ('shl','sal','shr','sar') and len(ops)==2:
            kind='shl' if m=='sal' else m;a=b.read(ops[0]);count=b.x('and',w,b.read(ops[1],width=w),b.c(63 if w==64 else 31,w));res=b.x(kind,w,a,count)
            b.write(ops[0],res);zero=b.x('eq',1,count,b.c(0,w));one=b.x('eq',1,count,b.c(1,w))
            carry=b.x('shift_cf',1,a,count,name=kind);sf=b.x('extract',1,res,value=w-1)
            of=b.x('xor',1,sf,carry) if kind=='shl' else b.x('extract',1,a,value=w-1) if kind=='shr' else b.c(0,1)
            flags=dict(cf=carry,of=b.x('ite',1,one,of,b.x('unknown',1,name='undefined_of')),
                af=b.x('unknown',1,name='undefined_af'),zf=b.x('eq',1,res,b.c(0,w)),sf=sf,pf=b.x('parity',1,res))
            for name,value in flags.items():b.flag(name,b.x('ite',1,zero,b.reg(name),value))
        elif m.startswith('set') and len(ops)==1:b.write(ops[0],b.condition(m[3:]))
        elif m.startswith('cmov') and len(ops)==2 and ops[0]['kind']=='register':b.write(ops[0],b.x('ite',w,b.condition(m[4:]),b.read(ops[1]),b.read(ops[0])))
        elif m=='push' and len(ops)==1:
            width=16 if 0x66 in prefix else 64;sp=b.x('sub',64,b.reg('rsp'),b.c(width//8));value=b.read(ops[0],width=width)
            b.emit('write_memory',address=sp,expr=value,width=width);b.emit('set_register',target='rsp',expr=sp,width=64)
        elif m=='pop' and len(ops)==1:
            width=w;sp=b.reg('rsp');value=b.x('load',width,sp);b.emit('read_memory',address=sp,width=width)
            b.emit('set_register',target='rsp',expr=b.x('add',64,sp,b.c(width//8)),width=64);b.write(ops[0],value,pop_adjust=width//8)
        elif m=='call' and len(ops)==1 and w==64:
            target=b.read(ops[0],width=64);sp=b.x('sub',64,b.reg('rsp'),b.c(8))
            b.emit('call',expr=target,extra=dict(callee_sp=sp,return_pc=ins.end,return_slot=sp))
            if call_mode not in ('unknown','go_internal'):raise Unsupported('unsupported_call_contract')
            b.emit('call_resume',extra=dict(mode=call_mode,clobber='unknown_call_effects'))
            if call_mode=='go_internal':b.assumptions.append('go1.26.0_abiinternal_normal_return')
        elif m=='ret' and not ops:
            sp=b.reg('rsp');b.emit('return',expr=b.x('load',64,sp),extra=dict(caller_sp=b.x('add',64,sp,b.c(8))))
        elif m=='jmp' and len(ops)==1:b.emit('jump',expr=b.read(ops[0],width=64))
        elif ins.control=='conditional' and m.startswith('j'):
            cond=b.x('eq',1,b.reg('rcx'),b.c(0)) if m=='jrcxz' else b.condition(m[1:])
            b.emit('branch',expr=cond,extra=dict(target=ins.target,fallthrough=ins.end))
        elif m=='nop':b.emit('nop')
        else:raise Unsupported('unsupported_instruction_form')
    except Unsupported as exc:
        supported=False;reason=str(exc);b.effects=[];b.assumptions=[];b.emit('barrier',extra=dict(reason=reason,effects='all_mutable_registers_flags_memory'))
    return IRInstruction(ins.address,ins.size,m,b.effects,ref,supported,reason,list(dict.fromkeys(b.assumptions)))
