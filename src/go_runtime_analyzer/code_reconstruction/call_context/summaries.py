"""Bounded, session-bound machine summaries and caller reanalysis.

Summaries express normal-return machine effects over entry registers/memory.
They do not assign source argument roles and never consume snapshot values.
"""
from dataclasses import dataclass,field
import hashlib,json
from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
from go_runtime_analyzer.code_reconstruction.instruction_ir.registers import CANONICAL


def unknown(width):return Expr('unknown',width,name='conservative_callee_effect')
def reg(name):return Expr('reg',CANONICAL[name],name=name)
def const(value,width=64):return Expr('const',width,value=value)

@dataclass
class FunctionSummary:
    identity: tuple
    session_token: object
    registers: dict = field(default_factory=dict)
    writes: list = field(default_factory=list)
    memory_unknown: bool = True
    normal_stack: bool = False
    stored_input_registers: list = field(default_factory=list)
    status: str = 'unknown'
    revision: int = 0
    issues: list = field(default_factory=list)
    _budget: object = field(default=None,repr=False)
    def semantic(self):
        # Object identity memoization avoids recursive Expr hash and tree
        # expansion. Structural node fingerprints keep equality deterministic
        # across independently allocated equivalent DAGs.
        if self._budget:self._budget.take('summary_nodes',len(self.registers)+2*len(self.writes))
        cache={};rows={}
        roots=list(self.registers.values())+[e for a,v,w in self.writes for e in (a,v)]
        pending=[(root,False) for root in roots]
        while pending:
            expr,ready=pending.pop();key=id(expr)
            if key in cache:continue
            if not ready:
                if self._budget:self._budget.take('summary_nodes',1+len(expr.args))
                pending.append((expr,True))
                pending.extend((child,False) for child in reversed(expr.args) if id(child) not in cache)
                continue
            row=dict(op=expr.op,width=expr.width,args=[cache[id(child)] for child in expr.args],value=expr.value,name=expr.name)
            ident=hashlib.sha256(json.dumps(row,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            cache[key]=ident;rows.setdefault(ident,row)
        return dict(registers={key:cache[id(value)] for key,value in self.registers.items()},
            writes=[dict(address=cache[id(a)],value=cache[id(v)],width=w) for a,v,w in self.writes],
            expressions=rows,memory_unknown=self.memory_unknown,normal_stack=self.normal_stack,status=self.status,
            stored_input_registers=self.stored_input_registers)
    def digest(self):return hashlib.sha256(json.dumps(self.semantic(),sort_keys=True).encode()).hexdigest()
    def to_dict(self):return dict(identity=list(self.identity),revision=self.revision,
        issues=self.issues,**self.semantic())

class Exporter:
    def __init__(self,report,budget):self.report=report;self.budget=budget;self.cache={};self.active=set()
    def entry_memory(self,ident):
        pending=[(ident,False)];active=set();known={}
        while pending:
            key,ready=pending.pop()
            if key in known:continue
            self.budget.take('summary_nodes')
            if not ready:
                if key in active:return False
                active.add(key);v=self.report.values[key]
                if v['kind']=='entry_memory':known[key]=True;active.remove(key);continue
                if v['kind'] not in ('phi','memory_checkpoint') or not v.get('operands'):return False
                pending.append((key,True))
                pending.extend((child,False) for child in reversed(v.get('operands',[])))
            else:
                known[key]=all(known.get(child,False) for child in self.report.values[key].get('operands',[]))
                active.remove(key)
        return known.get(ident,False)
    def identity_input(self,ident):
        visited=set();roots=set();pending=[ident]
        while pending:
            ident=pending.pop()
            if ident in visited:continue
            self.budget.take('summary_nodes');visited.add(ident);v=self.report.values[ident]
            if v['kind']=='entry':roots.add(v['detail']['machine_register'])
            elif v['kind'] in ('definition','phi'):pending.extend(v.get('operands',[]))
            elif v['kind']=='load' and (v.get('detail') or {}).get('passthrough'):pending.append(v['detail']['passthrough'])
            else:return None
        return reg(next(iter(roots))) if len(roots)==1 else None
    def export(self,ident,depth=0):
        if ident in self.cache:return self.cache[ident]
        self.budget.take('summary_nodes');v=self.report.values[ident];w=v['width']
        if ident in self.active or depth>=64:return unknown(w)
        self.active.add(ident)
        try:
            operands=v.get('operands',v['dependencies']);kind=v['kind'];detail=v.get('detail') or {}
            identity=self.identity_input(ident)
            if v['constant'] is not None:result=const(v['constant'],w)
            elif identity is not None:result=identity
            elif kind=='entry':result=reg(detail['machine_register'])
            elif kind=='load':
                cells=detail.get('load_cells',[])
                if len(cells)==w//8 and cells and all(cells):
                    result=Expr('assemble_le',w,tuple(self.export(i,depth+1) for i in cells))
                elif len(operands)>=2 and self.entry_memory(operands[1]):result=Expr('load',w,(self.export(operands[0],depth+1),))
                else:result=unknown(w)
            elif kind=='memory_byte':result=Expr('extract',w,(self.export(operands[0],depth+1),),value=detail['source_bit'])
            elif kind in ('definition','phi'):
                xs=[self.export(i,depth+1) for i in operands];result=xs[0] if xs and all(self.equal(x,xs[0]) for x in xs) else unknown(w)
            elif kind in ('add','sub','and','or','xor','not','extract','insert','zext','trunc','sext','eq','ult','slt','parity','shl','shr','sar','shift_cf','ite','assemble_le'):
                xs=tuple(self.export(i,depth+1) for i in operands)
                # Bound recursive algebra instead of growing expressions on each summary round.
                result=unknown(w) if any(x.op=='unknown' for x in xs) else Expr(kind,w,xs,value=detail.get('parameter'),name=detail.get('name'))
            else:result=unknown(w)
            self.cache[ident]=result;return result
        finally:self.active.remove(ident)
    def equal(self,a,b):
        if a is b:return True
        pending=[(a,b)];seen=set()
        while pending:
            x,y=pending.pop()
            if (id(x),id(y)) in seen:continue
            self.budget.take('summary_nodes');seen.add((id(x),id(y)))
            if (x.op,x.width,x.value,x.name,len(x.args))!=(y.op,y.width,y.value,y.name,len(y.args)):return False
            pending.extend(zip(x.args,y.args))
        return True
    def address(self,base,offset):
        self.budget.take('summary_nodes',3)
        if base=='absolute':return const(offset)
        if base=='entry_sp':root=reg('rsp')
        elif base.startswith('input_register:'):root=reg(base.split(':',1)[1])
        else:return unknown(64)
        return root if not offset else Expr('add',64,(root,const(offset)))

def summarize(ir,df,abi,budget):
    budget.take('summary_nodes')
    result=FunctionSummary(ir.identity,ir.session_token,revision=df.revision,_budget=budget)
    if not abi or not df.status.convergence or not df.status.processing or not df.returns:
        result.issues=['unsupported_abi_or_incomplete_return_graph'];return result
    x=Exporter(df,budget);returns=df.returns
    result.normal_stack=all(df.values[r['state']['registers']['rsp']]['address']==dict(base='entry_sp',offset=0) for r in returns)
    if not result.normal_stack:result.issues=['unproven_normal_stack_return'];return result
    for name in CANONICAL:
        budget.take('summary_nodes',len(returns))
        vals=[x.export(r['state']['registers'][name]) for r in returns]
        result.registers[name]=vals[0] if all(x.equal(v,vals[0]) for v in vals) else unknown(CANONICAL[name])
    result.memory_unknown=any(r['state']['memory_unknown'] for r in returns)
    budget.take('summary_nodes',sum(len(r['state']['may_writes'])+len(r['state']['cells']) for r in returns))
    writes=set().union(*(set(map(tuple,r['state']['may_writes'])) for r in returns))
    cells=[{(c['base'],c['offset']):c['value'] for c in r['state']['cells']} for r in returns]
    inputs=set()
    def roots(expr):
        pending=[expr];seen=set()
        while pending:
            expr=pending.pop()
            if id(expr) in seen:continue
            budget.take('summary_nodes');seen.add(id(expr))
            if expr.op=='reg':inputs.add(expr.name)
            pending.extend(expr.args)
    for base,offset in sorted(writes):
        budget.take('summary_nodes',len(cells)+1)
        vals=[x.export(c[(base,offset)]) if (base,offset) in c else unknown(8) for c in cells]
        value=vals[0] if all(x.equal(v,vals[0]) for v in vals) else unknown(8)
        roots(value);result.writes.append((x.address(base,offset),value,8))
    result.stored_input_registers=sorted(inputs)
    result.status='partial' if result.memory_unknown or not df.status.coverage else 'modeled'
    return result
