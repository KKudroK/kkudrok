"""Optional precision metadata: exhausting it never changes machine analysis."""
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit

class BindingRecorder:
    def __init__(self,report,budget):
        self.report=report;self.budget=budget;self.allocated=set();self.stopped=False
    def charge(self,key):
        if self.stopped:return False
        if key not in self.allocated:
            try:self.budget.take('effect_bindings')
            except AdvancedLimit as exc:
                self.stopped=True;self.report.bindings_status.issues.append(str(exc));return False
            self.allocated.add(key)
        return True
    def phi(self,value,values,owners):
        rows=[]
        for index,(incoming,links) in enumerate(zip(values,owners)):
            for owner in links:
                key=('phi',value.id,index,str(owner))
                if not self.charge(key):return
                rows.append(dict(owner,operand_index=index,value=incoming.id))
        self.report.phi_inputs[value.id]=rows
    def effect(self,pc,ordinal,effect,before,committed_before,state,cache,evidence):
        if not self.charge(('effect',pc,ordinal)):return
        def get(expr):
            if expr is None:return None
            value=before.registers.get(expr.name) if expr.op=='reg' else cache.get(expr)
            return None if value is None else value.id
        expression=get(effect.expr)
        if effect.kind=='read_memory':
            from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
            expression=get(Expr('load',effect.width,(effect.address,)))
        row=dict(pc=pc,ordinal=ordinal,kind=effect.kind,width=effect.width,target=effect.target,
            expression=expression,address=get(effect.address),input_memory=before.memory.id,
            memory_before=committed_before.memory.id,memory_after=state.memory.id,
            outputs={n:v.id for n,v in state.registers.items() if v!=committed_before.registers.get(n)},
            loads=list(dict.fromkeys(v.id for e,v in cache.items() if e.op=='load')),
            evidence=evidence,extra=effect.to_dict()['extra'])
        if effect.kind in ('call','call_resume'):row['call_pc']=pc
        self.report.effect_bindings[pc,ordinal]=row
    def finish(self):
        status=self.report.bindings_status
        status.processing=not self.stopped and self.report.status.processing
        status.coverage=not self.stopped
        status.convergence=self.report.status.convergence
