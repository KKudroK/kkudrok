"""Apply a normal-return summary to the caller's pre-call symbolic state."""
from dataclasses import dataclass,field
from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
from go_runtime_analyzer.code_reconstruction.instruction_ir.registers import CANONICAL

def return_slot_proven(solver, trial, slot, key, pc, evidence):
    value=solver.mem.load(trial,slot,64,(key,'return_slot_check'),pc=pc,evidence=evidence)
    expected=solver.call_rows[pc].get('return_pc')
    if expected is not None and value.constant==expected:return True
    solver.boundary(pc,'call_summary','unproven_normal_return_address',evidence)
    return False


def commit_state(state, trial):
    state.registers,state.cells,state.memory=trial.registers,trial.cells,trial.memory
    state.may_writes,state.memory_unknown=trial.may_writes,trial.memory_unknown


@dataclass
class CallEffects:
    session_token: object
    caller: tuple
    revision: int
    bindings: dict
    models: dict = field(default_factory=dict)
    def apply(self,solver,state,before,key,pc,evidence):
        summary=self.bindings.get(pc)
        model=self.models.get(pc)
        if summary is None and model is None:return False
        if summary is not None and summary.session_token!=self.session_token:raise ValueError('mixed summary session')
        target=solver.ir.call_targets.get(pc)
        call=solver.call_rows.get(pc,{})
        instruction=solver.instructions.get(pc)
        effects=[] if instruction is None else [e for e in instruction.effects if e.kind=='call']
        if (target is None or (model is None and (not summary.normal_stack or tuple(summary.identity)!=target['identity'])) or
            call.get('target',{}).get('constant')!=target['entry_pc'] or
            instruction is None or not instruction.supported or len(effects)!=1 or
            effects[0].expr.op!='const' or effects[0].expr.width!=64 or
            effects[0].expr.value!=target['entry_pc']):return False
        if model is not None:
            if (model.session_token is not self.session_token or tuple(model.proof.get('identity',()))!=target['identity'] or model.proof.get('entry_pc')!=target['entry_pc']
                    or not model.proof.get('verified')):return False
            return model.apply(solver,state,before,key,pc,evidence)
        cache={};entry=before.copy()
        solver.budget.take('summary_nodes',3)
        sp=Expr('sub',64,(Expr('reg',64,name='rsp'),Expr('const',64,value=8)))
        entry.registers['rsp']=solver.expression(sp,before,pc,evidence,cache)
        call=solver.call_rows.get(pc,{})
        ret=solver.values.define((key,'return_pc'),64,'const',constant=call.get('return_pc'),pc=pc,evidence=evidence)
        solver.mem.store(entry,entry.registers['rsp'],ret,64,(key,'call_push'),pc=pc,evidence=evidence)
        costs={};unsafe={}
        def evaluate(expr):
            pending=[(expr,False)]
            while pending:
                node,ready=pending.pop();ident=id(node)
                if ident in costs:continue
                solver.budget.take('summary_nodes')
                if not ready:
                    pending.append((node,True))
                    pending.extend((child,False) for child in reversed(node.args) if id(child) not in costs)
                    continue
                costs[ident]=min(solver.budget.limits.max_summary_expr_nodes+1,1+sum(costs[id(child)] for child in node.args))
                unsafe[ident]=node.op=='unknown' or any(unsafe[id(child)] for child in node.args)
            if unsafe[id(expr)] or costs[id(expr)]>solver.budget.limits.max_summary_expr_nodes:
                if costs[id(expr)]>solver.budget.limits.max_summary_expr_nodes:
                    solver.boundary(pc,'call_summary','summary_expression_expansion_limit',evidence)
                return solver.values.define((key,'summary_unknown',expr.width),expr.width,'unknown_summary',
                    [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
            return solver.expression(expr,entry,pc,evidence,{})
        registers={n:evaluate(e) for n,e in summary.registers.items()}
        writes=[(evaluate(a),evaluate(v),w) for a,v,w in summary.writes]
        # All expressions refer to callee entry before any summarized write.
        trial=entry.copy()
        if summary.memory_unknown:
            trial.cells.clear();trial.memory_unknown=True
            trial.memory=solver.values.define((key,'summary_memory'),0,'unknown_memory',
                [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
            solver.boundary(pc,'call_summary','callee_unknown_memory_effects',evidence)
        for i,(address,value,width) in enumerate(writes):solver.mem.store(trial,address,value,width,(key,'summary_write',i),pc=pc,evidence=evidence)
        if not return_slot_proven(solver,trial,entry.registers['rsp'],key,pc,evidence):return False
        for name,width in CANONICAL.items():
            trial.registers[name]=registers.get(name) or solver.values.define((key,'summary_missing',name),width,'unknown_summary',
                [entry.memory]+list(entry.registers.values()),pc=pc,evidence=evidence)
        trial.registers['rsp']=before.registers['rsp']
        commit_state(state,trial)
        call.update(summary_identity=list(summary.identity),summary_revision=summary.revision,summary_status=summary.status,summary_digest=summary.digest())
        if summary.status!='modeled':solver.boundary(pc,'call_summary','partial_callee_summary',evidence)
        return True
