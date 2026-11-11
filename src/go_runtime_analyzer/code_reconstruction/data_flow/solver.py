"""Deterministic bounded abstract interpretation of the entry-reachable CFG.

Expressions use the instruction pre-state, effects commit in order. No memory
reader is accepted: a captured value cannot become a timeless static constant.
"""
from collections import deque
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from go_runtime_analyzer.code_reconstruction.instruction_ir.evaluate import fold, mask, signed
from go_runtime_analyzer.code_reconstruction.instruction_ir.registers import CANONICAL
from .models import DataFlowReport, State
from .ssa import Values
from .memory import MemoryModel
from .bindings import BindingRecorder

class Solver:
    def __init__(self,ir,budget,summaries=None,observe_pcs=()):
        self.summaries=summaries;self.observe_pcs=set(observe_pcs)
        self.ir=ir;self.budget=budget;self.report=DataFlowReport(ir.identity,ir.session_token)
        self.bindings=BindingRecorder(self.report,budget)
        self.values=Values(self.report,budget);self.mem=MemoryModel(self.values,budget,self.boundary)
        self.blocks={b['start']:b for b in ir.blocks};self.instructions={i.pc:i for i in ir.instructions}
        self.outputs={};self.inputs={};self.call_rows={};self.return_rows={};self.boundary_keys=set();self.conditions={}
        self.coverage=ir.status.coverage;self.processing=ir.status.processing
    def boundary(self,pc,kind,reason,evidence=None):
        key=(pc,kind,reason)
        if key not in self.boundary_keys:
            self.report.boundaries.append(dict(pc=pc,kind=kind,reason=reason,evidence=evidence));self.boundary_keys.add(key)
        self.coverage=False
    def seed(self):
        regs={name:self.values.define(('entry',name),w,'entry',address=('entry_sp',0) if name=='rsp' else ('input_register:'+name,0) if self.summaries is not None and w==64 else None,
                                     detail=dict(machine_register=name)) for name,w in CANONICAL.items()}
        memory=self.values.define(('entry','memory'),0,'entry_memory')
        return State(regs,{},memory)
    def join(self,block,states,owners):
        def phi(key,values):
            result=self.values.phi(key,values,pc=block);self.bindings.phi(result,values,owners);return result
        regs={n:phi(('phi',block,n),[s.registers[n] for s in states]) for n in CANONICAL}
        memory=phi(('phi',block,'memory'),[s.memory for s in states])
        # A missing byte in any predecessor is unknown. Its may-dependency remains in the epoch.
        common=set(states[0].cells)
        for state in states[1:]:common.intersection_update(state.cells)
        cells={k:phi(('phi',block,'cell',k),[s.cells[k] for s in states]) for k in sorted(common)}
        return State(regs,cells,memory,set().union(*(s.may_writes for s in states)),any(s.memory_unknown for s in states))
    def expression(self,expr,state,pc,evidence,cache):
        if expr in cache:return cache[expr]
        key=('expr',pc,expr)
        if expr.op=='reg':
            if expr.name not in state.registers:raise ValueError('unknown canonical IR register: '+str(expr.name))
            return state.registers[expr.name]
        args=[self.expression(a,state,pc,evidence,cache) for a in expr.args]
        if expr.op=='load':
            value=self.mem.load(state,args[0],expr.width,key,pc=pc,evidence=evidence)
        else:
            constant=fold(expr.op,expr.width,[v.constant for v in args],value=expr.value,name=expr.name,
                          arg_widths=tuple(a.width for a in expr.args))
            address=None
            if len(args)==2 and args[0].id==args[1].id:
                if expr.op in ('xor','sub','ult','slt'):constant=0
                elif expr.op=='eq':constant=1
            if expr.op=='and' and any(v.constant==0 for v in args):constant=0
            if expr.op=='or' and any(v.constant==mask(expr.width) for v in args):constant=mask(expr.width)
            if expr.op=='ite' and len(args)==3:
                chosen=args[1] if args[0].constant==1 else args[2] if args[0].constant==0 else None
                if chosen:address=chosen.address
                elif args[1].address==args[2].address:address=args[1].address
            if expr.width==64 and expr.op in ('add','sub'):
                a,b=args
                if a.address is not None and b.constant is not None:
                    delta=b.constant if expr.op=='add' else -b.constant
                    address=(a.address[0],signed((a.address[1]+delta)&mask(64),64))
                elif expr.op=='add' and b.address is not None and a.constant is not None:
                    address=(b.address[0],signed((b.address[1]+a.constant)&mask(64),64))
            value=self.values.define(key,expr.width,expr.op,args,constant=constant,address=address,pc=pc,evidence=evidence,
                                     detail=dict(parameter=expr.value,name=expr.name))
        cache[expr]=value;return value
    def havoc(self,state,before,key,pc,evidence,mode=None):
        all_inputs=[before.memory]+list(before.registers.values())
        effect=self.values.define((key,'effect'),0,'unknown_effect',all_inputs,pc=pc,evidence=evidence)
        keep=('rsp','rbp','r14') if mode=='go_internal' else ()
        for name,width in CANONICAL.items():
            if name in keep:state.registers[name]=before.registers[name]
            else:state.registers[name]=self.values.define((key,'clobber',name),width,'clobber',[effect],
                constant=0 if mode=='go_internal' and name=='xmm15' else None,pc=pc,evidence=evidence)
        state.memory=self.values.define((key,'memory'),0,'unknown_memory',[effect],pc=pc,evidence=evidence)
        state.cells.clear();state.memory_unknown=True
    def transfer(self,block,state):
        state=state.copy()
        for pc in self.blocks[block]['instructions']:
            ins=self.instructions.get(pc)
            if ins is not None and any(e.kind=='call' for e in ins.effects):
                # A policy source at this boundary must not label earlier SSA uses.
                for name,value in list(state.registers.items()):
                    state.registers[name]=self.values.define(('call_input',pc,name),value.width,'definition',[value],
                        constant=value.constant,address=value.address,pc=pc,evidence=ins.evidence,
                        detail=dict(machine_register=name,call_input=True))
                state.memory=self.values.define(('call_input_memory',pc),0,'memory_checkpoint',[state.memory],pc=pc,evidence=ins.evidence)
            before=state.copy()
            if pc in self.observe_pcs:self.report.observed_states[pc]=before.to_dict()
            if ins is None:
                self.havoc(state,before,('missing',pc),pc,None);self.processing=False
                self.boundary(pc,'missing_instruction','no_ir_for_cfg_instruction');continue
            cache={};evaluate=lambda expr:self.expression(expr,before,pc,ins.evidence,cache)
            for ordinal,effect in enumerate(ins.effects):
                key=('effect',pc,ordinal);kind=effect.kind;committed_before=state.copy()
                if kind in ('set_register','set_flag'):
                    value=evaluate(effect.expr)
                    state.registers[effect.target]=self.values.define(key,effect.width,'definition',[value],
                        constant=value.constant,address=value.address,pc=pc,evidence=ins.evidence,
                        detail=dict(machine_register=effect.target))
                elif kind=='write_memory':
                    self.mem.store(state,evaluate(effect.address),evaluate(effect.expr),effect.width,key,pc=pc,evidence=ins.evidence)
                elif kind=='read_memory':
                    # Materialize the access even if its result is discarded (e.g. CMOV memory).
                    from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
                    evaluate(Expr('load',effect.width,(effect.address,)))
                elif kind in ('barrier','call_resume'):
                    applied=kind=='call_resume' and self.summaries is not None and self.summaries.apply(self,state,before,key,pc,ins.evidence)
                    if not applied:
                        self.havoc(state,before,key,pc,ins.evidence,effect.extra.get('mode') if kind=='call_resume' else None)
                        self.boundary(pc,kind,effect.extra.get('reason','callee_effects_not_modeled'),ins.evidence)
                elif kind=='call':
                    self.call_rows[pc]=dict(pc=pc,evidence=ins.evidence,target=evaluate(effect.expr).fact(),
                        incoming_registers={n:v.id for n,v in before.registers.items()},memory=before.memory.id,incoming_state=before.to_dict(),
                        callee_sp=evaluate(effect.extra['callee_sp']).fact(),return_pc=effect.extra['return_pc'],
                        return_slot=evaluate(effect.extra['return_slot']).fact(),roles='unknown',execution='possible_call')
                elif kind=='return':
                    self.return_rows[pc]=dict(pc=pc,evidence=ins.evidence,raw_register_candidates={n:v.id for n,v in before.registers.items()},
                        return_address=evaluate(effect.expr).fact(),caller_sp=evaluate(effect.extra['caller_sp']).fact(),
                        roles='unknown',execution='possible_return',state=before.to_dict())
                elif kind in ('branch','jump'):
                    value=evaluate(effect.expr)
                    if kind=='branch':self.conditions[pc]=value.constant
                elif kind!='nop':
                    self.havoc(state,before,key,pc,ins.evidence);self.boundary(pc,'unknown_ir_effect',kind,ins.evidence)
                self.bindings.effect(pc,ordinal,effect,before,committed_before,state,cache,ins.evidence)
            if pc in self.call_rows:
                for name,value in list(state.registers.items()):
                    state.registers[name]=self.values.define(('call_output',pc,name),value.width,'definition',[value],
                        constant=value.constant,address=value.address,pc=pc,evidence=ins.evidence,
                        detail=dict(machine_register=name,call_output=True))
                self.call_rows[pc]['outgoing_state']=state.to_dict()
        return state
    def solve(self):
        if not self.blocks:
            self.report.status.issues.append('no_cfg_blocks');return self.report
        entry=self.ir.function.get('entry_pc',min(self.blocks))
        if entry not in self.blocks:
            self.report.status.issues.append('entry_block_missing');return self.report
        successors={b:[] for b in self.blocks};predecessors={b:set() for b in self.blocks};active=set()
        for e in self.ir.edges:
            # CALL target edges are evidence, not tail transfers. may_return stays local.
            if e['kind']=='call':continue
            a,b=e['source_block'],e['destination_block']
            if a not in self.blocks:continue
            if b in self.blocks and e['status']=='resolved':successors[a].append(e)
            elif e['status']=='external_resolved':
                self.processing=False;self.boundary(e['instruction'],'external_transfer','tail_call_return_effects_unmodeled')
            elif e['status'] not in ('resolved','external_resolved') or b is not None:
                self.processing=False;self.boundary(e['instruction'],'cfg_boundary',e.get('reason') or e['status'])
        try:
            seed=self.seed();queue=deque([entry]);pending={entry}
            while queue:
                block=queue.popleft();pending.remove(block)
                count=self.report.block_updates.get(block,0)
                if count>=self.budget.limits.max_block_updates:raise AdvancedLimit('block_updates_limit')
                self.budget.take('worklist_updates');self.report.iterations+=1;self.report.block_updates[block]=count+1
                parents=[p for p in sorted(predecessors[block]) if p in self.outputs]
                states=([seed] if block==entry else [])+[self.outputs[p] for p in parents]
                owners=([[dict(kind='entry_seed',predecessor=None,edge=None)]] if block==entry else [])
                for parent in parents:
                    owners.append([dict(kind='edge',predecessor=parent,edge=dict(e)) for e in successors[parent]
                        if e['destination_block']==block and (parent,e['instruction'],e['kind'],block) in active])
                incoming=self.join(block,states,owners);self.inputs[block]=incoming
                output=self.transfer(block,incoming)
                changed=self.outputs.get(block)!=output
                self.outputs[block]=output
                for edge in successors[block]:
                    dest=edge['destination_block'];condition=self.conditions.get(edge['instruction'])
                    key=(block,edge['instruction'],edge['kind'],dest)
                    excluded=(edge['kind']=='taken' and condition==0 or edge['kind']=='fallthrough' and condition==1)
                    # Edges only become active: later loss of a loop constant enables
                    # previously excluded alternatives, never removes prior may-paths.
                    if excluded and key not in active:continue
                    fresh=key not in active;active.add(key);predecessors[dest].add(block)
                    if (changed or fresh) and dest not in pending:queue.append(dest);pending.add(dest)
            self.report.status.convergence=True
            self.report.block_inputs={b:s.to_dict() for b,s in sorted(self.inputs.items())}
            self.report.block_outputs={b:s.to_dict() for b,s in sorted(self.outputs.items())}
            self.report.calls=[self.call_rows[p] for p in sorted(self.call_rows)]
            self.report.returns=[self.return_rows[p] for p in sorted(self.return_rows)]
            self.report.status.processing=self.processing
            self.report.status.coverage=self.coverage
            self.report.pruned_edges=[dict(e,reason='static_constant_condition') for edges in successors.values() for e in edges
                if e['source_block'] in self.outputs and (e['source_block'],e['instruction'],e['kind'],e['destination_block']) not in active]
        except AdvancedLimit as exc:
            reason=str(exc)
            if reason not in self.budget.stops:self.budget.stops.append(reason)
            self.report.status.issues.append(reason);self.report.status.convergence=False
            # Partial iteration values are not a fixed point. Keep dependency evidence only.
            for value in self.report.values.values():
                value.update(constant=None,address=None,fact_status='invalidated_nonconverged')
        self.bindings.finish()
        return self.report

def validate_contract(ir,incoming=None,summaries=None):
    if incoming is not None:raise ValueError('incoming bindings require a supported explicit contract')
    if summaries is not None:
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        if not isinstance(summaries,CallEffects):raise ValueError('typed CallEffects contract required')
        if summaries.session_token!=ir.session_token or summaries.caller!=ir.identity:raise ValueError('call effects session/identity mismatch')
def analyze_function(ir,*,incoming=None,summaries=None,budget,observe_pcs=()):
    validate_contract(ir,incoming,summaries)
    result=Solver(ir,budget,summaries,observe_pcs).solve()
    result.revision=0 if summaries is None else summaries.revision
    return result
