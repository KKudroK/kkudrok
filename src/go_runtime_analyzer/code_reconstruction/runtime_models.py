"""Exact SDK body profiles and symbolic bounded memmove/memclr effects.

Embedded profiles are generated from independent Linux amd64 v1, gc, cgo=0,
nonexperiment optimized/stripped builds. Oracle files are never runtime input.
morestack/panic/defer remain unmodeled boundaries: dependency proofs unavailable.
"""
from dataclasses import dataclass
import hashlib
from .analysis import AdvancedLimit
from .data_flow.memory import location
from .call_context.effects import return_slot_proven, commit_state

PROFILES = {'go1.26.10': {'runtime.memmove': {'kind': 'memmove',
                                   'length': 1763,
                                   'sha256': '0680a5e8a836da1cf0adc9814e93fa80fd1798775cf753005553ade69dc5b80a',
                                   'source': 'src/runtime/memmove_amd64.s',
                                   'source_sha256': '1d239c1a965baf43cbdfb82a5144d33aadd95d20ff95becf8347a93ddf08985d',
                                   'sdk_go_sha256': '5742f0004c49c005313d88cd06df964b09cad6bcf2eac4506bdb90abc923b1f4',
                                   'build': {'GOOS': 'linux',
                                             'GOARCH': 'amd64',
                                             'GOAMD64': 'v1',
                                             'CGO_ENABLED': '0',
                                             'GOEXPERIMENT': '',
                                             'compiler': 'gc',
                                             'buildmode': 'exe'},
                                   'optimized_stripped_text_identical': True},
               'runtime.memclrNoHeapPointers': {'kind': 'memclr',
                                                'length': 743,
                                                'sha256': 'e84394644d7e4384c0b7b66c2968805de50834205ddf15dd5e1e0253ffd18d88',
                                                'source': 'src/runtime/memclr_amd64.s',
                                                'source_sha256': '826fb9aef6f97dda8e5a994e21ec692479712f69fefcf1469b756bdff29739ef',
                                                'sdk_go_sha256': '5742f0004c49c005313d88cd06df964b09cad6bcf2eac4506bdb90abc923b1f4',
                                                'build': {'GOOS': 'linux',
                                                          'GOARCH': 'amd64',
                                                          'GOAMD64': 'v1',
                                                          'CGO_ENABLED': '0',
                                                          'GOEXPERIMENT': '',
                                                          'compiler': 'gc',
                                                          'buildmode': 'exe'},
                                                'optimized_stripped_text_identical': True}},
 'go1.27.3': {'runtime.memmove': {'kind': 'memmove',
                                  'length': 1761,
                                  'sha256': 'ea1baae94b8e5b75eb4c2039b2e9b889ecaf8c1cfb848002e6cd5200ed3b0638',
                                  'source': 'src/runtime/memmove_amd64.s',
                                  'source_sha256': '1d239c1a965baf43cbdfb82a5144d33aadd95d20ff95becf8347a93ddf08985d',
                                  'sdk_go_sha256': 'aa355b078a81158d418079a3f8c776719eb99cc6f527e39ffa3250c66566aafb',
                                  'build': {'GOOS': 'linux',
                                            'GOARCH': 'amd64',
                                            'GOAMD64': 'v1',
                                            'CGO_ENABLED': '0',
                                            'GOEXPERIMENT': '',
                                            'compiler': 'gc',
                                            'buildmode': 'exe'},
                                  'optimized_stripped_text_identical': True},
              'runtime.memclrNoHeapPointers': {'kind': 'memclr',
                                               'length': 743,
                                               'sha256': 'f606ed02c08e1675f7d93e59d2073a1635a3a33d69f7cf354f86e300e96442fb',
                                               'source': 'src/runtime/memclr_amd64.s',
                                               'source_sha256': '826fb9aef6f97dda8e5a994e21ec692479712f69fefcf1469b756bdff29739ef',
                                               'sdk_go_sha256': 'aa355b078a81158d418079a3f8c776719eb99cc6f527e39ffa3250c66566aafb',
                                               'build': {'GOOS': 'linux',
                                                         'GOARCH': 'amd64',
                                                         'GOAMD64': 'v1',
                                                         'CGO_ENABLED': '0',
                                                         'GOEXPERIMENT': '',
                                                         'compiler': 'gc',
                                                         'buildmode': 'exe'},
                                               'optimized_stripped_text_identical': True}}}

def verified_model(ctx, code, decision):
    from .ir import _owned, _exact_owner
    _owned(ctx,code)
    name=code.function.get('name')
    if name not in ('runtime.memmove','runtime.memclrNoHeapPointers'):return None
    def reject(reason):
        reason='runtime_helper_'+reason
        if reason not in code.issues:code.issues.append(reason)
        return None
    if (decision.status != 'selected' or decision.go_version != ctx.runtime.go_version
            or code.anchor_status != 'accepted'):
        return reject('exact_build_or_entry_unproven')
    record=PROFILES.get(decision.go_version,{}).get(name)
    if record is None:return reject('exact_version_profile_unavailable')
    entry=code.function['entry_pc'];end=entry+record['length']
    if _exact_owner(ctx,entry)!=code.key:return reject('entry_not_unique')
    # Known body length must fit one admitted range. ftab upperbound includes
    # padding and is deliberately not used as symbol-body length.
    if not any(start<=entry and end<=stop for start,stop in code.function['code_ranges']):return reject('complete_body_outside_admitted_range')
    ctx.engine_for(code).take('model_bytes',record['length'])
    chunks=[];cursor=entry
    for fragment in code.fragments:
        if fragment.address+len(fragment.data)<=cursor:continue
        if fragment.address>cursor:break
        offset=cursor-fragment.address;n=min(end-cursor,len(fragment.data)-offset)
        chunks.append(fragment.data[offset:offset+n]);cursor+=n
        if cursor==end:break
    if cursor!=end:return reject('complete_body_bytes_unavailable')
    body=b''.join(chunks);digest=hashlib.sha256(body).hexdigest()
    if digest!=record['sha256']:return reject('complete_body_hash_mismatch')
    return dict(verified=True,kind=record['kind'],go_version=decision.go_version,
                name=name,identity=list(code.key),entry_pc=entry,**{k:v for k,v in record.items() if k!='kind'},
                basis='exact_build_complete_body_hash_and_sdk_source',trailing_extent_bytes='excluded')


def call_models(ctx, functions, decision):
    from .ir import _call_targets
    verified={};proofs={}
    for code in functions:
        try:
            proof=verified_model(ctx,code,decision)
        except AdvancedLimit as exc:
            code.issues.append(str(exc))
            if ctx.budget.global_exhausted:raise
            continue
        if proof is not None:verified[code.key]=proof
    models={}
    for code in functions:
        for pc,target in _call_targets(code).items():
            proof=verified.get(target['identity'])
            if proof is not None:
                try:
                    ctx.engine_for(code).take('summary_nodes')
                except AdvancedLimit as exc:
                    code.issues.append(str(exc))
                    if ctx.budget.global_exhausted:raise
                    break
                models.setdefault(code.key,{})[pc]=MemoryModel(proof['kind'],proof,ctx._session_token)
                proofs[(code.key,pc)]=proof
    return models,proofs

def shifted(solver,base,delta,key,pc,evidence):
    from go_runtime_analyzer.code_reconstruction.instruction_ir.evaluate import signed,mask
    address=None if base.address is None else (base.address[0],signed((base.address[1]+delta)&mask(64),64))
    return solver.values.define(key,64,'model_address',[base],constant=None if base.constant is None else (base.constant+delta)&mask(64),address=address,
        pc=pc,evidence=evidence,detail=dict(offset=delta))

def clobber(solver,state,before,key,pc,evidence):
    saved=(state.memory,dict(state.cells),set(state.may_writes),state.memory_unknown)
    solver.havoc(state,before,key,pc,evidence,'go_internal')
    state.memory,state.cells,state.may_writes,state.memory_unknown=saved

def push_return(solver,state,before,key,pc,evidence):
    address=shifted(solver,before.registers['rsp'],-8,(key,'return_slot'),pc,evidence)
    value=solver.values.define((key,'return_pc'),64,'const',constant=solver.call_rows[pc]['return_pc'],pc=pc,evidence=evidence)
    solver.mem.store(state,address,value,64,(key,'return_pc_write'),pc=pc,evidence=evidence)
    return address

@dataclass
class MemoryModel:
    kind: str
    proof: dict
    session_token: object
    def apply(self,solver,state,before,key,pc,evidence):
        count=before.registers['rcx' if self.kind=='memmove' else 'rbx'].constant
        dest=before.registers['rax'];src=before.registers['rbx']
        if count is None or count>solver.budget.limits.max_model_bytes or (count and (location(dest) is None or self.kind=='memmove' and location(src) is None)):
            solver.havoc(state,before,key,pc,evidence,'go_internal');solver.boundary(pc,'runtime_model','unproven_memory_model_bounds',evidence);return True
        try:solver.budget.take('model_bytes',count)
        except AdvancedLimit:
            solver.havoc(state,before,key,pc,evidence,'go_internal');solver.boundary(pc,'runtime_model','model_bytes_limit',evidence);return True
        # Read all source bytes before writing any destination byte (memmove overlap).
        entry=before.copy();slot=push_return(solver,entry,before,(key,'entry'),pc,evidence)
        values=[]
        for i in range(count):
            if self.kind=='memmove':
                address=shifted(solver,src,i,(key,'source',i),pc,evidence)
                values.append(solver.mem.load(entry,address,8,(key,'read',i),pc=pc,evidence=evidence))
            else:values.append(solver.values.define((key,'zero'),8,'const',constant=0,pc=pc,evidence=evidence))
        trial=entry.copy()
        for i,value in enumerate(values):
            address=shifted(solver,dest,i,(key,'destination',i),pc,evidence)
            solver.mem.store(trial,address,value,8,(key,'model_write',i),pc=pc,evidence=evidence)
        if not return_slot_proven(solver,trial,slot,key,pc,evidence):
            solver.call_rows[pc].update(conditional_runtime_model=self.kind,model_evidence=self.proof,
                modeled_bytes=None,model_status='unproven_normal_return_address')
            return False
        clobber(solver,trial,before,key,pc,evidence)
        commit_state(state,trial)
        solver.call_rows[pc].update(runtime_model=self.kind,model_evidence=self.proof,modeled_bytes=count,roles='versioned_runtime_model')
        return True
