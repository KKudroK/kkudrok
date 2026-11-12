"""Read-free snapshot relations, separate from canonical machine semantics.

Artifact/index allocations use a shared index budget independent of each function's
presentation budget. Dequeues retain a shared worklist_steps bound. Physical frames and original root witnesses
authorize associations. A snapshot
target requires the unique hardware pre-CALL context; suspended caller frames
never inherit its registers. GC pointers and receiver spills supply no ABI role.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, field

from go_runtime_analyzer.memory_input.models import ReadResult
from go_runtime_analyzer.runtime_metadata.models import FieldObservation
from .abi import _number
from .analysis import StageStatus
from .calls import candidate_target
from .ir import _owned


@dataclass
class ObservationReport:
    identities: tuple
    status: StageStatus = field(default_factory=StageStatus)
    unassociated: list = field(default_factory=list)
    unexplored: list = field(default_factory=list)
    admitted: list = field(default_factory=list)
    linkage_status: str = 'not_run'
    input_status: str = 'not_run'
    _runtime: object = field(default=None, repr=False)
    _revisions: tuple = field(default=(), repr=False)

    def to_dict(self):
        return dict(identities=[list(key) for key in self.identities],status=self.status.to_dict(),
                    unassociated=self.unassociated,unexplored=self.unexplored,admitted=self.admitted,
                    linkage_status=self.linkage_status,input_status=self.input_status,
                    execution_history=False,snapshot_values_used_as_static_facts=False)


class _Stop(Exception):
    pass


def _root_key(root):
    return (root.get('kind'),root.get('goroutine_address'),root.get('frame_index'),
            root.get('slot_address'),root.get('function'),root.get('raw_pc'))


class _Linker:
    def __init__(self,ctx,functions,report):
        self.ctx,self.functions,self.report=ctx,functions,report
        self.codes={};self.frames={};self.threads=defaultdict(list);self.gs=defaultdict(list)
        self.calls={};self.ends=defaultdict(list);self.roots={};self.views={}
        self.adjacency=defaultdict(list);self.root_views=defaultdict(list)
        self.words=defaultdict(dict);self.itabs=defaultdict(list)
        self.linked_views=defaultdict(list);self.candidate_counts=defaultdict(int)
        self.typed_operands=defaultdict(list);self.candidate_seen=set()
        self.linked_itabs=set()
        self.incomplete=False
        self.at=dict(kind='initialization')

    def take(self,kind='expression_nodes',amount=1,**at):
        if at:self.at=at
        if not self.ctx.budget.consume(kind,amount):
            actual='total_work' if self.ctx.budget.last_failure['reason']=='total_work budget exhausted' else kind
            reason='observation_'+actual+'_limit'
            self.report.status.issues.append(reason)
            # One bounded stop marker survives even when record admission fails.
            self.report.unexplored.append(dict(self.at,reason=reason))
            raise _Stop

    def issue(self,reason):
        if reason not in self.report.status.issues:self.report.status.issues.append(reason)

    def admit(self,**row):
        # Reserve both the private index row and its small public audit summary.
        self.take(amount=2,**row)
        self.report.admitted.append(row)

    def emit(self,code,row,reason=None):
        self.take(observation=row.get('kind'),address=row.get('raw_pc',row.get('address')))
        row=dict(row,execution_history=False)
        if reason:row['reason']=reason
        if row.get('reason') or code is None:self.incomplete=True
        if code is None:self.report.unassociated.append(row)
        else:code.runtime_observations.append(row)

    def candidate(self,code,call,source,target,**evidence):
        key=code.key,call.address
        identity=(key,source,target,evidence.get('view_id'),tuple(evidence.get('frame_identity',())))
        if identity in self.candidate_seen:return
        if self.candidate_counts[key]>=self.ctx.budget.limits.max_value_candidates:
            self.issue('observation_candidates_limit')
            self.take(observation='candidate',call_pc=call.address,raw_target=target)
            self.report.unexplored.append(dict(kind='candidate',identity=list(code.key),call_pc=call.address,
                                                raw_target=target,reason='observation_candidates_limit'))
            return
        self.take(observation='candidate',call_pc=call.address,raw_target=target)
        self.candidate_seen.add(identity)
        self.candidate_counts[key]+=1
        code.indirect_targets.append(dict(call_pc=call.address,source=source,raw_target=target,
            roles='unknown',execution_history=False,**candidate_target(self.ctx,target),**evidence))

    def evidence(self,items,source):
        """Index only existing positioned scalar reads; no native lazy APIs."""
        for item in items:
            self.take('worklist_steps',kind_of_work='evidence',source=source)
            read=item.read if isinstance(item,FieldObservation) else item
            if isinstance(item,FieldObservation) and (item.issues or item.value is None or read is None
                                                      or item.address!=read.address):continue
            if not isinstance(read,ReadResult) or read.size!=8 or not read.complete:continue
            cursor=read.address;raw=bytearray()
            for fragment in read.fragments:
                self.take('worklist_steps')
                if fragment.address!=cursor or len(raw)+len(fragment.data)>8:break
                raw.extend(fragment.data);cursor+=len(fragment.data)
            if len(raw)!=8 or cursor!=read.address+8:continue
            value=int.from_bytes(raw,'little')
            if isinstance(item,FieldObservation) and value!=item.value:continue
            self.take(observation='captured_word',address=read.address)
            self.words[read.address][value]=True

    def index(self):
        runtime=self.ctx.runtime
        for code in self.functions:
            self.take(observation='function_index',identity=list(code.key));self.codes[code.key]=code
            for call in code.calls:
                self.take(observation='call_index',call_pc=call.address)
                self.calls[code.key,call.address]=call
                if call.kind=='call' and call.possible_continuation is not None:
                    self.ends[code.key,call.possible_continuation].append(call)
        for thread in runtime.threads:
            self.admit(observation='thread_index',tid=thread.tid);self.threads[thread.tid].append(thread)
        for g in runtime.goroutines.records:
            self.admit(observation='goroutine_index',address=g.address,status=g.status);self.gs[g.address].append(g)
            self.evidence(g.native_fields.values(),'g_native_fields')
            for i,frame in enumerate(g.frames):
                self.admit(observation='frame_index',address=g.address,frame_index=i,raw_pc=frame.get('raw_pc'),
                           function=list(frame['function']) if frame.get('function') else None,sp=frame.get('sp'))
                self.frames.setdefault((g.address,i),[]).append((g,frame))
                self.evidence(frame.get('evidence',()),'frame')
        for weak,roots in ((False,runtime.roots.records),(True,runtime.roots.candidates)):
            for root in roots:
                self.admit(observation='root_index',address=root.get('slot_address'),value=root.get('value'),
                           root_kind=root.get('kind'),goroutine_address=root.get('goroutine_address'),frame_index=root.get('frame_index'))
                self.roots[id(root)]=(root,weak)
                self.evidence(root.get('evidence',()),'root')
        for view in runtime.objects:
            self.admit(observation='view_index',address=view.address,view_id=view.id,status=view.status)
            self.views.setdefault(view.id,[]).append(view)
            self.evidence(view.evidence,'view')
            for item in view.evidence:
                self.take('worklist_steps')
                if id(item) in self.roots and isinstance(item,dict) and item.get('value')==view.address:
                    self.take(observation='view_root_witness',address=view.address)
                    self.root_views[id(item)].append((view.id,view.status))
        for edge in runtime.references:
            self.admit(observation='reference_index',address=edge.source_address,target_address=edge.target_address,
                       source=edge.source,target=edge.target,status=edge.status)
            target=self.views.get(edge.target,())
            if len(target)!=1 or edge.target_address!=target[0].address:continue
            if edge.source in self.views:
                source=self.views[edge.source]
                if len(source)!=1:continue
                view=source[0]
                if (type(view.address) is not int or type(view.extent) is not int
                        or type(edge.source_address) is not int
                        or not view.address<=edge.source_address<view.address+view.extent):continue
                self.take(observation='typed_edge',address=edge.source_address)
                self.adjacency[edge.source].append((edge.target,edge.status))
            else:
                for witness in edge.evidence:
                    self.take('worklist_steps')
                    if id(witness) not in self.roots:continue
                    root,_=self.roots[id(witness)]
                    if (edge.relation=='root' and edge.source_address==root.get('slot_address')
                            and edge.target_address==root.get('value')):
                        self.take(observation='root_edge',address=edge.source_address)
                        self.root_views[id(root)].append((edge.target,edge.status))
        for entry in runtime.types.references:
            self.admit(observation='itab_index',address=entry.get('address'),status=entry.get('status'))
            self.itabs[entry.get('address')].append(entry)
            self.evidence(entry.get('functions',()),'itab')

    def hardware(self,g,i,frame):
        if (i!=0 or g.context_source!='thread.registers' or frame.get('pc_kind')!='instruction_pc'
                or len(self.gs[g.address])!=1):return None,'not_unique_hardware_top_frame'
        anchors=g.fields.get('thread_anchors',())
        if len(anchors)!=1:return None,'hardware_anchor_not_unique'
        anchor=anchors[0];threads=self.threads.get(anchor.get('tid'),())
        if len(threads)!=1:return None,'hardware_thread_not_unique'
        registers=threads[0].registers;m=g.native_fields.get('m')
        if (not self.field_word(m) or _number(anchor.get('g_m'))!=m.value
                or _number(anchor.get('m_curg'))!=g.address
                or _number(anchor.get('r14'))!=g.address
                or anchor.get('fs_g') is not None and _number(anchor['fs_g'])!=g.address):
            return None,'hardware_g_m_curg_mismatch'
        if (registers.get('rip')!=frame.get('raw_pc') or registers.get('rsp')!=frame.get('sp')
                or registers.get('r14')!=g.address):return None,'hardware_register_frame_mismatch'
        return registers,None

    def frame_rows(self):
        for (address,i),matches in self.frames.items():
            for g,frame in matches:
                self.take('worklist_steps',observation='frame',address=address,frame_index=i)
                code=self.codes.get(frame.get('function'));raw=frame.get('raw_pc')
                row=dict(kind='frame',frame_identity=[address,i],function=list(frame['function']) if frame.get('function') else None,
                    **{key:frame.get(key) for key in ('raw_pc','lookup_pc','pc_kind','sp','fp','argp','varp',
                      'return_address_at','return_pc','stackmap_pc','stackmap_policy')},
                    category='frame',call_pc=None,roles='unknown')
                reason=None
                if len(matches)!=1:reason='ambiguous_frame_identity';code=None
                elif code is None:reason='function_not_selected'
                elif type(raw) is not int:reason='missing_raw_pc'
                elif frame.get('pc_kind')=='return_pc':
                    calls=self.ends.get((code.key,raw),())
                    if len(calls)==1:row.update(category='return_continuation',call_pc=calls[0].address)
                    else:reason='return_pc_has_no_unique_call_continuation'
                elif frame.get('pc_kind')=='instruction_pc':
                    index=self.ctx._instruction_indexes.get(code.key)
                    if frame.get('lookup_pc')!=raw:reason='current_lookup_pc_mismatch'
                    elif index is None or index.boundary(raw)!='verified':reason='current_pc_not_instruction_boundary'
                    else:
                        registers,reason=self.hardware(g,i,frame)
                        if registers is not None:
                            self.take(amount=1+len(registers),observation='register_snapshot',address=raw)
                            # Native machine values have no inferred argument roles.
                            row.update(category='hardware_current',registers=dict(registers))
                            call=self.calls.get((code.key,raw))
                            if call is not None and call.kind=='call':row['call_pc']=raw
                            else:reason='current_pc_is_not_call'
                else:reason='unsupported_pc_kind'
                self.emit(code,row,reason)

    def root_rows(self):
        for root,weak in self.roots.values():
            self.take('worklist_steps',observation='root',address=root.get('slot_address'))
            ident=(root.get('goroutine_address'),root.get('frame_index'))
            matches=self.frames.get(ident,());code=None;reason=None
            if len(matches)!=1:reason='root_frame_not_unique_or_missing'
            else:
                _,frame=matches[0]
                if root.get('function')!=frame.get('function') or root.get('raw_pc')!=frame.get('raw_pc'):
                    reason='root_frame_function_or_pc_mismatch'
                elif (type(root.get('raw_pc')) is not int or root.get('stackmap_pc')!=frame.get('stackmap_pc')):
                    reason='root_stackmap_or_raw_pc_mismatch'
                elif root.get('kind')=='stack_local' and not self.local_slot(root,frame):
                    reason='root_slot_outside_frame'
                else:code=self.codes.get(root.get('function'))
                if code is None and reason is None:reason='root_function_not_selected'
            row=dict(kind='root',root_id=list(_root_key(root)),frame_identity=list(ident),
                     root_kind=root.get('kind'),slot_address=root.get('slot_address'),value=root.get('value'),
                     raw_pc=root.get('raw_pc'),stackmap_pc=root.get('stackmap_pc'),map_index=root.get('map_index'),
                     roles='unknown',association='hypothesis' if weak else 'pointer_location')
            if weak or root.get('kind')=='receiver_spill':row['reason']='spill_initialization_liveness_or_role_unproven'
            self.emit(code,row,reason)
            if code is not None:self.walk_root(root,weak,code,ident)

    @staticmethod
    def local_slot(root,frame):
        slot,sp,varp=root.get('slot_address'),frame.get('sp'),frame.get('varp')
        return (all(type(v) is int for v in (slot,sp,varp)) and slot%8==0 and sp<=slot and slot+8<=varp)

    def walk_root(self,root,weak,code,ident):
        queue=deque();scheduled=set()
        def enqueue(view_id,depth,hypothesis):
            self.take('worklist_steps',observation='root_traversal',view_id=view_id)
            if view_id in scheduled:return
            if depth>self.ctx.budget.limits.max_type_depth or len(scheduled)>=self.ctx.budget.limits.max_value_candidates:
                self.issue('observation_path_limit')
                self.take(observation='unexplored_view',view_id=view_id)
                self.report.unexplored.append(dict(kind='view',view_id=view_id,reason='observation_path_limit'))
                return
            self.take(observation='view_traversal',view_id=view_id)
            scheduled.add(view_id);queue.append((view_id,depth,hypothesis))
        for view_id,status in self.root_views.get(id(root),()):enqueue(view_id,0,weak or status!='observed')
        while queue:
            self.take('worklist_steps')
            view_id,depth,hypothesis=queue.popleft()
            self.take(observation='root_view_relation',view_id=view_id)
            self.linked_views[view_id].append((code,ident,_root_key(root),hypothesis))
            for target,status in self.adjacency.get(view_id,()):
                enqueue(target,depth+1,hypothesis or status!='observed')

    def view_rows(self):
        for view_id,matches in self.views.items():
            for view in matches:
                self.take('worklist_steps',observation='view',view_id=view_id)
                typ=self.ctx.runtime.types.records.get(view.type_id)
                kind='typed_funcval' if typ is not None and typ.kind==19 else 'typed_interface' if typ is not None and typ.kind==20 else 'object_view'
                row=dict(kind=kind,view_id=view_id,address=view.address,type_id=list(view.type_id) if view.type_id else None,
                    extent=view.extent,association=view.status,roles='unknown')
                reason=None
                if len(matches)!=1:reason='ambiguous_typed_view'
                elif typ is None or typ.status!='valid':reason='valid_type_descriptor_unavailable'
                if kind=='typed_funcval':
                    fv=_number(view.fields.get('value'));pc=_number(view.fields.get('code_address'))
                    row.update(funcval_address=fv,raw_target=pc)
                    if (fv is None or pc is None or not self.word(view.address,fv) or not self.word(fv,pc)
                            or typ.size!=8 or view.extent!=8):reason='typed_funcval_bytes_unavailable_or_conflicting'
                elif kind=='typed_interface':row['type_word']=_number(view.fields.get('type_word'))
                links=self.linked_views.get(view_id,()) if reason is None else ()
                if not links:self.emit(None,row,reason or 'no_exact_frame_root_view_witness')
                else:
                    for code,ident,root_id,hypothesis in links:
                        self.emit(code,dict(row,frame_identity=list(ident),root_id=list(root_id),
                                           association='hypothesis' if hypothesis or view.status!='observed' else 'observed'))
                        if not hypothesis and view.status=='observed':
                            if kind=='typed_funcval':
                                self.typed_operand(code,ident,fv,dict(source=kind,view_id=view_id,target=pc))
                            elif kind=='typed_interface':self.interface_operand(code,ident,view,typ)
        for entries in self.itabs.values():
            for entry in entries:
                self.take('worklist_steps',observation='itab',address=entry.get('address'))
                if id(entry) in self.linked_itabs:continue
                self.emit(None,dict(kind='itab',address=entry.get('address'),
                    interface_type=list(entry['Inter']) if entry.get('Inter') else None,
                    concrete_type=list(entry['Type']) if entry.get('Type') else None,status=entry.get('status'),
                    methods=self.method_rows(entry)),
                    'itab_requires_exact_interface_location_witness')

    def method_rows(self,entry):
        methods=[]
        for j,method in enumerate(entry.get('functions',())):
            self.take(observation='itab_method_record',address=getattr(method,'address',None))
            methods.append(dict(index=j,slot_address=getattr(method,'address',None),raw_target=getattr(method,'value',None)))
        return methods

    def typed_operand(self,code,ident,address,witness):
        self.take(observation='typed_operand_witness',address=address)
        self.typed_operands[code.key,tuple(ident),address].append(witness)

    def interface_operand(self,code,ident,view,typ):
        word=_number(view.fields.get('type_word'));entries=self.itabs.get(word,())
        if (len(entries)!=1 or typ.size!=16 or view.extent!=16 or not self.word(view.address,word)):
            return
        entry=entries[0];header=entry.get('fields',{});concrete=self.ctx.runtime.types.records.get(entry.get('Type'))
        if (entry.get('status')!='valid' or entry.get('Inter')!=typ.id or concrete is None
                or concrete.status!='valid' or entry.get('module_address',typ.module_address)!=typ.module_address):return
        for name,address,value in (('Inter',word,typ.address),('Type',word+8,concrete.address)):
            self.take('worklist_steps')
            item=header.get(name)
            if not isinstance(item,FieldObservation) or item.address!=address or item.value!=value:
                return
            # Only the header bytes already retained by the native type report.
            self.evidence((item,),'itab_header')
            if not self.word(address,value):return
        methods=entry.get('functions',())
        fun=header.get('Fun')
        if (not methods or not isinstance(fun,FieldObservation) or fun.address!=word+24
                or fun.value!=methods[0].value):return
        self.evidence((fun,),'itab_header')
        if not self.word(word+24,fun.value):return
        self.emit(code,dict(kind='itab',address=word,view_id=view.id,frame_identity=list(ident),
                            interface_type=list(typ.id),concrete_type=list(concrete.id),roles='unknown',association='observed',
                            methods=self.method_rows(entry)))
        self.take(observation='itab_link',address=word);self.linked_itabs.add(id(entry))
        for j,method in enumerate(methods):
            self.take('worklist_steps',observation='itab_method',address=word+24+8*j)
            if not isinstance(method,FieldObservation) or method.address!=word+24+8*j or not self.word(method.address,method.value):continue
            self.typed_operand(code,ident,method.address,dict(source='itab',view_id=view.id,
                               itab_address=word,method_index=j,target=method.value))

    def word(self,address,expected):
        values=self.words.get(address,{})
        return len(values)==1 and expected in values

    def field_word(self,item):
        return (isinstance(item,FieldObservation) and not item.issues and isinstance(item.read,ReadResult)
                and item.read.complete and item.read.size==8 and item.read.address==item.address
                and self.word(item.address,item.value))

    def memory_address(self,operand,registers,ins):
        if operand.get('size')!=8:return None
        memory=operand.get('memory',{})
        if memory.get('segment') is not None:return None
        base=memory.get('base');index=memory.get('index')
        b=ins.end if base=='rip' else 0 if base is None else registers.get(base)
        j=0 if index is None else registers.get(index)
        if type(b) is not int or type(j) is not int:return None
        return (b+j*memory.get('scale',1)+memory.get('displacement',0)) % (1<<64)

    def targets(self):
        for code in self.functions:
            df=code.dataflow
            if df is not None and df.status.convergence and (code.call_analysis is None or df.revision==code.call_analysis.revision):
                for row in df.calls:
                    self.take('worklist_steps',observation='static_call',call_pc=row['pc'])
                    call=self.calls.get((code.key,row['pc']));constant=row.get('target',{}).get('constant')
                    if call is not None and call.form=='indirect' and constant is not None:
                        self.candidate(code,call,'static_dataflow',constant,dataflow_revision=df.revision)
        for code in self.functions:
            for row in code.runtime_observations:
                self.take('worklist_steps')
                if row['kind']!='frame' or row['category']!='hardware_current' or row['call_pc'] is None:continue
                call=self.calls[code.key,row['call_pc']]
                if call.form!='indirect':continue
                registers=row['registers'];operand=call.expression or {};target=None
                if operand.get('kind')=='register':
                    target=registers.get(operand.get('register'))
                    if target is not None:self.candidate(code,call,'snapshot_register',target,
                        frame_identity=row['frame_identity'],register=operand.get('register'))
                    else:
                        self.emit(code,dict(kind='unresolved_call_operand',call_pc=call.address,
                            frame_identity=row['frame_identity'],register=operand.get('register'),roles='unknown'),
                            'operand_register_value_unavailable')
                elif operand.get('kind')=='memory':
                    ins=self.ctx._instruction_indexes[code.key].by_address[call.address]
                    address=self.memory_address(operand,registers,ins)
                    values=self.words.get(address,{})
                    if len(values)==1:
                        target=next(iter(values))
                        self.candidate(code,call,'snapshot_memory',target,frame_identity=row['frame_identity'],slot_address=address)
                        for witness in self.typed_operands.get((code.key,tuple(row['frame_identity']),address),()):
                            self.take('worklist_steps')
                            if witness['target']==target:
                                self.candidate(code,call,**witness,
                                    frame_identity=row['frame_identity'],slot_address=address)
                    else:
                        self.emit(code,dict(kind='unresolved_call_operand',call_pc=call.address,
                            frame_identity=row['frame_identity'],slot_address=address,roles='unknown'),
                            'operand_bytes_conflicting' if values else 'operand_bytes_not_preobserved')


def link_observations(ctx,functions):
    """Attach bounded separate relations to canonical FunctionCodes, once.

    Returns the same FunctionCode objects. Existing runtime observations are the
    only inputs: no memory reads, solver reruns, lazy PC queries or JSON reloads.
    """
    functions=tuple(functions)
    if ctx.runtime.source_memory is not ctx.prepared.memory:
        raise ValueError('runtime report must belong to this CodeContext memory')
    identities=tuple(code.key for code in functions)
    if len(set(identities))!=len(identities):raise ValueError('duplicate function identity')
    for code in functions:
        _owned(ctx,code)
        for artifact in (code.ir,code.dataflow):
            if artifact is not None and (artifact.identity!=code.key or artifact.session_token is not ctx._session_token):
                raise ValueError('observations require same-context canonical IR and dataflow')
    revisions=tuple((id(code.ir),id(code.dataflow),None if code.dataflow is None else code.dataflow.revision) for code in functions)
    if ctx.observations is not None:
        report=ctx.observations
        if report.identities!=identities or report._runtime is not ctx.runtime or report._revisions!=revisions:
            raise ValueError('observations already bound to different functions/runtime/revisions')
        return functions
    report=ObservationReport(identities,input_status=ctx.runtime.status,_runtime=ctx.runtime,_revisions=revisions);ctx.observations=report
    linker=_Linker(ctx,functions,report)
    try:
        linker.index();report.linkage_status='partial'
        linker.frame_rows();linker.root_rows();linker.view_rows();linker.targets()
        report.linkage_status='processed'
        report.status.processing=True
        report.status.coverage=not report.status.issues and not linker.incomplete
    except _Stop:
        if report.linkage_status=='not_run':report.status.issues.append('linkage_not_run_index_budget')
    return functions
