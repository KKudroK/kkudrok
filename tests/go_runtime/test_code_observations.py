"""Read-free observations cannot become static facts or past call arguments."""
import hashlib
import json
import unittest
from dataclasses import replace
from unittest.mock import patch

from tests.go_runtime import test_code_calls as cc
from go_runtime_analyzer.memory_input.models import ThreadContext
from go_runtime_analyzer.runtime_state.models import GoroutineRecord, GoroutineReport, RootReport, ReferenceEdge


class ObservationTests(unittest.TestCase):
    def fixture(self, raw='ffd0c3', **kwargs):
        f=cc.CallFixtures(); self.addCleanup(f.doCleanups)
        cr,ctx,codes=f.fixture(raw, **kwargs)
        cr.analyze_calls(ctx,codes)
        self.assertTrue(callable(getattr(cr,'link_observations',None)), 'observation API absent')
        return cr,ctx,codes

    def hardware(self,ctx,code, *, pc=0x4000, sp=0xa000, kind='instruction_pc', **changes):
        regs=dict(rip=pc,rsp=sp,r14=0xb000,rax=0x4040,rbx=0x8000)
        regs.update(changes.pop('registers',{}))
        anchor=dict(tid=7,r14=hex(0xb000),fs_g=hex(0xb000),g_m=hex(0xc000),m_curg=hex(0xb000))
        anchor.update(changes.pop('anchor',{}))
        frame=dict(function=code.key,raw_pc=pc,lookup_pc=pc-1 if kind=='return_pc' else pc,
                   pc_kind=kind,sp=sp,fp=sp+32,argp=sp+32,varp=sp+16,
                   return_address_at=sp+24,return_pc=0x1234,stackmap_policy='unsupported')
        frame.update(changes.pop('frame',{}))
        fields=dict(thread_anchors=(anchor,))
        fields.update(changes.pop('fields',{}))
        g=GoroutineRecord(0xb000,4,context_source='thread.registers',frames=(frame,),fields=fields,
                          native_fields={'m':cc.SignatureTests().obs(0xb030,0xc000)},**changes)
        ctx.runtime=replace(ctx.runtime,threads=(ThreadContext(7,regs,None,None),),goroutines=GoroutineReport((g,)))
        return g,frame

    def digest(self,codes):
        data=[dict(ir=c.ir.to_dict(),df=c.dataflow.to_dict(),calls=[x.to_dict() for x in c.calls],
                   edges=[x.to_dict() for x in c.edges],summary=replace(c.summary,_budget=None).semantic()) for c in codes]
        return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()

    def candidates(self,code,source=None):
        return [r for r in code.indirect_targets if source is None or r['source']==source]

    def test_top_current_call_has_raw_register_candidate_without_mutating_static(self):
        cr,ctx,codes=self.fixture(); self.hardware(ctx,codes[0]); before=self.digest(codes)
        with patch.object(type(ctx.prepared.memory),'read_va_partial',side_effect=AssertionError('reread')):
            result=cr.link_observations(ctx,codes)
        self.assertEqual(result,codes);self.assertEqual(before,self.digest(codes))
        row=self.candidates(codes[0],'snapshot_register')[0]
        self.assertEqual((row['call_pc'],row['raw_target'],row['status']),(0x4000,0x4040,'resolved'))
        self.assertEqual(row['roles'],'unknown');self.assertFalse(row['execution_history'])
        self.assertEqual(codes[0].calls[0].target,None)
        observation=codes[0].runtime_observations[0]
        self.assertEqual(observation['frame_identity'],[0xb000,0])
        self.assertEqual(observation['registers']['rax'],0x4040)
        self.assertNotIn('arguments',observation)
        json.dumps(ctx.observations.to_dict())

    def test_saved_return_pc_uses_exact_end_not_lookup_pc_or_five_byte_guess(self):
        cr,ctx,codes=self.fixture('ffd090c3');self.hardware(ctx,codes[0],pc=0x4002,kind='return_pc')
        cr.link_observations(ctx,codes)
        row=codes[0].runtime_observations[0]
        self.assertEqual((row['category'],row['call_pc'],row['raw_pc'],row['lookup_pc']),
                         ('return_continuation',0x4000,0x4002,0x4001))
        self.assertNotIn('registers',row);self.assertFalse(self.candidates(codes[0]))

    def test_non_call_or_invalid_return_pc_never_matches_previous_call(self):
        for pc,kind in ((0x4003,'instruction_pc'),(0x4001,'return_pc'),(0x4003,'return_pc'),(None,'instruction_pc')):
            cr,ctx,codes=self.fixture('ffd090c3');self.hardware(ctx,codes[0],pc=pc or 0x4000,kind=kind,frame={'raw_pc':pc})
            cr.link_observations(ctx,codes)
            self.assertFalse(self.candidates(codes[0]))
            self.assertTrue(codes[0].runtime_observations[0]['reason'])

    def test_unique_hardware_anchor_and_matching_sp_r14_m_are_required(self):
        for bad in ('sp','r14','anchor','m','thread','outer','duplicate_g'):
            cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0])
            if bad in ('sp','r14'):
                regs=dict(ctx.runtime.threads[0].registers);regs['rsp' if bad=='sp' else 'r14']+=8
                ctx.runtime=replace(ctx.runtime,threads=(replace(ctx.runtime.threads[0],registers=regs),))
            elif bad=='anchor':g=replace(g,fields={'thread_anchors':g.fields['thread_anchors']*2})
            elif bad=='m':g=replace(g,native_fields={})
            elif bad=='thread':ctx.runtime=replace(ctx.runtime,threads=ctx.runtime.threads*2)
            elif bad=='outer':g=replace(g,frames=({**frame,'raw_pc':0x4002},frame))
            elif bad=='duplicate_g':ctx.runtime=replace(ctx.runtime,goroutines=GoroutineReport((g,g)))
            if bad not in ('sp','r14','thread','duplicate_g'):ctx.runtime=replace(ctx.runtime,goroutines=GoroutineReport((g,)))
            cr.link_observations(ctx,codes)
            self.assertFalse(self.candidates(codes[0],'snapshot_register'),bad)

    def test_current_static_constant_and_snapshot_conflict_stay_separate(self):
        cr,ctx,codes=self.fixture('b840400000ffd0c3');self.hardware(ctx,codes[0],pc=0x4005,registers={'rax':0x4000})
        before=self.digest(codes);cr.link_observations(ctx,codes)
        self.assertEqual([(r['source'],r['raw_target']) for r in self.candidates(codes[0])],
                         [('static_dataflow',0x4040),('snapshot_register',0x4000)])
        self.assertEqual(before,self.digest(codes))

    def test_candidate_target_requires_unique_exact_decoded_entry(self):
        for pc,reason in ((0x4041,'interior_function_target'),(0x5000,'unknown_function_owner')):
            cr,ctx,codes=self.fixture();self.hardware(ctx,codes[0],registers={'rax':pc})
            cr.link_observations(ctx,codes);row=self.candidates(codes[0])[0]
            self.assertEqual(row['raw_target'],pc);self.assertEqual(row['reason'],reason)
            self.assertIsNone(row['callee'])

    def root(self,code,frame, **changes):
        root=dict(kind='stack_local',goroutine_address=0xb000,frame_index=0,function=code.key,
                  raw_pc=frame['raw_pc'],stackmap_pc=frame.get('stackmap_pc'),map_index=0,
                  slot_address=0xa008,value=0x8000,status='observed')
        root.update(changes);return root

    def typed(self,ctx,code,frame, *, witness=True, wrong=False, weak=False):
        f=cc.SignatureTests();u,t,types=f.types();view=f.view(ctx,t.id)
        root=self.root(code,frame,kind='receiver_spill' if weak else 'stack_local')
        edge=ReferenceEdge('root:'+str(root['slot_address']),view.id,root['slot_address'],view.address,
                           'root','candidate' if weak else 'observed',(root,) if witness else ())
        if wrong:edge=replace(edge,target_address=0x8888)
        ctx.runtime=replace(ctx.runtime,types=types,objects=(view,),references=(edge,),
                            roots=RootReport(() if weak else (root,),(root,) if weak else ()))
        return root,view

    def test_typed_funcval_requires_exact_frame_root_witness(self):
        for variant in ('valid','source_only','wrong_target','wrong_frame','wrong_pc','wrong_g','weak'):
            cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0])
            root,view=self.typed(ctx,codes[0],frame,witness=variant!='source_only',wrong=variant=='wrong_target',weak=variant=='weak')
            if variant in ('wrong_frame','wrong_pc','wrong_g'):
                root[{'wrong_frame':'frame_index','wrong_pc':'raw_pc','wrong_g':'goroutine_address'}[variant]]+=1
            cr.link_observations(ctx,codes)
            typed=[r for r in codes[0].runtime_observations if r['kind']=='typed_funcval']
            if variant=='valid':
                self.assertEqual(len(typed),1);self.assertEqual(typed[0]['view_id'],view.id)
            elif variant=='weak':
                self.assertTrue(typed);self.assertEqual(typed[0]['association'],'hypothesis')
            else:self.assertFalse(typed,variant)
            self.assertFalse(self.candidates(codes[0],'typed_funcval'),variant)

    def test_unassociated_roots_and_funcvals_preserve_reasons_and_raw_values(self):
        cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0]);root,view=self.typed(ctx,codes[0],frame,witness=False)
        root['function']=(123,123)
        cr.link_observations(ctx,codes)
        records=ctx.observations.unassociated
        self.assertTrue(any(r['kind']=='root' and r['value']==0x8000 and r['reason'] for r in records))
        self.assertTrue(any(r['kind']=='typed_funcval' and r['view_id']==view.id and r['reason'] for r in records))

    def test_current_memory_call_uses_only_positioned_preobserved_bytes(self):
        for variant in ('valid','missing','wrong_address','incomplete'):
            cr,ctx,codes=self.fixture('ff13c3');self.hardware(ctx,codes[0])
            f=cc.SignatureTests();u,t,types=f.types();view=f.view(ctx,t.id,at=0x8000,fv=0x4040,pc=0x4040)
            if variant=='missing':view=replace(view,evidence=())
            elif variant=='wrong_address':view=replace(view,address=0x8100,evidence=(f.obs(0x8100,0x4040).read,))
            elif variant=='incomplete':view=replace(view,evidence=(replace(view.evidence[0],size=9),))
            ctx.runtime=replace(ctx.runtime,objects=(view,),types=types)
            with patch.object(type(ctx.prepared.memory),'read_va_partial',side_effect=AssertionError('reread')):
                cr.link_observations(ctx,codes)
            rows=self.candidates(codes[0],'snapshot_memory')
            if variant=='valid':self.assertEqual(rows[0]['raw_target'],0x4040)
            else:self.assertFalse(rows,variant)

    def test_stale_or_unknown_receiver_spill_keeps_no_argument_role(self):
        for status in ('stale','unknown'):
            cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0]);root=self.root(codes[0],frame,kind='receiver_spill',role_status='hypothesis',initialization=status)
            ctx.runtime=replace(ctx.runtime,roots=RootReport(candidates=(root,)))
            cr.link_observations(ctx,codes)
            row=[r for r in codes[0].runtime_observations if r['kind']=='root'][0]
            self.assertEqual(row['roles'],'unknown');self.assertIn('spill',row['reason'])

    def test_no_runtime_and_repeated_call_preserve_static_and_usage(self):
        cr,ctx,codes=self.fixture();before=self.digest(codes)
        cr.link_observations(ctx,codes);usage=(ctx.budget.ir_nodes,ctx.budget.worklist_steps)
        cr.link_observations(ctx,codes)
        self.assertEqual(before,self.digest(codes));self.assertEqual(usage,(ctx.budget.ir_nodes,ctx.budget.worklist_steps))
        self.assertEqual(codes[0].runtime_observations,[])

    def test_context_token_and_function_set_are_checked_before_linkage(self):
        cr,ctx,codes=self.fixture();other,ctx2,codes2=self.fixture()
        with self.assertRaises(ValueError):cr.link_observations(ctx,codes2)
        old=codes[0].dataflow.session_token;codes[0].dataflow.session_token=object()
        with self.assertRaises(ValueError):cr.link_observations(ctx,codes)
        codes[0].dataflow.session_token=old;cr.link_observations(ctx,codes)
        with self.assertRaises(ValueError):cr.link_observations(ctx,codes[:1])
        ctx.runtime=replace(ctx.runtime,source_memory=ctx2.prepared.memory)
        with self.assertRaises(ValueError):cr.link_observations(ctx,codes)

    def test_small_budget_stops_before_allocation_and_preserves_prefix(self):
        cr,ctx,codes=self.fixture();self.hardware(ctx,codes[0])
        ctx.budget.consume('expression_nodes',ctx.budget.remaining('expression_nodes')-8)
        before=self.digest(codes);cr.link_observations(ctx,codes)
        self.assertFalse(ctx.observations.status.processing)
        self.assertTrue(ctx.observations.status.issues);self.assertTrue(ctx.observations.unexplored)
        self.assertTrue(getattr(ctx.observations,'admitted',None),'admitted index prefix was discarded')
        self.assertEqual(before,self.digest(codes));self.assertLessEqual(ctx.budget.ir_nodes,ctx.budget.limits.max_ir_nodes)

    def test_native_fieldobservations_and_exact_memory_location_authorize_funcval_candidate(self):
        for variant in ('valid','same_type_wrong_location','unread','weak'):
            cr,ctx,codes=self.fixture('ff13c3');g,frame=self.hardware(ctx,codes[0],registers={'rbx':0x9000})
            root,view=self.typed(ctx,codes[0],frame,weak=variant=='weak')
            f=cc.SignatureTests();view=replace(view,evidence=(f.obs(view.address,0x9000),f.obs(0x9000,0x4040)))
            if variant=='same_type_wrong_location':
                registers=dict(ctx.runtime.threads[0].registers,rbx=0x9010)
                ctx.runtime=replace(ctx.runtime,threads=(replace(ctx.runtime.threads[0],registers=registers),))
            elif variant=='unread':view=replace(view,evidence=view.evidence[:1])
            ctx.runtime=replace(ctx.runtime,objects=(view,))
            cr.link_observations(ctx,codes)
            rows=self.candidates(codes[0],'typed_funcval')
            if variant=='valid':
                self.assertTrue(rows,'missing exact-location funcval candidate')
                self.assertEqual(rows[0]['raw_target'],0x4040);self.assertEqual(rows[0]['view_id'],view.id)
            else:self.assertFalse(rows,variant)

    def itab(self,ctx,code,frame,wrong=False):
        from go_runtime_analyzer.runtime_state.models import ObjectView,TypeRecord,TypeCatalog
        f=cc.SignatureTests();static=TypeRecord(0x2000,0x6200,kind=20,size=16,status='valid')
        concrete=TypeRecord(0x2000,0x6300,kind=25,size=8,status='valid')
        view=ObjectView(0x8000,static.id,16,status='observed',fields={'type_word':hex(0xd100 if wrong else 0xd000)},
                        evidence=(f.obs(0x8000,0xd100 if wrong else 0xd000),))
        root=self.root(code,frame)
        edge=ReferenceEdge('root:x',view.id,root['slot_address'],view.address,'root','observed',(root,))
        method=f.obs(0xd018,0x4040)
        entry=dict(address=0xd000,Inter=static.id,Type=concrete.id,status='valid',functions=(method,),
                   fields={'Inter':f.obs(0xd000,static.address),'Type':f.obs(0xd008,concrete.address),'Fun':method})
        ctx.runtime=replace(ctx.runtime,objects=(view,),roots=RootReport((root,)),references=(edge,),
                            types=TypeCatalog({static.id:static,concrete.id:concrete},references=(entry,)))
        return root,view,entry

    def test_itab_candidate_requires_exact_interface_word_slot_and_frame(self):
        for variant in ('valid','wrong_interface','wrong_slot','wrong_frame','partial','header_conflict'):
            cr,ctx,codes=self.fixture('ff13c3');g,frame=self.hardware(ctx,codes[0],registers={'rbx':0xd018})
            root,view,entry=self.itab(ctx,codes[0],frame,wrong=variant=='wrong_interface')
            if variant=='wrong_slot':
                regs=dict(ctx.runtime.threads[0].registers,rbx=0xd020)
                ctx.runtime=replace(ctx.runtime,threads=(replace(ctx.runtime.threads[0],registers=regs),))
            elif variant=='wrong_frame':root['frame_index']=1
            elif variant=='partial':entry['status']='partial'
            elif variant=='header_conflict':entry['fields']['Inter']=cc.SignatureTests().obs(0xd000,0x7777)
            cr.link_observations(ctx,codes);rows=self.candidates(codes[0],'itab')
            if variant=='valid':
                self.assertTrue(rows,'missing exact-location itab candidate')
                self.assertEqual(rows[0]['raw_target'],0x4040)
                self.assertEqual(rows[0]['itab_address'],0xd000)
                self.assertTrue(any(r['kind']=='itab' for r in codes[0].runtime_observations))
            else:self.assertFalse(rows,variant)

    def test_typed_root_requires_slot_geometry_and_exact_stackmap_pc(self):
        for variant in ('stackmap','slot','missing_raw_pc'):
            cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0]);root,view=self.typed(ctx,codes[0],frame)
            if variant=='stackmap':root['stackmap_pc']=0x9999
            elif variant=='slot':root['slot_address']=0x1000
            else:frame['raw_pc']=root['raw_pc']=None
            cr.link_observations(ctx,codes)
            self.assertFalse([r for r in codes[0].runtime_observations if r['kind']=='typed_funcval'],variant)

    def test_cycle_alias_and_depth_bounds_keep_admitted_prefix(self):
        from go_runtime_analyzer.runtime_state.models import ObjectView,TypeRecord,TypeCatalog
        from go_runtime_analyzer.code_reconstruction import CodeLimits
        cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0])
        root,first=self.typed(ctx,codes[0],frame)
        pointer=TypeRecord(0x2000,0x7100,kind=22,size=8,status='valid')
        views=(first,)+tuple(ObjectView(0x8100+i*16,pointer.id,8,status='observed') for i in range(5))
        edges=list(ctx.runtime.references)
        for a,b in zip(views,views[1:]+views[:1]):
            edges.extend([ReferenceEdge(a.id,b.id,a.address,b.address,'pointer','observed')]*2)
        ctx.runtime=replace(ctx.runtime,objects=views,references=tuple(edges),
                            types=replace(ctx.runtime.types,records={**ctx.runtime.types.records,pointer.id:pointer}))
        ctx.budget.limits=replace(ctx.budget.limits,max_type_depth=2)
        cr.link_observations(ctx,codes)
        linked=[r['view_id'] for r in codes[0].runtime_observations if r['kind'] in ('typed_funcval','object_view')]
        self.assertEqual(len(linked),3);self.assertEqual(len(set(linked)),3)
        self.assertIn('observation_path_limit',ctx.observations.status.issues)
        self.assertTrue(ctx.observations.unexplored)

    def test_candidate_local_cap_retains_static_before_snapshot(self):
        cr,ctx,codes=self.fixture('b840400000ffd0c3');self.hardware(ctx,codes[0],pc=0x4005,registers={'rax':0x4000})
        ctx.budget.limits=replace(ctx.budget.limits,max_value_candidates=1)
        cr.link_observations(ctx,codes)
        self.assertEqual([r['source'] for r in self.candidates(codes[0])],['static_dataflow'])
        self.assertEqual(ctx.observations.unexplored[-1]['raw_target'],0x4000)

    def test_ambiguous_or_undecoded_target_keeps_raw_candidate(self):
        for variant in ('ambiguous','undecoded'):
            cr,ctx,codes=self.fixture();self.hardware(ctx,codes[0])
            if variant=='ambiguous':ctx.functions[codes[1].key].append(ctx.functions[codes[1].key][0])
            else:
                del ctx.decoded[codes[1].key]
                codes=codes[:1]
            cr.link_observations(ctx,codes);row=self.candidates(codes[0])[0]
            self.assertEqual(row['raw_target'],0x4040);self.assertEqual(row['status'],'unresolved')
            self.assertEqual(row['reason'],'ambiguous_function_owner' if variant=='ambiguous' else 'target_not_decoded')

    def test_return_continuation_requires_unique_matching_call(self):
        cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0],pc=0x4002,kind='return_pc')
        codes[0].calls.append(replace(codes[0].calls[0]))
        cr.link_observations(ctx,codes)
        self.assertEqual(codes[0].runtime_observations[0]['reason'],'return_pc_has_no_unique_call_continuation')
        self.assertFalse(self.candidates(codes[0]))

    def test_equal_goids_on_distinct_g_pointers_do_not_merge_frame_roots(self):
        cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0]);root,view=self.typed(ctx,codes[0],frame)
        other=replace(g,address=0xb100,context_source='g.sched',frames=({**frame,'sp':0xa100},))
        ctx.runtime=replace(ctx.runtime,goroutines=GoroutineReport((g,other)))
        cr.link_observations(ctx,codes)
        typed=[r for r in codes[0].runtime_observations if r['kind']=='typed_funcval']
        self.assertEqual([r['frame_identity'] for r in typed],[[0xb000,0]])

    def test_frame_with_conflicting_current_lookup_pc_cannot_supply_registers(self):
        cr,ctx,codes=self.fixture();self.hardware(ctx,codes[0],frame={'lookup_pc':0x4001})
        cr.link_observations(ctx,codes)
        self.assertFalse(self.candidates(codes[0],'snapshot_register'))

    def test_unassociated_itab_retains_observed_method_targets(self):
        cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0]);root,view,entry=self.itab(ctx,codes[0],frame,wrong=True)
        cr.link_observations(ctx,codes)
        row=[r for r in ctx.observations.unassociated if r['kind']=='itab'][0]
        self.assertEqual(row.get('methods'),[dict(index=0,slot_address=0xd018,raw_target=0x4040)])

    def test_associated_itab_is_not_reported_as_unassociated(self):
        cr,ctx,codes=self.fixture('ff13c3');g,frame=self.hardware(ctx,codes[0],registers={'rbx':0xd018})
        self.itab(ctx,codes[0],frame)
        cr.link_observations(ctx,codes)
        self.assertFalse([r for r in ctx.observations.unassociated if r['kind']=='itab'])

    def test_partial_runtime_and_unassociated_linkage_have_separate_status(self):
        cr,ctx,codes=self.fixture();g,frame=self.hardware(ctx,codes[0]);root,view=self.typed(ctx,codes[0],frame,witness=False)
        cr.link_observations(ctx,codes)
        self.assertEqual(getattr(ctx.observations,'input_status',None),'partial')
        self.assertTrue(ctx.observations.status.processing)
        self.assertFalse(ctx.observations.status.coverage)
        self.assertEqual(ctx.observations.linkage_status,'processed')

    def test_no_memory_or_lazy_pc_apis_are_called_for_typed_dispatch(self):
        from go_runtime_analyzer.runtime_state.models import PCMetadata
        class LazyTrap:
            def __getattr__(self,name):raise AssertionError('lazy PC method '+name)
        cr,ctx,codes=self.fixture('ff13c3');g,frame=self.hardware(ctx,codes[0],registers={'rbx':0xd018})
        self.itab(ctx,codes[0],frame)
        ctx.runtime=replace(ctx.runtime,pc_metadata=PCMetadata({codes[0].key:LazyTrap()}))
        before=self.digest(codes)
        with patch.object(type(ctx.prepared.memory),'read_va_partial',side_effect=AssertionError('partial reread')),\
             patch.object(type(ctx.prepared.memory),'read_va',side_effect=AssertionError('reread')):
            cr.link_observations(ctx,codes)
        self.assertEqual(before,self.digest(codes))
        self.assertTrue(self.candidates(codes[0],'itab'))

    def test_conflicting_snapshot_bytes_preserve_unresolved_location(self):
        cr,ctx,codes=self.fixture('ff13c3');g,frame=self.hardware(ctx,codes[0])
        from go_runtime_analyzer.runtime_state.models import ObjectView
        obs=cc.SignatureTests().obs
        views=tuple(ObjectView(0x8000+i*16,(0x2000,0x7100),8,evidence=(obs(0x8000,pc),)) for i,pc in enumerate((0x4040,0x4000)))
        ctx.runtime=replace(ctx.runtime,objects=views)
        cr.link_observations(ctx,codes)
        self.assertFalse(self.candidates(codes[0],'snapshot_memory'))
        row=[r for r in codes[0].runtime_observations if r['kind']=='unresolved_call_operand'][0]
        self.assertEqual(row['slot_address'],0x8000);self.assertEqual(row['reason'],'operand_bytes_conflicting')

    def test_static_candidate_requires_matching_converged_revision(self):
        for variant in ('unconverged','revision'):
            cr,ctx,codes=self.fixture('b840400000ffd0c3')
            if variant=='unconverged':codes[0].dataflow.status.convergence=False
            else:codes[0].dataflow.revision+=1
            cr.link_observations(ctx,codes)
            self.assertFalse(self.candidates(codes[0],'static_dataflow'))

    def test_missing_indirect_operand_register_preserves_partial_reason(self):
        cr,ctx,codes=self.fixture();self.hardware(ctx,codes[0])
        registers=dict(ctx.runtime.threads[0].registers);del registers['rax']
        ctx.runtime=replace(ctx.runtime,threads=(replace(ctx.runtime.threads[0],registers=registers),))
        before=self.digest(codes);cr.link_observations(ctx,codes)
        rows=[r for r in codes[0].runtime_observations if r['kind']=='unresolved_call_operand']
        self.assertEqual(len(rows),1,'missing operand register must remain explicit')
        self.assertEqual((rows[0]['call_pc'],rows[0]['register'],rows[0]['reason']),
                         (0x4000,'rax','operand_register_value_unavailable'))
        self.assertEqual(rows[0]['frame_identity'],[0xb000,0]);self.assertEqual(rows[0]['roles'],'unknown')
        self.assertFalse(self.candidates(codes[0],'snapshot_register'))
        self.assertTrue(ctx.observations.status.processing);self.assertFalse(ctx.observations.status.coverage)
        self.assertFalse(ctx.observations.status.complete);self.assertEqual(before,self.digest(codes))

