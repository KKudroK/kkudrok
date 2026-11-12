import unittest
from dataclasses import replace
from tests.go_runtime import test_code_decode as cd
from tests.go_runtime.test_metadata_moduledata import MODULE

class CallFixtures(unittest.TestCase):
    def fixture(self, raw='b807000000e836000000c3',callee='4883c001c3',**kwargs):
        import go_runtime_analyzer.code_reconstruction as cr
        self.assertIsNotNone(getattr(cr,'analyze_calls',None),'call API absent')
        f=cd.CodeDecodeTests();f.setUp();self.addCleanup(f.doCleanups)
        ctx=f.context(bytes.fromhex(raw),chunks=[(0x4000,bytes.fromhex(raw)),(0x4040,bytes.fromhex(callee))],**kwargs)
        from go_runtime_analyzer.memory_input.models import BuildInfoCandidate,BuildInfoReport
        from tests.go_runtime.test_runtime_contract import SETTINGS
        candidate=BuildInfoCandidate(0x1100,'main','go1.26.10','go1.26.10',version_status='valid',settings_status='valid',settings=tuple((line.removeprefix('build\t').split('=',1)) for line in SETTINGS.splitlines() if line.startswith('build\t')),settings_image_id='main')
        ctx.prepared=replace(ctx.prepared,buildinfo=BuildInfoReport((candidate,),True,True,True),routing=replace(ctx.prepared.routing,version='go1.26.10'))
        ctx.runtime=replace(ctx.runtime,go_version='go1.26.10')
        codes=tuple(cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,i))) for i in range(2))
        cr.reconcile_calls(ctx)
        return cr,ctx,codes
    def returned(self,code):
        df=code.dataflow
        return [df.values[r['raw_register_candidates']['rax']]['constant'] for r in df.returns]

class CallTests(CallFixtures):
    def test_exact_entry_machine_summary_without_signature(self):
        cr,ctx,codes=self.fixture()
        result=cr.analyze_calls(ctx,codes)
        self.assertEqual(result,codes)
        self.assertEqual(self.returned(codes[0]),[8])
        self.assertTrue(codes[0].call_analysis.converged)
        self.assertEqual(codes[0].signature.status,'unavailable')
        self.assertTrue(codes[0].dataflow.calls[0]['summary_identity'])
        used=(ctx.budget.ir_nodes,ctx.budget.worklist_steps)
        cr.analyze_calls(ctx,codes)
        self.assertEqual((ctx.budget.ir_nodes,ctx.budget.worklist_steps),used)
    def test_interior_and_unknown_calls_are_boundaries(self):
        for raw in ('e83c000000c3','ffd0c3'):
            cr,ctx,codes=self.fixture(raw)
            cr.analyze_calls(ctx,codes)
            self.assertNotIn('summary_identity',codes[0].dataflow.calls[0])
            self.assertIsNone(self.returned(codes[0])[0])
            self.assertFalse(codes[0].dataflow.status.coverage)
    def test_recursive_graph_converges_conservatively(self):
        cr,ctx,codes=self.fixture('e83b000000c3','e8bbffffffc3')
        cr.analyze_calls(ctx,codes)
        self.assertTrue(codes[0].call_analysis.converged)
        self.assertIsNone(self.returned(codes[0])[0])
    def test_small_round_bound_retains_facts_and_revision(self):
        import go_runtime_analyzer.code_reconstruction as cr
        cr,ctx,codes=self.fixture(budget=cr.CodeBudget(cr.CodeLimits(max_summary_updates=1)))
        cr.analyze_calls(ctx,codes)
        self.assertFalse(codes[0].call_analysis.converged)
        self.assertIn('summary_updates_limit',codes[0].call_analysis.issues)
        self.assertTrue(codes[1].dataflow.status.convergence)
        self.assertLessEqual(len(codes[0].dataflow_attempts),2)
    def test_foreign_code_rejected_before_mutation(self):
        cr,ctx,codes=self.fixture();_,other,foreign=self.fixture()
        with self.assertRaises(ValueError):cr.analyze_calls(ctx,(codes[0],foreign[1]))
        self.assertIsNone(codes[0].dataflow)
    def test_no_snapshot_or_second_decode(self):
        from unittest.mock import patch
        cr,ctx,codes=self.fixture()
        with patch.object(ctx.prepared.memory,'read_va_partial',side_effect=AssertionError('snapshot read')):
            cr.analyze_calls(ctx,codes)
        self.assertEqual(self.returned(codes[0]),[8])
        self.assertEqual(ctx.budget.expression_nodes,0)

    def test_callee_absolute_store_cannot_exclude_stack_alias(self):
        cr,ctx,codes=self.fixture('48bf005000000000000048c7c637000000e82a000000488b042500500000c3','488937c3')
        cr.analyze_calls(ctx,codes)
        self.assertEqual(self.returned(codes[0]),[None])
        self.assertIn('unproven_normal_return_address',[b['reason'] for b in codes[0].dataflow.boundaries])
        self.assertIn('rsi',codes[1].summary.stored_input_registers)
    def test_callee_stack_writes_use_call_entry_bias(self):
        cr,ctx,codes=self.fixture('48c74424107b000000e832000000488b442410488b5c24f0c3','48c74424f809000000c3')
        cr.analyze_calls(ctx,codes)
        self.assertEqual(self.returned(codes[0]),[123])
        df=codes[0].dataflow
        self.assertEqual(df.values[df.returns[0]['raw_register_candidates']['rbx']]['constant'],9)

class SharedSummaryTests(unittest.TestCase):
    def test_shared_expression_digest_is_linear_and_deterministic(self):
        from go_runtime_analyzer.code_reconstruction.call_context.summaries import FunctionSummary
        from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
        root=Expr('reg',64,name='rax')
        for _ in range(50):root=Expr('add',64,(root,root))
        summary=FunctionSummary((1,0),object(),registers={'rax':root},normal_stack=True)
        semantic=summary.semantic()
        self.assertIn('expressions',semantic,'summary serialization must retain shared DAGs')
        self.assertEqual(len(semantic['expressions']),51)
        other=Expr('reg',64,name='rax')
        for _ in range(50):other=Expr('add',64,(other,other))
        self.assertEqual(summary.digest(),FunctionSummary((1,0),object(),registers={'rax':other},normal_stack=True).digest())

class CallBoundaryTests(CallFixtures):
    def test_shared_summary_application_limits_only_large_register_expression(self):
        # Fifteen shared doublings have only 16 DAG nodes, but 65535 tree nodes.
        cr,ctx,codes=self.fixture('b807000000bb09000000e831000000c3','488d0400'*15+'c3')
        cr.analyze_calls(ctx,codes)
        self.assertIsNone(self.returned(codes[0])[0])
        df=codes[0].dataflow
        self.assertEqual(df.values[df.returns[0]['raw_register_candidates']['rbx']]['constant'],9)
        self.assertIn('summary_expression_expansion_limit',[b['reason'] for b in df.boundaries])
        self.assertFalse(df.status.coverage)
        self.assertEqual(codes[0].summary.status,'partial')
        self.assertLess(ctx.budget.ir_nodes,100000)
    def test_build_or_metadata_mismatch_is_not_ordinary_abi(self):
        for variant in ('version','cgo','flag','funcid','abi0','hidden'):
            cr,ctx,codes=self.fixture()
            if variant=='version':ctx.runtime=replace(ctx.runtime,go_version='go1.27.3')
            elif variant=='cgo':
                candidate=ctx.prepared.buildinfo.candidates[0]
                candidate=replace(candidate,settings=tuple((k,'1' if k=='CGO_ENABLED' else v) for k,v in candidate.settings))
                ctx.prepared=replace(ctx.prepared,buildinfo=replace(ctx.prepared.buildinfo,candidates=(candidate,)))
            elif variant in ('flag','funcid'):
                key='flag' if variant=='flag' else 'funcID';value=4 if key=='flag' else 23
                obs=codes[1].metadata.fields[key]
                codes[1].metadata=replace(codes[1].metadata,fields={**codes[1].metadata.fields,key:replace(obs,value=value)})
            else:codes[1].function['name']='main.F.abi0' if variant=='abi0' else 'main.F[go.shape.int]'
            cr.analyze_calls(ctx,codes)
            self.assertFalse(codes[1].summary.normal_stack,variant)
            self.assertNotIn('summary_identity',codes[0].dataflow.calls[0],variant)
    def test_budget_stop_retains_previous_report_without_program_convergence(self):
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        cr,ctx,codes=self.fixture()
        for code in codes:cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        old=codes[0].dataflow
        # Admission and local solves completed before this cumulative stop.
        local=ctx.budget.for_function(codes[0].key)
        remaining=local.remaining('worklist_steps')
        local.consume('worklist_steps',remaining)
        cr.analyze_calls(ctx,codes)
        self.assertIs(codes[0].dataflow,old)
        self.assertEqual(old.revision,0)
        self.assertFalse(codes[0].call_analysis.converged)
        self.assertIn('retained_or_incomplete_dataflow_revision',codes[0].call_analysis.issues)
        self.assertNotIn('summary_updates_limit',codes[0].call_analysis.issues)
        self.assertTrue(codes[0].dataflow_attempts[-1].status.issues)

class SignatureTests(CallFixtures):
    def obs(self,address,value,size=8):
        from go_runtime_analyzer.memory_input.models import ReadResult,MemoryFragment
        from go_runtime_analyzer.runtime_metadata.models import FieldObservation
        raw=int(value).to_bytes(size,'little')
        return FieldObservation(address,value,ReadResult(address,size,(MemoryFragment(address,raw,0),),()))
    def types(self):
        from go_runtime_analyzer.runtime_state.models import TypeRecord,TypeCatalog
        def rec(address,kind,size,**fields):
            return TypeRecord(MODULE,address,kind=kind,size=size,fields={
                'Kind_':self.obs(address,kind,1),'Size_':self.obs(address+8,size),
                'Align_':self.obs(address+16,8,1),**fields},status='valid')
        u=rec(0x6000,11,8)
        f=rec(0x6100,19,8,InCount=self.obs(0x6110,1,2),OutCount=self.obs(0x6112,1,2),
              inputs=(self.obs(0x6130,u.address),),outputs=(self.obs(0x6138,u.address),))
        f=replace(f,references={'inputs':(u.id,),'outputs':(u.id,)})
        return u,f,TypeCatalog({u.id:u,f.id:f})
    def view(self,ctx,type_id,pc=0x4040,at=0x8000,fv=0x9000):
        from go_runtime_analyzer.runtime_state.models import ObjectView
        return ObjectView(at,type_id,8,status='observed',fields={'value':hex(fv),'code_address':hex(pc)},
            evidence=(self.obs(at,fv).read,self.obs(fv,pc).read))
    def test_only_complete_exact_typed_funcval_is_signature_proof(self):
        from go_runtime_analyzer.code_reconstruction.abi import resolve_signatures
        for variant in ('valid','interior','unread','wrongvalue','unbound'):
            cr,ctx,codes=self.fixture();u,f,catalog=self.types();view=self.view(ctx,f.id)
            if variant=='interior':view=self.view(ctx,f.id,0x4041)
            if variant=='unread':view=replace(view,evidence=view.evidence[:1])
            if variant=='wrongvalue':view=replace(view,fields={**view.fields,'code_address':'0x4000'})
            ctx.runtime=replace(ctx.runtime,types=catalog,objects=() if variant=='unbound' else (view,))
            result=resolve_signatures(ctx,codes)
            row=result.records[codes[1].key]
            if variant=='valid':
                self.assertEqual(row.status,'associated');self.assertTrue(row.layout.complete)
                self.assertEqual(row.signature.inputs[0].type_address,u.id)
                self.assertEqual(row.evidence[0]['context']['closure_register'],'rdx')
            else:self.assertIsNone(row.signature,variant)
    def test_signature_warning_does_not_hide_summary_round_exhaustion(self):
        import go_runtime_analyzer.code_reconstruction as cr
        cr,ctx,codes=self.fixture(budget=cr.CodeBudget(cr.CodeLimits(max_summary_updates=1)))
        u,f,catalog=self.types()
        ctx.runtime=replace(ctx.runtime,types=catalog,objects=(self.view(ctx,f.id,pc=0x4041),))
        cr.analyze_calls(ctx,codes)
        report=codes[0].call_analysis
        self.assertFalse(report.converged)
        self.assertEqual(report.revision,1)
        self.assertTrue(any(isinstance(issue,dict) and issue.get('reason')=='binding_code_owner_not_unique_entry' for issue in report.issues))
        self.assertIn('summary_updates_limit',report.issues)

    def test_conflicting_typed_bindings_preserve_both_evidence_and_no_layout(self):
        from go_runtime_analyzer.code_reconstruction.abi import resolve_signatures
        cr,ctx,codes=self.fixture();u,f,catalog=self.types()
        g=replace(f,address=0x6200,fields={**f.fields,'inputs':(), 'InCount':self.obs(0x6210,0,2)},references={**f.references,'inputs':()})
        ctx.runtime=replace(ctx.runtime,types=replace(catalog,records={**catalog.records,g.id:g}),
            objects=(self.view(ctx,f.id),self.view(ctx,g.id,at=0x8010,fv=0x9010)))
        row=resolve_signatures(ctx,codes).records[codes[1].key]
        self.assertEqual(row.status,'conflicting');self.assertEqual(len(row.evidence),2)
        self.assertIsNone(row.layout)
    def test_itab_signature_uses_one_data_word_receiver_and_failed_itab_rejected(self):
        from go_runtime_analyzer.code_reconstruction.abi import resolve_signatures
        from go_runtime_analyzer.runtime_state.models import TypeRecord
        cr,ctx,codes=self.fixture();u,f,catalog=self.types()
        inter=TypeRecord(MODULE,0x6300,kind=20,size=16,fields={'Methods':{'length':self.obs(0x6330,1)},
            'interface_methods':({'Typ':self.obs(0x6344,0x100,4)},)},references={'interface_methods':(f.id,)},status='valid')
        entry=dict(address=0x7000,status='valid',Inter=inter.id,Type=u.id,
            fields={'Inter':self.obs(0x7000,inter.address),'Type':self.obs(0x7008,u.address),'Fun':self.obs(0x7018,0x4040)},functions=(self.obs(0x7018,0x4040),))
        ctx.runtime=replace(ctx.runtime,types=replace(catalog,records={**catalog.records,inter.id:inter},references=(entry,)))
        row=resolve_signatures(ctx,codes).records[codes[1].key]
        self.assertEqual(row.signature.receiver.size,8)
        self.assertEqual(row.layout.arguments[0]['components'][0]['register'],'rax')
        self.assertEqual(row.layout.arguments[1]['components'][0]['register'],'rbx')
        entry={**entry,'functions':(self.obs(0x7018,0),)}
        ctx.runtime=replace(ctx.runtime,types=replace(ctx.runtime.types,references=(entry,)))
        self.assertIsNone(resolve_signatures(ctx,codes).records[codes[1].key].signature)
    def test_wrapper_binding_is_associated_but_calling_convention_unproven(self):
        from go_runtime_analyzer.code_reconstruction.abi import resolve_signatures
        cr,ctx,codes=self.fixture();u,f,catalog=self.types()
        codes[1].metadata=replace(codes[1].metadata,fields={**codes[1].metadata.fields,'funcID':self.obs(0x8000,23,1)})
        ctx.runtime=replace(ctx.runtime,types=catalog,objects=(self.view(ctx,f.id),))
        row=resolve_signatures(ctx,codes).records[codes[1].key]
        self.assertEqual(row.status,'associated');self.assertEqual(row.abi,'unknown');self.assertFalse(row.layout.complete)

    def test_module_scoped_type_identity_is_not_collapsed(self):
        from go_runtime_analyzer.code_reconstruction.abi import TypeResolver,resolve_signatures
        cr,ctx,codes=self.fixture();u,f,catalog=self.types()
        u2=replace(u,module_address=MODULE+0x1000)
        g=replace(f,module_address=MODULE+0x1000,references={'inputs':(u2.id,),'outputs':(u2.id,)})
        catalog=replace(catalog,records={**catalog.records,u2.id:u2,g.id:g})
        resolver=TypeResolver(catalog,ctx.engine_budget)
        self.assertEqual(resolver.resolve(u.id).type_address,u.id)
        self.assertEqual(resolver.resolve(u2.id).type_address,u2.id)
        ctx.runtime=replace(ctx.runtime,types=catalog,objects=(self.view(ctx,f.id),self.view(ctx,g.id,at=0x8010,fv=0x9010)))
        self.assertEqual(resolve_signatures(ctx,codes).records[codes[1].key].status,'conflicting')

class HelperEffectTests(CallFixtures):
    def setUp(self):
        from go_runtime_analyzer.code_reconstruction.runtime_models import MemoryModel
        self.assertIn('session_token',MemoryModel.__dataclass_fields__,'helper ownership gate absent')
    def run_model(self,raw,kind,**limits):
        import go_runtime_analyzer.code_reconstruction as cr
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        from go_runtime_analyzer.code_reconstruction.runtime_models import MemoryModel
        cr,ctx,codes=self.fixture(raw,'c3',budget=cr.CodeBudget(cr.CodeLimits(**limits)))
        cr.lift_function(ctx,codes[0])
        call=codes[0].calls[0]
        proof=dict(identity=list(codes[1].key),entry_pc=0x4040,verified=True,basis='internal_model_unit_fixture')
        model=MemoryModel(kind,proof,ctx._session_token)
        cr.solve_function(ctx,codes[0],summaries=CallEffects(ctx._session_token,codes[0].key,1,{},models={call.address:model}))
        return ctx,codes[0]
    def test_memmove_overlap_snapshots_source_before_writes_and_clobbers(self):
        # stack[16:20] = 0x44332211, copy 3 bytes from16 to17, then load4.
        raw='c744241011223344488d442411488d5c2410b903000000e8240000008b442410c3'
        ctx,code=self.run_model(raw,'memmove')
        self.assertEqual(self.returned(code),[0x33221111])
        self.assertEqual(code.dataflow.calls[0]['modeled_bytes'],3)
        self.assertTrue(code.dataflow.status.coverage)
        self.assertIsNone(code.dataflow.values[code.dataflow.returns[0]['raw_register_candidates']['rdi']]['constant'])
        self.assertEqual(ctx.budget.expression_nodes,0)
    def test_memclr_zeroes_bounded_bytes_and_preserves_return_slot(self):
        raw='c744241011223344488d442410bb03000000e8290000008b442410c3'
        ctx,code=self.run_model(raw,'memclr')
        self.assertEqual(self.returned(code),[0x44000000])
        cells=code.dataflow.returns[0]['state']['cells']
        self.assertTrue(any(c['base']=='entry_sp' and c['offset']==(1<<64)-8 for c in cells))
    def test_unknown_bounds_and_local_model_limit_remain_barriers(self):
        for raw,limits in [('488d442410e836000000c3',{}),('488d442410bb08000000e831000000c3',{'max_model_bytes':4})]:
            ctx,code=self.run_model(raw,'memclr',**limits)
            self.assertFalse(code.dataflow.status.coverage)
            self.assertNotIn('modeled_bytes',code.dataflow.calls[0])
            self.assertIn('unproven_memory_model_bounds',[b['reason'] for b in code.dataflow.boundaries])
    def test_wrong_model_entry_or_foreign_context_cannot_activate(self):
        import go_runtime_analyzer.code_reconstruction as cr
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        from go_runtime_analyzer.code_reconstruction.runtime_models import MemoryModel
        cr,ctx,codes=self.fixture('e83b000000c3','c3');cr.lift_function(ctx,codes[0])
        proof=dict(identity=list(codes[1].key),entry_pc=0x4040,verified=True)
        model=MemoryModel('memclr',proof,object())
        cr.solve_function(ctx,codes[0],summaries=CallEffects(ctx._session_token,codes[0].key,1,{},models={0x4000:model}))
        self.assertNotIn('runtime_model',codes[0].dataflow.calls[0])

class HelperProfileTests(CallFixtures):
    def fixture_body(self,version='go1.26.10',variant='valid'):
        import json,struct
        from pathlib import Path
        from tests.go_runtime import test_metadata_functions as mf
        from go_runtime_analyzer.memory_input.models import ImageLoad,BuildInfoCandidate,BuildInfoReport
        import go_runtime_analyzer.code_reconstruction as cr
        oracle=Path('tests/go_runtime/oracles/code_reconstruction/prepared-20261110T182210Z-31cbc295')
        # Fixture generation only: production receives captured fragments, never this JSON.
        expected=json.loads((oracle/version/'function-bytes.json').read_text())['runtime.memmove']
        body=bytes.fromhex(expected['bytes_hex']);extent=(len(body)+31)//32*32
        if variant=='body':body=bytes([body[0]^1])+body[1:]
        if variant=='missing':body=body[:-1]
        raw=mf.fixture(entries=(0,0x40,0x40+extent),names=b'main.a\0runtime.memmove\0')
        for offset in (0x10a8,0x10b8):struct.pack_into('<Q',raw,offset,0x4040+extent)
        maps=[(0x1000,0x2000,4,b'/app',0),(0x2000,0x2400,6,b'/app',0x1000),(0x4000,0x4040+extent,5,b'/app',0x2000)]
        loads=tuple(ImageLoad(a,b,o,f) for a,b,f,_,o in maps)
        f=cd.CodeDecodeTests();f.setUp();self.addCleanup(f.doCleanups)
        caller=bytes.fromhex('c744241011223344488d442411488d5c2410b903000000e8240000008b442410c3')
        ctx=f.context(raw=raw,chunks=[(0x4000,caller),(0x4040,body)],mappings=maps,loads=loads)
        settings=(('-buildmode','exe'),('-compiler','gc'),('CGO_ENABLED','0'),('GOOS','linux'),('GOARCH','amd64'),('GOAMD64','v1'))
        candidate=BuildInfoCandidate(0x1100,'main',version,version,version_status='valid',settings_status='valid',settings=settings,settings_image_id='main')
        from go_runtime_analyzer.memory_input.routing import select_backend
        builds=BuildInfoReport((candidate,),True,True,True)
        routing=select_backend(ctx.prepared.memory.capture,ctx.prepared.images,builds)
        ctx.prepared=replace(ctx.prepared,buildinfo=builds,routing=routing)
        ctx.runtime=replace(ctx.runtime,go_version=version)
        codes=tuple(cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,i))) for i in range(2));cr.reconcile_calls(ctx)
        if variant=='entry':codes[0].calls[0].target_kind='interior'
        if variant=='build':ctx.runtime=replace(ctx.runtime,go_version='go1.26.0')
        if variant=='extent':codes[1].function['code_ranges']=[(0x4040,0x4040+len(body)-1)]
        return cr,ctx,codes,expected
    def test_both_exact_profiles_fold_actual_captured_full_body(self):
        for version in ('go1.26.10','go1.27.3'):
            cr,ctx,codes,expected=self.fixture_body(version)
            cr.analyze_calls(ctx,codes)
            self.assertEqual(self.returned(codes[0]),[0x33221111])
            proof=codes[0].dataflow.calls[0]['model_evidence']
            self.assertEqual(proof['sha256'],expected['sha256'])
            self.assertEqual(proof['length'],expected['size_bytes'])
            self.assertLess(proof['length'],codes[1].metadata.end_address_upper_bound-codes[1].metadata.entry_address)
    def test_mismatch_missing_extent_entry_build_never_fold(self):
        for variant in ('body','missing','entry','build','extent'):
            cr,ctx,codes,expected=self.fixture_body(variant=variant)
            cr.analyze_calls(ctx,codes)
            self.assertNotIn('runtime_model',codes[0].dataflow.calls[0],variant)
            self.assertFalse(codes[0].dataflow.status.coverage)
            if variant!='entry':self.assertTrue(any(i.startswith('runtime_helper_') for i in codes[1].issues),variant)
