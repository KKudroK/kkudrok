"""Task8 public-pipeline evidence-loss checks on positioned synthetic cores."""
from dataclasses import asdict,replace
import json,tempfile,unittest
from pathlib import Path
import go_runtime_analyzer.code_reconstruction as cr
from tests.go_runtime import test_code_decode as cd

class PublicEvidenceLossTests(unittest.TestCase):
    def setUp(self):
        self.fx=cd.CodeDecodeTests();self.fx.setUp();self.addCleanup(self.fx.doCleanups)
    def test_partial_instruction_copy_never_becomes_a_complete_instruction(self):
        p,r=self.fx.fixture(chunks=[(0x4000,bytes.fromhex('48b80102')),(0x4040,b'\xc3')])
        report=cr.recover_code(p,r);obj=report.to_dict();a,b=obj['functions']
        self.assertFalse(a['instructions']);self.assertTrue(a['fragments']);self.assertTrue(a['gaps'])
        self.assertTrue(b['instructions']);self.assertEqual(report.status,'partial');self.assertFalse(report.failures)
        p.memory.close();before=asdict(report.budget)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'partial.json';cr.save_code_report(report,path)
            self.assertEqual(json.loads(path.read_text()),obj)
        self.assertEqual(before,asdict(report.budget))
    def test_removed_anchor_proof_keeps_target_unresolved(self):
        p,r=self.fx.fixture(chunks=[(0x4000,bytes.fromhex('e83b000000c3')),(0x4040,b'\xc3')])
        module=r.metadata.modules[0];target=module.functions[1]
        removed=replace(target,fields={k:v for k,v in target.fields.items() if k!='entryOff'})
        r=replace(r,metadata=replace(r.metadata,modules=(replace(module,functions=(module.functions[0],removed)),)))
        report=cr.recover_code(p,r);a,b=report.functions
        self.assertEqual(b.anchor_status,'rejected');self.assertFalse(b.instructions)
        self.assertTrue(a.instructions);self.assertTrue(all(c.status!='resolved' for c in a.calls))
        self.assertFalse(any(f.failures for f in report.functions));self.assertEqual(report.status,'partial')
    def test_inside_instruction_call_target_never_becomes_verified(self):
        p,r=self.fx.fixture(chunks=[(0x4000,bytes.fromhex('e83c000000c3')),(0x4040,bytes.fromhex('4889c0c3'))])
        report=cr.recover_code(p,r);a,b=report.functions
        self.assertEqual(a.calls[0].status,'conflict');self.assertEqual(a.calls[0].boundary_status,'inside_instruction')
        self.assertTrue(b.instructions);self.assertEqual(report.status,'partial');self.assertFalse(report.failures)
        self.assertEqual(json.loads(json.dumps(report.to_dict())),report.to_dict())

class RemainingLocalCapTests(unittest.TestCase):
    def test_tiny_type_nodes_refuses_aggregate_signature_and_keeps_scalar_binding(self):
        from tests.go_runtime import test_code_calls as calls
        from go_runtime_analyzer.runtime_state.models import TypeRecord
        fixture=calls.SignatureTests();self.addCleanup(fixture.doCleanups)
        _,ctx,_=fixture.fixture();u,scalar,catalog=fixture.types()
        def record(address,kind,**fields):
            return TypeRecord(u.module_address,address,kind=kind,size=8,status='valid',fields={
                'Kind_':fixture.obs(address,kind,1),'Size_':fixture.obs(address+8,8),
                'Align_':fixture.obs(address+16,8,1),**fields})
        array=record(0x6200,17,Elem=fixture.obs(0x6220,u.address),Len=fixture.obs(0x6228,1))
        array=replace(array,references={'Elem':u.id})
        aggregate=record(0x6400,19,InCount=fixture.obs(0x6420,1,2),OutCount=fixture.obs(0x6422,1,2),
            inputs=(fixture.obs(0x6430,array.address),),outputs=(fixture.obs(0x6438,u.address),))
        aggregate=replace(aggregate,references={'inputs':(array.id,),'outputs':(u.id,)})
        runtime=replace(ctx.runtime,types=replace(catalog,records={**catalog.records,array.id:array,aggregate.id:aggregate}),
            objects=(fixture.view(ctx,aggregate.id,pc=0x4000),fixture.view(ctx,scalar.id,at=0x8010,fv=0x9010)))
        baseline=cr.recover_code(ctx.prepared,runtime,limits=cr.CodeLimits(max_type_nodes=2))
        limited=cr.recover_code(ctx.prepared,runtime,limits=cr.CodeLimits(max_type_nodes=1))
        before={f.key:f for f in baseline.functions};after={f.key:f for f in limited.functions}
        caller=next(f for f in limited.functions if f.function['entry_pc']==0x4000)
        callee=next(f for f in limited.functions if f.function['entry_pc']==0x4040)
        self.assertEqual(before[caller.key].signature.status,'associated')
        self.assertEqual(caller.signature.status,'unavailable');self.assertIsNone(caller.signature.layout)
        self.assertIn('signature_type_expansion_limit',caller.signature.issues)
        self.assertEqual(callee.signature.status,'associated');self.assertTrue(callee.signature.layout.complete)
        self.assertEqual(callee.signature.signature,before[callee.key].signature.signature)
        self.assertEqual(limited.status,'partial');self.assertFalse(limited.failures)
        for key in after:
            self.assertEqual([i.to_dict() for i in after[key].instructions],[i.to_dict() for i in before[key].instructions])
        df=caller.dataflow
        self.assertEqual([df.values[r['raw_register_candidates']['rax']]['constant'] for r in df.returns],[8])

    def test_tiny_summary_expression_cap_keeps_independent_register_fact(self):
        from tests.go_runtime import test_code_calls as calls
        fixture=calls.CallFixtures();self.addCleanup(fixture.doCleanups)
        _,ctx,_=fixture.fixture('b807000000bb09000000e831000000c3','488d0400c3')
        baseline=cr.recover_code(ctx.prepared,ctx.runtime,limits=cr.CodeLimits(max_summary_expr_nodes=8))
        limited=cr.recover_code(ctx.prepared,ctx.runtime,limits=cr.CodeLimits(max_summary_expr_nodes=1))
        a=next(f for f in baseline.functions if f.function['entry_pc']==0x4000)
        b=next(f for f in limited.functions if f.key==a.key)
        def constants(code,register):
            df=code.dataflow
            return [df.values[row['raw_register_candidates'][register]]['constant'] for row in df.returns]
        self.assertEqual(constants(a,'rax'),[14]);self.assertEqual(constants(b,'rax'),[None])
        self.assertEqual(constants(a,'rbx'),[9]);self.assertEqual(constants(b,'rbx'),[9])
        self.assertIn('summary_expression_expansion_limit',[row['reason'] for row in b.dataflow.boundaries])
        self.assertFalse(b.dataflow.status.coverage);self.assertEqual(b.summary.status,'partial')
        self.assertEqual(limited.status,'partial');self.assertFalse(limited.failures)
        self.assertEqual([i.to_dict() for i in a.instructions],[i.to_dict() for i in b.instructions])
        unaffected=next(f for f in limited.functions if f.key!=b.key)
        self.assertEqual(unaffected.summary.status,'modeled')
