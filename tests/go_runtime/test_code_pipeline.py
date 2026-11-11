import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace, asdict
from pathlib import Path
from unittest.mock import patch
import go_runtime_analyzer.code_reconstruction as cr
from tests.go_runtime import test_code_decode as cd
from tests.go_runtime.test_metadata_moduledata import MODULE
from go_runtime_analyzer.memory_input.errors import InputChangedError

class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(getattr(cr,'recover_code',None)), 'public recover_code missing')
        self.fixture=cd.CodeDecodeTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
    def setup_input(self,raw='b801000000c3',one=False):
        p,r=self.fixture.fixture(bytes.fromhex(raw),chunks=[(0x4000,bytes.fromhex(raw)),(0x4040,b'\xc3')])
        if one:
            m=r.metadata.modules[0];r=replace(r,metadata=replace(r.metadata,modules=(replace(m,functions=m.functions[:1]),)))
        return p,r
    def test_full_pipeline_pure_closed_roundtrip_and_exclusive_writer(self):
        p,r=self.setup_input()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            report=cr.recover_code(p,r)
        self.assertEqual(out.getvalue(),'');self.assertEqual(len(report.functions),2)
        self.assertTrue(report.functions[0].ir.instructions)
        self.assertTrue(report.functions[0].pseudocode.text)
        before=asdict(report.budget)
        p.memory.close()
        with patch('go_runtime_analyzer.code_reconstruction.call_context.summaries.FunctionSummary.semantic',side_effect=AssertionError('analysis during export')):
            obj=report.to_dict();self.assertEqual(obj,report.to_dict())
            with tempfile.TemporaryDirectory() as directory:
                path=Path(directory)/'한글.json';cr.save_code_report(report,path)
                self.assertEqual(json.loads(path.read_text()),obj)
                with self.assertRaises(FileExistsError):cr.save_code_report(report,path)
                with self.assertRaises(FileNotFoundError):cr.save_code_report(report,Path(directory)/'absent'/'missing')
        self.assertEqual(before,asdict(report.budget))
        self.assertEqual(obj['functions'][0]['function']['entry_pc'],'0x4000')
        self.assertIsInstance(obj['functions'][0]['instructions'][0]['operands'][1]['immediate'],int)
        self.assertNotIn('session_token',json.dumps(obj));self.assertNotIn('_budget',json.dumps(obj))
    def test_worker_failure_preserves_later_function_and_input_change_escapes(self):
        p,r=self.setup_input()
        from go_runtime_analyzer.code_reconstruction.calls import lift_function
        def fail_first(ctx,code):
            if code.key[1]==0:raise RuntimeError('injected lift')
            return lift_function(ctx,code)
        with patch('go_runtime_analyzer.code_reconstruction.calls.lift_function',side_effect=fail_first):report=cr.recover_code(p,r)
        self.assertEqual(report.status,'failed');self.assertTrue(report.functions[0].failures)
        self.assertIsNotNone(report.functions[1].dataflow)
        with patch('go_runtime_analyzer.code_reconstruction.calls.lift_function',side_effect=InputChangedError('changed')):
            with self.assertRaises(InputChangedError):cr.recover_code(p,r)
    def test_tiny_limits_preserve_skeletons_and_unknown_source_map(self):
        for limits in (cr.CodeLimits(max_functions=1),cr.CodeLimits(max_instructions=1),cr.CodeLimits(max_ir_nodes=1),cr.CodeLimits(max_expression_nodes=1)):
            p,r=self.setup_input('4883f800743ac3');report=cr.recover_code(p,r,limits=limits)
            self.assertEqual(len(report.functions),2);self.assertEqual(report.status,'partial')
            self.assertEqual(json.loads(json.dumps(report.to_dict())),report.to_dict())
            self.assertTrue(report.budget.issues)
    def test_shared_expression_dag_export_is_linear_and_cycle_safe(self):
        from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
        p,r=self.setup_input();report=cr.recover_code(p,r)
        expr=Expr('const',64,value=7)
        for i in range(50):expr=Expr('add',64,(expr,expr))
        report.functions[0].summary.registers={'rax':expr}
        with patch.object(Expr,'to_dict',side_effect=AssertionError('recursive tree')):
            obj=report.to_dict()
        self.assertLess(len(obj['expressions']),200)
        object.__setattr__(expr,'args',(expr,))
        self.assertEqual(report.to_dict(),report.to_dict())
    def test_runtime_failure_keeps_static_code_unsupported_and_no_metadata(self):
        p,r=self.setup_input();r=replace(r,status='failed')
        report=cr.recover_code(p,r);self.assertEqual(report.status,'partial');self.assertTrue(report.functions[0].instructions)
        report=cr.recover_code(p,replace(r,metadata=None,status='unsupported'))
        self.assertEqual(report.status,'unsupported');self.assertEqual(report.functions,[])
    def test_observation_priority_and_no_earlier_stage_reexecution(self):
        from types import SimpleNamespace
        p,r=self.setup_input();r=replace(r,goroutines=replace(r.goroutines,records=(SimpleNamespace(frames=[{'function':(MODULE,1)}],address=1,status='partial',fields={},native_fields={},context_source=None),)))
        with patch('go_runtime_analyzer.runtime_state.recover_runtime_state',side_effect=AssertionError('runtime rerun')),patch('go_runtime_analyzer.runtime_metadata.recover_metadata',side_effect=AssertionError('metadata rerun')):
            report=cr.recover_code(p,r,limits=cr.CodeLimits(max_functions=1))
        self.assertEqual(report.functions[0].key,(MODULE,1))
        self.assertTrue(report.functions[0].instructions)

if __name__=='__main__':unittest.main()

class PipelineMoreTests(unittest.TestCase):
    setUp=PipelineTests.setUp
    setup_input=PipelineTests.setup_input
    def test_complete_static_pipeline_when_upstream_complete(self):
        p,r=self.setup_input('ebfe',one=True);r=replace(r,status='complete')
        report=cr.recover_code(p,r)
        self.assertEqual(report.status,'complete',report.to_dict()['stages'])
        self.assertTrue(all(report.stages.values()))
    def test_decode_failure_keeps_admitted_fragments_and_other_function(self):
        from go_runtime_analyzer.code_reconstruction.decode import _decode_reachable
        p,r=self.setup_input()
        def fail(ctx,code):
            if code.key[1]==0:raise RuntimeError('decoder died after reading')
            return _decode_reachable(ctx,code)
        with patch('go_runtime_analyzer.code_reconstruction.decode._decode_reachable',side_effect=fail):report=cr.recover_code(p,r)
        self.assertTrue(report.functions[0].fragments)
        self.assertTrue(report.functions[1].instructions)
        self.assertEqual(report.status,'failed')
    def test_actual_attempt_revisions_and_source_references(self):
        p,r=self.setup_input('4883f800743ac3')
        for limits in (None,cr.CodeLimits(max_ir_nodes=40),cr.CodeLimits(max_expression_nodes=1)):
            report=cr.recover_code(p,r,limits=limits);obj=report.to_dict()
            for f in obj['functions']:
                if f['dataflow'] is not None:
                    a=f['dataflow_attempts'][f['canonical_attempt']]
                    self.assertEqual(a['revision'],f['dataflow']['revision'])
                    self.assertEqual(a['values'],f['dataflow']['values'])
                if not f['ir']:continue
                effects={e['id'] for ins in f['ir']['instructions'] for e in ins['effects']}
                effects.update(ins['noop_id'] for ins in f['ir']['instructions'] if ins['noop_id'])
                instructions={i['pc'] for i in f['ir']['instructions']}
                for row in f['source_map'].get('effects',[]):self.assertIn(row['id'],effects)
                if f['source_map'].get('unavailable_ir'):
                    self.assertIsNone(f['source_map']['unprocessed_effects'])
                for row in (f['pseudocode'] or {}).get('line_map',[]):
                    self.assertLessEqual(set(row.get('pcs',[])),instructions)
                    self.assertLessEqual(set(row.get('ir_effects',[])),effects)
                    self.assertTrue(all(0<=e<len(f['ir']['edges']) for e in row.get('source_edges',[])))
                    if f['dataflow']:self.assertLessEqual(set(row.get('ssa_values',[])),{v['id'] for v in f['dataflow']['values']})
            self.assertEqual(json.loads(json.dumps(obj)),obj)

class ObservationBudgetTests(unittest.TestCase):
    def test_runtime_linkage_survives_semantic_pool_exhaustion(self):
        from tests.go_runtime.test_code_observations import ObservationTests
        fixture=ObservationTests();self.addCleanup(fixture.doCleanups)
        cr,ctx,codes=fixture.fixture();fixture.hardware(ctx,codes[0])
        ctx.budget.consume('ir_nodes',ctx.budget.remaining('ir_nodes'))
        cr.link_observations(ctx,codes)
        self.assertTrue(codes[0].runtime_observations)
        self.assertEqual(ctx.observations.linkage_status,'processed')
        self.assertGreater(ctx.budget.expression_nodes,0)

class PublicAddressTests(unittest.TestCase):
    def test_native_identities_and_cfg_addresses_are_hex_but_scalars_stay_numbers(self):
        from tests.go_runtime.test_code_observations import ObservationTests
        fixture=ObservationTests();self.addCleanup(fixture.doCleanups)
        _,ctx,codes=fixture.fixture('b807000000c3');fixture.hardware(ctx,codes[0])
        report=cr.recover_code(ctx.prepared,ctx.runtime);obj=report.to_dict()
        self.assertEqual(obj['observations']['identities'][0],['0x2000',0])
        f=obj['functions'][0]
        self.assertEqual(f['pseudocode']['regions']['dominators']['0x4000'],['0x4000'])
        self.assertEqual(f['instructions'][0]['operands'][1]['immediate'],7)
        self.assertEqual(f['runtime_observations'][0]['frame_identity'],['0xb000',0])

class SignatureAdmissionTests(unittest.TestCase):
    def test_signature_admitted_before_local_semantic_exhaustion(self):
        from tests.go_runtime.test_code_calls import SignatureTests
        fixture=SignatureTests();self.addCleanup(fixture.doCleanups)
        _,ctx,_=fixture.fixture('4801d8'*19+'c3')
        u,f,catalog=fixture.types();runtime=replace(ctx.runtime,types=catalog,objects=(fixture.view(ctx,f.id),))
        report=cr.recover_code(ctx.prepared,runtime,limits=cr.CodeLimits(max_ir_nodes=500))
        self.assertEqual(report.functions[1].signature.status,'associated')
        self.assertTrue(report.budget.issues)
        obj=report.to_dict();self.assertEqual(json.loads(json.dumps(obj)),obj)

class RejectedIdentityTests(unittest.TestCase):
    def test_ambiguous_functions_are_partial_skeletons_without_renderer_failure(self):
        fixture=PipelineTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        p,r=fixture.setup_input();r=replace(r,metadata=replace(r.metadata,modules=r.metadata.modules*2))
        report=cr.recover_code(p,r)
        self.assertEqual(report.status,'partial')
        self.assertEqual(len(report.functions),2)
        self.assertTrue(all(not f.failures and f.pseudocode is None for f in report.functions))
        self.assertEqual(json.loads(json.dumps(report.to_dict())),report.to_dict())

class NamelessFunctionTests(unittest.TestCase):
    def test_authorized_nameless_code_keeps_null_symbol_and_generated_display(self):
        fixture=PipelineTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        p,r=fixture.setup_input('ebfe');m=r.metadata.modules[0]
        r=replace(r,metadata=replace(r.metadata,modules=(replace(m,functions=(replace(m.functions[0],name=None),*m.functions[1:])),)))
        report=cr.recover_code(p,r);code=next(f for f in report.functions if f.key[1]==0)
        self.assertEqual(code.anchor_status,'accepted');self.assertIsNone(code.function['name'])
        self.assertIsNotNone(code.pseudocode);self.assertIsNone(code.pseudocode.name)
        self.assertIsNone(code.pseudocode.signature['original_symbol'])
        self.assertTrue(code.pseudocode.signature['display_symbol_generated'])
        self.assertIn('func function__m2000_f0',code.pseudocode.text)
        self.assertFalse(code.failures);self.assertTrue(code.ir.instructions)

class CanonicalPresentationTests(unittest.TestCase):
    def test_presentation_reuses_readonly_values_without_changing_machine_facts(self):
        import copy
        from tests.go_runtime.test_code_pseudocode import PresentationFixture
        fixture=PresentationFixture();self.addCleanup(fixture.doCleanups)
        for raw in ('4883f800740548ffc8ebf5c3','b807000000c3','4883f800743ac3'):
            _,ctx,code=fixture.prepared(raw)
            before=copy.deepcopy(code.dataflow.to_dict())
            cr.render_function(ctx,code)
            if code.pseudocode.mode=='go_like':
                self.assertTrue(code.pseudocode.values is code.dataflow.values)
                self.assertTrue(code.pseudocode.phi_inputs is code.dataflow.phi_inputs)
                self.assertTrue(code.pseudocode.pruned_edges is code.dataflow.pruned_edges)
            self.assertEqual(before,code.dataflow.to_dict())

class AddressClosureTests(unittest.TestCase):
    def test_branch_fallthrough_and_lifetime_pcs_are_addresses(self):
        fixture=PipelineTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        p,r=fixture.setup_input('4883f800740548ffc8ebf5c3');f=cr.recover_code(p,r).to_dict()['functions'][0]
        branch=f['ir']['instructions'][1]['effects'][0]
        self.assertEqual(branch['extra']['fallthrough'],'0x4006')
        for v in f['pseudocode']['variables'].values():
            life=v.get('lifetime')
            if life:
                self.assertTrue(life['definition_pc'] is None or isinstance(life['definition_pc'],str))
                self.assertTrue(all(isinstance(pc,str) for pc in life['use_pcs']))

class ObservedMainPriorityTests(unittest.TestCase):
    def test_observed_main_tie_precedes_observed_runtime_and_unobserved_main(self):
        from go_runtime_analyzer.runtime_state.models import GoroutineRecord,GoroutineReport
        fixture=PipelineTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        p,r=fixture.setup_input();m=r.metadata.modules[0]
        m=replace(m,functions=(replace(m.functions[0],name='runtime.first'),replace(m.functions[1],name='main.observed')))
        g=GoroutineRecord(0xb000,4,frames=({'function':(MODULE,0)},{'function':(MODULE,1)}))
        r=replace(r,metadata=replace(r.metadata,modules=(m,)),goroutines=GoroutineReport((g,)))
        report=cr.recover_code(p,r,limits=cr.CodeLimits(max_functions=1))
        self.assertEqual([f.key[1] for f in report.functions],[1,0])
        self.assertTrue(report.functions[0].instructions)

class SelectedProfileAmbiguityTests(unittest.TestCase):
    def test_ambiguous_skeleton_is_abi_ineligible_without_blocking_valid_function(self):
        from tests.go_runtime.test_code_calls import CallFixtures
        from go_runtime_analyzer.runtime_state.profiles import select_runtime_profile
        from go_runtime_analyzer.code_reconstruction.abi import normal_abi
        fixture=CallFixtures();self.addCleanup(fixture.doCleanups)
        _,ctx,_=fixture.fixture()
        self.assertEqual(select_runtime_profile(ctx.prepared).status,'selected')
        m=ctx.runtime.metadata.modules[0];f0,f1=m.functions
        runtime=replace(ctx.runtime,metadata=replace(ctx.runtime.metadata,modules=(replace(m,functions=(f0,f1,f0)),)))
        report=cr.recover_code(ctx.prepared,runtime)
        self.assertEqual(report.status,'partial')
        self.assertFalse(report.failures)
        by_index={code.key[1]:code for code in report.functions}
        ambiguous,valid=by_index[0],by_index[1]
        self.assertEqual(ambiguous.anchor_status,'rejected');self.assertIsNone(ambiguous.metadata)
        self.assertFalse(normal_abi(ctx,ambiguous))
        self.assertEqual(ambiguous.signature.status,'unavailable')
        self.assertEqual(valid.anchor_status,'accepted')
        self.assertTrue(valid.ir.instructions);self.assertIsNotNone(valid.dataflow)
        self.assertTrue(valid.dataflow.status.processing)
        self.assertTrue(all(not code.failures for code in report.functions))
        self.assertEqual(json.loads(json.dumps(report.to_dict())),report.to_dict())
