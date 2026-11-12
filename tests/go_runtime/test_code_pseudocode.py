import copy
import unittest
from unittest.mock import patch
from tests.go_runtime.test_code_calls import CallFixtures

class PresentationFixture(CallFixtures):
    def prepared(self, raw='b807000000c3', **kwargs):
        cr,ctx,codes=self.fixture(raw,**kwargs)
        cr.analyze_calls(ctx,codes)
        self.assertTrue(callable(getattr(cr,'render_function',None)), 'public renderer missing')
        return cr,ctx,codes[0]

    def assert_map(self,code):
        p=code.pseudocode
        self.assertEqual(len(p.line_map),len(p.text.splitlines()))
        pcs={i.pc for i in code.ir.instructions}
        effects={f'op_{i.pc:x}_{j}' for i in code.ir.instructions for j in range(len(i.effects))}
        effects|={f'op_{i.pc:x}_nop' for i in code.ir.instructions if not i.effects}
        for row in p.line_map:
            self.assertLessEqual(set(row.get('pcs',[])),pcs)
            self.assertLessEqual(set(row.get('ir_effects',[])),effects)
            self.assertLessEqual(set(row.get('ssa_values',[])),set(code.dataflow.values))
            self.assertTrue(all(0<=e<len(code.edges) for e in row.get('source_edges',[])))

class PseudocodeTests(PresentationFixture):
    def test_renderer_consumes_canonical_results_without_reanalysis(self):
        cr,ctx,code=self.prepared()
        before=copy.deepcopy((code.ir.to_dict(),code.dataflow.to_dict(),code.edges,code.runtime_observations))
        with patch('go_runtime_analyzer.code_reconstruction.ir.lift_function',side_effect=AssertionError('lift')), patch('go_runtime_analyzer.code_reconstruction.dataflow.solve_function',side_effect=AssertionError('solve')), patch.object(ctx.prepared.memory,'read_va_partial',side_effect=AssertionError('read')):
            self.assertIs(cr.render_function(ctx,code),code)
        self.assertEqual(before,(code.ir.to_dict(),code.dataflow.to_dict(),code.edges,code.runtime_observations))
        self.assertIn('func ',code.pseudocode.text);self.assert_map(code)
        self.assertIs(code.source_map,code.pseudocode.source_map)

    def test_if_and_loop_regions(self):
        for raw,needle in [('4883f8007407bb01000000eb05bb02000000c3','if '),('4883f800740548ffc8ebf5c3','for {')]:
            cr,ctx,code=self.prepared(raw)
            cr.render_function(ctx,code)
            self.assertEqual(code.pseudocode.mode,'go_like',code.pseudocode.fallback_reason)
            self.assertIn(needle,code.pseudocode.text);self.assert_map(code)

    def test_unknown_call_is_narrow_partial_without_machine_status_upgrade(self):
        cr,ctx,code=self.prepared('ffd0c3')
        before=copy.deepcopy(code.dataflow.to_dict())
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'go_like',code.pseudocode.fallback_reason)
        self.assertIn('callUnknownABI',code.pseudocode.text)
        self.assertFalse(code.pseudocode.status.complete)
        self.assertEqual(before,code.dataflow.to_dict());self.assert_map(code)
        call_edges=[r for r in code.source_map['edges'] if r['edge']['kind']=='call']
        self.assertEqual(call_edges[0]['representation'],'call_target_evidence')
        self.assertTrue(call_edges[0]['lines'])
        self.assertFalse(any(e['kind']=='call' for e in code.pseudocode.presentation_cfg['logical_edges']))

    def test_external_conditional_stays_machine_fallback(self):
        cr,ctx,code=self.prepared('4883f800743ac3')
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback')
        self.assertIn('boundary_transfer',code.pseudocode.text);self.assert_map(code)

    def test_missing_binding_falls_back(self):
        cr,ctx,code=self.prepared()
        code.dataflow.effect_bindings.pop(next(iter(code.dataflow.effect_bindings)))
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback');self.assert_map(code)

    def test_metadata_separators_are_escaped_before_mapping(self):
        cr,ctx,code=self.prepared()
        code.ir.function['name']='main.F\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029x'
        cr.render_function(ctx,code)
        self.assert_map(code)
        self.assertIn('\\u2028',code.pseudocode.text)

    def test_shared_budget_stop_is_explicit(self):
        import go_runtime_analyzer.code_reconstruction as cr
        cr,ctx,code=self.prepared(budget=cr.CodeBudget(cr.CodeLimits(max_expression_nodes=5)))
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback')
        self.assertFalse(code.pseudocode.status.complete)
        self.assertLessEqual(ctx.budget.expression_nodes,5)
        self.assertTrue(code.pseudocode.fallback_reason)

    def test_foreign_context_is_rejected(self):
        cr,ctx,code=self.prepared();_,other,_=self.prepared()
        with self.assertRaises(ValueError):cr.render_function(other,code)

if __name__=='__main__':unittest.main()

class ProofTests(PresentationFixture):
    def typed(self,raw='488b4008c3',variant='valid'):
        from tests.go_runtime import test_code_calls as fixtures
        from dataclasses import replace
        from go_runtime_analyzer.runtime_state.models import TypeRecord,TypeCatalog
        helper=fixtures.SignatureTests()
        cr,ctx,codes=self.fixture(raw)
        u,fn,_=helper.types();module=u.module_address;obs=helper.obs
        owner=TypeRecord(module,0x6500,kind=25,size=16,status='valid',fields={
            'Kind_':obs(0x6500,25,1),'Size_':obs(0x6508,16),'Align_':obs(0x6510,8,1),
            'struct_fields':({'name':'Count','Offset':obs(0x6520,8),'Typ':obs(0x6528,u.address)},)},references={'struct_fields':(u.id,)})
        ptr=TypeRecord(module,0x6600,kind=22,size=8,status='valid',fields={
            'Kind_':obs(0x6600,22,1),'Size_':obs(0x6608,8),'Align_':obs(0x6610,8,1),'Elem':obs(0x6620,owner.address)},references={'Elem':owner.id})
        fn=replace(fn,references={'inputs':(ptr.id,),'outputs':(u.id,)},fields={**fn.fields,'inputs':(obs(0x6130,ptr.address),)})
        if variant=='width':u=replace(u,size=4,kind=10,fields={**u.fields,'Size_':obs(0x6008,4),'Kind_':obs(0x6000,10,1)})
        if variant=='unread_offset':
            from go_runtime_analyzer.memory_input.models import ReadResult
            field=owner.fields['struct_fields'][0];off=field['Offset']
            owner=replace(owner,fields={**owner.fields,'struct_fields':({**field,'Offset':replace(off,read=ReadResult(off.address,8,(),()))},)})
        if variant=='offset':owner=replace(owner,fields={**owner.fields,'struct_fields':({'name':'Count','Offset':obs(0x6520,0),'Typ':obs(0x6528,u.address)},)})
        records={r.id:r for r in (u,fn,owner,ptr)}
        # A same-address record in another module must never replace this field.
        other=replace(u,module_address=module+0x100000,kind=10,size=4);records[other.id]=other
        ctx.runtime=replace(ctx.runtime,types=TypeCatalog(records),objects=(helper.view(ctx,fn.id,pc=0x4000),))
        cr.analyze_calls(ctx,codes)
        return cr,ctx,codes[0]

    def test_module_scoped_typed_field_and_return_proof(self):
        cr,ctx,code=self.typed();cr.render_function(ctx,code)
        self.assertIn('arg0.Count',code.pseudocode.text)
        access=next(n.data['typed_access'] for n in code.pseudocode.nodes if n.data.get('typed_access'))
        self.assertEqual(access['field_type'],(code.module_address,0x6000))
        self.assertIn('type_m',code.pseudocode.text)
        self.assertTrue(any(code.pseudocode.return_protocols.values()))
        self.assert_map(code)
        ret=next(row for row in code.pseudocode.line_map if code.pseudocode.text.splitlines()[row['line']-1].strip().startswith('return '))
        self.assertIn('op_4004_0',ret['ir_effects'])

    def test_wrong_offset_width_and_untyped_pointer_keep_load(self):
        for variant in ('width','offset','unread_offset'):
            cr,ctx,code=self.typed(variant=variant);cr.render_function(ctx,code)
            self.assertFalse(any(n.data.get('typed_access') for n in code.pseudocode.nodes))
        cr,ctx,code=self.prepared('488b4008c3');cr.render_function(ctx,code)
        self.assertFalse(any(n.data.get('typed_access') for n in code.pseudocode.nodes))

    def test_return_slot_or_sp_corruption_keeps_machine_return(self):
        for raw in ('48c7042401000000c3','4883c408c3'):
            cr,ctx,code=self.typed(raw);cr.render_function(ctx,code)
            self.assertFalse(any(code.pseudocode.return_protocols.values()))
            self.assertIn('machineReturn',code.pseudocode.text)

    def test_missing_child_fallback_and_observation_separation(self):
        cr,ctx,code=self.prepared()
        next(v for v in code.dataflow.values.values() if v.get('operands'))['operands'].append('missing')
        code.runtime_observations.append({'untrusted_snapshot_value':999})
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.fallback_reason,'missing_value_child')
        self.assertNotIn('999',code.pseudocode.text)

    def test_irreducible_cfg_uses_labels(self):
        # Two entry edges reach the same 2-node cycle.
        cr,ctx,code=self.prepared('4885c0740b4885db7506eb0b909090904885c975f0eb00c3')
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'go_like',code.pseudocode.fallback_reason)
        self.assertEqual(code.pseudocode.regions['kind'],'labels')
        self.assertIn('goto L_',code.pseudocode.text);self.assert_map(code)

    def test_stale_context_revision_rejected(self):
        cr,ctx,code=self.prepared('e83b000000c3')
        next(c for c in ctx.call_analysis.call_context if tuple(c['identity'])==code.key)['dataflow_revision']-=1
        with self.assertRaisesRegex(ValueError,'stale call context'):cr.render_function(ctx,code)

    def test_source_map_call_edges_do_not_follow_dependency_pcs(self):
        cr,ctx,code=self.prepared('e83b0000004883c001c3');cr.render_function(ctx,code)
        call=next(r for r in code.source_map['edges'] if r['edge']['kind']=='call')
        self.assertTrue(call['lines'])
        for line in call['lines']:self.assertIn('callUnknownABI',code.pseudocode.text.splitlines()[line-1])

    def test_doubling_dag_and_depth_are_bounded(self):
        from go_runtime_analyzer.code_reconstruction.go_pseudocode.models import GoFunction
        from go_runtime_analyzer.code_reconstruction.go_pseudocode.render.render import Expressions
        from go_runtime_analyzer.code_reconstruction.go_pseudocode.support import PresentationBudget
        from go_runtime_analyzer.code_reconstruction import CodeBudget,CodeLimits
        from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
        g=GoFunction((1,0),object(),0,'x',1)
        g.expressions['v0']=dict(op='entry',width=64,args=[],detail={'machine_register':'rax'},constant=None)
        for n in range(1,51):g.expressions['v'+str(n)]=dict(op='add',width=64,args=['v'+str(n-1)]*2,detail={},constant=None)
        b=CodeBudget(CodeLimits(max_expression_nodes=1000))
        with self.assertRaises(AdvancedLimit):Expressions(g,PresentationBudget(b)).expr('v50')
        self.assertLessEqual(b.expression_nodes,1000)

    def test_private_token_and_cache_identity_preserved(self):
        import json
        cr,ctx,code=self.prepared();cr.render_function(ctx,code)
        self.assertIs(code.pseudocode.session_token,ctx._session_token)
        usage=ctx.budget.expression_nodes;first=code.pseudocode
        cr.render_function(ctx,code)
        self.assertIs(code.pseudocode,first);self.assertEqual(ctx.budget.expression_nodes,usage)
        self.assertNotIn('session_token',json.dumps(code.pseudocode.to_dict()))


class ContractTests(PresentationFixture):
    def test_associated_call_renders_bound_arguments_and_results(self):
        from tests.go_runtime import test_code_calls as fixtures
        from dataclasses import replace
        helper=fixtures.SignatureTests()
        cr,ctx,codes=self.fixture();u,fn,catalog=helper.types()
        ctx.runtime=replace(ctx.runtime,types=catalog,objects=(helper.view(ctx,fn.id),))
        cr.analyze_calls(ctx,codes);cr.render_function(ctx,codes[0])
        call=next(n for n in codes[0].pseudocode.nodes if n.kind=='call')
        self.assertEqual(call.data['signature_status'],'associated')
        self.assertTrue(call.data.get('callee_symbol'))
        self.assertNotIn('callUnknownABI',codes[0].pseudocode.text)
        self.assertIn('result_',codes[0].pseudocode.text)

    def test_detached_dataflow_copy_is_not_canonical(self):
        cr,ctx,code=self.prepared()
        code.dataflow=copy.copy(code.dataflow)
        with self.assertRaisesRegex(ValueError,'canonical dataflow'):cr.render_function(ctx,code)

    def test_partial_phi_owner_must_match_value_and_destination(self):
        cr,ctx,code=self.prepared('ffd0c3')
        ident=next(iter(code.dataflow.phi_inputs))
        code.dataflow.phi_inputs[ident][0]['predecessor']=0x1234
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback')

    def test_partial_binding_kind_must_match_instruction(self):
        cr,ctx,code=self.prepared('ffd0c3')
        code.dataflow.effect_bindings[(0x4000,0)]['kind']='nop'
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback')

class ProvenanceTests(PresentationFixture):
    def test_foreign_summary_token_is_rejected(self):
        cr,ctx,code=self.prepared()
        code.summary.session_token=object()
        with self.assertRaisesRegex(ValueError,'summary ownership'):cr.render_function(ctx,code)

    def test_complete_phi_owner_is_verified(self):
        cr,ctx,code=self.prepared('4883f8007407bb01000000eb05bb02000000c3')
        ident=next(iter(code.dataflow.phi_inputs))
        code.dataflow.phi_inputs[ident][0]['predecessor']=0xbad
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback')

    def test_external_taken_edge_does_not_claim_fallthrough_line(self):
        cr,ctx,code=self.prepared('4883f800743ac3');cr.render_function(ctx,code)
        edges=code.source_map['edges']
        taken=next(e for e in edges if e['edge']['kind']=='taken')
        fall=next(e for e in edges if e['edge']['kind']=='fallthrough')
        self.assertTrue(taken['lines']);self.assertTrue(fall['lines'])
        self.assertFalse(set(taken['lines'])&set(fall['lines']))
        self.assertIn('boundary_transfer',code.pseudocode.text.splitlines()[taken['lines'][0]-1])

    def test_fallback_preserves_prestate_order_for_flags(self):
        cr,ctx,code=self.prepared('4801d8c3')
        code.dataflow.bindings_status.coverage=False
        cr.render_function(ctx,code)
        lines=code.pseudocode.text.splitlines()
        a=next(i for i,s in enumerate(lines) if 'v_4000_0_expr =' in s)
        b=next(i for i,s in enumerate(lines) if 'v_4000_1_expr =' in s)
        commit=next(i for i,s in enumerate(lines) if 'reg_rax =' in s)
        self.assertLess(a,commit);self.assertLess(b,commit);self.assert_map(code)


class MissingInstructionTests(PresentationFixture):
    def test_missing_selected_ir_instruction_stays_explicit(self):
        cr,ctx,code=self.prepared()
        code.ir.instructions.pop(0)
        cr.render_function(ctx,code)
        self.assertEqual(code.pseudocode.mode,'machine_fallback')
        self.assertIn('unknown_instruction',code.pseudocode.text)
        self.assertFalse(code.pseudocode.status.complete)

class HelperProvenanceTests(unittest.TestCase):
    def test_exact_sdk_helper_proof_is_call_provenance_not_copy_syntax(self):
        from tests.go_runtime import test_code_calls as fixtures
        helper=fixtures.HelperProfileTests();self.addCleanup(helper.doCleanups)
        for version in ('go1.26.10','go1.27.3'):
            cr,ctx,codes,expected=helper.fixture_body(version)
            cr.analyze_calls(ctx,codes);before=copy.deepcopy(codes[0].dataflow.to_dict())
            cr.render_function(ctx,codes[0])
            node=next(n for n in codes[0].pseudocode.nodes if n.kind=='call')
            self.assertIn('runtime_helper',node.data)
            self.assertEqual(node.data['runtime_helper']['proof']['sha256'],expected['sha256'])
            self.assertEqual(node.data['runtime_helper']['effect_status'],'applied')
            self.assertNotIn('copy(',codes[0].pseudocode.text)
            self.assertEqual(before,codes[0].dataflow.to_dict())

class RevisionAndTerminalTests(PresentationFixture):
    def test_retained_revision_is_not_global_round(self):
        cr,ctx,codes=self.fixture()
        for code in codes:cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        retained=codes[0].dataflow
        local=ctx.budget.for_function(codes[0].key)
        local.consume('worklist_steps',local.remaining('worklist_steps'))
        cr.analyze_calls(ctx,codes)
        self.assertGreater(ctx.call_analysis.revision,retained.revision)
        self.assertFalse(ctx.call_analysis.converged)
        cr.render_function(ctx,codes[0])
        self.assertIs(codes[0].dataflow,retained)
        self.assertEqual(codes[0].pseudocode.revision,retained.revision)
        self.assertEqual(codes[0].source_map['dataflow_revision'],retained.revision)

    def test_trap_is_terminal_evidence_not_a_goto_boundary(self):
        cr,ctx,code=self.prepared('0f0b');cr.render_function(ctx,code)
        self.assertNotIn('boundary_transfer',code.pseudocode.text)
        self.assertNotIn('boundaryTransfer',code.pseudocode.text)
        edge=next(e for e in code.source_map['edges'] if e['edge']['kind']=='trap')
        self.assertEqual(edge['representation'],'terminal_evidence')
        self.assertTrue(edge['lines'])

class BoundaryGuardTests(PresentationFixture):
    def edge_text(self,code,kind):
        edge=next(e for e in code.source_map['edges'] if e['edge']['kind']==kind)
        self.assertTrue(edge['lines'])
        self.assert_map(code)
        return code.pseudocode.text.splitlines()[edge['lines'][0]-1].strip()

    def test_external_taken_retains_positive_condition(self):
        cr,ctx,code=self.prepared('4883f800743ac3');before=copy.deepcopy(code.ir.to_dict())
        cr.render_function(ctx,code)
        self.assertTrue(self.edge_text(code,'taken').startswith('if (v_4004_0_expr) boundary_transfer('))
        self.assertTrue(self.edge_text(code,'fallthrough').startswith('if (!v_4004_0_expr) goto '))
        self.assertEqual(code.ir.to_dict(),before)

    def test_external_fallthrough_retains_negated_condition(self):
        # JE at the exact end of this metadata function falls into the next owner.
        cr,ctx,code=self.prepared('90'*58+'4883f80074c0')
        cr.render_function(ctx,code)
        self.assertTrue(self.edge_text(code,'fallthrough').startswith('if (!v_403e_0_expr) boundary_transfer('))
        self.assertTrue(self.edge_text(code,'taken').startswith('if (v_403e_0_expr) goto '))

    def test_unconditional_external_jump_has_no_invented_guard(self):
        cr,ctx,code=self.prepared('eb3e');cr.render_function(ctx,code)
        self.assertTrue(self.edge_text(code,'jump').startswith('boundary_transfer('))

    def test_missing_branch_expression_uses_explicit_unknown_guard(self):
        cr,ctx,code=self.prepared('4883f800743ac3')
        next(i for i in code.ir.instructions if i.pc==0x4004).effects[0].expr=None
        cr.render_function(ctx,code)
        self.assertTrue(self.edge_text(code,'taken').startswith('if (unknown_condition) boundary_transfer('))
        self.assertTrue(self.edge_text(code,'fallthrough').startswith('if (!unknown_condition) goto '))
        self.assertFalse(code.pseudocode.status.complete)

class IncompleteIRProvenanceTests(PresentationFixture):
    def assert_partial_provenance(self,code,missing):
        self.assert_map(code)
        source=code.source_map
        self.assertFalse(source['status']['complete'])
        self.assertIn('instruction_ir_unavailable',source['status']['issues'])
        self.assertEqual({row['pc'] for row in source['unavailable_ir']},missing)
        self.assertTrue(all(row['reason']=='instruction_ir_unavailable' for row in source['unavailable_ir']))
        self.assertEqual([row['source_edge'] for row in source['edges']],list(range(len(code.edges))))
        self.assertEqual([row['edge'] for row in source['edges']],code.ir.edges)
        for row in code.pseudocode.line_map:
            self.assertTrue(all(item['pc'] in missing for item in row.get('unavailable_ir',[])))
            self.assertFalse(set(row['pcs'])&missing)
        for unavailable in source['unavailable_ir']:
            self.assertTrue(unavailable['lines'])
            for line in unavailable['lines']:
                row=code.pseudocode.line_map[line-1]
                self.assertIn(unavailable['pc'],[item['pc'] for item in row['unavailable_ir']])

    def test_missing_branch_instruction_preserves_raw_edge_pc(self):
        cr,ctx,code=self.prepared('4883f800743ac3')
        code.ir.instructions=[i for i in code.ir.instructions if i.pc!=0x4004]
        before=copy.deepcopy((code.ir.to_dict(),code.dataflow.to_dict(),code.edges))
        cr.render_function(ctx,code)
        self.assert_partial_provenance(code,{0x4004})
        self.assertIn('unknown_instruction(0x4004)',code.pseudocode.text)
        self.assertIn('if (unknown_condition) boundary_transfer(',code.pseudocode.text)
        self.assertEqual(before,(code.ir.to_dict(),code.dataflow.to_dict(),code.edges))

    def test_actual_small_ir_budget_preserves_all_missing_instruction_reasons(self):
        from go_runtime_analyzer.code_reconstruction import CodeBudget,CodeLimits
        for limit in (1,40):
            cr,ctx,code=self.prepared('4883f800743ac3',budget=CodeBudget(CodeLimits(max_ir_nodes=limit)))
            missing={pc for b in code.ir.blocks for pc in b['instructions']}-{i.pc for i in code.ir.instructions}
            self.assertTrue(missing)
            before=copy.deepcopy((code.ir.to_dict(),code.dataflow.to_dict(),code.edges))
            cr.render_function(ctx,code)
            self.assert_partial_provenance(code,missing)
            self.assertEqual(before,(code.ir.to_dict(),code.dataflow.to_dict(),code.edges))
