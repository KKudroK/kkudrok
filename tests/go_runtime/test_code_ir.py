import unittest
from tests.go_runtime import test_code_decode as cd
from tests.go_runtime.test_metadata_moduledata import MODULE


def lift(raw, **options):
    import go_runtime_analyzer.code_reconstruction as cr
    api = getattr(cr, 'lift_function', None)
    assert api is not None, 'IR API has not been implemented'
    fixture = cd.CodeDecodeTests()
    fixture.setUp()
    budget = options.pop('budget', cr.CodeBudget())
    budget = getattr(budget, 'shared', budget)
    ctx = fixture.context(bytes.fromhex(raw), budget=budget)
    code = cr.build_cfg(ctx, cr.decode_function(ctx, (MODULE, 0)))
    try:
        if options:
            from go_runtime_analyzer.code_reconstruction.instruction_ir.lift import lift_function as engine_lift
            code.ir=engine_lift(code,evidence=ctx.evidence,budget=ctx.engine_budget,**options)
        else:
            api(ctx, code)
        return code.ir
    finally:
        fixture.doCleanups()


class PortContractTests(unittest.TestCase):
    def test_actual_context_decode_cfg_ir_solver_preserves_width_and_memory(self):
        import go_runtime_analyzer.code_reconstruction as cr
        self.assertIsNotNone(getattr(cr, 'lift_function', None), 'IR API has not been implemented')
        self.assertIsNotNone(getattr(cr, 'solve_function', None), 'dataflow API has not been implemented')
        fixture=cd.CodeDecodeTests(); fixture.setUp(); self.addCleanup(fixture.doCleanups)
        ctx=fixture.context(bytes.fromhex('48c7c0ffffffffb80100000050485bc3'))
        code=cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,0)))
        self.assertIs(cr.lift_function(ctx,code),code)
        self.assertIs(cr.solve_function(ctx,code),code)
        report=code.dataflow
        self.assertTrue(report.status.complete)
        output=report.block_outputs[0x4000]['registers']
        self.assertEqual(report.values[output['rax']]['constant'],1)
        self.assertEqual(report.values[output['rbx']]['constant'],1)
        self.assertTrue(report.effect_bindings)
        before=(ctx.budget.ir_nodes,ctx.budget.worklist_steps,ctx.budget.expression_nodes)
        self.assertIs(cr.solve_function(ctx,code),code)
        self.assertEqual(before,(ctx.budget.ir_nodes,ctx.budget.worklist_steps,ctx.budget.expression_nodes))

def execute(raw,regs=None,mem=None):
    from go_runtime_analyzer.code_reconstruction.instruction_ir.evaluate import execute_instruction
    ir=lift(raw);registers=dict(regs or {});memory=dict(mem or {})
    for ins in ir.instructions:
        if ins.mnemonic=='ret':break
        registers,memory=execute_instruction(ins,registers,memory)
    return registers,memory,ir

class IRTests(unittest.TestCase):
    def setUp(self):
        import go_runtime_analyzer.code_reconstruction as cr
        self.assertIsNotNone(getattr(cr, "lift_function", None), "IR API has not been implemented")
    def test_partial_register_updates(self):
        r,_,_=execute('b8 01 00 00 00 c3',{'rax':0xffffffffffffffff});self.assertEqual(r['rax'],1)
        r,_,_=execute('b0 12 b4 34 c3',{'rax':0x1122334455667788});self.assertEqual(r['rax'],0x1122334455663412)
        r,_,_=execute('66 b8 12 34 c3',{'rax':0x1122334455667788});self.assertEqual(r['rax'],0x1122334455663412)
    def test_extensions_and_lea_vs_load(self):
        r,_,_=execute('48 0f be c3 c3',{'rbx':0xff});self.assertEqual(r['rax'],(1<<64)-1)
        r,_,_=execute('48 0f b6 c3 c3',{'rbx':0xff});self.assertEqual(r['rax'],255)
        r,_,ir=execute('48 8d 44 24 20 c3',{'rsp':0x8000});self.assertEqual(r['rax'],0x8020)
        self.assertFalse(any(e.kind=='read_memory' for e in ir.instructions[0].effects))
        r,_,_=execute('48 8d 05 10 00 00 00 c3');self.assertEqual(r['rax'],0x4017)
    def test_arithmetic_flags_and_condition(self):
        r,_,_=execute('b0 7f 04 01 0f 90 c3 c3');self.assertEqual(r['rax']&255,128);self.assertEqual(r['of'],1);self.assertEqual(r['rbx']&255,1)
        r,_,_=execute('b0 ff 04 01 c3');self.assertEqual((r['cf'],r['zf'],r['of']),(1,1,0))
        r,_,_=execute('b0 00 2c 01 c3');self.assertEqual((r['cf'],r['sf'],r['af']),(1,1,1))
        r,_,_=execute('48 39 d8 0f 9c c1 0f 92 c2 c3',{'rax':(1<<64)-1,'rbx':1});self.assertEqual(r['rcx']&255,1);self.assertEqual(r['rdx']&255,0)
    def test_logic_neg_not_and_cmov(self):
        r,_,_=execute('48 31 c0 c3',{'rax':33});self.assertEqual(r['rax'],0);self.assertEqual(r['zf'],1);self.assertIsNone(r['af'])
        r,_,_=execute('48 f7 d8 c3',{'rax':1});self.assertEqual(r['rax'],(1<<64)-1);self.assertEqual(r['cf'],1)
        r,_,_=execute('48 f7 d0 c3',{'rax':0,'cf':1});self.assertEqual(r['rax'],(1<<64)-1);self.assertEqual(r['cf'],1)
        r,_,_=execute('48 0f 44 c3 c3',{'rax':1,'rbx':2,'zf':1});self.assertEqual(r['rax'],2)
    def test_shift_counts_and_undefined_flags(self):
        r,_,_=execute('48 d3 e0 c3',{'rax':1,'rcx':64,'cf':1,'of':1});self.assertEqual(r['rax'],1);self.assertEqual(r['of'],1)
        r,_,_=execute('48 d1 f8 c3',{'rax':1<<63});self.assertEqual(r['rax'],3<<62);self.assertEqual(r['of'],0)
        r,_,_=execute('c0 e0 08 c3',{'rax':255});self.assertEqual(r['rax']&255,0);self.assertIsNone(r['cf']);self.assertIsNone(r['of'])
    def test_memory_and_push_pop_rsp_order(self):
        r,m,_=execute('50 5b c3',{'rax':123,'rsp':0x8000});self.assertEqual(r['rbx'],123);self.assertEqual(r['rsp'],0x8000)
        r,m,_=execute('54 58 c3',{'rsp':0x8000});self.assertEqual(r['rax'],0x8000)
        mem={0x8000+i:b for i,b in enumerate((0x9000).to_bytes(8,'little'))}
        r,m,_=execute('8f 04 24 c3',{'rsp':0x8000},mem);self.assertEqual(r['rsp'],0x8008)
        self.assertEqual(bytes(m[0x8008+i] for i in range(8)),(0x9000).to_bytes(8,'little'))
    def test_vector_copy_and_xor(self):
        r,_,_=execute('f3 0f 6f c1 66 0f ef c1 c3',{'xmm1':(1<<127)+123});self.assertEqual(r['xmm0'],0)
        r,_,_=execute('0f 10 c1 c3',{'xmm1':123});self.assertEqual(r['xmm0'],123)
    def test_call_stack_boundary_and_resume_are_separate(self):
        ir=lift('e8 00 01 00 00 c3',call_modes={0x4000:'go_internal'})
        effects=ir.instructions[0].effects
        self.assertEqual([e.kind for e in effects],['call','call_resume'])
        from go_runtime_analyzer.code_reconstruction.instruction_ir.evaluate import execute_instruction, evaluate
        r,m=execute_instruction(ir.instructions[0],{'rsp':0x8000,'rax':33},{})
        self.assertEqual(r['rsp'],0x8000);self.assertIsNone(r['rax'])
        self.assertEqual(evaluate(effects[0].extra['callee_sp'],{'rsp':0x8000},{}),0x7ff8)
        r,m=execute_instruction(lift('ff d0 c3').instructions[0],{'rsp':0x8000},{})
        self.assertIsNone(r['rsp'])
    def test_unsupported_forms_barrier_and_evidence(self):
        from go_runtime_analyzer.code_reconstruction.instruction_ir.evaluate import execute_instruction
        for raw in ('48 f7 f3 c3','f3 a4 c3','f0 48 01 18 c3','c5 f9 ef c0 c3','64 48 8b 00 c3'):
            ir=lift(raw);self.assertFalse(ir.status.coverage);ins=ir.instructions[0]
            self.assertEqual(ins.effects[0].kind,'barrier');self.assertTrue(ins.evidence)
            r,m=execute_instruction(ins,{'rax':9,'rsp':0x8000},{1:7});self.assertIsNone(r['rax']);self.assertFalse(m)
    def test_limits_and_missing_code(self):
        from tests.go_runtime.code_engine_fixture import AdvancedBudget, AdvancedLimits
        for kw in (dict(max_ir_ops=1),dict(max_expression_nodes=1)):
            ir=lift('48 01 d8 c3',budget=AdvancedBudget(AdvancedLimits(**kw)))
            self.assertFalse(ir.status.processing);self.assertTrue(ir.status.issues)
        self.assertFalse(lift('90').status.processing)

    def test_pop_sp_preserves_post_increment_high_bits(self):
        raw='48 bc fe ff 01 00 00 00 00 00 66 c7 04 24 34 12 66 5c c3'
        registers,_,ir=execute(raw)
        self.assertTrue(ir.status.complete)
        self.assertEqual(registers['rsp'],0x21234)

class IntegrationTests(unittest.TestCase):
    def setup_code(self, raw='b801000000c3', **kwargs):
        import go_runtime_analyzer.code_reconstruction as cr
        fixture=cd.CodeDecodeTests();fixture.setUp();self.addCleanup(fixture.doCleanups)
        ctx=fixture.context(bytes.fromhex(raw), **kwargs)
        code=cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,0)))
        return cr,ctx,code

    def summary(self, ctx, identity=(MODULE,1)):
        from types import SimpleNamespace
        from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
        from go_runtime_analyzer.code_reconstruction.instruction_ir.registers import CANONICAL
        return SimpleNamespace(session_token=ctx._session_token,identity=identity,normal_stack=True,
            registers={n:Expr('reg',w,name=n) for n,w in CANONICAL.items()}, writes=[],
            memory_unknown=False, revision=1,status='modeled',digest=lambda:'fixture')

    def call_code(self):
        cr,ctx,code=self.setup_code('b807000000e836000000c3', chunks=[
            (0x4000,bytes.fromhex('b807000000e836000000c3')),(0x4040,b'\xc3')])
        cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,1)))
        cr.lift_function(ctx,code)
        return cr,ctx,code

    def test_direct_call_target_evidence_is_not_tail_transfer_with_supported_summary(self):
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        cr,ctx,code=self.call_code()
        self.assertEqual([e.kind for e in code.edges],['call','may_return','return'])
        cr.solve_function(ctx,code,summaries=CallEffects(ctx._session_token,code.key,1,{0x4005:self.summary(ctx)}))
        report=code.dataflow
        self.assertTrue(report.status.complete,report.boundaries)
        self.assertFalse(report.boundaries)
        self.assertEqual(report.values[report.block_outputs[0x400a]['registers']['rax']]['constant'],7)
        self.assertEqual(report.calls[0]['summary_identity'],[MODULE,1])

    def test_wrong_exact_target_summary_cannot_be_applied(self):
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        cr,ctx,code=self.call_code()
        cr.solve_function(ctx,code,summaries=CallEffects(ctx._session_token,code.key,1,{0x4005:self.summary(ctx,(MODULE,0))}))
        self.assertFalse(code.dataflow.status.coverage)
        self.assertNotIn('summary_identity',code.dataflow.calls[0])

    def test_unknown_call_and_real_external_jump_remain_boundaries(self):
        cr,ctx,code=self.call_code()
        cr.solve_function(ctx,code)
        self.assertEqual([b['kind'] for b in code.dataflow.boundaries],['call_resume'])
        cr,ctx,code=self.setup_code('eb3e',chunks=[(0x4000,bytes.fromhex('eb3e')),(0x4040,b'\xc3')])
        cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,1)));cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        self.assertFalse(code.dataflow.status.processing)
        self.assertIn('tail_call_return_effects_unmodeled',[b['reason'] for b in code.dataflow.boundaries])

    def test_foreign_context_rejected_and_private_ownership_not_serialized(self):
        import json
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        cr,ctx,code=self.setup_code();cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        _,other,foreign=self.setup_code();cr.lift_function(other,foreign)
        with self.assertRaises(ValueError): cr.lift_function(other,code)
        with self.assertRaises(ValueError): cr.solve_function(other,code)
        with self.assertRaises(ValueError):
            cr.solve_function(ctx,code,summaries=CallEffects(other._session_token,code.key,1,{}))
        public=json.dumps([code.ir.to_dict(),code.dataflow.to_dict(),ctx.evidence.records])
        self.assertNotIn('session_token',public)
        self.assertEqual([i.evidence for i in code.ir.instructions],[i.evidence for i in foreign.ir.instructions])
        cr.solve_function(other,foreign)
        self.assertEqual(code.dataflow.to_dict(),foreign.dataflow.to_dict())

    def test_ir_budget_cumulative_and_function_local_interleaving(self):
        import go_runtime_analyzer.code_reconstruction as cr
        budget=cr.CodeBudget(cr.CodeLimits(max_ir_nodes=1))
        _,ctx,first=self.setup_code('90c3',chunks=[(0x4000,b'\x90\xc3'),(0x4040,b'\xc3')],budget=budget)
        cr.lift_function(ctx,first)
        second=cr.build_cfg(ctx,cr.decode_function(ctx,(MODULE,1)));cr.lift_function(ctx,second)
        self.assertEqual(len(first.ir.instructions),1)
        self.assertEqual(len(second.ir.instructions),0)
        self.assertEqual(budget.ir_nodes,1)
        self.assertFalse(first.ir.status.processing);self.assertFalse(second.ir.status.processing)
        self.assertTrue(second.ir.status.issues)

    def test_failed_reanalysis_preserves_converged_report_and_cumulative_work(self):
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        import go_runtime_analyzer.code_reconstruction as cr
        _,ctx,code=self.setup_code(budget=cr.CodeBudget(cr.CodeLimits(max_worklist_steps=1)))
        cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        best=code.dataflow
        cr.solve_function(ctx,code,summaries=CallEffects(ctx._session_token,code.key,1,{}))
        self.assertIs(code.dataflow,best)
        self.assertTrue(best.status.complete)
        self.assertEqual(ctx.budget.worklist_steps,1)
        self.assertFalse(code.dataflow_attempts[-1].status.convergence)
        self.assertTrue(code.dataflow_attempts[-1].status.issues)

    def test_more_than_eight_ssa_dependencies_are_preserved(self):
        from tests.go_runtime.test_code_dataflow import make,run,c,put
        from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr
        ir=make({1:[[put('rax',Expr('assemble_le',72,tuple(c(i,8) for i in range(9))))]]})
        report=run(ir)
        row=next(v for v in report.values.values() if v['kind']=='assemble_le')
        self.assertEqual(len(row['dependencies']),9)
        self.assertTrue(report.status.complete)

    def test_summary_reanalysis_has_local_update_cap_and_preserves_revision(self):
        import go_runtime_analyzer.code_reconstruction as cr
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        _,ctx,code=self.setup_code(budget=cr.CodeBudget(cr.CodeLimits(max_summary_updates=1)))
        cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        cr.solve_function(ctx,code,summaries=CallEffects(ctx._session_token,code.key,1,{}))
        used=ctx.budget.ir_nodes
        cr.solve_function(ctx,code,summaries=CallEffects(ctx._session_token,code.key,2,{}))
        self.assertEqual(len(code.dataflow_attempts),2)
        self.assertEqual(code.dataflow.revision,1)
        self.assertEqual(ctx.budget.ir_nodes,used)
        self.assertIn('dataflow_summary_updates_limit',code.issues)

    def test_lift_and_solver_do_not_redecode_or_read_snapshot(self):
        from unittest.mock import patch
        from go_runtime_analyzer.code_reconstruction.decode import InstructionDecoder
        cr,ctx,code=self.setup_code('488b0424c3')
        with patch.object(ctx.prepared.memory,'read_va_partial',side_effect=AssertionError('snapshot read')), \
             patch.object(InstructionDecoder,'decode',side_effect=AssertionError('second decode')):
            cr.lift_function(ctx,code);cr.solve_function(ctx,code)
        output=code.dataflow.block_outputs[0x4000]['registers']['rax']
        self.assertIsNone(code.dataflow.values[output]['constant'])
        self.assertTrue(code.dataflow.status.complete)
        self.assertEqual(ctx.budget.expression_nodes,0)
