"""Function-local exhaustion must preserve unrelated functions and global accounting."""
from dataclasses import asdict
import json
import unittest

import go_runtime_analyzer.code_reconstruction as cr
from tests.go_runtime.test_code_calls import CallFixtures


class FunctionBudgetTests(CallFixtures):
    def test_instruction_limit_is_local(self):
        _,ctx,codes=self.fixture('909090c3','c3',budget=cr.CodeBudget(cr.CodeLimits(max_instructions=1)))
        self.assertEqual([len(c.instructions) for c in codes],[1,1])
        self.assertEqual(ctx.budget.instructions,2)

    def test_cfg_limit_is_local(self):
        _,ctx,codes=self.fixture('c3','c3',budget=cr.CodeBudget(cr.CodeLimits(max_blocks=1)))
        self.assertEqual([len(c.blocks) for c in codes],[1,1])
        self.assertTrue(all(c.cfg_closed for c in codes))

    def test_ir_exhaustion_does_not_skip_later_function(self):
        _,ctx,codes=self.fixture('4801d8'*18+'c3','b807000000c3',
            budget=cr.CodeBudget(cr.CodeLimits(max_ir_nodes=600)))
        cr.analyze_calls(ctx,codes)
        self.assertIsNotNone(codes[1].ir)
        self.assertTrue(codes[1].ir.instructions)
        self.assertIsNotNone(codes[1].dataflow)
        self.assertEqual(self.returned(codes[1]),[7])
        self.assertFalse(ctx.call_analysis.converged)

    def test_expression_exhaustion_does_not_skip_later_function(self):
        _,ctx,codes=self.fixture('4801d8'*18+'c3','b807000000c3',
            budget=cr.CodeBudget(cr.CodeLimits(max_expression_nodes=5000)))
        cr.analyze_calls(ctx,codes)
        cr.render_function(ctx,codes[0]);cr.render_function(ctx,codes[1])
        self.assertTrue(codes[0].source_map.get('unprocessed'))
        self.assertFalse(codes[1].source_map.get('unprocessed',False))
        self.assertIn('func ',codes[1].pseudocode.text)

    def test_shared_index_budget_cannot_spend_function_presentation_budget(self):
        _,ctx,codes=self.fixture('b807000000c3','c3')
        cr.analyze_calls(ctx,codes)
        ctx.budget.consume('expression_nodes',ctx.budget.remaining('expression_nodes'))
        cr.link_observations(ctx,codes)
        cr.render_function(ctx,codes[0])
        self.assertFalse(codes[0].source_map.get('unprocessed',False))
        self.assertIn('func ',codes[0].pseudocode.text)

    def test_function_budget_is_cumulative_and_cached_calls_do_not_reset_it(self):
        _,ctx,codes=self.fixture('b807000000c3','c3')
        cr.analyze_calls(ctx,codes)
        before=asdict(ctx.budget)
        cr.analyze_calls(ctx,codes)
        self.assertEqual(asdict(ctx.budget),before)
        first=ctx.budget.for_function(codes[0].key)
        first.consume('ir_nodes',first.remaining('ir_nodes'))
        self.assertEqual(ctx.budget.for_function(codes[0].key).remaining('ir_nodes'),0)
        self.assertGreater(ctx.budget.for_function(codes[1].key).remaining('ir_nodes'),0)

    def test_global_work_stop_is_atomic_and_explicit(self):
        budget=cr.CodeBudget(cr.CodeLimits(max_total_work=3))
        first=budget.for_function((1,0));second=budget.for_function((1,1))
        self.assertTrue(first.consume('ir_nodes',2))
        self.assertFalse(second.consume('expression_nodes',2))
        self.assertEqual((budget.ir_nodes,budget.expression_nodes,budget.total_work),(2,0,2))
        self.assertTrue(budget.global_exhausted)
        self.assertIn('total_work budget exhausted',budget.issues)
        self.assertEqual(second.used('expression_nodes'),0)

    def test_budget_report_is_local_and_export_is_pure(self):
        _,ctx,_=self.fixture('909090c3','c3')
        report=cr.recover_code(ctx.prepared,ctx.runtime,limits=cr.CodeLimits(max_instructions=1))
        before=asdict(report.budget);ctx.prepared.memory.close()
        obj=report.to_dict()
        self.assertEqual([f['budget']['used']['instructions'] for f in obj['functions']],[1,1])
        self.assertEqual(obj['budget']['instructions'],2)
        self.assertEqual(obj['budget']['scope'],'aggregate')
        self.assertTrue(obj['functions'][0]['budget']['issues'])
        self.assertEqual(asdict(report.budget),before)
        self.assertEqual(json.loads(json.dumps(obj)),obj)


if __name__=='__main__':unittest.main()

class ReanalysisIsolationTests(CallFixtures):
    def test_stopped_function_does_not_prevent_other_component_convergence(self):
        # Function zero exhausts its worklist; function one calls itself and still
        # receives successive bounded summary updates instead of stopping early.
        _,ctx,codes=self.fixture('c3','e8fbffffffc3')
        local=ctx.budget.for_function(codes[0].key)
        local.consume('worklist_steps',local.remaining('worklist_steps'))
        cr.analyze_calls(ctx,codes)
        self.assertIsNotNone(codes[1].summary)
        self.assertGreaterEqual(ctx.call_analysis.analysis_counts[codes[1].key],2)
        self.assertFalse(ctx.call_analysis.converged)
        for code in codes:
            if code.summary is not None:self.assertEqual(code.summary.revision,code.dataflow.revision)

    def test_summary_budget_exhaustion_retains_a_matching_canonical_pair(self):
        # Find the boundary with real solver work, not a mocked exception.
        for limit in (300,600,1000,1500):
            with self.subTest(limit=limit):
                _,ctx,codes=self.fixture(budget=cr.CodeBudget(cr.CodeLimits(max_ir_nodes=limit)))
                cr.analyze_calls(ctx,codes)
                for code in codes:
                    if code.summary is not None:
                        self.assertIs(code.summary,ctx.call_analysis.summaries[code.key])
                        self.assertEqual(code.summary.revision,code.dataflow.revision)
                    if code.ir is not None and code.dataflow is not None:
                        cr.render_function(ctx,code)
                        self.assertEqual(code.pseudocode.revision,code.dataflow.revision)

class BudgetCLITests(unittest.TestCase):
    def test_cli_exposes_local_and_global_limits_in_saved_report(self):
        from contextlib import redirect_stdout, redirect_stderr
        import io
        from pathlib import Path
        import tempfile
        from go_runtime_analyzer.runtime_analyzer.__main__ import main
        from tests.go_runtime.test_analyzer_pipeline import AnalyzerPipelineTests
        with tempfile.TemporaryDirectory() as directory:
            core,manifest=AnalyzerPipelineTests().fixture(directory)
            out=Path(directory)/'result'
            with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                code=main(['--core',str(core),'--manifest',str(manifest),'--out',str(out),
                    '--format','json','--code-ir-nodes','900','--code-expression-nodes','800',
                    '--code-total-work','10000'])
            self.assertEqual(code,2)
            limits=json.loads((out/'code-reconstruction.json').read_text())['budget']['limits']
            self.assertEqual((limits['max_ir_nodes'],limits['max_expression_nodes'],limits['max_total_work']),
                             (900,800,10000))

class ExhaustionReasonTests(CallFixtures):
    def test_total_work_cfg_event_identifies_the_actual_limit(self):
        _,ctx,codes=self.fixture('c3','c3',budget=cr.CodeBudget(cr.CodeLimits(max_total_work=1)))
        event=codes[0].budget_events[0]
        self.assertEqual(event['reason'],'total_work budget exhausted')
        self.assertEqual((event['scope'],event['used'],event['limit']),('global',1,1))
        self.assertNotIn('blocks budget exhausted',codes[0].issues)

    def test_total_work_decode_reason_identifies_the_actual_limit(self):
        _,ctx,codes=self.fixture('9090c3','c3',budget=cr.CodeBudget(cr.CodeLimits(max_total_work=1)))
        row=codes[0].unexplored_instructions[0]
        self.assertEqual(row['reason'],'total_work budget exhausted')
        self.assertEqual((row['scope'],row['used'],row['limit']),('global',1,1))

class GlobalReasonPropagationTests(CallFixtures):
    def test_observation_stop_reports_global_work_limit(self):
        _,ctx,codes=self.fixture('c3','c3',budget=cr.CodeBudget(cr.CodeLimits(max_total_work=1)))
        cr.link_observations(ctx,codes)
        self.assertIn('observation_total_work_limit',ctx.observations.status.issues)
        self.assertEqual(ctx.observations.unexplored[0]['reason'],'observation_total_work_limit')

    def test_engine_stop_records_only_the_actual_global_reason(self):
        from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget,AdvancedLimit
        budget=cr.CodeBudget(cr.CodeLimits(max_total_work=1))
        engine=EngineBudget(budget.for_function((1,0)))
        engine.take('ir_ops')
        with self.assertRaisesRegex(AdvancedLimit,'^total_work_limit$'):engine.take('ir_ops')
        self.assertEqual(engine.stops,['total_work_limit'])
