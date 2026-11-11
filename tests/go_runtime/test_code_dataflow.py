import unittest
from tests.go_runtime.code_engine_fixture import AdvancedBudget, AdvancedLimits
try:
    from go_runtime_analyzer.code_reconstruction.analysis import StageStatus
    from go_runtime_analyzer.code_reconstruction.instruction_ir.models import Expr, Effect, IRInstruction, IRFunction
    from go_runtime_analyzer.code_reconstruction.data_flow import analyze_function
except ModuleNotFoundError:
    pass

def c(v,w=64):return Expr('const',w,value=v&((1<<w)-1))
def r(n,w=64):return Expr('reg',w,name=n)
def op(n,*args,w=64):return Expr(n,w,args)
def put(n,e):return Effect('set_register',target=n,expr=e,width=e.width)
def store(a,v,w=64):return Effect('write_memory',address=a,expr=v,width=w)
def load(a,w=64):return Expr('load',w,(a,))
def make(blocks,edges=(),supported=True):
    ir=IRFunction((1,0),dict(index=0,entry_pc=min(blocks),name='fixture'),'fixture')
    for start,rows in blocks.items():
        pcs=[]
        for j,effects in enumerate(rows):
            pc=start+j;pcs.append(pc);ir.instructions.append(IRInstruction(pc,1,'fixture',effects,str(pc),supported))
        ir.blocks.append(dict(start=start,end=pcs[-1]+1,instructions=pcs,terminator='fixture',entry_reachable=True))
    ir.edges=[dict(source_block=a,destination_block=b,status='resolved',kind='branch',instruction=a,target=b) for a,b in edges]
    ir.status=StageStatus(True,supported)
    return ir

def run(ir,**limits):return analyze_function(ir,budget=AdvancedBudget(AdvancedLimits(**limits)))
def const(report,block,reg):
    return report.values[report.block_outputs[block]['registers'][reg]]['constant']

class DataFlowTests(unittest.TestCase):
    def setUp(self):
        import go_runtime_analyzer.code_reconstruction as cr
        self.assertIsNotNone(getattr(cr, "solve_function", None), "dataflow API has not been implemented")
    def test_pop_sp_carry_does_not_create_false_stack_constant(self):
        from tests.go_runtime.test_code_ir import lift
        ir=lift('48 bc fe ff 01 00 00 00 00 00 66 c7 04 24 34 12 66 5c c3')
        report=run(ir)
        self.assertTrue(report.status.complete)
        self.assertEqual(const(report,0x4000,'rsp'),0x21234)
    def test_straight_copy_overwrite_def_use(self):
        x=run(make({1:[[put('rax',c(7))],[put('rbx',r('rax'))],[put('rax',c(9))]]}))
        self.assertTrue(x.status.complete);self.assertEqual(const(x,1,'rbx'),7);self.assertEqual(const(x,1,'rax'),9)
        b=x.values[x.block_outputs[1]['registers']['rbx']];self.assertTrue(b['dependencies'])
        self.assertTrue(all('source_variable' not in v for v in x.values.values()))
    def test_diamond_phi(self):
        x=run(make({1:[[]],10:[[put('rax',c(1))]],20:[[put('rax',c(2))]],30:[[put('rbx',r('rax'))]]},[(1,10),(1,20),(10,30),(20,30)]))
        self.assertIsNone(const(x,30,'rbx'));self.assertTrue(x.status.convergence)
        self.assertTrue(any(v['kind']=='phi' and len(v['dependencies'])==2 for v in x.values.values()))
    def test_loop_reaches_fixed_point(self):
        x=run(make({1:[[put('rax',c(0))]],10:[[put('rax',op('add',r('rax'),c(1)))]],20:[[]]},[(1,10),(10,10),(10,20)]))
        self.assertTrue(x.status.convergence);self.assertIsNone(const(x,20,'rax'))
        self.assertLess(x.iterations,20)
    def test_entry_backedge_merges_entry_seed(self):
        x=run(make({1:[[put('rax',op('add',r('rax'),c(1)))]]},[(1,1)]))
        self.assertTrue(x.status.convergence);self.assertIsNone(const(x,1,'rax'))
    def test_overlap_and_slot_reuse(self):
        a=op('add',r('rsp'),c(8));b=op('add',r('rsp'),c(9))
        x=run(make({1:[[store(a,c(0x1122334455667788))],[store(b,c(0xaa,8),8)],
          [put('rax',load(a))],[store(a,c(123))],[put('rbx',load(a))]]}))
        self.assertEqual(const(x,1,'rax'),0x112233445566aa88);self.assertEqual(const(x,1,'rbx'),123)
    def test_unknown_store_invalidates_aliases_keeps_may_dependencies(self):
        x=run(make({1:[[store(r('rsp'),c(42))],[store(r('rdi'),r('rsi'))],[put('rax',load(r('rsp')))]]}))
        self.assertIsNone(const(x,1,'rax'));self.assertTrue(x.boundaries)
        self.assertTrue(any(v['kind']=='memory_write' for v in x.values.values()))
    def test_absolute_and_stack_may_alias(self):
        x=run(make({1:[[store(r('rsp'),c(42))],[store(c(0x10000),c(99))],[put('rax',load(r('rsp')))]]}))
        self.assertIsNone(const(x,1,'rax'))
    def test_join_absent_memory_is_unknown(self):
        x=run(make({1:[[]],10:[[store(r('rsp'),c(9))]],20:[[]],30:[[put('rax',load(r('rsp')))]]},[(1,10),(1,20),(10,30),(20,30)]))
        self.assertIsNone(const(x,30,'rax'))
    def test_load_never_reads_snapshot(self):
        x=run(make({1:[[put('rax',load(c(0x2ec61a501000)))]]}))
        self.assertIsNone(const(x,1,'rax'));self.assertTrue(any(v['kind']=='load' for v in x.values.values()))
    def test_call_stack_context_and_clobber(self):
        def ir(mode):return make({1:[[store(r('rsp'),c(42)),put('rax',c(99))],
            [Effect('call',expr=c(0x100),extra=dict(callee_sp=op('sub',r('rsp'),c(8)),return_pc=3,return_slot=op('sub',r('rsp'),c(8)))),
             Effect('call_resume',extra=dict(mode=mode))], [put('rbx',load(r('rsp')))]]})
        known=run(ir('go_internal'));unknown=run(ir('unknown'))
        self.assertEqual(known.values[known.block_outputs[1]['registers']['rsp']]['address'],dict(base='entry_sp',offset=0))
        self.assertIsNone(unknown.values[unknown.block_outputs[1]['registers']['rsp']]['address'])
        self.assertIsNone(const(known,1,'rax'));self.assertIsNone(const(known,1,'rbx'))
        self.assertEqual(known.calls[0]['callee_sp']['address']['offset'],-8)
        self.assertEqual(known.calls[0]['incoming_registers']['rax'],known.calls[0]['incoming_registers']['rax'])
        self.assertFalse(known.status.coverage)
    def test_opaque_and_missing_instruction(self):
        x=run(make({1:[[put('rax',c(1))],[Effect('barrier',extra=dict(reason='opaque'))],[put('rbx',r('rax'))]]},supported=False))
        self.assertIsNone(const(x,1,'rbx'));self.assertFalse(x.status.complete)
        ir=make({1:[[put('rax',c(1))],[put('rbx',r('rax'))]]});ir.instructions.pop(1);ir.status.processing=False
        y=run(ir);self.assertFalse(y.status.processing);self.assertIsNone(const(y,1,'rax'))
    def test_limits_invalidate_optimistic_results(self):
        ir=make({1:[[put('rax',c(1)),store(r('rsp'),c(42))]],10:[[put('rbx',r('rax'))]]},[(1,10)])
        for lim in ('ssa_values','memory_cells','def_use_edges','worklist_updates'):
            with self.subTest(lim=lim):
                x=run(ir,**{'max_'+lim:1});self.assertFalse(x.status.complete)
                self.assertEqual(x.block_outputs,{});self.assertTrue(all(v['constant'] is None for v in x.values.values()))
        loop=make({1:[[put('rax',c(0))]],10:[[put('rax',op('add',r('rax'),c(1)))]]},[(1,10),(10,10)])
        self.assertFalse(run(loop,max_block_updates=1).status.convergence)
    def test_unreachable_block_ignored_and_incomplete_edge_recorded(self):
        ir=make({1:[[put('rax',c(5))]],100:[[put('rax',c(99))]]})
        x=run(ir);self.assertNotIn(100,x.block_outputs)
        ir.edges.append(dict(source_block=1,destination_block=None,status='unresolved',kind='jump',instruction=1,target=None))
        y=run(ir);self.assertFalse(y.status.processing);self.assertTrue(y.boundaries)
    def test_self_xor_zero_even_symbolic(self):
        x=run(make({1:[[put('rax',op('xor',r('rax'),r('rax')))]]}))
        self.assertEqual(const(x,1,'rax'),0)
    def test_constant_branch_pruning_and_later_uncertainty(self):
        ir=make({1:[[Effect('branch',expr=c(1,1))]],10:[[put('rax',c(1))]],20:[[put('rax',c(2))]],30:[[]]},[(1,10),(1,20),(10,30),(20,30)])
        ir.edges[0]['kind']='taken';ir.edges[1]['kind']='fallthrough'
        report=run(ir)
        self.assertNotIn(20,report.block_outputs);self.assertEqual(const(report,30,'rax'),1)
        loop=make({1:[[put('rax',c(0))]],10:[[put('rax',op('add',r('rax'),c(1)))],[Effect('branch',expr=op('eq',r('rax'),c(1),w=1))]],20:[[]]},[(1,10),(10,10),(10,20)])
        loop.edges[1].update(kind='taken',instruction=11);loop.edges[2].update(kind='fallthrough',instruction=11)
        result=run(loop)
        self.assertIn(20,result.block_outputs);self.assertTrue(result.status.convergence);self.assertIsNone(const(result,20,'rax'))
    def test_summaries_and_incoming_cannot_silently_be_ignored(self):
        for kw in (dict(incoming={}),dict(summaries={})):
            with self.assertRaises(ValueError):analyze_function(make({1:[[]]}),budget=AdvancedBudget(),**kw)
if __name__=='__main__':unittest.main()
