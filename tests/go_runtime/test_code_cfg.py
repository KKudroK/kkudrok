"""Real amd64 bytes test CFG structure, calls, boundaries and cumulative limits."""
from dataclasses import replace
import importlib
import struct
import unittest
from unittest.mock import patch

from tests.go_runtime import test_code_decode as cd
from tests.go_runtime.test_metadata_functions import fixture
from tests.go_runtime.test_metadata_moduledata import MODULE


class CodeCfgTests(unittest.TestCase):
    fixture = cd.CodeDecodeTests.fixture
    context = cd.CodeDecodeTests.context
    memory = cd.CodeDecodeTests.memory
    parse = cd.CodeDecodeTests.parse

    def setUp(self):
        from go_runtime_analyzer.code_reconstruction import CodeContext, CodeLimits, CodeBudget, decode_function
        self.Context,self.Limits,self.Budget,self.decode=CodeContext,CodeLimits,CodeBudget,decode_function
        import go_runtime_analyzer.code_reconstruction as code_reconstruction
        self.build=getattr(code_reconstruction,'build_cfg',None)
        self.assertIsNotNone(self.build,'CFG API has not been implemented')

    def flow(self,code=b'\xc3',**kwargs):
        ctx=self.context(code,**kwargs)
        return ctx,self.build(ctx,self.decode(ctx,(MODULE,0)))

    def test_diamond_has_exact_boundaries_and_taken_fallthrough_edges(self):
        _,flow=self.flow(bytes.fromhex('750390eb0190c3'))
        self.assertEqual([(b.start,b.instructions) for b in flow.blocks],
                         [(0x4000,[0x4000]),(0x4002,[0x4002,0x4003]),(0x4005,[0x4005]),(0x4006,[0x4006])])
        self.assertEqual([(e.kind,e.target,e.destination_block) for e in flow.edges],
                         [('taken',0x4005,0x4005),('fallthrough',0x4002,0x4002),
                          ('jump',0x4006,0x4006),('fallthrough',0x4006,0x4006),('return',None,None)])
        self.assertTrue(flow.cfg_closed)

    def test_backward_loop_splits_linear_run_without_duplicate_instructions(self):
        _,flow=self.flow(bytes.fromhex('909075fdc3'))
        self.assertEqual([b.instructions for b in flow.blocks],[[0x4000],[0x4001,0x4002],[0x4004]])
        self.assertEqual(flow.edges[1].target,0x4001)
        self.assertTrue(flow.cfg_closed)

    def test_multiple_direct_calls_keep_sites_and_possible_return(self):
        ctx,flow=self.flow(bytes.fromhex('e83b000000e836000000c3'),chunks=[
            (0x4000,bytes.fromhex('e83b000000e836000000c3')),(0x4040,b'\xc3')])
        self.assertEqual([c.address for c in flow.calls],[0x4000,0x4005])
        self.assertEqual([c.target_kind for c in flow.calls],['entry','entry'])
        self.assertEqual([c.status for c in flow.calls],['unresolved','unresolved'])
        self.build(ctx,self.decode(ctx,(MODULE,1)))
        self.assertEqual([c.status for c in flow.calls],['resolved','resolved'])
        self.assertEqual([e.kind for e in flow.edges],['call','may_return','call','may_return','return'])
        self.assertTrue(flow.cfg_closed)

    def test_external_conditional_relation_attaches_only_to_taken_edge(self):
        ctx,flow=self.flow(bytes.fromhex('753ec3'),chunks=[(0x4000,bytes.fromhex('753ec3')),(0x4040,b'\xc3')])
        self.build(ctx,self.decode(ctx,(MODULE,1)))
        self.assertEqual(len(flow.calls),1)
        self.assertEqual(flow.calls[0].kind,'external_conditional_jump')
        self.assertEqual([(e.kind,e.status) for e in flow.edges],
                         [('taken','external_resolved'),('fallthrough','resolved'),('return','resolved')])

    def test_interior_target_is_verified_but_never_exact_entry(self):
        ctx,flow=self.flow(bytes.fromhex('e83c000000c3'),chunks=[
            (0x4000,bytes.fromhex('e83c000000c3')),(0x4040,b'\x90\xc3')])
        self.build(ctx,self.decode(ctx,(MODULE,1)))
        call=flow.calls[0]
        self.assertEqual((call.target_kind,call.target_offset,call.boundary_status,call.status),
                         ('interior',1,'verified','resolved'))

    def test_target_inside_instruction_conflicts_regardless_of_traversal_order(self):
        observed=[]
        for first in (0,1):
            ctx=self.context(chunks=[(0x4000,bytes.fromhex('e83c000000c3')),
                                     (0x4040,bytes.fromhex('4889c0c3'))])
            a=self.build(ctx,self.decode(ctx,(MODULE,first)))
            b=self.build(ctx,self.decode(ctx,(MODULE,1-first)))
            flow=a if first==0 else b
            call=flow.calls[0]
            observed.append((call.status,call.reason,call.boundary_status,flow.cfg_closed))
        self.assertEqual(observed,[('conflict','target_inside_instruction','inside_instruction',False)]*2)

    def test_metadata_range_does_not_authorize_invalid_target(self):
        p,r=self.fixture(chunks=[(0x4000,bytes.fromhex('e83b000000c3')),(0x4040,b'\xc3')])
        result=r.metadata.modules[0]; second=result.functions[1]
        bad=replace(second,metadata_address=second.metadata_address+4)
        r=replace(r,metadata=replace(r.metadata,modules=(replace(result,functions=(result.functions[0],bad)),)))
        ctx=self.Context(p,r); flow=self.build(ctx,self.decode(ctx,(MODULE,0)))
        self.assertEqual((flow.calls[0].status,flow.calls[0].reason),('conflict','rejected_function_owner'))
        self.assertFalse(flow.cfg_closed)

    def test_ambiguous_ownership_and_unknown_targets_remain_unresolved(self):
        p,r=self.fixture(bytes.fromhex('e83b000000c3'))
        module=r.metadata.modules[0]
        r=replace(r,metadata=replace(r.metadata,modules=(module,module)))
        ctx=self.Context(p,r)
        # Duplicate identity rejects caller too, preserving its status and avoiding a graph.
        code=self.decode(ctx,(MODULE,0)); flow=self.build(ctx,code)
        self.assertEqual(flow.anchor_status,'rejected'); self.assertFalse(flow.blocks)
        _,flow=self.flow(bytes.fromhex('e8fb0f0000c3'))
        self.assertEqual(flow.calls[0].reason,'unknown_function_owner')
        self.assertEqual(flow.calls[0].status,'unresolved')

    def test_duplicate_target_identity_is_ambiguous_without_rejecting_caller(self):
        p,r=self.fixture(bytes.fromhex('e83b000000c3'))
        module=r.metadata.modules[0]
        duplicate=replace(module,functions=(module.functions[1],))
        r=replace(r,metadata=replace(r.metadata,modules=(module,duplicate)))
        ctx=self.Context(p,r); flow=self.build(ctx,self.decode(ctx,(MODULE,0)))
        self.assertEqual(flow.anchor_status,'accepted')
        self.assertEqual((flow.calls[0].status,flow.calls[0].reason),
                         ('conflict','ambiguous_function_owner'))
        self.assertIsNone(flow.calls[0].callee)

    def test_explicit_reconciliation_after_decode_preserves_call_identity(self):
        ctx,flow=self.flow(chunks=[(0x4000,bytes.fromhex('e83b000000c3')),(0x4040,b'\xc3')])
        call=flow.calls[0]
        self.decode(ctx,(MODULE,1))
        from go_runtime_analyzer.code_reconstruction import reconcile_calls
        reconcile_calls(ctx)
        self.assertIs(flow.calls[0],call)
        self.assertEqual((call.status,call.boundary_status),('resolved','verified'))
        self.assertTrue(flow.cfg_closed)

    def test_sequential_callee_reconciliation_does_not_rescan_caller_edges(self):
        class CountingEdges(list):
            inspected = 0

            def __iter__(self):
                for edge in super().__iter__():
                    self.inspected += 1
                    yield edge

        for final in ('verified','missing','inside_instruction'):
            with self.subTest(final=final):
                entries=(0,0x40,0x48,0x50,0x58,0x60,0x68,0x70,0x78,0x80)
                raw=fixture(entries=entries,offsets=tuple(76+44*i for i in range(9)))
                struct.pack_into('<QQQ',raw,0x1068,0x10a0,512,512)
                targets=[0x4000+entry for entry in entries[1:-1]]
                encoded=bytearray()
                chunks=[]
                for i,target in enumerate(targets):
                    destination=target+1 if final=='inside_instruction' and i==7 else target
                    encoded.extend(b'\xe8'+struct.pack('<i',destination-(0x4000+len(encoded)+5)))
                    if final!='missing' or i!=7:
                        chunks.append((target,bytes.fromhex('4889c0c3') if i==7 else b'\xc3'))
                encoded.append(0xc3)
                ctx=self.context(raw=raw,chunks=[(0x4000,bytes(encoded)),*chunks])
                flow=self.build(ctx,self.decode(ctx,(MODULE,0)))
                self.assertEqual(len(flow.calls),8)
                flow.edges=CountingEdges(flow.edges)
                for i in range(1,9):
                    self.build(ctx,self.decode(ctx,(MODULE,i)))
                    if i<8:
                        self.assertFalse(flow.cfg_closed)
                self.assertEqual([call.status for call in flow.calls[:7]],['resolved']*7)
                expected={'verified':('resolved','verified',True),
                          'missing':('unresolved','not_decoded',False),
                          'inside_instruction':('conflict','inside_instruction',False)}[final]
                last=flow.calls[-1]
                self.assertEqual((last.status,last.boundary_status,flow.cfg_closed),expected)
                self.assertEqual(flow.edges.inspected,0,'callee updates must use edge-state deltas')

    def test_missing_callee_entry_is_not_resolved_by_owned_range(self):
        ctx,flow=self.flow(chunks=[(0x4000,bytes.fromhex('e83b000000c3')),(0x4041,b'\xc3')])
        self.build(ctx,self.decode(ctx,(MODULE,1)))
        call=flow.calls[0]
        self.assertEqual((call.status,call.boundary_status),('unresolved','not_decoded'))
        self.assertFalse(flow.cfg_closed)

    def test_indirect_call_and_jump_keep_unknown_targets(self):
        _,flow=self.flow(bytes.fromhex('ffd0ffe3'))
        self.assertEqual([(c.kind,c.form,c.reason) for c in flow.calls],
                         [('call','indirect','indirect_target'),('external_jump','indirect','indirect_target')])
        self.assertFalse(flow.cfg_closed)
        self.assertEqual(flow.blocks[1].terminator,'jump')

    def test_internal_branch_inside_instruction_does_not_become_external_resolution(self):
        _,flow=self.flow(bytes.fromhex('75014889c0c3'))
        edge=flow.edges[0]
        self.assertEqual((edge.kind,edge.status,edge.reason),('taken','conflict','target_inside_instruction'))
        self.assertIsNone(edge.destination_block)
        self.assertFalse(flow.cfg_closed)

    def test_internal_call_into_instruction_keeps_boundary_conflict(self):
        _,flow=self.flow(bytes.fromhex('e8fcffffffc3'))
        call=flow.calls[0]
        self.assertEqual((call.status,call.reason,call.boundary_status),
                         ('conflict','target_inside_instruction','inside_instruction'))

    def test_budget_edge_one_preserves_partial_and_cache_does_not_charge_again(self):
        budget=self.Budget(self.Limits(max_edges=1))
        ctx,flow=self.flow(bytes.fromhex('750190c3'),budget=budget)
        self.assertEqual(len(flow.edges),1); self.assertEqual(budget.edges,1)
        self.assertFalse(flow.processing_complete); self.assertFalse(flow.cfg_closed)
        self.assertTrue(flow.budget_events); self.assertTrue(flow.unexplored_targets)
        before=(budget.blocks,budget.edges)
        self.assertIs(self.build(ctx,flow),flow)
        self.assertEqual((budget.blocks,budget.edges),before)

    def test_block_and_call_budget_are_cumulative_within_each_function(self):
        budget=self.Budget(self.Limits(max_blocks=1))
        ctx,first=self.flow(b'\xc3',chunks=[(0x4000,b'\xc3'),(0x4040,b'\xc3')],budget=budget)
        second=self.build(ctx,self.decode(ctx,(MODULE,1)))
        self.assertEqual((len(first.blocks),len(second.blocks),budget.blocks),(1,1,2))
        self.assertTrue(second.processing_complete)
        budget=self.Budget(self.Limits(max_calls=1))
        _,flow=self.flow(bytes.fromhex('ffd0ffd0c3'),budget=budget)
        self.assertEqual(len(flow.calls),1); self.assertEqual(budget.calls,1)
        self.assertFalse(flow.processing_complete)

    def test_cfg_never_redecodes_or_rereads_code(self):
        ctx=self.context(bytes.fromhex('750190c3'))
        code=self.decode(ctx,(MODULE,0)); records=list(code.instructions)
        from go_runtime_analyzer.code_reconstruction.decode import InstructionDecoder
        with patch.object(InstructionDecoder,'decode',side_effect=AssertionError('second decode')), \
             patch.object(ctx.prepared.memory,'read_va_partial',side_effect=AssertionError('second read')):
            flow=self.build(ctx,code)
        self.assertTrue(flow.cfg_closed)
        self.assertTrue(all(a is b for a,b in zip(records,flow.instructions)))

    def test_nonreturn_is_never_inferred_from_callee_name(self):
        p,r=self.fixture(chunks=[(0x4000,bytes.fromhex('e83b000000c3')),(0x4040,b'\xc3')])
        module=r.metadata.modules[0]
        module=replace(module,functions=(module.functions[0],replace(module.functions[1],name='runtime.exit')))
        r=replace(r,metadata=replace(r.metadata,modules=(module,)))
        ctx=self.Context(p,r); flow=self.build(ctx,self.decode(ctx,(MODULE,0)))
        self.assertIn('may_return',[e.kind for e in flow.edges])
        self.assertEqual(flow.calls[0].possible_continuation,0x4005)

    def test_foreign_context_cannot_adopt_function_graph(self):
        ctx=self.context(); foreign=self.context()
        code=self.decode(ctx,(MODULE,0))
        with self.assertRaises(ValueError): self.build(foreign,code)


if __name__=='__main__': unittest.main()
