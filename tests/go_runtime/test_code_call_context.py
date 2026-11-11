"""Normal-return application requires the callee's actual return slot to survive."""
from tests.go_runtime.test_code_calls import CallFixtures

class ReturnSlotTests(CallFixtures):
    def test_return_slot_overwrite_does_not_produce_precise_continuation(self):
        cr,ctx,codes=self.fixture(callee='48c7042400000000b82a000000c3')
        cr.analyze_calls(ctx,codes)
        self.assertIsNone(self.returned(codes[0])[0])
        self.assertNotIn('summary_identity',codes[0].dataflow.calls[0])
        self.assertIn('unproven_normal_return_address',[b['reason'] for b in codes[0].dataflow.boundaries])
        self.assertTrue(codes[1].summary.normal_stack,'retain conditional machine summary')
    def test_unknown_memory_alias_cannot_be_hidden_by_reinserting_return_pc(self):
        cr,ctx,codes=self.fixture(callee='488b17488932b82a000000c3')
        cr.analyze_calls(ctx,codes)
        self.assertIsNone(self.returned(codes[0])[0])
        self.assertNotIn('summary_identity',codes[0].dataflow.calls[0])
        self.assertIn('unproven_normal_return_address',[b['reason'] for b in codes[0].dataflow.boundaries])
        self.assertTrue(codes[1].summary.memory_unknown)
    def test_caller_instantiated_stack_pointer_proves_store_disjoint(self):
        # rdi is known caller SP+16, hence disjoint from the new return slot SP-8.
        raw='488d7c241048c7c637000000e82f000000488b442410c3'
        cr,ctx,codes=self.fixture(raw,callee='488937c3')
        cr.analyze_calls(ctx,codes)
        self.assertEqual(self.returned(codes[0]),[55])
        self.assertIn('summary_identity',codes[0].dataflow.calls[0])
        self.assertNotIn('unproven_normal_return_address',[b['reason'] for b in codes[0].dataflow.boundaries])

class HelperReturnSlotTests(CallFixtures):
    def run_helper(self,raw):
        from go_runtime_analyzer.code_reconstruction.call_context.effects import CallEffects
        from go_runtime_analyzer.code_reconstruction.runtime_models import MemoryModel
        cr,ctx,codes=self.fixture(raw,'c3');cr.lift_function(ctx,codes[0])
        proof=dict(identity=list(codes[1].key),entry_pc=0x4040,verified=True,basis='internal_model_unit_fixture')
        model=MemoryModel('memclr',proof,ctx._session_token)
        cr.solve_function(ctx,codes[0],summaries=CallEffects(ctx._session_token,codes[0].key,1,{},models={codes[0].calls[0].address:model}))
        return codes[0]
    def test_trusted_helper_destination_overlaps_own_return_slot(self):
        # Clear8 bytes at caller SP-8, exactly the CALL return slot.
        code=self.run_helper('488d4424f8bb08000000e831000000488b4424f8c3')
        self.assertIsNone(self.returned(code)[0])
        self.assertNotIn('runtime_model',code.dataflow.calls[0])
        self.assertIn('unproven_normal_return_address',[b['reason'] for b in code.dataflow.boundaries])
        self.assertIsNone(code.dataflow.calls[0].get('modeled_bytes'))
    def test_trusted_helper_destination_alias_is_unknown(self):
        code=self.run_helper('4889f8bb08000000e833000000c3')
        self.assertNotIn('runtime_model',code.dataflow.calls[0])
        self.assertIsNone(code.dataflow.calls[0].get('modeled_bytes'))
        self.assertIn('unproven_normal_return_address',[b['reason'] for b in code.dataflow.boundaries])
