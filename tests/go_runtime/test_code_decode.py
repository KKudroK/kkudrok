"""Code admission and single-pass decoding over real positioned synthetic cores."""
from dataclasses import fields, replace
import importlib.util
import struct
import tempfile
import unittest
from unittest.mock import patch

from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.memory_input import prepare_input
from go_runtime_analyzer.memory_input.models import ImageLoad, InputLimits
from go_runtime_analyzer.runtime_metadata.models import FieldObservation, MetadataReport, ModuleResult
from go_runtime_analyzer.runtime_state import recover_runtime_state
from go_runtime_analyzer.runtime_state.models import RuntimeStateReport
from tests.go_runtime import test_metadata_functions as mf
from tests.go_runtime import test_metadata_moduledata as md
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime.test_runtime_contract import SETTINGS


class CodeDecodeTests(unittest.TestCase):
    memory = md.ModuleTests.memory
    parse = md.ModuleTests.parse
    recover = mf.FunctionTests.recover

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('go_runtime_analyzer.code_reconstruction'),
                             'code reconstruction API has not been implemented')
        from go_runtime_analyzer.code_reconstruction import CodeContext, CodeLimits, CodeBudget, decode_function
        self.Context, self.Limits, self.Budget, self.decode = CodeContext, CodeLimits, CodeBudget, decode_function

    def fixture(self, code=b'\x90\xc3', *, raw=None, gaps=(), chunks=None, mappings=None, loads=None, limits=None):
        raw = mf.fixture() if raw is None else raw
        parts, cursor = [], 0
        for start, end in gaps:
            parts.append((md.HEADER+cursor, raw[cursor:start])); cursor=end
        parts.append((md.HEADER+cursor, raw[cursor:]))
        p=self.memory(raw, chunks=[*parts, *(chunks if chunks is not None else [(md.TEXT,code)])],
                      mappings=mappings, loads=loads, limits=limits)
        module=self.parse(p)
        functions=mf.recover_functions(p.memory,module,md.PROFILE,budget=mf.MetadataBudget())
        report=RuntimeStateReport(p.routing.version,'partial',
            metadata=MetadataReport(p.routing.version,'complete',(ModuleResult(module,functions),),image_id='main'),
            source_memory=p.memory)
        return p,report

    def context(self, *args, budget=None, **kwargs):
        p,r=self.fixture(*args,**kwargs)
        return self.Context(p,r,budget=budget or self.Budget())

    def altered(self, report, *, function=None, module=None, metadata=None):
        original=report.metadata.modules[0]
        result=replace(original,module=module or original.module,
                       functions=(function,*original.functions[1:]) if function else original.functions)
        return replace(report, metadata=metadata or replace(report.metadata,modules=(result,)))

    def test_real_bytes_provenance_and_existing_instruction_shape(self):
        ctx=self.context(b'\x48\x8d\x43\x08\xc3')
        result=self.decode(ctx,(md.MODULE,0))
        self.assertEqual(result.key,(0x2000,0))
        self.assertEqual(result.function['entry_pc'],0x4000)
        self.assertEqual([i.address for i in result.instructions],[0x4000,0x4004])
        insn=result.instructions[0]
        self.assertEqual((insn.bytes_hex,insn.size,insn.end,insn.control),('488d4308',4,0x4004,'sequential'))
        self.assertEqual(insn.operands[1]['memory'],dict(segment=None,base='rbx',index=None,scale=1,displacement=8))
        self.assertEqual(insn.operands[0]['size'],8)
        proof=insn.provenance[0]
        self.assertEqual(proof['size'],4)
        self.assertGreaterEqual(proof['file_offset'],0)
        self.assertEqual(result.metadata,ctx.runtime.metadata.modules[0].functions[0])
        self.assertTrue(result.processing_complete)

    def test_other_prepared_input_and_absent_memory_are_rejected(self):
        p,r=self.fixture(); other,_=self.fixture()
        for report in (replace(r,source_memory=None),replace(r,source_memory=other.memory)):
            with self.subTest(report=report), self.assertRaises(ValueError): self.Context(p,report)
        with self.assertRaises(ValueError): self.Context(replace(p,memory=None),r)

    def test_closed_or_changed_input_rejected_before_and_after_context(self):
        for damage in ('closed','changed','removed'):
            with self.subTest(damage=damage):
                p,r=self.fixture(); ctx=self.Context(p,r)
                if damage=='closed': p.memory.close()
                elif damage=='changed': p.memory._manifest_path.write_text('changed')
                else: p.memory._manifest_path.unlink()
                exception=ValueError if damage=='closed' else InputChangedError
                with self.assertRaises(exception): self.Context(p,r)
                with self.assertRaises(exception): self.decode(ctx,(md.MODULE,0))

    def test_runtime_source_memory_is_private_and_early_return_is_bound(self):
        p,r=self.fixture()
        self.assertEqual(r.to_dict(),replace(r,source_memory=None).to_dict())
        actual=recover_runtime_state(p)
        self.assertIs(actual.source_memory,p.memory)
        self.assertNotIn('source_memory',actual.to_dict())

    def test_runtime_final_return_is_bound_without_static_dependency_on_heap(self):
        with tempfile.TemporaryDirectory() as directory:
            mappings,chunks=resident_image(blob=build_blob('go1.26.10',SETTINGS))
            core,manifest=make_capture(directory,mappings,chunks)
            with prepare_input(core,manifest) as prepared:
                actual=recover_runtime_state(prepared)
                self.assertEqual(actual.profile_decision.status,'selected')
                self.assertIs(actual.source_memory,prepared.memory)
                self.assertEqual(actual.to_dict(),replace(actual,source_memory=None).to_dict())

    def test_range_presence_does_not_authorize_entry_mismatch(self):
        p,r=self.fixture(); f=r.metadata.modules[0].functions[0]
        f=replace(f,fields={**f.fields,'entryOff':replace(f.fields['entryOff'],value=1)})
        result=self.decode(self.Context(p,self.altered(r,function=f)),(md.MODULE,0))
        self.assertEqual(result.instructions,[])
        self.assertEqual(result.anchor_status,'rejected')
        self.assertIn('entry',repr(result.issues))

    def test_known_predecessor_ftab_order_contradiction_rejects_before_code_read(self):
        raw=mf.fixture(entries=(0,0x40,0x20,0x80),offsets=(28,72,116),
                       names=b'main.a\0main.b\0main.c\0')
        struct.pack_into('<QQQ',raw,0x1068,mf.PCLN,192,192)
        p,r=self.fixture(raw=raw,chunks=[(0x4020,b'\xc3')])
        self.assertEqual(r.metadata.modules[0].module.validation,'valid')
        function=r.metadata.modules[0].functions[2]
        self.assertEqual(function.validation,'invalid')
        self.assertIn('invalid ftab entry order',function.issues)
        self.assertEqual(function.code_ranges,((0x4020,0x4080),))
        ctx=self.Context(p,r)
        result=self.decode(ctx,(md.MODULE,2))
        self.assertEqual(result.anchor_status,'rejected')
        self.assertFalse(result.instructions)
        self.assertEqual(ctx.budget.read_bytes,0)
        self.assertIn('ftab entry order',repr(result.issues))

    def test_name_only_invalid_utf8_keeps_structurally_valid_code(self):
        ctx=self.context(raw=mf.fixture(names=b'bad\xff\0xxmain.b\0'))
        function=ctx.runtime.metadata.modules[0].functions[0]
        self.assertEqual(function.validation,'invalid')
        self.assertIsNone(function.name)
        self.assertIn('invalid name UTF-8',function.issues)
        result=self.decode(ctx,(md.MODULE,0))
        self.assertEqual(result.anchor_status,'accepted')
        self.assertEqual([i.mnemonic for i in result.instructions],['nop','ret'])

    def test_known_ftab_predecessor_survives_missing_intervening_entry(self):
        raw=mf.fixture(entries=(0,0x40,0x20,0x10,0x80),offsets=(36,80,124,168),
                       names=b'main.a\0main.b\0main.c\0x\0')
        struct.pack_into('<QQQ',raw,0x1068,mf.PCLN,224,224)
        p,r=self.fixture(raw=raw,gaps=((176,180),),chunks=[(0x4010,b'\xc3')])
        function=r.metadata.modules[0].functions[3]
        self.assertEqual(function.validation,'invalid')
        self.assertIn('invalid ftab entry order',function.issues)
        ctx=self.Context(p,r)
        result=self.decode(ctx,(md.MODULE,3))
        self.assertEqual(result.anchor_status,'rejected')
        self.assertFalse(result.instructions)
        self.assertEqual(ctx.budget.read_bytes,0)

    def test_bad_function_index_offset_addresses_and_ranges_rejected(self):
        p,r=self.fixture(); f=r.metadata.modules[0].functions[0]
        bad=(replace(f,index=2),replace(f,metadata_address=f.metadata_address+4),
             replace(f,code_ranges=((0x4001,0x4040),)),replace(f,entry_address=None),
             replace(f,end_address_upper_bound=0x4041),
             replace(f,fields={**f.fields,'ftab.funcoff':replace(f.fields['ftab.funcoff'],value=1)}),
             replace(f,fields={k:v for k,v in f.fields.items() if k!='entryOff'}))
        for function in bad:
            with self.subTest(function=function):
                result=self.decode(self.Context(p,self.altered(r,function=function)),(md.MODULE,function.index))
                self.assertFalse(result.instructions)
                self.assertEqual(result.anchor_status,'rejected')

    def test_metadata_report_and_module_ownership_require_selected_image(self):
        p,r=self.fixture(); module=r.metadata.modules[0].module
        foreign=replace(r.metadata,image_id='other')
        variants=(self.altered(r,metadata=foreign),
                  self.altered(r,module=replace(module,address=0x9000)),
                  self.altered(r,module=replace(module,header=replace(module.header,address=0x9000))),
                  self.altered(r,module=replace(module,checks={**module.checks,'ftab_link':'partial'})),
                  self.altered(r,module=replace(module,scalars={**module.scalars,
                    'pcHeader':replace(module.scalars['pcHeader'],value=0x1111)})))
        for report in variants:
            with self.subTest(report=report):
                identity=(report.metadata.modules[0].module.address,0)
                result=self.decode(self.Context(p,report),identity)
                self.assertEqual(result.anchor_status,'rejected')
                self.assertFalse(result.instructions)

    def test_executable_mapping_from_other_image_is_not_selected_image_code(self):
        p,r=self.fixture(loads=(ImageLoad(0x1000,0x2400,0,4),))
        result=self.decode(self.Context(p,r),(md.MODULE,0))
        self.assertFalse(result.instructions)
        self.assertEqual(result.anchor_status,'rejected')

    def test_name_missing_does_not_erase_valid_machine_code(self):
        ctx=self.context(gaps=((188,192),))
        self.assertIsNone(ctx.runtime.metadata.modules[0].functions[0].name)
        result=self.decode(ctx,(md.MODULE,0))
        self.assertEqual([i.mnemonic for i in result.instructions],['nop','ret'])

    def test_missing_entry_is_positioned_and_no_resynchronization_occurs(self):
        result=self.decode(self.context(chunks=[(0x4001,b'\x90\xc3')]),(md.MODULE,0))
        self.assertFalse(result.instructions)
        self.assertFalse(result.processing_complete)
        self.assertEqual(result.gaps[0].start,0x4000)
        self.assertTrue(any(p['pc']==0x4000 for p in result.unexplored_instructions))

    def test_verified_target_after_gap_is_independent_decode_seed(self):
        # jne 0x4006; fallthrough at0x4002 is absent. No restart at captured0x4004.
        result=self.decode(self.context(chunks=[(0x4000,b'\x75\x04'),(0x4004,b'\x90\x90\xc3')]),(md.MODULE,0))
        self.assertEqual([i.address for i in result.instructions],[0x4000,0x4006])
        self.assertTrue(any(g.start==0x4002 and g.end==0x4004 for g in result.gaps))
        self.assertFalse(result.processing_complete)

    def test_unknown_opcode_and_branch_inside_instruction_retained(self):
        result=self.decode(self.context(b'\x0f'),(md.MODULE,0))
        self.assertFalse(result.instructions)
        self.assertIn('decode',repr(result.unexplored_instructions))
        result=self.decode(self.context(b'\x75\x01\x48\x89\xc0\xc3'),(md.MODULE,0))
        self.assertEqual([i.address for i in result.instructions],[0x4000,0x4002,0x4005])
        self.assertTrue(any(p['pc']==0x4003 and 'inside' in p['reason'] for p in result.unexplored_instructions))

    def test_relocated_sections_are_never_joined(self):
        raw=mf.fixture(entries=(0,0x60,0x80),sections=((0,0x40,0x4000),(0x40,0x80,0x5000)))
        struct.pack_into('<Q',raw,0x10a8,0x5040); struct.pack_into('<Q',raw,0x10b8,0x5040)
        maps=[(0x1000,0x2000,4,b'/app',0),(0x2000,0x2400,6,b'/app',0x1000),
              (0x4000,0x4040,5,b'/app',0x2000),(0x5000,0x5040,5,b'/app',0x3000)]
        loads=tuple(ImageLoad(a,b,o,flags) for a,b,flags,_,o in maps)
        # Jump to final byte of section 1: its0x48 prefix cannot join section 2.
        p,r=self.fixture(raw=raw,mappings=maps,loads=loads,
                         chunks=[(0x4000,b'\xeb\x3d'),(0x403f,b'\x48'),(0x5000,b'\xc3')])
        result=self.decode(self.Context(p,r),(md.MODULE,0))
        self.assertEqual(result.function['code_ranges'],[(0x4000,0x4040),(0x5000,0x5020)])
        self.assertEqual([i.address for i in result.instructions],[0x4000])
        self.assertTrue(any(p['pc']==0x403f for p in result.unexplored_instructions))

    def test_small_read_sizes_join_adjacent_fragments_with_exact_provenance(self):
        result=self.decode(self.context(b'\x48\x89\xd8\xc3',limits=InputLimits(max_read_bytes=1)),(md.MODULE,0))
        self.assertEqual(result.instructions[0].bytes_hex,'4889d8')
        self.assertEqual([part['size'] for part in result.instructions[0].provenance],[1,1,1])

    def test_instruction_budget_prevents_third_capstone_call_and_cache_redecode(self):
        budget=self.Budget(self.Limits(max_instructions=2))
        ctx=self.context(b'\x90\x90\x90\xc3',budget=budget)
        from go_runtime_analyzer.code_reconstruction.decode import InstructionDecoder
        with patch.object(InstructionDecoder,'decode',autospec=True,side_effect=InstructionDecoder.decode) as spy:
            first=self.decode(ctx,(md.MODULE,0))
            second=self.decode(ctx,(md.MODULE,0))
        self.assertIs(first,second)
        self.assertEqual(spy.call_count,2)
        self.assertEqual([i.address for i in first.instructions],[0x4000,0x4001])
        self.assertEqual(budget.instructions,2)
        self.assertFalse(first.processing_complete)

    def test_read_budget_is_charged_before_io_and_shared_across_functions(self):
        budget=self.Budget(self.Limits(max_read_bytes=3,max_functions=1))
        ctx=self.context(b'\x90\x90\xc3',budget=budget)
        first=self.decode(ctx,(md.MODULE,0))
        self.assertEqual(budget.read_bytes,3)
        self.assertEqual([i.address for i in first.instructions],[0x4000,0x4001,0x4002])
        before=budget.read_bytes
        second=self.decode(ctx,(md.MODULE,1))
        self.assertFalse(second.instructions)
        self.assertEqual(budget.read_bytes,before)
        self.assertIn('functions',repr(second.issues))

    def test_code_limits_and_atomic_budget_validation(self):
        for item in fields(self.Limits):
            for value in (True,0,-1,1<<64):
                with self.subTest(field=item.name,value=value), self.assertRaises(ValueError):
                    self.Limits(**{item.name:value})
        budget=self.Budget(self.Limits(max_instructions=2))
        self.assertTrue(budget.consume('instructions',2))
        self.assertFalse(budget.exhausted)
        self.assertFalse(budget.consume('instructions',1))
        self.assertEqual(budget.instructions,2)
        for kind,amount in (('instructions',True),('instructions',-1),('unknown',1)):
            with self.assertRaises(ValueError): budget.consume(kind,amount)
