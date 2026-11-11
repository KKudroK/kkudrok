"""Literal amd64 instructions and runtime bytes, real ProcessMemory reader."""
import struct
import unittest
from dataclasses import replace
from unittest.mock import patch
from go_runtime_analyzer.memory_input.models import ThreadContext
from go_runtime_analyzer.runtime_metadata.models import MetadataReport, ModuleResult, ModuleRecord, HeaderRecord, FunctionRecord
from go_runtime_analyzer.runtime_state.models import RuntimeModule, PCMetadata, RuntimeLimits
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from go_runtime_analyzer.runtime_state.discovery import discover_allgs
from go_runtime_analyzer.runtime_state.goroutines import recover_goroutines, unwind_frames
from tests.go_runtime.test_runtime_types import memory_reader, put, obs
from tests.go_runtime import test_runtime_pcdata as pc_tests
from go_runtime_analyzer.runtime_state.pcdata import recover_pc_metadata

P=_PROFILES['go1.26.10']
def rip(at,target,opcode=b'\x48\x8b\x0d'):
    return opcode+struct.pack('<i',target-(at+len(opcode)+4))
def fixture(version='go1.26.10',mode='forEachG'):
    b=bytearray(0x8000)
    put(b,0x2000,'Qqq',0x2800,2,2); put(b,0x2800,'QQ',0x3000,0x3200)
    for i,g in enumerate((0x3000,0x3200)):
        put(b,g,'QQ',0x6000+i*0x1000,0x6800+i*0x1000)
        put(b,g+56,'QQQ',0x6100+i*0x1000,0x5004,g)
        put(b,g+144,'I',4); put(b,g+152,'Q',i+1)
    code=bytearray()
    if mode=='forEachG':
        code+=rip(0x4000,0x2000)
        code+=b'\x48\x89\x4c\x24\x08' # separated by stack spill
        code+=rip(0x4000+len(code),0x2008,b'\x48\x8b\x15')
        code+=b'\x48\x8b\x04\xc1\xc3' # [rcx+rax*8]
    else:
        for target in (0x2010,0x2008,0x2000): code+=rip(0x4000+len(code),target)
        code+=b'\x75\x00' # stores need not be one path
        for target in (0x2010,0x2000,0x2008): code+=rip(0x4000+len(code),target,b'\x48\x89\x0d')
        code+=b'\xc3'
    b[0x3000:0x3000+len(code)]=code
    native=ModuleRecord(0x1100,HeaderRecord(0x1200))
    fn=FunctionRecord(0,'runtime.'+mode,entry_address=0x4000,code_ranges=((0x4000,0x4000+len(code)),))
    meta=MetadataReport(version,'complete',(ModuleResult(native,(fn,)),))
    m=RuntimeModule(0x1100,native,ranges={'data':(0x2000,0x2200),'image_readable:0':(0x1000,0x9000)},checks={'selected_image':'pass'})
    return b,m,meta

class DiscoveryTests(unittest.TestCase):
    def test_real_instruction_relationships_in_both_versions(self):
        for version in ('go1.26.10','go1.27.3'):
            for mode in ('forEachG','allgadd'):
                b,m,md=fixture(version,mode)
                with memory_reader(b) as r:
                    cs=discover_allgs(r,(m,),md,_PROFILES[version])
                    self.assertTrue(any(c.header==0x2000 for c in cs))
                    c=next(c for c in cs if c.header==0x2000)
                    self.assertTrue(any('code:' in x for x in c.discovery_basis)); self.assertTrue(c.completion)
                    self.assertEqual([x['address'] for x in c.records],[0x3000,0x3200])
    def test_missing_g_does_not_erase_readable_neighbor(self):
        b,m,md=fixture()
        with memory_reader(b,gaps=((0x2200,0x2300),)) as r:
            cs=discover_allgs(r,(m,),md,P); self.assertTrue(cs)
            c=next(c for c in cs if c.header==0x2000)
            self.assertFalse(c.completion); self.assertEqual(c.records[0]['status'],'valid'); self.assertEqual(c.records[1]['status'],'partial')
    def test_fallback_scans_only_semantic_writable_captured_globals(self):
        b,m,md=fixture(); md=replace(md,modules=())
        put(b,0x2400,'Qqq',0x2800,2,2)
        with memory_reader(b) as r:
            cs=discover_allgs(r,(m,),md,P)
            self.assertEqual([c.header for c in cs if c.header is not None],[0x2000]); self.assertIn('fallback',repr(cs))
    def test_decoder_unavailable_preserves_fallback_reason(self):
        b,m,md=fixture()
        with memory_reader(b) as r, patch('go_runtime_analyzer.runtime_state.discovery._decoder',return_value=None):
            cs=discover_allgs(r,(m,),md,P); self.assertTrue(cs)
            self.assertIn('decoder unavailable',repr(cs)); self.assertIn('module_global',repr(cs))
    def test_partial_code_and_width_direction_lea_are_not_identity(self):
        for opcode in (b'\x8b\x0d',b'\x48\x89\x0d',b'\x48\x8d\x0d'):
            b,m,md=fixture(); code=rip(0x4000,0x2000,opcode)+rip(0x4000+len(opcode)+4,0x2008,opcode)+b'\xc3'
            b[0x3000:0x3040]=bytes(64); b[0x3000:0x3000+len(code)]=code
            f=replace(md.modules[0].functions[0],code_ranges=((0x4000,0x4000+len(code)),)); md=replace(md,modules=(ModuleResult(m.metadata,(f,)),))
            with memory_reader(b) as r:
                cs=discover_allgs(r,(m,),md,P); self.assertTrue(cs)
                self.assertFalse(any('code:' in s for c in cs for s in c.discovery_basis))
    def test_multiple_headers_remain_distinct_and_same_header_merges(self):
        b,m,md=fixture(); put(b,0x2100,'Qqq',0x2800,2,2)
        # force fallback despite code so both relationships are retained
        with memory_reader(b,gaps=((0x3007,0x3008),)) as r:
            cs=discover_allgs(r,(m,),md,P); self.assertEqual({c.header for c in cs if c.header is not None},{0x2000,0x2100})
            self.assertTrue(all(c.membership_status!='confirmed' for c in cs))
    def test_same_header_evidence_merge(self):
        b,m,md=fixture(); _,_,add=fixture(mode='allgadd'); code=bytearray()
        for target in (0x2010,0x2008,0x2000):code+=rip(0x4100+len(code),target)
        for target in (0x2010,0x2008,0x2000):code+=rip(0x4100+len(code),target,b'\x48\x89\x0d')
        code+=b'\xc3'; b[0x3100:0x3100+len(code)]=code
        f=replace(add.modules[0].functions[0],entry_address=0x4100,code_ranges=((0x4100,0x4100+len(code)),))
        md=replace(md,modules=(ModuleResult(m.metadata,md.modules[0].functions+(f,)),))
        with memory_reader(b) as r:
            cs=discover_allgs(r,(m,),md,P); self.assertEqual(len(cs),1); self.assertEqual(len(cs[0].discovery_basis),2)
    def test_invalid_header_and_duplicate_members_are_explicit(self):
        b,m,md=fixture(); put(b,0x2010,'q',-1)
        with memory_reader(b) as r:
            cs=discover_allgs(r,(m,),md,P); self.assertTrue(any(c.status=='invalid' for c in cs))
        put(b,0x2010,'q',2); put(b,0x2808,'Q',0x3000)
        with memory_reader(b) as r:
            report=recover_goroutines(r,(m,),md,PCMetadata(),P)
            self.assertEqual(len(report.records),1); self.assertIn('duplicate',repr(report))

class ContextTests(unittest.TestCase):
    def test_parked_syscall_running_seeds_and_no_sched_shortcut(self):
        b,m,md=fixture(); put(b,0x3200+144,'I',3); put(b,0x3200+104,'QQ',0x7200,0x5008)
        with memory_reader(b) as r:
            result=recover_goroutines(r,(m,),md,PCMetadata(),P); self.assertEqual(len(result.records),2)
            self.assertEqual(result.records[0].context_source,'g.sched'); self.assertEqual(result.records[1].context_source,'g.syscall')
        put(b,0x3000+144,'I',2)
        with memory_reader(b) as r:
            result=recover_goroutines(r,(m,),md,PCMetadata(),P); self.assertIsNone(result.records[0].context_source)
    def test_independent_r14_fs_m_curg_relationship_namespace_tid_not_equated(self):
        b,m,md=fixture(); put(b,0x3000+144,'I',2); put(b,0x3030,'Q',0x3800); put(b,0x3840,'Q',13); put(b,0x38b8,'Q',0x3000); put(b,0x57f8,'Q',0x3000)
        with memory_reader(b) as r:
            r.memory.threads=(ThreadContext(900,{'r14':0x3000,'fs_base':0x5800,'rip':0x5001,'rsp':0x6150},None,None),)
            report=recover_goroutines(r,(m,),md,PCMetadata(),P); self.assertEqual(len(report.records),2); self.assertEqual(report.records[0].context_source,'thread.registers')
            self.assertEqual(report.records[0].fields['context']['pc'],'0x5001'); self.assertIn('namespace',repr(report.records[0].fields))
        put(b,0x38b8,'Q',0x3200)
        with memory_reader(b) as r:
            r.memory.threads=(ThreadContext(900,{'r14':0x3000,'fs_base':0x5800,'rip':0x5001,'rsp':0x6150},None,None),)
            report=recover_goroutines(r,(m,),md,PCMetadata(),P); self.assertIsNone(report.records[0].context_source); self.assertIn('conflict',repr(report))

class FrameTests(unittest.TestCase):
    def setup_pc(self):
        b,m,md=pc_tests.PCMetadataTests().fixture(); old=md.modules[0].functions[0]; f=replace(old,fields={**old.fields,'flag':obs(0),'funcID':obs(0)})
        md=replace(md,modules=(ModuleResult(m.metadata,(f,)),)); put(b,0x2810,'Q',0)
        return b,m,md
    def test_ordinary_equations_raw_sp_source_pc_prefix(self):
        b,m,md=self.setup_pc(); put(b,0x2810,'Q',0xdead)
        with memory_reader(b) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); frames,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900),return_pc=True)
            self.assertEqual(len(frames),1); f=frames[0]; self.assertEqual((f['fp'],f['argp'],f['varp'],f['return_address_at']),(0x2818,0x2818,0x2808,0x2810)); self.assertEqual(f['lookup_pc'],0x3003); self.assertEqual(f['sp_lookup_pc'],0x3004); self.assertFalse(done)
    def test_topframe_spwrite_special_and_missing_return_keep_frame(self):
        for flag,funcid,done in ((1,0,True),(2,0,False),(0,21,False)):
            b,m,md=self.setup_pc(); old=md.modules[0].functions[0]; f=replace(old,fields={**old.fields,'flag':obs(flag),'funcID':obs(funcid)})
            md=replace(md,modules=(ModuleResult(m.metadata,(f,)),))
            with memory_reader(b,gaps=((0x1810,0x1818),)) as r:
                pcs=recover_pc_metadata(r,(m,),md,P); fs,complete,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900))
                self.assertEqual(len(fs),1); self.assertEqual(complete,done)
    def test_stack_bounds_and_frame_budget_stop(self):
        b,m,md=self.setup_pc()
        with memory_reader(b,limits=RuntimeLimits(max_frames=1)) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); fs,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2810))
            self.assertEqual(len(fs),1); self.assertFalse(done); self.assertIn('bounds',repr(issues))

class RegressionTests(unittest.TestCase):
    def test_g_native_observations_internal_and_structural_frame_addresses_hex(self):
        from go_runtime_analyzer.runtime_state.models import RuntimeStateReport,GoroutineRecord,GoroutineReport,ObjectView
        b,m,md=fixture()
        with memory_reader(b) as r:
            gs=recover_goroutines(r,(m,),md,PCMetadata(),P)
            self.assertTrue(hasattr(gs.records[0],'native_fields'))
            out=RuntimeStateReport('go1.26.10','partial',goroutines=gs).to_dict()
            self.assertNotIn('native',out['goroutines'][0]['fields'])
        g=GoroutineRecord(frames=({'raw_pc':0x1234,'lookup_pc':0x1233,'sp_lookup_pc':0x1234,'varp':0x2800,'argp':0x2810,'return_address_at':0x2808,'return_pc':0x5678,'stackmap_pc':0x1233,'function':(0x1100,2)},))
        out=RuntimeStateReport(None,'partial',goroutines=GoroutineReport(records=(g,)),objects=(ObjectView(fields={'pc':12,'native':13,'raw':14}),)).to_dict()
        self.assertEqual(out['goroutines'][0]['frames'][0]['raw_pc'],'0x1234')
        self.assertEqual(out['goroutines'][0]['frames'][0]['function']['module_address'],'0x1100')
        self.assertEqual(out['objects'][0]['fields'],{'pc':12,'native':13,'raw':14})
    def test_distinct_g_same_goid_not_identity_merge(self):
        b,m,md=fixture(); put(b,0x3298,'Q',1)
        with memory_reader(b) as r:
            gs=recover_goroutines(r,(m,),md,PCMetadata(),P)
            self.assertEqual(len(gs.records),2); self.assertIn('duplicate goid',repr(gs.issues))
    def test_missing_return_slot_keeps_geometry_and_budget_keeps_prefix(self):
        b,m,md=pc_tests.PCMetadataTests().fixture()
        with memory_reader(b,gaps=((0x1810,0x1818),)) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); fs,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900))
            self.assertEqual(len(fs),1); self.assertEqual(fs[0]['return_address_at'],0x2810); self.assertIn('unavailable',repr(issues))
        put(b,0x2810,'Q',0x3004)
        with memory_reader(b,limits=RuntimeLimits(max_frames=1)) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); fs,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900))
            self.assertEqual(len(fs),1); self.assertEqual(r.budget.frames,1); self.assertIn('budget',repr(issues))
    def test_embedded_rip_bytes_are_not_instruction_boundary(self):
        b,m,md=fixture(); code=b'\x48\xb8'+rip(0x4002,0x2000)+b'\x90'+b'\xc3'
        b[0x3000:0x3000+len(code)]=code
        fn=replace(md.modules[0].functions[0],code_ranges=((0x4000,0x4000+len(code)),)); md=replace(md,modules=(ModuleResult(m.metadata,(fn,)),))
        with memory_reader(b) as r:
            cs=discover_allgs(r,(m,),md,P); self.assertFalse(any('code:' in s for c in cs for s in c.discovery_basis))
    def test_fs_conflict_refuses_running_current_context(self):
        b,m,md=fixture(); put(b,0x3090,'I',2); put(b,0x3030,'Q',0x3800); put(b,0x38b8,'Q',0x3000); put(b,0x57f8,'Q',0x3200)
        with memory_reader(b) as r:
            r.memory.threads=(ThreadContext(900,{'r14':0x3000,'fs_base':0x5800,'rip':0x5001,'rsp':0x6150},None,None),)
            gs=recover_goroutines(r,(m,),md,PCMetadata(),P); self.assertIsNone(gs.records[0].context_source); self.assertIn('conflict',repr(gs.records[0].issues))
    def test_decode_and_candidate_budget_stop_without_spending_denied_requests(self):
        b,m,md=fixture()
        with memory_reader(b,limits=RuntimeLimits(max_decode_bytes=64,max_candidates=1)) as r:
            cs=discover_allgs(r,(m,),md,P); self.assertLessEqual(r.budget.decode_bytes,64); self.assertLessEqual(r.budget.candidates,1); self.assertIn('budget',repr(cs))

    def test_shared_goroutine_visit_budget_bounds_discovery_and_preserves_prefix(self):
        b,m,md=fixture()
        with memory_reader(b,limits=RuntimeLimits(max_goroutines=1)) as r:
            gs=recover_goroutines(r,(m,),md,PCMetadata(),P)
            self.assertEqual(len(gs.records),1)
            self.assertLessEqual(r.budget.goroutines,1)
            self.assertEqual(len(gs.candidates[0].records),1)
            self.assertFalse(gs.candidates[0].completion)

    def test_discovery_visit_budget_is_shared_across_distinct_headers(self):
        b,m,md=fixture(); put(b,0x2100,'Qqq',0x2900,1,1); put(b,0x2900,'Q',0x3200); md=replace(md,modules=())
        with memory_reader(b,limits=RuntimeLimits(max_goroutines=1)) as r:
            cs=discover_allgs(r,(m,),md,P)
            self.assertEqual(r.budget.goroutines,1)
            self.assertLessEqual(len({i['address'] for c in cs for i in c.records}),1)

class CompiledOracleReplayTests(unittest.TestCase):
    def test_exact_compiled_code_relationships_are_relocated_by_decoder(self):
        import json
        from pathlib import Path
        for version in ('go1.26.10','go1.27.3'):
            oracle=json.loads((Path('tests/go_runtime/oracles/runtime_layout')/version/'code_bytes.json').read_text())
            header=oracle['anchor_symbols']['runtime.allgs']['Value']
            b=bytearray(header+24-0x1000); put(b,header,'Qqq',0x2800,1,1); put(b,0x2800,'Q',0x3000)
            put(b,0x3000,'QQ',0x6000,0x6800); put(b,0x3090,'I',4); put(b,0x3098,'Q',1)
            native=ModuleRecord(0x1100,HeaderRecord(0x1200)); functions=[]
            for f in oracle['functions']:
                b[f['start']-0x1000:f['end']-0x1000]=bytes.fromhex(f['bytes_hex'])
                functions.append(FunctionRecord(len(functions),f['name'],entry_address=f['start'],code_ranges=((f['start'],f['end']),)))
            m=RuntimeModule(0x1100,native,ranges={'bss':(header,header+24)},checks={'selected_image':'pass'})
            md=MetadataReport(version,'complete',(ModuleResult(native,tuple(functions)),))
            with memory_reader(b) as r:
                cs=discover_allgs(r,(m,),md,_PROFILES[version]); self.assertEqual(len(cs),1)
                self.assertEqual(cs[0].header,header); self.assertEqual(set(cs[0].discovery_basis),{'code:runtime.allgadd','code:runtime.forEachG'})
                self.assertEqual(r.budget.scan_bytes,0)

class StackTopTests(unittest.TestCase):
    def test_topframe_requires_matching_observed_stktopsp_for_complete_g(self):
        from go_runtime_analyzer.runtime_metadata.models import TextSection
        b,m,md=fixture(); pb,pm,pmd=pc_tests.PCMetadataTests().fixture()
        for start,end in ((0x1800,0x1990),(0x2100,0x2180)):
            b[start-0x1000:end-0x1000]=pb[start-0x1000:end-0x1000]
        raw=replace(pm.metadata,text_sections=(TextSection(0,32,0x5000),))
        pm=replace(pm,metadata=raw)
        original=pmd.modules[0].functions[0]
        f=replace(original,entry_address=0x5000,code_ranges=((0x5000,0x5020),),fields={**original.fields,'flag':obs(1)})
        pmd=replace(pmd,modules=(ModuleResult(raw,(f,)),))
        put(b,0x3080,'Q',0x6108); put(b,0x3280,'Q',0x7100)
        with memory_reader(b) as r:
            pcs=recover_pc_metadata(r,(pm,),pmd,P); gs=recover_goroutines(r,(m,),md,pcs,P)
            self.assertFalse(gs.records[0].completion); self.assertIn('stktopsp',repr(gs.records[0].issues))
            self.assertTrue(gs.records[1].completion)

class ExhaustionTests(unittest.TestCase):
    def test_exhausted_visit_budget_is_partial_not_invalid_memory(self):
        b,m,md=fixture()
        with memory_reader(b,limits=RuntimeLimits(max_goroutines=1)) as r:
            r.budget.consume('goroutines',1)
            cs=discover_allgs(r,(m,),md,P)
            self.assertEqual(cs[0].header,0x2000); self.assertEqual(cs[0].status,'partial')

class PrefixTests(unittest.TestCase):
    def test_structural_header_survives_missing_first_slot_with_valid_second(self):
        b,m,md=fixture(); md=replace(md,modules=())
        with memory_reader(b,gaps=((0x1800,0x1808),)) as r:
            cs=discover_allgs(r,(m,),md,P)
            real=[c for c in cs if c.header==0x2000]
            self.assertEqual(len(real),1); self.assertEqual(real[0].records[1]['address'],0x3200); self.assertFalse(real[0].completion)
    def test_negative_spdelta_cannot_create_nonadvancing_unwind_cycle(self):
        b,m,md=pc_tests.PCMetadataTests().fixture(); b[0x801:0x804]=bytes([13,32,0])
        with memory_reader(b) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); fs,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900))
            self.assertEqual(len(fs),1); self.assertFalse(done); self.assertIn('invalid',repr(issues))

class EmptyTests(unittest.TestCase):
    def test_code_identified_observed_empty_allgs_is_not_missing(self):
        b,m,md=fixture(); put(b,0x2000,'Qqq',0,0,0)
        with memory_reader(b) as r:
            gs=recover_goroutines(r,(m,),md,PCMetadata(),P)
            self.assertEqual(gs.candidates[0].length.value,0); self.assertTrue(gs.candidates[0].completion)
            self.assertEqual(gs.status,'complete'); self.assertTrue(gs.completion)

class FinalReviewTests(unittest.TestCase):
    def test_exhausted_frame_budget_does_not_decode_unrecordable_frame(self):
        b,m,md=pc_tests.PCMetadataTests().fixture()
        with memory_reader(b,limits=RuntimeLimits(max_frames=1)) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); r.budget.consume('frames',1)
            fs,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900))
            self.assertEqual(fs,()); self.assertEqual(r.budget.decode_bytes,0)
    def test_topframe_without_usable_sp_metadata_is_partial(self):
        b,m,md=pc_tests.PCMetadataTests().fixture(); old=md.modules[0].functions[0]
        f=replace(old,fields={**old.fields,'flag':obs(1),'pcsp':obs(0)})
        md=replace(md,modules=(ModuleResult(m.metadata,(f,)),))
        with memory_reader(b) as r:
            pcs=recover_pc_metadata(r,(m,),md,P); fs,done,issues=unwind_frames(r,pcs,P,0x3004,0x2808,(0x2800,0x2900))
            self.assertEqual(len(fs),1); self.assertFalse(done); self.assertIn('pcsp',repr(issues))

class SliceGeometryTests(unittest.TestCase):
    def test_nil_capacity_and_capacity_address_overflow_are_invalid(self):
        for data,n,capacity in ((0,0,1),((1<<64)-8,0,2)):
            b,m,md=fixture(); put(b,0x2000,'Qqq',data,n,capacity)
            with memory_reader(b) as r:
                cs=discover_allgs(r,(m,),md,P)
                self.assertEqual(cs[0].status,'invalid')

class FallbackReviewTests(unittest.TestCase):
    def test_missing_first_three_slots_preserves_fourth_g_and_missing_observations(self):
        b,m,md=fixture(); md=replace(md,modules=())
        put(b,0x2000,'Qqq',0x2800,4,4); put(b,0x2818,'Q',0x3200)
        with memory_reader(b,gaps=((0x1800,0x1818),)) as r:
            cs=discover_allgs(r,(m,),md,P); real=[c for c in cs if c.header==0x2000]
            self.assertEqual(len(real),1)
            c=real[0]; self.assertEqual(c.length.value,4); self.assertEqual(len(c.records),4)
            self.assertEqual([i['pointer'].value for i in c.records[:3]],[None,None,None])
            self.assertEqual((c.records[3]['address'],c.records[3]['fields']['goid'].value),(0x3200,2))
            self.assertEqual(c.status,'partial'); self.assertFalse(c.completion); self.assertEqual(r.budget.goroutines,4)
    def test_required_identity_survives_missing_optional_g_field(self):
        b,m,md=fixture(); md=replace(md,modules=()); put(b,0x2000,'Qqq',0x2800,1,1)
        with memory_reader(b,gaps=((0x2030,0x2038),)) as r:
            cs=discover_allgs(r,(m,),md,P); real=[c for c in cs if c.header==0x2000]
            self.assertEqual(len(real),1)
            c=real[0]; self.assertEqual(c.records[0]['address'],0x3000)
            self.assertEqual(c.records[0]['fields']['goid'].value,1)
            self.assertIsNone(c.records[0]['fields']['m'].value)
            self.assertEqual(c.records[0]['status'],'partial'); self.assertEqual(c.status,'partial'); self.assertFalse(c.completion)
    def test_length_above_limit_retains_allowed_first_g_not_corruption(self):
        b,m,md=fixture(); md=replace(md,modules=())
        with memory_reader(b,limits=RuntimeLimits(max_goroutines=1)) as r:
            cs=discover_allgs(r,(m,),md,P); real=[c for c in cs if c.header==0x2000]
            self.assertEqual(len(real),1)
            c=real[0]; self.assertEqual((c.length.value,c.capacity.value),(2,2))
            self.assertEqual(len(c.records),1); self.assertEqual(c.records[0]['address'],0x3000)
            self.assertEqual(c.status,'partial'); self.assertFalse(c.completion)
            self.assertIn('goroutine slice length limit',c.issues); self.assertNotIn('invalid slice header',c.issues)
            self.assertEqual(r.budget.goroutines,1)

class FallbackBudgetBoundaryTests(unittest.TestCase):
    def test_false_structural_proposal_consumes_candidate_budget_before_dereference(self):
        b,m,md=fixture(); md=replace(md,modules=())
        put(b,0x2000,'Qqq',0x2700,1,1); put(b,0x2700,'Q',0)
        put(b,0x2100,'Qqq',0x2800,2,2)
        with memory_reader(b,limits=RuntimeLimits(max_candidates=1)) as r:
            cs=discover_allgs(r,(m,),md,P)
            self.assertEqual(r.budget.candidates,1); self.assertEqual(r.budget.goroutines,1)
            self.assertEqual(r.budget.decode_bytes,32)
            self.assertFalse(any(c.header==0x2100 for c in cs))
            self.assertIn('candidate budget exhausted',repr(cs))
    def test_all_missing_members_remain_partial_unknown_identity_not_corruption(self):
        b,m,md=fixture(); md=replace(md,modules=())
        with memory_reader(b,gaps=((0x1800,0x1810),)) as r:
            cs=discover_allgs(r,(m,),md,P); real=[c for c in cs if c.header==0x2000]
            self.assertEqual(len(real),1)
            c=real[0]; self.assertEqual(c.status,'partial'); self.assertEqual(c.membership_status,'candidate')
            self.assertEqual([i['address'] for i in c.records],[None,None]); self.assertFalse(c.completion)
            self.assertEqual(r.budget.goroutines,2)

class CumulativeMemberBudgetTests(unittest.TestCase):
    def test_cached_members_across_candidates_share_actual_member_budget(self):
        b,m,md=fixture(); md=replace(md,modules=())
        put(b,0x2800,'QQ',0x3000,0x3000); put(b,0x2100,'Qqq',0x2800,2,2)
        with memory_reader(b,limits=RuntimeLimits(max_goroutines=2)) as r:
            cs=discover_allgs(r,(m,),md,P)
            self.assertLessEqual(sum(len(c.records) for c in cs),2)
            self.assertEqual(r.budget.goroutines,2)
            self.assertEqual(next(c for c in cs if c.header==0x2000).records[1]['address'],0x3000)
            self.assertFalse(next(c for c in cs if c.header==0x2100).completion)
    def test_missing_members_across_candidates_share_actual_member_budget(self):
        b,m,md=fixture(); md=replace(md,modules=()); put(b,0x2100,'Qqq',0x2800,2,2)
        with memory_reader(b,gaps=((0x1800,0x1810),),limits=RuntimeLimits(max_goroutines=2)) as r:
            cs=discover_allgs(r,(m,),md,P)
            self.assertEqual(sum(len(c.records) for c in cs),2)
            self.assertEqual(r.budget.goroutines,2)
            c=next(c for c in cs if c.header==0x2000)
            self.assertEqual([i['pointer'].value for i in c.records],[None,None]); self.assertFalse(c.completion)
    def test_impossible_capacity_mapping_does_not_starve_later_true_header(self):
        b,m,md=fixture(); md=replace(md,modules=())
        put(b,0x2000,'Qqq',0x8800,2,1<<20); put(b,0x2100,'Qqq',0x2800,2,2)
        with memory_reader(b,limits=RuntimeLimits(max_goroutines=2)) as r:
            cs=discover_allgs(r,(m,),md,P)
            self.assertFalse(any(c.header==0x2000 for c in cs))
            c=next((c for c in cs if c.header==0x2100),None); self.assertIsNotNone(c)
            self.assertEqual([i['address'] for i in c.records],[0x3000,0x3200])
    def test_code_identified_impossible_mapping_is_retained_as_invalid(self):
        b,m,md=fixture(); put(b,0x2000,'Qqq',0x8800,2,1<<20)
        with memory_reader(b) as r:
            cs=discover_allgs(r,(m,),md,P); c=next(c for c in cs if c.header==0x2000)
            self.assertEqual(c.status,'invalid'); self.assertEqual(c.capacity.value,1<<20)
            self.assertFalse(c.records)

class MappingPolicyBoundaryTests(unittest.TestCase):
    def test_unreadable_but_mapped_backing_remains_partial_not_invalid(self):
        b,m,md=fixture(); md=replace(md,modules=())
        maps=[(0x1000,0x2800,6,b'/app',0),(0x2800,0x2810,0,b'/app',0x1800),(0x2810,0x9000,6,b'/app',0x1810)]
        with memory_reader(b,gaps=((0x1800,0x1810),),mappings=maps) as r:
            cs=discover_allgs(r,(m,),md,P); c=next(c for c in cs if c.header==0x2000)
            self.assertEqual(c.status,'partial'); self.assertEqual(c.length.value,2)
            self.assertFalse(c.records); self.assertIn('mapping policy',repr(c.issues))
            self.assertEqual(r.budget.goroutines,0); self.assertFalse(c.completion)

    def test_mixed_policy_prefix_keeps_later_readable_g(self):
        b,m,md=fixture(); md=replace(md,modules=())
        maps=[(0x1000,0x2800,6,b'/app',0),(0x2800,0x2808,0,b'/app',0x1800),(0x2808,0x9000,6,b'/app',0x1808)]
        with memory_reader(b,gaps=((0x1800,0x1808),),mappings=maps) as r:
            cs=discover_allgs(r,(m,),md,P); c=next(c for c in cs if c.header==0x2000)
            self.assertEqual([i['address'] for i in c.records],[None,0x3200])
            self.assertEqual(r.budget.goroutines,2); self.assertFalse(c.completion)
