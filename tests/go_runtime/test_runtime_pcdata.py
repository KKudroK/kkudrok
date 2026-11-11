"""PC streams, bounds and source independence from literal linker-style data."""
import unittest
from dataclasses import replace
from go_runtime_analyzer.runtime_state.models import RuntimeLimits
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from go_runtime_analyzer.runtime_metadata.models import FunctionRecord, ModuleResult, MetadataReport, ModuleRecord, HeaderRecord, TextSection
from tests.go_runtime.test_runtime_types import memory_reader, put, obs, sl, module
from go_runtime_analyzer.runtime_state.pcdata import decode_pcstream, recover_pc_metadata, lookup_pc

class StreamTests(unittest.TestCase):
    def decode(self,data,offset=1,gaps=(),limits=None):
        b=bytearray(0x2000); b[0x801:0x801+len(data)]=data
        with memory_reader(b,gaps,limits) as r:
            result=decode_pcstream(r,(0x1800,0x1801+len(data)),offset)
            return result,r.budget.decode_bytes

    def test_offset_zero_reads_nothing(self):
        s,used=self.decode(b'',0); self.assertEqual(s.status,'absent'); self.assertEqual(used,0)
    def test_first_zero_delta_then_literal_terminator(self):
        s,_=self.decode(bytes([0,4,2,3,0])); self.assertTrue(s.completion)
        self.assertEqual([(i.start,i.end,i.value) for i in s.intervals],[(0,4,-1),(4,7,0)])
    def test_nonminimal_zero_not_terminator(self):
        s,_=self.decode(bytes([2,4,128,0,3,0])); self.assertTrue(s.completion)
        self.assertEqual([i.value for i in s.intervals],[0,0])
    def test_uint32_overflow_and_partial_tail_preserve_prefix(self):
        for tail,status in [(bytes([128,128,128,128,16]),'invalid'),(bytes([2]),'partial')]:
            s,_=self.decode(bytes([2,4])+tail); self.assertEqual(s.status,status)
            self.assertEqual([(i.start,i.end,i.value) for i in s.intervals],[(0,4,0)])
    def test_zero_pc_advance_is_invalid(self):
        s,_=self.decode(bytes([2,0,0])); self.assertEqual(s.status,'invalid')
    def test_shared_byte_budget_failure_retains_rows(self):
        s,n=self.decode(bytes([2,4,2,4,0]),limits=RuntimeLimits(max_decode_bytes=3))
        self.assertEqual(len(s.intervals),1); self.assertFalse(s.completion); self.assertEqual(n,3)


class PCMetadataTests(unittest.TestCase):
    def fixture(self):
        b=bytearray(0x4000); b[0x801:0x804]=bytes([18,32,0]) # SP 8 throughout
        b[0x811:0x814]=bytes([2,32,0]); b[0x821:0x824]=bytes([22,32,0]) # file0 line10
        put(b,0x1900,'I',0); b[0x980:0x987]=b'main.go'
        b[0x987]=0
        fields={k:obs(v) for k,v in {'entryOff':0,'ftab.entryOff':0,'ftab.nextEntryOff':32,'ftab.funcoff':0x100,
            'pcsp':1,'pcfile':17,'pcln':33,'npcdata':4,'cuOffset':0,'nfuncdata':7,'args':8,'funcID':0,'flag':0}.items()}
        fn=FunctionRecord(0,'main.fn',0x2100,0x3000,0x4010,((0x3000,0x3010),(0x4000,0x4010)),fields=fields,validation='valid')
        put(b,0x212c,'4I',0,1,0,1); put(b,0x213c,'7I',0,32,64,0xffffffff,0xffffffff,96,128)
        put(b,0x2800,'iiB',1,8,0x81); put(b,0x2820,'iiB',1,8,0x01)
        put(b,0x2840,'Qiiii',1,-16,16,8,0x20)
        b[0x1860:0x1863]=bytes([0,8,255]); b[0x1880:0x1882]=bytes([0,1])
        sections=(TextSection(0,16,0x3000),TextSection(16,32,0x4000))
        md=ModuleRecord(0x1100,HeaderRecord(0x1700,1),text_sections=sections,validation='valid')
        m=module(ranges={'pctab':(0x1800,0x1840),'pclntable':(0x2000,0x2400),'gofunc':(0x2800,0x2900),
            'cutab':(0x1900,0x1904),'filetab':(0x1980,0x1990)},fields={'gofunc':obs(0x2800),'rodata':obs(0x2600)},slices={})
        m=replace(m,metadata=md)
        meta=MetadataReport('go1.26.10','complete',(ModuleResult(md,(fn,)),))
        return b,m,meta

    def test_lazy_independent_sp_source_text_sections_and_return_pc(self):
        b,m,meta=self.fixture()
        with memory_reader(b,gaps=((0x980,0x990),)) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records); self.assertEqual(r.budget.decode_bytes,0)
            result=lookup_pc(report,0x4004); self.assertEqual(result['logical_pc'],20)
            self.assertEqual(result['pcsp']['value'],8); self.assertEqual(result['pcln']['value'],10)
            self.assertIsNone(result['source_file']['value']); self.assertEqual(result['source_file']['status'],'partial')
            ret=lookup_pc(report,0x4004,return_pc=True)
            self.assertEqual((ret['raw_pc'],ret['lookup_pc'],ret['logical_pc']),(0x4004,0x4003,20))
            self.assertEqual(ret['pcsp']['value'],8)
            n=r.budget.decode_bytes; lookup_pc(report,0x4004); self.assertEqual(r.budget.decode_bytes,n)

    def test_variable_tables_begin_at_44_and_funcdata_sentinel(self):
        b,m,meta=self.fixture()
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records)
            fn=report.records[0x1100,0]
            self.assertEqual(fn.stream(1).intervals[0].value,8)
            self.assertEqual(fn.funcdata(0)['address'],0x2800)
            self.assertEqual(fn.funcdata(3)['status'],'absent'); self.assertEqual(fn.funcdata(7)['status'],'absent')
            self.assertEqual(fn.stream(4).status,'absent')

    def test_bad_npcdata_cannot_point_funcdata_outside_pclntable(self):
        b,m,meta=self.fixture(); old=meta.modules[0].functions[0]
        bad=replace(old,fields={**old.fields,'npcdata':obs(0xffffffff)})
        meta=replace(meta,modules=(ModuleResult(m.metadata,(bad,)),))
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records)
            fn=report.records[0x1100,0]
            self.assertEqual(fn.funcdata(0)['status'],'invalid')
            self.assertEqual(fn.stream('pcsp').intervals[0].value,8)

    def test_funcdata_address_and_payload_bounds(self):
        b,m,meta=self.fixture(); put(b,0x213c,'I',0x100)
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records)
            fn=report.records[0x1100,0]
            self.assertEqual(fn.funcdata(0)['status'],'invalid')
        put(b,0x213c,'I',0xf8)
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records)
            fn=report.records[0x1100,0]
            self.assertEqual(fn.stackmap(0,0)['status'],'invalid')

    def test_stackmap_stack_objects_arginfo_are_evidence_not_types(self):
        b,m,meta=self.fixture()
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records)
            fn=report.records[0x1100,0]
            sm=fn.stackmap(0,0); self.assertEqual(sm['pointer_slots'],(0,7)); self.assertTrue(sm['completion'])
            so=fn.stack_objects(); self.assertEqual(so['records'][0]['off'].value,-16)
            self.assertEqual(so['records'][0]['gcdata_address'],0x2620)
            ai=fn.arg_info(); self.assertEqual(ai['entries'],({'offset':0,'size':8},)); self.assertTrue(ai['completion'])
            self.assertNotIn('type',ai['entries'][0]); self.assertNotIn('name',ai['entries'][0])

    def test_negative_stackmap_counts_and_incomplete_arginfo(self):
        b,m,meta=self.fixture(); put(b,0x2800,'i',-1); b[0x1860:0x1863]=bytes([254,0,8])
        with memory_reader(b,gaps=((0x1863,0x1864),)) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']); self.assertIn((0x1100,0),report.records)
            fn=report.records[0x1100,0]
            self.assertEqual(fn.stackmap(0,0)['status'],'invalid')
            ai=fn.arg_info(); self.assertFalse(ai['completion']); self.assertIn({'offset':0,'size':8},ai['entries'])

    def test_arglive_bytes_are_exposed_without_liveness_claim(self):
        b,m,meta=self.fixture()
        with memory_reader(b) as r:
            fn=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
            self.assertTrue(hasattr(fn,'arg_live_info'))
            live=fn.arg_live_info(1,1)
            self.assertEqual(live['start_offset'],0); self.assertEqual(live['bits'],b'\x01'); self.assertTrue(live['completion'])
            self.assertNotIn('live',live)

    def test_cached_results_survive_reader_close(self):
        b,m,meta=self.fixture()
        with memory_reader(b) as r:
            fn=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
            stream=fn.stream('pcsp'); info=fn.arg_info()
        self.assertIs(fn.stream('pcsp'),stream); self.assertIs(fn.arg_info(),info)

    def test_raw_sp_and_adjusted_source_use_different_rows(self):
        b,m,meta=self.fixture(); b[0x801:0x806]=bytes([18,4,16,28,0]); b[0x821:0x826]=bytes([22,4,20,28,0])
        md=replace(m.metadata,text_sections=(TextSection(0,32,0x3000),))
        m=replace(m,metadata=md)
        original=meta.modules[0].functions[0]
        fn=replace(original,code_ranges=((0x3000,0x3020),),end_address_upper_bound=0x3020)
        meta=replace(meta,modules=(ModuleResult(md,(fn,)),))
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            q=lookup_pc(report,0x3004,return_pc=True)
            self.assertEqual(q['pcsp']['value'],16); self.assertEqual(q['pcln']['value'],10)
            self.assertEqual((q['logical_pc'],q['source_logical_pc'],q['sp_lookup_pc']),(4,3,0x3004))

    def test_return_pc_at_next_function_entry_selects_raw_function(self):
        b,m,meta=self.fixture(); orig=meta.modules[0].functions[0]
        first=replace(orig,fields={**orig.fields,'ftab.nextEntryOff':obs(16)},code_ranges=((0x3000,0x3010),))
        second=replace(orig,index=1,entry_address=0x4000,fields={**orig.fields,'ftab.entryOff':obs(16),'entryOff':obs(16)},code_ranges=((0x4000,0x4010),))
        meta=replace(meta,modules=(ModuleResult(m.metadata,(first,second)),))
        with memory_reader(b) as r:
            report=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            q=lookup_pc(report,0x4000,return_pc=True)
            self.assertEqual(q['function'],(0x1100,1)); self.assertEqual(q['lookup_pc'],0x4000)

    def test_invalid_name_preserves_structurally_associated_sp_and_funcdata(self):
        b,m,meta=self.fixture(); old=meta.modules[0].functions[0]
        fn=replace(old,name=None,validation='invalid',issues=('invalid name UTF-8',))
        meta=replace(meta,modules=(ModuleResult(m.metadata,(fn,)),))
        with memory_reader(b) as r:
            record=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
            self.assertEqual(record.query(4)['pcsp']['value'],8)
            self.assertEqual(record.funcdata(0)['address'],0x2800)

    def test_entry_mismatch_rejects_sp_and_funcdata_even_if_aggregate_valid(self):
        b,m,meta=self.fixture(); old=meta.modules[0].functions[0]
        fn=replace(old,fields={**old.fields,'entryOff':obs(4)},validation='valid')
        meta=replace(meta,modules=(ModuleResult(m.metadata,(fn,)),))
        with memory_reader(b) as r:
            record=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
            self.assertEqual(record.stream('pcsp').status,'invalid'); self.assertEqual(record.funcdata(0)['status'],'invalid')
            self.assertEqual(r.budget.decode_bytes,0)

    def test_direct_query_missing_logical_bounds_returns_partial(self):
        b,m,meta=self.fixture(); old=meta.modules[0].functions[0]
        for key in ('ftab.entryOff','ftab.nextEntryOff'):
            fn=replace(old,fields={**old.fields,key:obs(None)},validation='partial')
            broken=replace(meta,modules=(ModuleResult(m.metadata,(fn,)),))
            with memory_reader(b) as r:
                record=recover_pc_metadata(r,(m,),broken,_PROFILES['go1.26.10']).records[0x1100,0]
                q=record.query(4)
                self.assertIsNone(q['pcsp']['value']); self.assertEqual(q['pcsp']['status'],'partial')
                self.assertEqual(q['source_file']['status'],'partial')

    def test_stackobject_record_bound_keeps_native_count_and_cache_views(self):
        b,m,meta=self.fixture()
        put(b,0x2840,'Qiiiiiiii',2,-16,16,8,0x20,0,8,8,0x21)
        with memory_reader(b) as r:
            fn=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
            self.assertIn('max_records',__import__('inspect').signature(fn.stack_objects).parameters)
            small=fn.stack_objects(max_records=1)
            self.assertEqual(small['count'],2); self.assertEqual(len(small['records']),1)
            self.assertFalse(small['completion']); self.assertEqual(small['status'],'partial')
            before=r.budget.decode_bytes
            self.assertIs(fn.stack_objects(max_records=1),small); self.assertEqual(r.budget.decode_bytes,before)
            complete=fn.stack_objects(max_records=2)
            self.assertTrue(complete['completion']); self.assertEqual(len(complete['records']),2)
            before=r.budget.decode_bytes
            self.assertIs(fn.stack_objects(),complete); self.assertEqual(r.budget.decode_bytes,before)
            self.assertIs(fn.stack_objects(max_records=1),small)
            zero=fn.stack_objects(max_records=0)
            self.assertEqual(zero['count'],2); self.assertEqual(zero['records'],()); self.assertFalse(zero['completion'])
            self.assertEqual(r.budget.decode_bytes,before)
        self.assertIs(fn.stack_objects(),complete)
        self.assertIs(fn.stack_objects(max_records=1),small)

    def test_stackobject_record_bound_rejects_bool_negative_and_overflow(self):
        b,m,meta=self.fixture()
        with memory_reader(b) as r:
            fn=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
            self.assertIn('max_records',__import__('inspect').signature(fn.stack_objects).parameters)
            fn.stack_objects(max_records=1)
            before=r.budget.decode_bytes
            for bound in (True,False,-1,1.5,1<<64):
                result=fn.stack_objects(max_records=bound)
                self.assertEqual(result['status'],'invalid'); self.assertFalse(result['completion'])
                self.assertEqual(result['records'],())
            self.assertEqual(r.budget.decode_bytes,before)

if __name__=='__main__': unittest.main()
