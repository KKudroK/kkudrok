"""Root locations are evidence, never an implicit pointee type or GC census."""
import unittest
from dataclasses import replace
try:
    from go_runtime_analyzer.runtime_state import roots
except ImportError:
    roots = None
from go_runtime_analyzer.runtime_state.models import (GoroutineReport, GoroutineRecord, PCMetadata,
    HeapReport, TypeCatalog, TypeRecord, RootReport, RuntimeLimits)
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from go_runtime_analyzer.runtime_state.pcdata import recover_pc_metadata
from tests.go_runtime.test_runtime_types import memory_reader, module, put, obs
from tests.go_runtime import test_runtime_pcdata as pc_fixture


class RootTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(roots, 'root recovery module must exist')

    def globals(self, program, n=3, mask=b'\x05', words=3, gaps=(), limits=None):
        b=bytearray(0x4000); b[0x800:0x800+len(program)]=program
        b[0x900:0x900+len(mask)]=mask
        put(b,0x3000,'3Q',0x4000,0,0x4800)
        m=module(ranges={'data':(0x3000,0x3000+8*words),'bss':(0x3100,0x3100)},
            fields={'gcdata':obs(0x1800),'gcdatamask.n':obs(n),'gcdatamask.bytedata':obs(0x1900),
                    'gcbss':obs(0x1810),'gcbssmask.n':obs(0),'gcbssmask.bytedata':obs(0)})
        b[0x810]=0
        with memory_reader(b,gaps,limits) as r:
            report=roots.recover_roots(r,(m,),GoroutineReport(completion=True),PCMetadata(),_PROFILES['go1.26.10'])
            return report,r.budget

    def test_program_literal_repeat_suffix_and_extended_vectors(self):
        vectors=[('030500',3,(1,0,1)),('0305830200',9,(1,0,1)*3),
                 ('030580030200',9,(1,0,1)*3),('08a5840200',16,tuple((0xa5aa>>(8*(1-i//8)+i%8))&1 for i in range(16)))]
        for raw,n,want in vectors:
            with self.subTest(raw=raw):
                b=bytearray(0x4000); data=bytes.fromhex(raw); b[0x800:0x800+len(data)]=data
                with memory_reader(b) as r:
                    result=roots.decode_gc_program(r,module(),0x1800,n)
                self.assertEqual(result['bits'],want); self.assertTrue(result['completion'])

    def test_program_overflow_missing_and_nogrowth_are_bounded(self):
        for raw in ('810100','80000100','010181ffffffffffffffffff0200'):
            b=bytearray(0x4000); data=bytes.fromhex(raw); b[0x800:0x800+len(data)]=data
            with memory_reader(b) as r:
                result=roots.decode_gc_program(r,module(),0x1800,100)
            self.assertEqual(result['status'],'invalid')
        b=bytearray(0x4000); b[0x800:0x816]=b'\x01\x01'+b'\x81\x00'*10
        with memory_reader(b,limits=RuntimeLimits(max_collection_elements=3)) as r:
            result=roots.decode_gc_program(r,module(),0x1800,10)
            self.assertLessEqual(r.budget.decode_bytes,6)
        self.assertEqual(result['bits'],(1,)); self.assertFalse(result['completion'])
        with memory_reader(b,gaps=((0x802,0x803),)) as r:
            result=roots.decode_gc_program(r,module(),0x1800,10)
        self.assertEqual(result['bits'],(1,)); self.assertFalse(result['completion'])

    def test_global_independent_masks_meaningful_bits_conflict_and_short(self):
        report,_=self.globals(b'\x03\x05\x00',mask=b'\xfd')
        region=report.regions[0]; self.assertEqual(region['comparison']['matched_prefix'],3)
        self.assertEqual(region['comparison']['conflicts'],()); self.assertTrue(region['completion'])
        report,_=self.globals(b'\x03\x05\x00',mask=b'\x01',n=2,words=4)
        region=report.regions[0]; self.assertTrue(region['comparison']['count_mismatch'])
        self.assertFalse(region['completion']); self.assertEqual(region['program']['bits'],(1,0,1))
        report,_=self.globals(b'\x03\x05\x00',mask=b'\x01')
        self.assertEqual(report.regions[0]['comparison']['conflicts'],(2,))
        self.assertEqual(len(report.records),3) # two program slots, one independent mask slot

    def test_nil_missing_slot_missing_target_and_independent_sources(self):
        report,_=self.globals(b'\x03\x07\x00',mask=b'\x07',gaps=((0x2008,0x2010),(0x3000,0x3001)))
        first=report.records[:3]
        self.assertEqual([r['value'] for r in first],[0x4000,None,0x4800])
        self.assertEqual(first[0]['target_status'],'missing'); self.assertEqual(first[1]['status'],'missing')
        report,_=self.globals(b'\x03\x07\x00',mask=b'\x07')
        self.assertEqual(report.records[1]['target_status'],'nil'); self.assertEqual(report.records[1]['value'],0)
        report,_=self.globals(b'\x03\x05\x00',gaps=((0x800,0x801),))
        self.assertEqual(len(report.records),2); self.assertTrue(all(r['basis']==('runtime_mask',) for r in report.records))
        report,_=self.globals(b'\x03\x05\x00',gaps=((0x900,0x901),))
        self.assertEqual(len(report.records),2); self.assertTrue(all(r['basis']==('gc_program',) for r in report.records))

    def stack_fixture(self):
        b,m,meta=pc_fixture.PCMetadataTests().fixture()
        m=replace(m,fields={**m.fields,'epclntab':obs(0x2900)})
        put(b,0x2800,'iiB',1,2,2); put(b,0x2820,'iiB',1,3,5)
        put(b,0x2840,'Qiiii',1,-16,16,8,0x20); b[0x1620]=1
        # StackMapIndex -1, UnsafePoint -1; ArgLiveIndex +3.
        b[0x830:0x833]=bytes([0,32,0]); b[0x838:0x83b]=bytes([8,32,0])
        put(b,0x212c,'4I',48,48,0,56)
        b[0x1860:0x1865]=bytes([16,8,255,0,0]); b[0x1880:0x1884]=bytes([16,0xaa,0xbb,1])
        put(b,0x3008,'Q',0x4100); put(b,0x3018,'Q',0x4200); put(b,0x3038,'Q',0)
        put(b,0x3010,'Q',0x4300); put(b,0x3040,'Q',0x4400)
        frame=dict(function=(0x1100,0),sp=0x3000,fp=0x3030,argp=0x3030,varp=0x3020,
            raw_pc=0x3004,lookup_pc=0x3003,source_logical_pc=3,stackmap_pc=0x3003,
            stackmap_logical_pc=3,stackmap_policy='continuation_minus_one',flag=0,funcID=0)
        g=GoroutineRecord(0x1500,frames=(frame,),context_source='g.sched',
            native_fields={'stack.lo':obs(0x3000),'stack.hi':obs(0x3800),'asyncSafePoint':obs(0)})
        return b,m,meta,g

    def test_stack_geometry_and_stackobjects_are_unproven_candidates(self):
        b,m,meta,g=self.stack_fixture()
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual([(x['kind'],x['slot_address']) for x in report.records],
            [('stack_local',0x3008),('stack_local',0x3018),('stack_arg',0x3038)])
        candidate=next(c for c in report.candidates if c['kind']=='stack_object')
        self.assertEqual(candidate['address'],0x3010); self.assertEqual(candidate['reachability'],'unproven')
        self.assertEqual(candidate['pointer_slots'][0]['value'],0x4300)
        self.assertEqual(roots.object_seeds(TypeCatalog(),HeapReport(),report),())

    def test_unsupported_running_async_missing_map_and_outside_stack(self):
        b,m,meta,g=self.stack_fixture()
        for change in ({'stackmap_policy':'unsupported'},{'argp':0x3800},{'stackmap_logical_pc':None}):
            bad=replace(g,frames=({**g.frames[0],**change},))
            with memory_reader(b) as r:
                pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
                report=roots.recover_roots(r,(),GoroutineReport(records=(bad,)),pc,_PROFILES['go1.26.10'])
            self.assertFalse(report.completion)
            if 'argp' not in change: self.assertEqual(report.records,())
        bad=replace(g,native_fields={**g.native_fields,'asyncSafePoint':obs(1)})
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(bad,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual(report.records,())

    def test_reserved_arginfo_rejected_before_consumer_read(self):
        for opcode in range(0xf0,0xfb):
            b,m,meta,g=self.stack_fixture(); b[0x1860:0x1863]=bytes([opcode,8,255])
            with memory_reader(b) as r:
                fn=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10']).records[0x1100,0]
                info=fn.arg_info()
            self.assertEqual(info['status'],'invalid'); self.assertEqual(info['entries'],())

    def test_receiver_live_spill_is_conditional_and_rejects_stale_wrappers_ambiguous(self):
        b,m,meta,g=self.stack_fixture(); old=meta.modules[0].functions[0]
        from go_runtime_analyzer.runtime_metadata.models import ModuleResult
        meta=replace(meta,modules=(ModuleResult(m.metadata,(replace(old,name='main.(*Thing).Run'),)),))
        typ=TypeRecord(0x1100,0x2200,'main.Thing',25,16,status='valid')
        for name,live,want in [('main.(*Thing).Run',1,True),('main.(*Thing).Run',0,False),
                               ('main.(*Thing).Run-fm',1,False),('main.(*Thing).Run.func1',1,False),
                               ('main.(*Thing[go.shape.int]).Run',1,False)]:
            changed=replace(meta,modules=(ModuleResult(m.metadata,(replace(old,name=name),)),))
            b[0x1883]=live
            with memory_reader(b) as r:
                pc=recover_pc_metadata(r,(m,),changed,_PROFILES['go1.26.10'])
                report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
            seeds=roots.object_seeds(TypeCatalog(records={typ.id:typ}),HeapReport(),report)
            self.assertEqual(bool(seeds),want,name)
            if seeds:
                self.assertEqual(seeds[0].address,0x4400); self.assertEqual(seeds[0].status,'candidate')
                duplicate=replace(typ,address=0x2300)
                self.assertEqual(roots.object_seeds(TypeCatalog(records={typ.id:typ,duplicate.id:duplicate}),HeapReport(),report),())

    def test_heap_seed_requires_association_occupancy_initialized_and_exact_element(self):
        typ=TypeRecord(0x1100,0x2200,'main.T',25,16,status='valid')
        a=dict(payload_address=0x4008,payload_size=1144,object_size=16,type_id=typ.id,
               type_status='associated',occupancy='occupied',initialization='initialized',
               membership_status='candidate',type_basis='malloc_header',evidence=())
        cat=TypeCatalog(records={typ.id:typ})
        seeds=roots.object_seeds(cat,HeapReport(allocations=(a,)),RootReport())
        self.assertEqual([(s.address,s.extent,s.status) for s in seeds],[(0x4008,16,'candidate')])
        for change in ({'type_status':'unknown'},{'occupancy':'free'},{'initialization':'unproven'},
                       {'initialization':'unknown','raw_initialized':True},{'object_size':1144}):
            self.assertEqual(roots.object_seeds(cat,HeapReport(allocations=({**a,**change},)),RootReport()),())

    def test_stackobject_missing_child_keeps_map_roots_and_report_partial(self):
        b,m,meta,g=self.stack_fixture()
        # The stale stack-object pointer alone targets an uncaptured byte.
        g=replace(g,completion=True)
        with memory_reader(b,gaps=((0x3300,0x3301),)) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,),completion=True),pc,_PROFILES['go1.26.10'])
        self.assertEqual(len(report.records),3)
        self.assertFalse(report.candidates[0]['completion'])
        self.assertFalse(report.completion)

    def test_gc_program_long_repeat_partial_literal_and_global_slot_limit(self):
        b=bytearray(0x4000)
        data=bytes.fromhex('4101000000000000000180410100')
        b[0x800:0x800+len(data)]=data
        with memory_reader(b) as r:
            result=roots.decode_gc_program(r,module(),0x1800,130)
        self.assertEqual(tuple(i for i,v in enumerate(result['bits']) if v),(0,64,65,129))
        self.assertTrue(result['completion'])
        b[0x800:0x804]=bytes.fromhex('1001ff00')
        with memory_reader(b,gaps=((0x802,0x803),)) as r:
            result=roots.decode_gc_program(r,module(),0x1800,16)
        self.assertEqual(result['bits'],(1,0,0,0,0,0,0,0)); self.assertFalse(result['completion'])
        b[0x800:0x806]=bytes.fromhex('010181e70700')
        with memory_reader(b,limits=RuntimeLimits(max_slots=3)) as r:
            result=roots.decode_gc_program(r,module(),0x1800,1000)
        self.assertEqual(result['bits'],(1,)); self.assertEqual(result['status'],'partial')
        report,budget=self.globals(bytes.fromhex('030500'),limits=RuntimeLimits(max_slots=3))
        self.assertEqual(budget.slots,3); self.assertEqual(len(report.records),2)
        self.assertFalse(report.completion)

    def test_entry_zero_map_missing_map_unsafe_and_unmapped_words(self):
        b,m,meta,g=self.stack_fixture()
        put(b,0x2800,'ii',1,0); put(b,0x2820,'ii',1,0)
        frame={**g.frames[0],'raw_pc':0x3000,'lookup_pc':0x3000,'source_logical_pc':0,
               'stackmap_pc':0x3000,'stackmap_logical_pc':0,'stackmap_policy':'entry_index_zero'}
        g=replace(g,frames=(frame,))
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,),completion=True),pc,_PROFILES['go1.26.10'])
        self.assertEqual(report.records,())
        self.assertFalse(any('stack map' in i for i in report.issues))
        # Map-less words and an unsafe point must never become pointer roots.
        put(b,0x213c,'I',0xffffffff)
        b[0x830:0x833]=bytes([1,32,0]) # UnsafePoint -2
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual(report.records,()); self.assertFalse(report.completion)

    def test_stackobject_bitmap_missing_prefix_unsigned_offset_and_argument_origin(self):
        b,m,meta,g=self.stack_fixture()
        # Two candidate records, one local and one argument object.
        put(b,0x2840,'Qiiiiiiii',2,-16,16,8,0x20,0,8,8,0x21)
        b[0x1621]=1
        with memory_reader(b,gaps=((0x1620,0x1621),)) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual([c['address'] for c in report.candidates],[0x3010,0x3030])
        self.assertEqual(report.candidates[0]['pointer_slots'],())
        self.assertEqual(len(report.candidates[1]['pointer_slots']),1)
        put(b,0x2854,'I',0x80000000) # unsigned gcdataoff, must not sign-extend
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual([c['address'] for c in report.candidates],[0x3030])
        self.assertEqual(len(report.records),3)

    def test_root_only_or_interior_pointer_never_creates_a_typed_seed(self):
        typ=TypeRecord(0x1100,0x2200,'main.T',25,16,status='valid')
        root=RootReport(records=({'kind':'global_data','value':0x4009,'slot_address':0x3000},))
        cat=TypeCatalog(records={typ.id:typ})
        self.assertEqual(roots.object_seeds(cat,HeapReport(),root),())
        a=dict(payload_address=0x4008,payload_size=32,object_size=16,type_id=typ.id,
               type_status='associated',occupancy='occupied',initialization='initialized',type_basis='largeType')
        seeds=roots.object_seeds(cat,HeapReport(allocations=(a,)),root)
        self.assertNotIn('exact_root_payload_pointer',seeds[0].basis)
        self.assertEqual(seeds[0].extent,16)

    def test_zero_size_receiver_descriptor_needs_no_target_payload_byte(self):
        typ=TypeRecord(0x1100,0x2200,'main.Empty',25,0,status='valid')
        root=dict(kind='receiver_spill',role_status='hypothesis',receiver_type_name='main.Empty',
                  value=0x900000,target_status='missing',status='candidate')
        seeds=roots.object_seeds(TypeCatalog(records={typ.id:typ}),HeapReport(),RootReport(candidates=(root,)))
        self.assertEqual([(s.address,s.extent,s.status) for s in seeds],[(0x900000,0,'candidate')])

    def test_stackobject_owner_record_requires_epclntab_association(self):
        b,m,meta,g=self.stack_fixture()
        m=replace(m,fields={**m.fields,'epclntab':obs(0x2848)})
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual(len(report.records),3)
        self.assertEqual(report.candidates,())
        self.assertFalse(report.completion)

    def test_stackobject_direct_bitmap_exceeds_type_threshold_and_is_budgeted(self):
        b,m,meta,g=self.stack_fixture()
        put(b,0x2840,'Qiiii',1,-1536,1536,1536,0x20)
        b[0x1620:0x1638]=b'\x01'+bytes(23)
        put(b,0x3000,'Q',0x4400)
        g=replace(g,frames=({**g.frames[0],'fp':0x3610,'argp':0x3610,'varp':0x3600},))
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.27.3'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.27.3'])
        self.assertTrue(report.candidates, 'legitimate direct bitmap must produce a candidate')
        obj=next(c for c in report.candidates if c['kind']=='stack_object')
        self.assertEqual(obj['extent'],1536); self.assertEqual(obj['pointer_slots'][0]['value'],0x4400)
        with memory_reader(b,limits=RuntimeLimits(max_slots=10)) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.27.3'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.27.3'])
            self.assertLessEqual(r.budget.slots,10)
        self.assertEqual(report.candidates,()); self.assertFalse(report.completion)

    def test_subword_static_args_do_not_create_pointer_area(self):
        b,m,meta,g=self.stack_fixture()
        from go_runtime_analyzer.runtime_metadata.models import ModuleResult
        old=meta.modules[0].functions[0]
        meta=replace(meta,modules=(ModuleResult(m.metadata,(replace(old,fields={**old.fields,'args':obs(4)}),)),))
        with memory_reader(b) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            report=roots.recover_roots(r,(),GoroutineReport(records=(g,)),pc,_PROFILES['go1.26.10'])
        self.assertEqual([r['kind'] for r in report.records],['stack_local','stack_local'])

    def test_named_scalar_receiver_remains_a_conditional_seed(self):
        typ=TypeRecord(0x1100,0x2200,'main.Counter',2,8,status='valid')
        root=dict(kind='receiver_spill',role_status='hypothesis',receiver_type_name='main.Counter',
                  value=0x4000,target_status='captured',status='candidate')
        seeds=roots.object_seeds(TypeCatalog(records={typ.id:typ}),HeapReport(),RootReport(candidates=(root,)))
        self.assertEqual([(s.type_id,s.extent,s.status) for s in seeds],[(typ.id,8,'candidate')])

    def stack_object_tables(self, count=256):
        b,m,meta,g=self.stack_fixture(); b.extend(bytes(0x8000-len(b)))
        from go_runtime_analyzer.runtime_metadata.models import ModuleResult
        native=replace(m.metadata,header=replace(m.metadata.header,nfunc=2))
        m=replace(m,metadata=native,ranges={**m.ranges,'gofunc':(0x2800,0x7200)},
                  fields={**m.fields,'epclntab':obs(0x7200)})
        old=meta.modules[0].functions[0]
        first=replace(old,end_address_upper_bound=0x3010,code_ranges=((0x3000,0x3010),),
                      fields={**old.fields,'ftab.nextEntryOff':obs(16)})
        second=replace(first,index=1,metadata_address=0x2200,entry_address=0x4000,
                       end_address_upper_bound=0x4010,code_ranges=((0x4000,0x4010),),
                       fields={**first.fields,'entryOff':obs(16),'ftab.entryOff':obs(16),
                               'ftab.nextEntryOff':obs(32),'ftab.funcoff':obs(0x200)})
        meta=replace(meta,modules=(ModuleResult(native,(first,second)),))
        put(b,0x2144,'I',0x2800); put(b,0x2244,'I',0x3900)
        for at in (0x5000,0x6100):
            put(b,at,'Q',count)
            for i in range(count): put(b,at+8+16*i,'iiiI',-16,16,8,0x20)
        return b,m,meta

    def test_exhausted_candidates_prevent_row_parsing_across_functions(self):
        b,m,meta=self.stack_object_tables()
        with memory_reader(b,limits=RuntimeLimits(max_candidates=1)) as r:
            self.assertTrue(r.budget.consume('candidates',1))
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            for fn in pc.records.values():
                before=r.budget.decode_bytes
                candidates,issues=roots._stack_objects(r,fn,(0x3000,0x3800),0x3000,0x3020,0x3030,8,{})
                self.assertEqual(candidates,[]); self.assertTrue(issues)
                self.assertEqual(r.budget.decode_bytes,before)
                self.assertFalse(any(v.get('records') for k,v in fn._payloads.items() if k[0]=='stack_objects'))
            self.assertEqual(r.budget.candidates,1)

    def test_one_remaining_candidate_admits_only_one_native_record(self):
        b,m,meta=self.stack_object_tables()
        with memory_reader(b,limits=RuntimeLimits(max_candidates=1)) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            first,second=(pc.records[0x1100,i] for i in (0,1))
            candidates,issues=roots._stack_objects(r,first,(0x3000,0x3800),0x3000,0x3020,0x3030,8,{})
            self.assertEqual(len(candidates),1); self.assertTrue(issues)
            cached=[v for k,v in first._payloads.items() if k[0]=='stack_objects']
            self.assertEqual(max(len(v['records']) for v in cached),1)
            self.assertEqual(cached[0]['count'],256); self.assertFalse(cached[0]['completion'])
            self.assertLess(r.budget.decode_bytes,64)
            before=r.budget.decode_bytes
            candidates,issues=roots._stack_objects(r,second,(0x3000,0x3800),0x3000,0x3020,0x3030,8,{})
            self.assertEqual(candidates,[]); self.assertEqual(r.budget.decode_bytes,before)
            self.assertEqual(r.budget.candidates,1)

    def test_invalid_admitted_record_still_consumes_shared_attempt(self):
        b,m,meta=self.stack_object_tables()
        put(b,0x500c,'i',-1) # invalid first record size
        with memory_reader(b,limits=RuntimeLimits(max_candidates=1)) as r:
            pc=recover_pc_metadata(r,(m,),meta,_PROFILES['go1.26.10'])
            first,second=(pc.records[0x1100,i] for i in (0,1))
            candidates,issues=roots._stack_objects(r,first,(0x3000,0x3800),0x3000,0x3020,0x3030,8,{})
            self.assertEqual(candidates,[]); self.assertTrue(issues)
            self.assertEqual(r.budget.candidates,1)
            self.assertEqual(max(len(v['records']) for k,v in first._payloads.items() if k[0]=='stack_objects'),1)
            before=r.budget.decode_bytes
            candidates,issues=roots._stack_objects(r,second,(0x3000,0x3800),0x3000,0x3020,0x3030,8,{})
            self.assertEqual(candidates,[]); self.assertEqual(r.budget.decode_bytes,before)

if __name__=='__main__': unittest.main()
