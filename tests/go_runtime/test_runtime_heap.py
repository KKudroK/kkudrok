"""Exact-source literal span bytes; no production layout-driven fixture writer."""
import unittest
from dataclasses import replace
from go_runtime_analyzer.runtime_state.models import RuntimeModule, TypeRecord, TypeCatalog, RuntimeLimits, RuntimeStateReport
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from tests.go_runtime.test_runtime_types import memory_reader, put, obs
from go_runtime_analyzer.runtime_state.discovery import discover_allspans
from go_runtime_analyzer.runtime_state.heap import recover_heap


def fixture(version='go1.26.10', *, n=2):
    b=bytearray(0x40000)
    put(b,0x13ff8,'I',2); put(b,0x14000,'Qqq',0x18000,n,n)
    put(b,0x18000,'QQ',0x19000,0x19100)
    # Header allocation: class33, seven 1152-byte slots, third allocation new.
    put(b,0x19018,'QQ',0x20000,1)
    put(b,0x19030,'HHH',3,7,2)
    put(b,0x19040,'QQ',0x17000,0x17008)
    put(b,0x19058,'I',5); put(b,0x19060,'HBBBBH',3,66,1,0,0,0)
    put(b,0x19068,'QQ',1152,0x21f80)
    b[0x16000]=3
    put(b,0x20480,'Q',0x16000)
    # Large scanned allocation, zero frontiers but allocation bit set.
    put(b,0x19118,'QQ',0x24000,5)
    put(b,0x19130,'HHH',0,1,0)
    put(b,0x19140,'QQ',0x17010,0x17018)
    put(b,0x19158,'I',2); put(b,0x19160,'HBBBBH',1,0,1,0,0,0)
    put(b,0x19168,'QQ',40960,0x2e000); put(b,0x19198,'Q',0x16100)
    b[0x16010]=1
    m=RuntimeModule(0x1100,ranges={'noptrbss':(0x13ff8,0x14018),'bss':(0x3000,0x1b000),'types':(0x16000,0x16800),'image_readable:0':(0x1000,0x41000)},checks={'selected_image':'pass'})
    ts=TypeCatalog({(0x1100,0x16000):TypeRecord(0x1100,0x16000,'main.HeaderRoot',25,1048,{'PtrBytes':obs(16)},status='valid'),
                    (0x1100,0x16100):TypeRecord(0x1100,0x16100,'main.LargeRoot',25,32976,{'PtrBytes':obs(16)},status='valid')})
    return b,m,ts


def catalog(b,m,ts,version='go1.26.10',gaps=(),limits=None):
    with memory_reader(b,gaps,limits) as reader:
        return recover_heap(reader,(m,),ts,_PROFILES[version])


class HeapTests(unittest.TestCase):
    def test_exact_header_and_large_paths_both_versions(self):
        for version in ('go1.26.10','go1.27.3'):
            b,m,ts=fixture(version); h=catalog(b,m,ts,version)
            self.assertEqual(len(h.spans),2)
            slots={(s['span_address'],s['index']):s for s in h.allocations}
            self.assertIn((0x19000,1),slots); self.assertIn((0x19100,0),slots)
            header,large=slots[0x19000,1],slots[0x19100,0]
            self.assertEqual((header['address'],header['payload_address'],header['payload_size'],header['slot_extent']),(0x20480,0x20488,1144,1152))
            self.assertEqual((header['type_id'],header['object_size'],header['initialization']),((0x1100,0x16000),1048,'initialized'))
            self.assertEqual((large['payload_size'],large['slot_extent'],large['object_size']),(40960,40960,32976))
            self.assertEqual((large['occupancy'],large['initialization'],large['initialization_basis']),('occupied','initialized','largeType'))
            self.assertEqual(large['gc_mark'],False); self.assertEqual(large['gc_liveness'],'unknown')
            self.assertEqual(large['type_id'],(0x1100,0x16100))
            self.assertFalse(h.completion); self.assertEqual(h.candidates[0].membership_status,'candidate')
    def test_large_scan_frontier_is_not_payload_publication_with_nil_or_missing_type(self):
        for version in ('go1.26.10','go1.27.3'):
            for missing in (False,True):
                for bit in (False,True):
                    with self.subTest(version=version,missing=missing,bit=bit):
                        b,m,ts=fixture(version); put(b,0x19130,'HHH',1,1,1)
                        put(b,0x19198,'Q',0); b[0x16010]=int(bit)
                        h=catalog(b,m,ts,version,gaps=((0x18198,0x181a0),) if missing else ())
                        slot=next(s for s in h.allocations if s['span_address']==0x19100)
                        self.assertEqual(slot['occupancy'],'occupied')
                        self.assertEqual(slot['raw_initialized'],True); self.assertEqual(slot['alloc_bit'],bit)
                        self.assertEqual(slot['initialization'],'unknown' if missing else 'unproven')
                        self.assertEqual(slot['initialization_basis'],'largeType')
                        self.assertEqual(slot['type_status'],'missing' if missing else 'nil')
                        self.assertIsNone(slot['type_id']); self.assertEqual(slot['gc_liveness'],'unknown')

    def test_large_alloc_bit_is_not_payload_publication_with_nil_or_missing_type(self):
        for version in ('go1.26.10','go1.27.3'):
            for missing in (False,True):
                with self.subTest(version=version,missing=missing):
                    b,m,ts=fixture(version); put(b,0x19198,'Q',0)
                    h=catalog(b,m,ts,version,gaps=((0x18198,0x181a0),) if missing else ())
                    slot=next(s for s in h.allocations if s['span_address']==0x19100)
                    self.assertEqual(slot['occupancy'],'occupied'); self.assertTrue(slot['raw_initialized'])
                    self.assertEqual(slot['alloc_bit'],True)
                    self.assertEqual(slot['initialization'],'unknown' if missing else 'unproven')
                    self.assertEqual(slot['initialization_basis'],'largeType')

    def test_large_noscan_has_no_payload_publication_witness(self):
        for version in ('go1.26.10','go1.27.3'):
            for bit in (False,True):
                with self.subTest(version=version,bit=bit):
                    b,m,ts=fixture(version); put(b,0x19130,'HHH',1,1,1)
                    put(b,0x19162,'B',1); put(b,0x19198,'Q',0); b[0x16010]=int(bit)
                    h=catalog(b,m,ts,version); slot=next(s for s in h.allocations if s['span_address']==0x19100)
                    self.assertEqual(slot['occupancy'],'occupied'); self.assertTrue(slot['raw_initialized'])
                    self.assertEqual(slot['initialization'],'unproven')
                    self.assertEqual(slot['initialization_basis'],'no_publication_witness')
                    self.assertIsNone(slot['type_id']); self.assertEqual(slot['gc_liveness'],'unknown')

    def test_frontier_new_slot_does_not_gain_type(self):
        b,m,ts=fixture(); put(b,0x20900,'Q',0x16000)
        h=catalog(b,m,ts); slots={s['index']:s for s in h.allocations if s['span_address']==0x19000}
        self.assertIn(2,slots); self.assertIn(3,slots)
        self.assertEqual(slots[2]['occupancy'],'occupied'); self.assertEqual(slots[2]['initialization'],'unproven')
        self.assertIsNone(slots[2]['type_id']); self.assertEqual(slots[3]['occupancy'],'free')
    def test_bitmap_gap_preserves_frontiers_and_neighbor(self):
        b,m,ts=fixture(); h=catalog(b,m,ts,gaps=((0x16000,0x16001),))
        slots={s['index']:s for s in h.allocations if s['span_address']==0x19000}
        self.assertIn(0,slots); self.assertIn(1,slots); self.assertIn(3,slots)
        self.assertEqual(slots[0]['occupancy'],'occupied'); self.assertEqual(slots[1]['initialization'],'initialized')
        self.assertEqual(slots[3]['occupancy'],'unknown'); self.assertIn('bitmap',repr(h.issues)+repr(h.spans))
        self.assertTrue(any(s['span_address']==0x19100 for s in h.allocations))
    def test_count_conflict_keeps_raw_but_withholds_claims(self):
        b,m,ts=fixture(); put(b,0x19060,'H',4); h=catalog(b,m,ts)
        slots=[s for s in h.allocations if s['span_address']==0x19000]
        self.assertTrue(slots); self.assertTrue(all(s['occupancy']=='unknown' for s in slots))
        self.assertEqual(slots[0]['raw_occupied'],True); self.assertIn('counter',repr(h.spans))
    def test_sweep_states_are_separate_and_unstable_types_withheld(self):
        for gen,state in ((0,'unswept'),(1,'sweeping'),(2,'swept'),(3,'cached_unswept'),(5,'cached_swept'),(8,'unknown')):
            b,m,ts=fixture(); put(b,0x19158,'I',gen); h=catalog(b,m,ts)
            slots=[s for s in h.allocations if s['span_address']==0x19100]; self.assertTrue(slots)
            self.assertEqual(slots[0]['sweep_state'],state)
            if state not in ('swept','cached_swept'): self.assertIsNone(slots[0]['type_id']); self.assertEqual(slots[0]['initialization'],'unknown')
    def test_noscan_tiny_and_small_do_not_guess_types(self):
        for cls,size,count in ((5,16,504),(3,8,1024),(52,512,15)):
            b,m,ts=fixture(n=1); put(b,0x19032,'H',count); put(b,0x19060,'HBB',1,cls,1)
            put(b,0x19030,'HHH',1,count,1); put(b,0x19068,'QQ',size,0x20000+size*count); b[0x16000]=0
            h=catalog(b,m,ts); self.assertTrue(h.allocations)
            self.assertTrue(all(s['type_id'] is None for s in h.allocations))
            self.assertEqual(h.allocations[0]['object_kind'],'tiny_block' if cls==5 else 'untyped_slot')
    def test_malformed_geometry_rejected_without_losing_valid_span(self):
        for at,fmt,value in ((0x19018,'Q',0x20001),(0x19020,'Q',0),(0x19032,'H',8),(0x19034,'H',4),(0x19062,'B',250),(0x19068,'Q',1144),(0x19070,'Q',0x21000),(0x19040,'Q',0xffffffffffffffff)):
            b,m,ts=fixture(); put(b,at,fmt,value); h=catalog(b,m,ts)
            self.assertTrue(any(s['address']==0x19000 and s['status']=='invalid' for s in h.spans),hex(at))
            self.assertFalse(any(s['span_address']==0x19000 for s in h.allocations),hex(at))
            self.assertTrue(any(s['span_address']==0x19100 for s in h.allocations),hex(at))
    def test_span_overlap_invalidates_both_owners(self):
        b,m,ts=fixture(); put(b,0x19118,'Q',0x20000); put(b,0x19170,'Q',0x2a000); h=catalog(b,m,ts)
        self.assertEqual(len(h.spans),2); self.assertFalse(h.allocations); self.assertIn('overlap',repr(h.spans))
    def test_missing_optional_field_keeps_geometry_and_slot_prefix(self):
        b,m,ts=fixture(); h=catalog(b,m,ts,gaps=((0x18098,0x180a0),))
        self.assertTrue(any(s['span_address']==0x19000 for s in h.allocations)); self.assertFalse(h.candidates[0].completion)
    def test_missing_array_prefix_and_span_limit_keep_records(self):
        b,m,ts=fixture(); put(b,0x18000,'QQQQ',0,0,0,0x19000); put(b,0x14008,'qq',4,4)
        h=catalog(b,m,ts,gaps=((0x17000,0x17018),))
        self.assertTrue(any(s['address']==0x19000 for s in h.spans)); self.assertEqual(len(h.candidates[0].records),4)
        self.assertIsNone(h.candidates[0].records[0]['pointer'].value)
        b,m,ts=fixture(); h=catalog(b,m,ts,limits=RuntimeLimits(max_spans=1))
        self.assertEqual(h.candidates[0].length.value,2); self.assertEqual(len(h.spans),1); self.assertFalse(h.candidates[0].completion)
    def test_ambiguous_headers_preserve_identity(self):
        b,m,ts=fixture(); put(b,0x14100,'Qqq',0x18000,2,2); put(b,0x140f8,'I',2)
        m=replace(m,ranges={**m.ranges,'data':(0x140f8,0x14118)})
        h=catalog(b,m,ts); self.assertEqual(len(h.candidates),2)
        self.assertTrue(all(c.membership_status=='ambiguous' for c in h.candidates))
        self.assertEqual(len(h.spans),2); self.assertEqual(set(h.allocations[0]['candidate_headers']),{0x14000,0x14100})
    def test_types_require_unique_valid_pointer_bearing_descriptor_within_payload(self):
        for change in ('oversize','noscan','invalid','ambiguous'):
            b,m,ts=fixture(); records=dict(ts.records); t=records[0x1100,0x16000]
            if change=='oversize': t=replace(t,size=2000)
            if change=='noscan': t=replace(t,fields={'PtrBytes':obs(0)})
            if change=='invalid': t=replace(t,status='invalid')
            records[t.id]=t
            if change=='ambiguous': records[0x1200,0x16000]=replace(t,module_address=0x1200)
            h=catalog(b,m,replace(ts,records=records)); self.assertTrue(any(s['address']==0x20480 for s in h.allocations)); slot=next(s for s in h.allocations if s['address']==0x20480)
            self.assertIsNone(slot['type_id'],change); self.assertNotEqual(slot['type_status'],'associated',change)
    def test_shared_slot_and_decode_budget_preserve_allowed_prefix(self):
        b,m,ts=fixture(); h=catalog(b,m,ts,limits=RuntimeLimits(max_slots=2))
        self.assertEqual(len(h.allocations),2); self.assertFalse(h.completion); self.assertIn('slots budget',repr(h.issues))
    def test_large_limit_is_requested_payload_extent_not_rounded_slot(self):
        b,m,ts=fixture(); put(b,0x19170,'Q',0x2c0d0)
        h=catalog(b,m,ts)
        slots=[s for s in h.allocations if s['span_address']==0x19100]
        self.assertTrue(slots)
        self.assertEqual((slots[0]['payload_size'],slots[0]['slot_extent'],slots[0]['object_size']),(32976,40960,32976))

    def test_public_heap_addresses_and_type_identity_are_explicit(self):
        b,m,ts=fixture(); h=catalog(b,m,ts)
        public=RuntimeStateReport('go1.26.10','partial',heap=h).to_dict()['heap']
        slot=next(s for s in public['allocations'] if s['address']=='0x20480')
        self.assertEqual(slot['span_address'],'0x19000')
        self.assertEqual(slot['candidate_headers'],['0x14000'])
        self.assertEqual(slot['type_id'],{'module_address':'0x1100','address':'0x16000'})

    def test_invalid_member_does_not_prevent_other_span_recovery(self):
        b,m,ts=fixture(); put(b,0x18000,'Q',0)
        h=catalog(b,m,ts)
        self.assertTrue(any(s['span_address']==0x19100 for s in h.allocations))
        self.assertTrue(any(s['address']==0 and s['status']=='invalid' for s in h.spans))

    def test_type_pointer_evidence_survives_uninitialized_slot(self):
        b,m,ts=fixture(); put(b,0x20900,'Q',0x16000)
        h=catalog(b,m,ts); slot=next(s for s in h.allocations if s['address']==0x20900)
        self.assertIsNone(slot['type_id']); self.assertEqual(slot['type_address'],0x16000)
        self.assertEqual(slot['type_candidates'],((0x1100,0x16000),))
        self.assertEqual(slot['type_status'],'unproven_allocation')

    def test_bitmap_prefix_remains_usable_past_capture_gap(self):
        b,m,ts=fixture(n=1)
        # Scanned 512-byte Green Tea class: 15 objects with two bitmap bytes.
        put(b,0x19030,'HHH',0,15,0); put(b,0x19060,'HBB',1,52,1)
        put(b,0x19068,'QQ',512,0x21e00); b[0x16000]=1; b[0x16001]=0
        h=catalog(b,m,ts,gaps=((0x16001,0x16002),))
        slots={s['index']:s for s in h.allocations}
        self.assertEqual(slots[0]['occupancy'],'occupied'); self.assertEqual(slots[1]['occupancy'],'free')
        self.assertEqual(slots[8]['occupancy'],'unknown'); self.assertFalse(h.spans[0]['completion'])

    def test_no_member_decode_budget_keeps_header_and_length(self):
        b,m,ts=fixture()
        with memory_reader(b,limits=RuntimeLimits(max_decode_bytes=24)) as reader:
            h=recover_heap(reader,(m,),ts,_PROFILES['go1.27.3'])
            self.assertEqual(h.candidates[0].length.value,2)
            self.assertFalse(h.candidates[0].records); self.assertFalse(h.candidates[0].completion)
            self.assertEqual(reader.budget.decode_bytes,24); self.assertIn('decode budget',repr(h.candidates))

    def test_header_crosses_scan_chunk_boundary(self):
        b,m,ts=fixture(); put(b,0x14000,'QQQ',0,0,0)
        put(b,0x22ff8,'Qqq',0x18000,2,2); put(b,0x22ff0,'I',2)
        m=replace(m,ranges={**m.ranges,'noptrbss':(0x3000,0x30000),'bss':(0x3000,0x30000)})
        with memory_reader(b) as reader:
            cs=discover_allspans(reader,(m,),_PROFILES['go1.27.3'])
            self.assertTrue(any(c.header==0x22ff8 for c in cs))
            self.assertEqual(reader.budget.scan_bytes,184320)

    def test_dead_and_manual_spans_do_not_enumerate_heap_slots(self):
        for state in (0,2):
            b,m,ts=fixture(n=1); put(b,0x19063,'B',state)
            if state==0: put(b,0x19018,'QQ',0xffffffffffffffff,0)
            h=catalog(b,m,ts); self.assertEqual(len(h.spans),1); self.assertFalse(h.allocations)
            self.assertEqual(h.spans[0]['state'],'dead' if state==0 else 'manual')

    def test_unknown_user_arena_flag_withholds_supported_slot_interpretation(self):
        b,m,ts=fixture(); h=catalog(b,m,ts,gaps=((0x18065,0x18066),))
        self.assertFalse(any(s['span_address']==0x19000 for s in h.allocations))
        span=next(s for s in h.spans if s['address']==0x19000)
        self.assertEqual(span['start'],0x20000); self.assertIn('arena',repr(span['issues']))

    def test_allspans_missing_members_share_cumulative_span_budget(self):
        b,m,ts=fixture(); put(b,0x14100,'Qqq',0x18000,2,2)
        m=replace(m,ranges={**m.ranges,'data':(0x14100,0x14118)})
        with memory_reader(b,gaps=((0x17000,0x17010),),limits=RuntimeLimits(max_spans=2)) as reader:
            cs=discover_allspans(reader,(m,),_PROFILES['go1.27.3'])
            self.assertEqual(sum(len(c.records) for c in cs),2); self.assertEqual(reader.budget.spans,2)
            self.assertEqual([r['pointer'].value for r in cs[0].records],[None,None])
            self.assertFalse(cs[1].completion)

    def test_scan_observed_header_survives_decode_budget_denial(self):
        b,m,ts=fixture()
        with memory_reader(b,limits=RuntimeLimits(max_decode_bytes=1)) as reader:
            cs=discover_allspans(reader,(m,),_PROFILES['go1.27.3'])
            self.assertEqual(cs[0].data.value,0x18000)
            self.assertEqual((cs[0].length.value,cs[0].capacity.value),(2,2))
            self.assertFalse(cs[0].completion); self.assertFalse(cs[0].records)
            self.assertEqual(reader.budget.decode_bytes,0)

    def test_unreadable_mapped_backing_keeps_partial_span_candidate(self):
        b,m,ts=fixture()
        maps=[(0x1000,0x18000,6,b'/app',0),(0x18000,0x18010,0,b'/app',0x17000),(0x18010,0x41000,6,b'/app',0x17010)]
        with memory_reader(b,gaps=((0x17000,0x17010),),mappings=maps) as reader:
            cs=discover_allspans(reader,(m,),_PROFILES['go1.27.3'])
            self.assertEqual(cs[0].status,'partial')
            self.assertFalse(cs[0].records); self.assertIn('mapping policy',repr(cs[0].issues))
            self.assertEqual(reader.budget.spans,0); self.assertFalse(cs[0].completion)

    def test_inferred_heap_outside_semantic_extent_cannot_starve_real_candidate(self):
        b,m,ts=fixture(); put(b,0x13000,'Qqq',0x18000,2,2)
        with memory_reader(b,limits=RuntimeLimits(max_spans=1)) as reader:
            cs=discover_allspans(reader,(m,),_PROFILES['go1.27.3'])
            self.assertFalse(any(c.header==0x13000 for c in cs))
            c=next(c for c in cs if c.header==0x14000)
            self.assertEqual(len(c.records),1); self.assertEqual(c.records[0]['address'],0x19000)

    def test_inferred_heap_scope_uses_semantics_and_image_not_captured_tail(self):
        b,m,ts=fixture(); h=catalog(b,m,ts,gaps=((0x19b00,0x19bd0),))
        self.assertTrue(any(c.header==0x14000 for c in h.candidates))
        self.assertTrue(any(s['span_address']==0x19100 for s in h.allocations))
        for ranges in ({'noptrbss':(0x13ff8,0x14018),'image_readable:0':(0x1000,0x41000)},
                       {'bss':(0x3000,0x1b000),'image_readable:0':(0x1000,0x18000)}):
            narrow=replace(m,ranges=ranges)
            with memory_reader(b) as reader:
                cs=discover_allspans(reader,(narrow,),_PROFILES['go1.27.3'])
                self.assertFalse(any(c.header==0x14000 for c in cs))
                self.assertEqual(reader.budget.spans,0)

    def test_mixed_policy_prefix_keeps_later_readable_span(self):
        b,m,ts=fixture()
        maps=[(0x1000,0x18000,6,b'/app',0),(0x18000,0x18008,0,b'/app',0x17000),(0x18008,0x41000,6,b'/app',0x17008)]
        with memory_reader(b,gaps=((0x17000,0x17008),),mappings=maps) as reader:
            cs=discover_allspans(reader,(m,),_PROFILES['go1.27.3'])
            self.assertEqual([r['address'] for r in cs[0].records],[None,0x19100])
            self.assertEqual(reader.budget.spans,2); self.assertFalse(cs[0].completion)

    def test_no_global_authority_no_scan(self):
        b,m,ts=fixture(); m=replace(m,checks={})
        with memory_reader(b) as r:
            h=recover_heap(r,(m,),ts,_PROFILES['go1.27.3']); self.assertFalse(h.allocations); self.assertEqual(r.budget.scan_bytes,0)

if __name__=='__main__': unittest.main()
