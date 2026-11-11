"""Regression cases for independent partial evidence and admitted producer work."""
import unittest
from dataclasses import replace
from unittest.mock import patch

from go_runtime_analyzer.runtime_state import heap, roots
from go_runtime_analyzer.runtime_state.graph import build_graph
from go_runtime_analyzer.runtime_state.models import (GoroutineReport, HeapReport, ObjectSeed, RootReport,
                                  RuntimeLimits)
from go_runtime_analyzer.runtime_state.pcdata import recover_pc_metadata
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from tests.go_runtime import test_runtime_roots as root_fixture
from tests.go_runtime.test_runtime_heap import fixture as heap_fixture
from tests.go_runtime.test_runtime_types import memory_reader, obs, put
from tests.go_runtime.test_runtime_values import typ, catalog


class FinalFixTests(unittest.TestCase):
    def test_partial_stackmap_preserves_positioned_set_bits_and_root_locations(self):
        # A missing byte must erase neither an earlier nor a later readable byte;
        # concatenating fragments would incorrectly move bit16 into bit8.
        for version in ('go1.26.10', 'go1.27.3'):
            for gap, slots in (((), (0, 8, 16)), (((0x180a, 0x180b),), (0, 8)),
                               (((0x1809, 0x180a),), (0, 16)),
                               (((0x1808, 0x1809),), (8, 16))):
                with self.subTest(version=version, gap=gap):
                    b,m,meta,g=root_fixture.RootTests().stack_fixture()
                    put(b,0x2800,'ii3B',1,24,1,1,1)
                    old=meta.modules[0].functions[0]
                    old=replace(old,fields={**old.fields,'args':obs(192)})
                    meta=replace(meta,modules=(replace(meta.modules[0],functions=(old,)),))
                    for address in (0x3030,0x3070,0x30b0): put(b,address,'Q',0x4100)
                    with memory_reader(b,gaps=gap) as reader:
                        pc=recover_pc_metadata(reader,(m,),meta,_PROFILES[version])
                        report=roots.recover_roots(reader,(),GoroutineReport(records=(g,)),pc,_PROFILES[version])
                        bitmap=pc.records[0x1100,0].stackmap(0,0)
                    self.assertEqual(bitmap['pointer_slots'],slots)
                    self.assertEqual([r['slot_address'] for r in report.records if r['kind']=='stack_arg'],
                                     [0x3030+8*i for i in slots])
                    self.assertEqual(bitmap['completion'],not gap)
                    if gap:
                        self.assertFalse(report.completion)
                        raw=bitmap['evidence'][-1]
                        self.assertTrue(raw.gaps)
                        self.assertIsNone(bitmap['bits'])
                        self.assertIn('stackmap bitmap bytes unavailable',report.issues)

    def test_fixed_stack_object_gap_keeps_later_row_address_and_candidate(self):
        for version in ('go1.26.10', 'go1.27.3'):
            for damage in ('none','missing','invalid'):
                with self.subTest(version=version,damage=damage):
                    b,m,meta,g=root_fixture.RootTests().stack_fixture()
                    put(b,0x2840,'Q',3)
                    for at,off in ((0x2848,-16),(0x2858,-8),(0x2868,0)):
                        put(b,at,'iiiI',off,8,8,0x20)
                    if damage=='invalid': put(b,0x285c,'i',-1)
                    with memory_reader(b,gaps=((0x1858,0x1868),) if damage=='missing' else ()) as reader:
                        fn=recover_pc_metadata(reader,(m,),meta,_PROFILES[version]).records[0x1100,0]
                        rows=fn.stack_objects()
                        candidates,issues=roots._stack_objects(reader,fn,(0x3000,0x3800),0x3000,0x3020,0x3030,8,{})
                        self.assertEqual(rows['count'],3)
                        self.assertEqual(len(rows['records']),3)
                        self.assertEqual([c['address'] for c in candidates],
                                         [0x3010,0x3018,0x3030] if damage=='none' else [0x3010,0x3030])
                        self.assertEqual(candidates[-1]['record_address'],0x2868)
                        self.assertEqual(reader.budget.candidates,3)
                        self.assertEqual(rows['completion'],damage=='none')
                        if damage!='none': self.assertTrue(issues)

    def test_heap_slot_admission_precedes_classification_across_spans(self):
        for version in ('go1.26.10', 'go1.27.3'):
            b,m,types=heap_fixture()
            for span,start in ((0x19000,0x20000),(0x19100,0x24000)):
                put(b,span+24,'QQ',start,1)
                put(b,span+48,'HHH',1,1024,1)
                put(b,span+88,'I',2)
                put(b,span+96,'HBB',1,3,1)
                put(b,span+104,'QQ',8,start+8192)
            with memory_reader(b,limits=RuntimeLimits(max_slots=1)) as reader:
                # Instrumentation forwards every call to the real positioned reader.
                original=heap._byte
                with patch.object(heap,'_byte',wraps=original) as lookups:
                    report=heap.recover_heap(reader,(m,),types,_PROFILES[version])
                self.assertEqual(reader.budget.slots,1)
                self.assertEqual(len(report.allocations),1)
                self.assertLessEqual(lookups.call_count,2)
                self.assertEqual(report.allocations[0]['occupancy'],'occupied')
                self.assertTrue(all(not s['completion'] for s in report.spans))
                self.assertNotIn('allocation counter conflicts with observed occupancy',repr(report.spans))
                self.assertIn('allocation counter comparison incomplete',repr(report.spans))
                before=reader.budget.decode_bytes
                with patch.object(heap,'_byte',wraps=original) as lookups:
                    self.assertEqual(list(heap._slots(reader,report.spans[1],{},(m,),_PROFILES[version])),[])
                self.assertEqual(lookups.call_count,0)
                self.assertEqual(reader.budget.decode_bytes,before)

    def test_truncated_heap_counter_uses_known_bounds_without_classifying_unseen_slots(self):
        # One admitted occupied slot conclusively contradicts allocCount=0.
        # One admitted free slot leaves at most six of the seven native slots
        # occupied. Other unvisited slots must widen the upper bound, not vanish.
        cases=((3,3,0,'unknown',True), (3,3,3,'occupied',False),
               (0,0,7,'unknown',True), (0,0,6,'free',False))
        for version in ('go1.26.10', 'go1.27.3'):
            for frontier,bitmap,count,occupancy,conflict in cases:
                with self.subTest(version=version,frontier=frontier,count=count):
                    b,m,types=heap_fixture()
                    put(b,0x19030,'H',frontier)
                    put(b,0x19034,'H',min(frontier,2))
                    put(b,0x19060,'H',count)
                    b[0x16000]=bitmap
                    with memory_reader(b,limits=RuntimeLimits(max_slots=1)) as reader:
                        with patch.object(heap,'_byte',wraps=heap._byte) as lookups:
                            report=heap.recover_heap(reader,(m,),types,_PROFILES[version])
                        self.assertEqual(reader.budget.slots,1)
                        self.assertEqual(len(report.allocations),1)
                        self.assertLessEqual(lookups.call_count,2)
                    slot=report.allocations[0]
                    self.assertEqual(slot['span_address'],0x19000)
                    self.assertEqual(slot['occupancy'],occupancy)
                    self.assertEqual(slot['raw_occupied'],frontier>0)
                    self.assertEqual(slot['initialization'],'initialized' if occupancy=='occupied' else 'unknown')
                    self.assertEqual('allocation counter conflicts with observed occupancy' in report.spans[0]['issues'],conflict)
                    self.assertIn('allocation counter comparison incomplete',report.spans[0]['issues'])
                    self.assertFalse(report.spans[0]['completion'])

    def test_duplicate_initial_seeds_keep_distinct_root_edges_once_with_admission(self):
        scalar=typ(0x4100,6,8); b=bytearray(0x4000); put(b,0x2000,'q',17)
        records=tuple(dict(slot_address=at,value=0x2000,status='observed') for at in (0x1800,0x1808))
        seeds=(ObjectSeed(0x2000,scalar.id,8,evidence=(records[0],)),
               ObjectSeed(0x2000,scalar.id,8,evidence=(records[1],)),
               ObjectSeed(0x2000,scalar.id,8,evidence=(records[0],records[1])))
        for cap in (1,2,3):
            with self.subTest(cap=cap),memory_reader(b,limits=RuntimeLimits(max_edges=cap)) as reader:
                graph=build_graph(reader,seeds,catalog(scalar),HeapReport(),RootReport(records=records),_PROFILES['go1.26.10'])
                self.assertEqual(len(graph.views),1)
                self.assertEqual([e.source_address for e in graph.edges],[0x1800,0x1808][:cap])
                self.assertEqual(reader.budget.edges,min(cap,2))
                self.assertEqual(graph.completion,cap>=2)
                self.assertEqual(graph.views[0].fields['value'],17)
