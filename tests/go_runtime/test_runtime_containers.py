"""Exact literal Swiss/hchan geometry; no executable or oracle feeds decoding."""
import unittest
from dataclasses import replace
from tests.go_runtime.test_runtime_values import typ, catalog, view
from tests.go_runtime.test_runtime_types import memory_reader, put, obs
from go_runtime_analyzer.runtime_state.models import RuntimeLimits
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
try:
    from go_runtime_analyzer.runtime_state.values import decode_value
except ImportError: decode_value=None


class ContainerTests(unittest.TestCase):
    def decode(self,b,t,others=(),version='go1.26.10',gaps=(),limits=None):
        self.assertIsNotNone(decode_value,'container decoder must exist')
        with memory_reader(b,gaps,limits) as r:
            d=decode_value(r,view(t),catalog(t,*others),_PROFILES[version]); return d,r.budget

    def maps(self,version='go1.26.10',zero=False):
        b=bytearray(0x6000); n=typ(0x4100,6,0 if zero else 8)
        g=typ(0x4200,25,16 if zero else 136)
        fields={'GroupSize':obs(g.size),'Flags':obs(0)}
        fields.update({'SlotSize':obs(0 if zero else 16),'ElemOff':obs(0 if zero else 8)} if version=='go1.26.10' else
                      {'KeysOff':obs(8),'KeyStride':obs(0 if zero else 16),'ElemsOff':obs(8 if zero else 16),'ElemStride':obs(0 if zero else 16)})
        t=typ(0x4000,21,8,fields,{'Key':n.id,'Elem':n.id,'Group':g.id})
        put(b,0x2000,'Q',0x3000); put(b,0x3000,'QQQQBBBB',2,0,0x4000,0,0,64,0,0)
        b[0x3000:0x3008]=bytes([0,127,128,128,128,128,128,128])
        put(b,0x4008,'qqqq',-1,11,-2,22)
        return b,t,(n,g)

    def test_small_map_both_native_geometries_and_zero_stride(self):
        for v in ('go1.26.10','go1.27.3'):
            b,t,o=self.maps(v); d,_=self.decode(b,t,o,v)
            self.assertTrue(d.completion); self.assertEqual(len(d.view.fields.get('entries',())),2)
            self.assertEqual([s.address for s in d.child_seeds],[0x4008,0x4010,0x4018,0x4020])
            b,t,o=self.maps(v,True); d,_=self.decode(b,t,o,v)
            self.assertTrue(d.completion); self.assertEqual(len(d.child_seeds),4)

    def test_tombstones_never_create_entries_and_partial_sibling_survives(self):
        b,t,o=self.maps(); b[0x3001]=254
        d,_=self.decode(b,t,o); self.assertFalse(d.completion)
        self.assertEqual(len(d.view.fields.get('entries',())),1)
        b,t,o=self.maps(); d,_=self.decode(b,t,o,gaps=((0x3008,0x3010),))
        self.assertEqual(len(d.view.fields.get('entries',())),2)
        self.assertEqual(len(d.child_seeds),4) # missing key child retained for graph failure

    def test_directory_alias_and_count_conflict_and_writing(self):
        b,t,o=self.maps(); put(b,0x3000,'QQQQBBBB',2,0,0x5000,2,1,63,0,0)
        put(b,0x5000,'QQ',0x5100,0x5100); put(b,0x5100,'HHHBxqQQ',2,8,5,0,0,0x4000,0)
        d,_=self.decode(b,t,o); self.assertTrue(d.completion)
        self.assertEqual(len(d.view.fields.get('tables',())),1)
        self.assertEqual(d.view.fields['tables'][0]['directory_indices'],[0,1])
        put(b,0x3000,'Q',3); b[0x2022]=1; d,_=self.decode(b,t,o)
        self.assertFalse(d.completion); self.assertEqual(len(d.view.fields['entries']),2)

    def test_127_split_geometry_and_true_indirect_storage(self):
        b,t,o=self.maps('go1.27.3'); n,g=o
        t=replace(t,fields={**t.fields,'KeysOff':obs(8),'KeyStride':obs(8),'ElemsOff':obs(72),'ElemStride':obs(8)})
        d,_=self.decode(b,t,o,'go1.27.3'); self.assertEqual([s.address for s in d.child_seeds],[0x4008,0x4048,0x4010,0x4050])
        t=replace(t,fields={**t.fields,'Flags':obs(12)})
        put(b,0x4008,'QQ',0x6000,0x6100); put(b,0x4048,'QQ',0x6200,0)
        d,_=self.decode(b,t,o,'go1.27.3'); self.assertEqual([s.address for s in d.child_seeds],[0x6000,0x6200,0x6100])
        self.assertFalse(d.completion)

    def channel(self,zero=False):
        b=bytearray(0x6000); n=typ(0x4100,3,0 if zero else 1)
        t=typ(0x4000,18,8,refs={'Elem':n.id}); put(b,0x2000,'Q',0x3000)
        put(b,0x3000,'QQQH2xIQQQQQQQQ',3,4,0x4000,n.size,1,0,0x4100,2,3,0,0,0,0)
        b[0x3000:0x3004]=bytes([22,33,238,11]); return b,t,(n,)

    def test_channel_ring_closed_zero_size_and_timer_storage(self):
        b,t,o=self.channel(); d,_=self.decode(b,t,o)
        self.assertTrue(d.completion); self.assertEqual([s.address for s in d.child_seeds],[0x4003,0x4000,0x4001])
        self.assertEqual(d.view.fields.get('length'),3); self.assertEqual(d.view.fields.get('closed'),True)
        put(b,0x3030,'Q',1); d,_=self.decode(b,t,o); self.assertFalse(d.completion)
        b,t,o=self.channel(True); d,_=self.decode(b,t,o); self.assertEqual(len(d.child_seeds),3)
        put(b,0x3020,'Q',0x5000); d,_=self.decode(b,t,o)
        self.assertFalse(d.completion); self.assertNotIn('length',d.view.fields); self.assertEqual(d.view.fields.get('raw_qcount'),3)

    def test_waitqueue_untracked_vu_and_select_waitlink(self):
        b,t,o=self.channel(); put(b,0x3000,'QQ',0,0); put(b,0x3030,'QQQQ',0,0,0x5000,0x5000)
        put(b,0x5000,'QQQQQ',0x6000,0,0,0,0); put(b,0x5058,'QQ',0,0x3000)
        put(b,0x6140,'Q',0x5100); put(b,0x5148,'Q',0x5000); b[0x403c]=1
        d,_=self.decode(b,t,o); self.assertTrue(d.completion)
        self.assertEqual(d.view.fields['recvq']['nodes'][0]['channel_address'],'0x3000')
        self.assertTrue(any(e.relation=='wait_goroutine' for e in d.edges))
        put(b,0x5058,'Q',0x9999); d,_=self.decode(b,t,o); self.assertFalse(d.completion)

    def test_shared_slots_exhausted_before_container_expansion(self):
        b,t,o=self.maps()
        with memory_reader(b,limits=RuntimeLimits(max_slots=1)) as r:
            r.budget.consume('slots',1); before=r.budget.decode_bytes
            self.assertIsNotNone(decode_value,'decoder must exist')
            d=decode_value(r,view(t),catalog(t,*o),_PROFILES['go1.26.10'])
            self.assertFalse(d.completion); self.assertEqual(d.child_seeds,())
            self.assertLessEqual(r.budget.decode_bytes-before,64)

    def test_directory_local_depth_requires_exact_alias_group(self):
        b,t,o=self.maps(); put(b,0x3000,'QQQQBBBB',4,0,0x5000,2,1,63,0,0)
        put(b,0x5000,'QQ',0x5100,0x5200)
        put(b,0x5100,'HHHBxqQQ',2,8,5,0,0,0x4000,0)
        put(b,0x5200,'HHHBxqQQ',2,8,5,0,1,0x4000,0)
        d,_=self.decode(b,t,o); self.assertFalse(d.completion)
        self.assertEqual(len(d.view.fields['entries']),4)

    def test_missing_header_does_not_become_nil_or_empty(self):
        b,t,o=self.channel(); d,_=self.decode(b,t,o,gaps=((0x2000,0x2008),))
        self.assertFalse(d.completion); self.assertIsNone(d.view.fields['raw_qcount'])
        b,t,o=self.maps(); d,_=self.decode(b,t,o,gaps=((0x1000,0x1008),))
        self.assertIsNone(d.view.fields['nil']); self.assertFalse(d.completion)

    def test_reference_evidence_does_not_copy_growing_container_history(self):
        b,t,o=self.maps(); d,_=self.decode(b,t,o)
        self.assertTrue(d.edges); self.assertLessEqual(max(len(e.evidence) for e in d.edges),3)

    def test_directory_tombstone_and_missing_group_preserve_later_entries(self):
        b,t,o=self.maps(); put(b,0x3000,'QQQQBBBB',7,0,0x5000,1,0,64,0,1)
        put(b,0x5000,'Q',0x5100); put(b,0x5100,'HHHBxqQQ',7,16,6,0,0,0x4000,1)
        b[0x3000:0x3008]=bytes([1,2,3,4,5,6,7,254]); b[0x3088:0x3090]=b'\x80'*8
        d,_=self.decode(b,t,o); self.assertTrue(d.completion); self.assertEqual(len(d.view.fields['entries']),7)
        # A hole in first control leaves second group's observed entry independent.
        b[0x3088]=1; put(b,0x4088+8,'qq',-18,99)
        d,_=self.decode(b,t,o,gaps=((0x3000,0x3008),))
        self.assertFalse(d.completion); self.assertEqual(len(d.view.fields['entries']),1)
        self.assertEqual(d.child_seeds[0].address,0x4090)

    def test_waitqueue_missing_tail_cycle_and_vu_missing_preserve_prefix(self):
        b,t,o=self.channel(); put(b,0x3000,'QQ',0,0); put(b,0x3030,'QQQQ',0,0,0x5000,0x5100)
        put(b,0x5000,'QQQ',0x6000,0x5100,0); put(b,0x5058,'QQ',0,0x3000)
        put(b,0x6140,'Q',0x5000)
        put(b,0x5100,'QQQ',0x6200,0x5000,0x5000); put(b,0x5158,'QQ',0,0x3000)
        put(b,0x6340,'Q',0x5100)
        d,_=self.decode(b,t,o); self.assertFalse(d.completion)
        self.assertEqual(len(d.view.fields['recvq']['nodes']),2)
        d,_=self.decode(b,t,o,gaps=((0x4160,0x4168),))
        self.assertFalse(d.completion); self.assertEqual(len(d.view.fields['recvq']['nodes']),2)
        self.assertIsNone(d.view.fields['recvq']['nodes'][1]['channel_address'])

    def test_queued_gap_retains_later_buffered_sibling_in_graph(self):
        from go_runtime_analyzer.runtime_state.graph import build_graph
        from go_runtime_analyzer.runtime_state.models import ObjectSeed,HeapReport,RootReport
        b,t,o=self.channel()
        with memory_reader(b,gaps=((0x3000,0x3001),)) as r:
            g=build_graph(r,(ObjectSeed(0x2000,t.id,8),),catalog(t,*o),HeapReport(),RootReport(),_PROFILES['go1.26.10'])
        self.assertFalse(g.completion)
        self.assertEqual([v.fields.get('value') for v in g.views[1:]],[11,None,33])
        self.assertTrue(all(v.status=='candidate' for v in g.views)); self.assertTrue(all(e.status=='candidate' for e in g.edges))

    def test_waiting_goroutine_state_is_preserved_independently(self):
        b,t,o=self.channel(); put(b,0x3000,'QQ',0,0); put(b,0x3030,'QQQQ',0,0,0x5000,0x5000)
        put(b,0x5000,'QQQ',0x6000,0,0); put(b,0x5058,'QQ',0,0x3000); put(b,0x6140,'Q',0x5000)
        put(b,0x6090,'I',4); put(b,0x6098,'Q',123); b[0x50b0]=19
        d,_=self.decode(b,t,o)
        node=d.view.fields['recvq']['nodes'][0]
        self.assertEqual(node.get('goroutine_fields'),{'atomicstatus':4,'goid':123,'waitreason':19})

    def test_true_129_byte_key_and_value_use_pointer_storage_once(self):
        b,t,o=self.maps(); byte=typ(0x4300,8,1)
        large=typ(0x4100,17,129,{'Len':obs(129)},{'Elem':byte.id})
        t=replace(t,fields={**t.fields,'Flags':obs(12)})
        put(b,0x3000,'Q',1); b[0x3001]=128; put(b,0x4008,'QQ',0x6000,0x6200)
        d,_=self.decode(b,t,(large,o[1],byte))
        self.assertTrue(d.completion); self.assertEqual([(s.address,s.extent) for s in d.child_seeds],[(0x6000,129),(0x6200,129)])
        self.assertEqual(d.view.fields['entries'][0]['value']['storage_address'],'0x4010')

    def test_channel_type_size_count_conflicts_and_shared_node_admission(self):
        for address,fmt,value in ((0x3028,'Q',0x9999),(0x3018,'H',2),(0x3000,'Q',5),(0x301c,'I',2)):
            b,t,o=self.channel(); put(b,address,fmt,value); d,_=self.decode(b,t,o)
            self.assertFalse(d.completion)
        b,t,o=self.maps(); d,budget=self.decode(b,t,o,limits=RuntimeLimits(max_slots=1))
        self.assertFalse(d.completion); self.assertEqual(d.view.fields['entries'],[])
        self.assertEqual(budget.slots,1); self.assertEqual(budget.decode_bytes,36)

    def test_missing_waitq_last_retains_readable_first_node_and_g_relationship(self):
        b,t,o=self.channel(); put(b,0x3000,'QQ',0,0); put(b,0x3030,'QQQQ',0,0,0x5000,0x5000)
        put(b,0x5000,'QQQ',0x6000,0,0); put(b,0x5058,'QQ',0,0x3000); put(b,0x6140,'Q',0x5000)
        intact,_=self.decode(b,t,o)
        missing,_=self.decode(b,t,o,gaps=((0x2048,0x2050),))
        self.assertEqual(len(intact.view.fields['recvq']['nodes']),1)
        self.assertEqual(len(missing.view.fields['recvq']['nodes']),1)
        self.assertIsNone(missing.view.fields['recvq']['last'])
        self.assertEqual(missing.view.fields['recvq']['nodes'][0]['channel_address'],'0x3000')
        self.assertTrue(missing.view.fields['recvq']['nodes'][0]['waiting_membership'])
        self.assertTrue(any(e.relation=='wait_goroutine' and e.target_address==0x6000 for e in missing.edges))
        self.assertFalse(missing.completion)

    def test_empty_channel_checks_full_capacity_buffer_extent_without_payload_reads(self):
        for cap,buf in ((4,0),((1<<64)-1,(1<<64)-8)):
            with self.subTest(cap=cap,buf=buf):
                b,t,o=self.channel(); put(b,0x3000,'QQQ',0,cap,buf); put(b,0x3030,'QQ',0,0)
                d,_=self.decode(b,t,o)
                self.assertFalse(d.completion); self.assertEqual(d.view.fields['queue'],[])
        b,t,o=self.channel(); put(b,0x3000,'QQQ',0,4,0x4000); put(b,0x3030,'QQ',0,0)
        d,_=self.decode(b,t,o,gaps=((0x3000,0x3004),))
        self.assertTrue(d.completion); self.assertEqual(d.view.fields['queue'],[])
        b,t,o=self.channel(True); put(b,0x3000,'QQQ',0,4,0); put(b,0x3030,'QQ',0,0)
        d,_=self.decode(b,t,o)
        self.assertTrue(d.completion); self.assertEqual(d.view.fields['queue'],[])
