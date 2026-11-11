"""Candidate ancestry, aliases/cycles and graph failure independent of roots."""
import unittest
from tests.go_runtime.test_runtime_values import typ, catalog
from tests.go_runtime.test_runtime_types import memory_reader, put, obs
from go_runtime_analyzer.runtime_state.models import ObjectSeed, HeapReport, RootReport, RuntimeLimits
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
try:
    from go_runtime_analyzer.runtime_state.graph import build_graph
except ImportError: build_graph=None


class GraphTests(unittest.TestCase):
    def graph(self,b,seeds,c,roots=RootReport(),limits=None,gaps=()):
        self.assertIsNotNone(build_graph,'object graph builder must exist')
        with memory_reader(b,gaps,limits) as r:
            return build_graph(r,seeds,c,HeapReport(),roots,_PROFILES['go1.26.10']),r.budget

    def test_alias_cycle_and_distinct_type_views(self):
        p=typ(0x4100,22,8,refs={'Elem':(0x1100,0x4100)})
        n=typ(0x4200,6,8); b=bytearray(0x4000); put(b,0x2000,'Q',0x2000)
        seeds=(ObjectSeed(0x2000,p.id,8),ObjectSeed(0x2000,n.id,8))
        g,budget=self.graph(b,seeds,catalog(p,n)); self.assertEqual(len(g.views),2)
        self.assertEqual(len(g.edges),1); self.assertEqual(g.edges[0].target,g.views[0].id)
        self.assertTrue(g.completion); self.assertTrue(all(v.status=='candidate' for v in g.views))

    def test_candidate_interface_and_typed_field_descendants_never_promote(self):
        n=typ(0x4300,6,8); p=typ(0x4200,22,8,{'TFlag':obs(32),'PtrBytes':obs(8)},{'Elem':n.id})
        i=typ(0x4100,20,16,{'interface_methods':[]})
        st=typ(0x4000,25,16,{'struct_fields':[{'name':'raw','Offset':obs(0)}]}, {'struct_fields':(i.id,)})
        b=bytearray(0x5000); put(b,0x2000,'QQ',0x4200,0x3000); put(b,0x3000,'q',-19)
        g,_=self.graph(b,(ObjectSeed(0x2000,st.id,16),),catalog(st,i,p,n))
        self.assertEqual(len(g.views),4); self.assertTrue(all(v.status=='candidate' for v in g.views))
        self.assertTrue(all(e.status=='candidate' for e in g.edges)); self.assertEqual(g.views[-1].fields.get('value'),-19)

    def test_missing_child_partial_propagates_parent_and_roots_survive(self):
        n=typ(0x4200,6,8); p=typ(0x4100,22,8,refs={'Elem':n.id})
        b=bytearray(0x4000); put(b,0x2000,'Q',0x3000)
        roots=RootReport(records=({'slot_address':0x1800,'value':0x2000,'status':'observed'},))
        seed=ObjectSeed(0x2000,p.id,8,evidence=(roots.records[0],))
        g,_=self.graph(b,(seed,),catalog(p,n),roots,gaps=((0x2000,0x2008),))
        self.assertFalse(g.completion); self.assertTrue(g.views[0].issues)
        self.assertEqual(len(roots.records),1); self.assertTrue(any(e.relation=='root' for e in g.edges))

    def test_depth_views_edges_and_preview_shared_caps(self):
        p=typ(0x4100,22,8,refs={'Elem':(0x1100,0x4100)})
        b=bytearray(0x4000); put(b,0x2000,'QQQ',0x2008,0x2010,0)
        for limits in (RuntimeLimits(max_views=1),RuntimeLimits(max_edges=1),RuntimeLimits(max_depth=1)):
            g,budget=self.graph(b,(ObjectSeed(0x2000,p.id,8),),catalog(p),limits=limits)
            self.assertFalse(g.completion); self.assertLessEqual(budget.views,limits.max_views)
            self.assertLessEqual(budget.edges,limits.max_edges)

    def test_self_cycle_reuses_last_admitted_view(self):
        p=typ(0x4100,22,8,refs={'Elem':(0x1100,0x4100)})
        b=bytearray(0x4000); put(b,0x2000,'Q',0x2000)
        g,budget=self.graph(b,(ObjectSeed(0x2000,p.id,8),),catalog(p),limits=RuntimeLimits(max_views=1))
        self.assertTrue(g.completion); self.assertEqual(len(g.views),1)
        self.assertEqual(g.edges[0].target,g.views[0].id)

    def test_denied_child_link_becomes_explicitly_unresolved(self):
        p=typ(0x4100,22,8,refs={'Elem':(0x1100,0x4100)})
        b=bytearray(0x4000); put(b,0x2000,'QQ',0x2008,0x2010)
        g,_=self.graph(b,(ObjectSeed(0x2000,p.id,8),),catalog(p),limits=RuntimeLimits(max_depth=1))
        self.assertFalse(g.completion)
        link=g.views[1].fields['pointee']; self.assertIsNone(link['view_id'])
        self.assertEqual(link['status'],'unresolved'); self.assertTrue(link['reason'])
        self.assertTrue(g.views[1].issues)

    def test_repeated_initial_seeds_admit_bounded_work(self):
        n=typ(0x4100,6,8); b=bytearray(0x4000)
        seeds=(ObjectSeed(0x2000,n.id,8),)*50
        g,budget=self.graph(b,seeds,catalog(n),limits=RuntimeLimits(max_slots=2))
        self.assertFalse(g.completion); self.assertEqual(len(g.views),1)
        self.assertEqual(budget.slots,2)

    def test_allocation_annotation_never_guesses_type_and_preserves_payload_extent(self):
        n=typ(0x4100,6,8); b=bytearray(0x4000)
        heap=HeapReport(allocations=({'address':0x2000,'end':0x2020,'slot_extent':32,
            'payload_address':0x2008,'payload_size':24,'occupancy':'occupied','initialization':'initialized'},))
        self.assertIsNotNone(build_graph)
        with memory_reader(b) as r:
            g=build_graph(r,(ObjectSeed(0x2008,n.id,8),ObjectSeed(0x2000,n.id,8),ObjectSeed(0x3000,n.id,8)),catalog(n),heap,RootReport(),_PROFILES['go1.26.10'])
        self.assertEqual([v.allocation_status for v in g.views],['occupied_initialized','outside_payload','not_in_heap_catalog'])

    def test_zero_size_array_logical_elements_reuse_one_identity(self):
        zero=typ(0x4200,25,0,{'struct_fields':[]},{'struct_fields':()})
        a=typ(0x4100,17,0,{'Len':obs(3)},{'Elem':zero.id}); b=bytearray(0x4000)
        g,_=self.graph(b,(ObjectSeed(0x2000,a.id,0),),catalog(a,zero),limits=RuntimeLimits(max_views=2))
        self.assertTrue(g.completion); self.assertEqual(len(g.views),2)
        self.assertEqual(len(g.views[0].fields['elements']),3); self.assertEqual(len(g.edges),3)

    def test_public_fields_named_raw_native_pc_evidence_survive(self):
        from go_runtime_analyzer.runtime_state.models import RuntimeStateReport
        n=typ(0x4200,6,8); names=('pc','raw','native','evidence')
        st=typ(0x4100,25,32,{'struct_fields':[{'name':name,'Offset':obs(i*8)} for i,name in enumerate(names)]}, {'struct_fields':(n.id,)*4})
        b=bytearray(0x4000); put(b,0x2000,'qqqq',1,2,3,4)
        g,_=self.graph(b,(ObjectSeed(0x2000,st.id,32),),catalog(st,n))
        public=RuntimeStateReport('go1.26.10','partial',objects=g.views,references=g.edges).to_dict()
        self.assertEqual([r['name'] for r in public['objects'][0]['fields']['members']],list(names))
        self.assertEqual([v['fields']['value'] for v in public['objects'][1:]],[1,2,3,4])

    def test_overlapping_allocation_search_admits_each_attempt(self):
        n=typ(0x4100,6,8); b=bytearray(0x5000)
        rows=[{'address':0x1000,'end':0x5000,'slot_extent':0x4000,'payload_address':0x1000,'payload_size':0x4000,'occupancy':'occupied','initialization':'initialized'}]
        rows += [{'address':0x1100+i*8,'end':0x1108+i*8,'slot_extent':8,
            'payload_address':0x1100+i*8,'payload_size':8} for i in range(40)]
        self.assertIsNotNone(build_graph)
        with memory_reader(b,limits=RuntimeLimits(max_slots=2)) as r:
            g=build_graph(r,(ObjectSeed(0x3000,n.id,8),),catalog(n),HeapReport(allocations=tuple(rows)),RootReport(),_PROFILES['go1.26.10'])
            self.assertEqual(r.budget.slots,2)
        self.assertFalse(g.completion); self.assertEqual(g.views[0].fields['value'],0)
        self.assertEqual(g.views[0].allocation_status,'unknown_budget')

    def test_admitted_struct_field_reuses_view_when_view_budget_is_full(self):
        n=typ(0x4200,6,8)
        st=typ(0x4100,25,8,{'struct_fields':[{'name':'N','Offset':obs(0)}]}, {'struct_fields':(n.id,)})
        b=bytearray(0x4000); put(b,0x2000,'q',17)
        seeds=(ObjectSeed(0x2000,st.id,8),ObjectSeed(0x2000,n.id,8))
        g,budget=self.graph(b,seeds,catalog(st,n),limits=RuntimeLimits(max_views=2))
        self.assertTrue(g.completion)
        self.assertEqual(len(g.views[0].fields['members']),1)
        self.assertEqual(g.views[0].fields['members'][0]['view_id'],g.views[1].id)
        self.assertEqual(g.views[1].fields['value'],17)
        self.assertEqual(len(g.edges),1); self.assertEqual(budget.views,2)

    def test_absent_partial_heap_catalog_does_not_claim_address_outside_heap(self):
        n=typ(0x4100,6,8); b=bytearray(0x4000); put(b,0x2000,'q',17)
        g,_=self.graph(b,(ObjectSeed(0x2000,n.id,8),),catalog(n))
        self.assertEqual(g.views[0].allocation_status,'not_in_heap_catalog')
        self.assertEqual(g.views[0].fields['value'],17)
        self.assertTrue(g.completion)
