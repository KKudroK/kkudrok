"""Literal values: signed widths, raw prefixes and descriptor-authorized children."""
import json
import math
import struct
import unittest
from dataclasses import replace
from go_runtime_analyzer.runtime_state.models import TypeCatalog, TypeRecord, ObjectView, RuntimeLimits, RuntimeStateReport
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from tests.go_runtime.test_runtime_types import memory_reader, put, obs
try:
    from go_runtime_analyzer.runtime_state.values import decode_value
except ImportError:
    decode_value = None


def typ(n, kind, size, fields=None, refs=None, status='valid'):
    return TypeRecord(0x1100, n, 'T'+str(n), kind, size,
        {'TFlag':obs(0), 'PtrBytes':obs(0), **(fields or {})}, refs or {}, status)


def catalog(*records): return TypeCatalog({t.id:t for t in records})
def view(t, address=0x2000, status='candidate'):
    return ObjectView(address,t.id,t.size,status=status)


class ValueTests(unittest.TestCase):
    def decode(self,b,t,*others,gaps=(),limits=None,address=0x2000):
        self.assertIsNotNone(decode_value, 'value decoder must exist')
        with memory_reader(b,gaps,limits) as r:
            return decode_value(r,view(t,address),catalog(t,*others),_PROFILES['go1.26.10'])

    def test_signed_widths_and_bool_corruption(self):
        for kind,size,want,raw in ((3,1,-1,b'\xff'),(4,2,-32768,b'\x00\x80'),
                (5,4,-2147483648,b'\x00\x00\x00\x80'),(6,8,-1,b'\xff'*8)):
            b=bytearray(0x4000); b[0x1000:0x1000+size]=raw
            d=self.decode(b,typ(0x4000,kind,size)); self.assertIsNotNone(d.view)
            self.assertEqual(d.view.fields.get('value'),want); self.assertTrue(d.completion)
        b[0x1000]=2; d=self.decode(b,typ(0x4000,1,1)); self.assertFalse(d.completion)
        self.assertIsNone(d.view.fields.get('value')); self.assertEqual(d.view.fields.get('bits'),2)

    def test_float_complex_nonfinite_are_strict_json_safe(self):
        for kind,size,raw in ((13,4,struct.pack('<f',float('nan'))),
                (14,8,struct.pack('<d',float('inf'))),(16,16,struct.pack('<dd',-float('inf'),2.5))):
            b=bytearray(0x4000); b[0x1000:0x1000+size]=raw
            d=self.decode(b,typ(0x4000,kind,size)); self.assertTrue(d.completion)
            json.dumps(d.view.fields,allow_nan=False)
            self.assertEqual(d.view.fields.get('raw_bytes'),raw.hex())

    def test_string_prefix_gap_invalid_utf8_and_preview_bound(self):
        b=bytearray(0x4000); put(b,0x2000,'QQ',0x3000,5); b[0x2000:0x2005]=b'a\xffbcd'
        d=self.decode(b,typ(0x4000,24,16),gaps=((0x2003,0x2004),))
        self.assertEqual(d.view.fields.get('raw_bytes'),'61ff62'); self.assertIsNone(d.view.fields.get('text'))
        self.assertFalse(d.completion)
        d=self.decode(b,typ(0x4000,24,16),limits=RuntimeLimits(max_string_preview_bytes=2))
        self.assertEqual(d.view.fields.get('raw_bytes'),'61ff'); self.assertFalse(d.completion)
        put(b,0x2000,'QQ',0,0); d=self.decode(b,typ(0x4000,24,16))
        self.assertEqual(d.view.fields.get('text'),''); self.assertTrue(d.completion)

    def test_slice_nil_empty_invalid_and_zero_sized_elements(self):
        b=bytearray(0x4000); zero=typ(0x4100,25,0,{'struct_fields':[]},{'struct_fields':()})
        s=typ(0x4000,23,24,refs={'Elem':zero.id})
        put(b,0x2000,'QQQ',0,0,0); d=self.decode(b,s,zero)
        self.assertTrue(d.view.fields.get('nil')); self.assertTrue(d.completion)
        put(b,0x2000,'QQQ',0x3000,3,4); d=self.decode(b,s,zero)
        self.assertEqual(len(d.child_seeds),3); self.assertTrue(d.completion)
        put(b,0x2000,'QQQ',0x3000,5,4); self.assertFalse(self.decode(b,s,zero).completion)
        huge=typ(0x4100,6,8); s=replace(s,references={'Elem':huge.id})
        put(b,0x2000,'QQQ',(1<<64)-8,2,2); self.assertFalse(self.decode(b,s,huge).completion)

    def test_direct_interface_uses_data_storage_and_indirect_static_box(self):
        b=bytearray(0x4000); i=typ(0x4000,20,16,{'interface_methods':[]})
        p=typ(0x4100,22,8,{'TFlag':obs(32),'PtrBytes':obs(8)}, {'Elem':(0x1100,0x4200)})
        n=typ(0x4200,6,8); put(b,0x2000,'QQ',0x4100,0x3000); put(b,0x3000,'q',-5)
        d=self.decode(b,i,p,n); self.assertEqual(d.child_seeds[0].address,0x2008)
        put(b,0x2000,'QQ',0x4200,0x3000); d=self.decode(b,i,p,n)
        self.assertEqual(d.child_seeds[0].address,0x3000)
        put(b,0x2000,'QQ',0,0x3000); d=self.decode(b,i,p,n)
        self.assertTrue(d.view.fields.get('nil')); self.assertEqual(d.child_seeds,())
        put(b,0x2000,'QQ',0x9999,0x3000); d=self.decode(b,i,p,n)
        self.assertEqual(d.child_seeds,()); self.assertFalse(d.completion)

    def test_struct_partial_fields_preserve_siblings_and_unsafe_pointer(self):
        n=typ(0x4100,6,8); st=typ(0x4000,25,16,{'struct_fields':[
            {'name':'raw','Offset':obs(0)},{'name':'pc','Offset':obs(8)}]}, {'struct_fields':(n.id,n.id)})
        b=bytearray(0x4000); put(b,0x2000,'qq',-5,42)
        d=self.decode(b,st,n); self.assertEqual(len(d.child_seeds),2)
        self.assertTrue(all(s.status=='candidate' for s in d.child_seeds))
        self.assertTrue(all(e.status=='candidate' for e in d.edges))
        u=typ(0x4000,26,8); d=self.decode(b,u,n); self.assertEqual(d.child_seeds,())

    def test_function_reads_codeword_only(self):
        b=bytearray(0x4000); put(b,0x2000,'Q',0x3000); put(b,0x3000,'QQ',0x4321,0x9999)
        d=self.decode(b,typ(0x4000,19,8)); self.assertEqual(d.view.fields.get('code_address'),'0x4321')
        self.assertEqual(d.child_seeds,()); self.assertNotIn('closure',str(d.view.fields))

    def test_direct_struct_array_map_and_typed_nil_interface(self):
        b=bytearray(0x5000); i=typ(0x4000,20,16,{'interface_methods':[]})
        n=typ(0x4400,6,8); p=typ(0x4300,22,8,refs={'Elem':n.id})
        st=typ(0x4100,25,8,{'TFlag':obs(32),'PtrBytes':obs(8),'struct_fields':[{'name':'P','Offset':obs(0)}]},{'struct_fields':(p.id,)})
        ar=typ(0x4200,17,8,{'TFlag':obs(32),'PtrBytes':obs(8),'Len':obs(1)},{'Elem':p.id})
        for dyn in (st,ar,typ(0x4500,21,8,{'TFlag':obs(32),'PtrBytes':obs(8)})):
            put(b,0x2000,'QQ',dyn.address,0x3000); d=self.decode(b,i,dyn,p,n)
            self.assertEqual(d.child_seeds[0].address,0x2008)
        p=replace(p,fields={'TFlag':obs(32),'PtrBytes':obs(8)})
        put(b,0x2000,'QQ',p.address,0); d=self.decode(b,i,p,n)
        self.assertFalse(d.view.fields['nil']); self.assertTrue(d.completion)
        p=replace(p,fields={'TFlag':obs(32),'PtrBytes':obs(0)})
        self.assertFalse(self.decode(b,i,p,n).completion)

    def test_nonempty_interface_requires_captured_static_itab(self):
        b=bytearray(0x5000); i=typ(0x4000,20,16,{'interface_methods':[{}]})
        n=typ(0x4100,6,8); put(b,0x2000,'QQ',0x5000,0x3000)
        with memory_reader(b) as r:
            c=catalog(i,n); c=replace(c,references=({'address':0x5000,'status':'valid','Inter':i.id,'Type':n.id},))
            d=decode_value(r,view(i),c,_PROFILES['go1.26.10'])
            self.assertEqual(d.child_seeds[0].address,0x3000)
        self.assertFalse(self.decode(b,i,n).completion)

    def test_array_zero_length_and_collection_preview_and_missing_scalar(self):
        b=bytearray(0x5000); n=typ(0x4100,6,8)
        a=typ(0x4000,17,24,{'Len':obs(3)},{'Elem':n.id})
        d=self.decode(b,a,n,limits=RuntimeLimits(max_collection_elements=2))
        self.assertEqual(len(d.child_seeds),2); self.assertFalse(d.completion)
        a=replace(a,size=0,fields={'Len':obs(0)})
        self.assertTrue(self.decode(b,a,n).completion)
        d=self.decode(b,n,gaps=((0x1003,0x1004),)); self.assertIsNone(d.view.fields['value']); self.assertFalse(d.completion)

    def test_total_preview_budget_applies_before_each_string_read(self):
        b=bytearray(0x5000); put(b,0x2000,'QQ',0x3000,5); b[0x2000:0x2005]=b'abcde'
        t=typ(0x4000,24,16)
        with memory_reader(b,limits=RuntimeLimits(max_preview_bytes=3)) as r:
            first=decode_value(r,view(t),catalog(t),_PROFILES['go1.26.10'])
            before=r.budget.decode_bytes; second=decode_value(r,view(t),catalog(t),_PROFILES['go1.26.10'])
            self.assertEqual(first.view.fields['raw_bytes'],'616263'); self.assertEqual(second.view.fields['raw_bytes'],'')
            self.assertEqual(r.budget.decode_bytes-before,16); self.assertFalse(second.completion)

    def test_kind_storage_width_must_not_read_outside_valid_view(self):
        b=bytearray(0x5000)
        for kind,size in ((22,1),(18,1),(21,1),(19,1),(20,8),(23,8),(24,8)):
            d=self.decode(b,typ(0x4000,kind,size,{'interface_methods':[]}))
            self.assertFalse(d.completion)

    def test_partial_parsed_struct_preserves_known_field_beside_unresolved_descriptor(self):
        b=bytearray(0x5000); n=typ(0x4100,6,8)
        st=typ(0x4000,25,16,{'descriptor_size':128,'struct_fields':[
            {'name':'bad','Offset':obs(0)},{'name':'good','Offset':obs(8)}]},
            {'struct_fields':(None,n.id)},status='partial')
        d=self.decode(b,st,n)
        self.assertFalse(d.completion); self.assertEqual(len(d.child_seeds),1)
        self.assertEqual(d.child_seeds[0].address,0x2008)
        self.assertEqual(len(d.view.fields.get('members',())),2)

    def test_unparsed_and_invalid_descriptors_never_seed_children(self):
        b=bytearray(0x5000); p=typ(0x4000,22,8,refs={'Elem':(0x1100,0x4100)})
        put(b,0x2000,'Q',0x3000)
        for n in (typ(0x4100,6,8,status='invalid'),typ(0x4100,6,8,status='partial')):
            d=self.decode(b,p,n); self.assertEqual(d.child_seeds,()); self.assertFalse(d.completion)

    def test_unavailable_element_size_keeps_slice_and_array_partial(self):
        b=bytearray(0x5000); put(b,0x2000,'QQQ',0x3000,1,1)
        n=typ(0x4100,6,None,status='partial')
        for t in (typ(0x4000,23,24,refs={'Elem':n.id}),typ(0x4000,17,8,{'Len':obs(1)}, {'Elem':n.id})):
            d=self.decode(b,t,n); self.assertFalse(d.completion); self.assertEqual(d.child_seeds,())
