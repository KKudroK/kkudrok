"""Literal binary ABI fixtures, independent of production layouts."""
import struct
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import replace

from go_runtime_analyzer.memory_input import ProcessMemory
from go_runtime_analyzer.memory_input.models import ImageLoad, ImageRecord
from tests.go_runtime.fixtures import make_capture
from go_runtime_analyzer.runtime_state.models import RuntimeBudget, RuntimeLimits, RuntimeModule, FieldObservation, SliceObservation
from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from go_runtime_analyzer.runtime_state.reader import StateReader
from go_runtime_analyzer.runtime_metadata.models import HeaderRecord, ModuleRecord, ModuleResult, MetadataReport
from go_runtime_analyzer.runtime_state.modules import extend_modules
from go_runtime_analyzer.runtime_state.types import recover_types


def obs(v): return FieldObservation(value=v)
def sl(data, n, cap=None): return SliceObservation(obs(data), obs(n), obs(n if cap is None else cap))

@contextmanager
def memory_reader(blob, gaps=(), limits=None, mappings=None):
    with tempfile.TemporaryDirectory() as d:
        chunks=[]; p=0
        for a,b in (*gaps,(len(blob),len(blob))):
            if p<a: chunks.append((0x1000+p,bytes(blob[p:a])))
            p=b
        mappings=mappings or [(0x1000,0x1000+len(blob),6,b'/app',0)]
        split=[]
        for at,data in chunks:
            while data:
                mapping=next(m for m in mappings if m[0]<=at<m[1])
                n=min(len(data),mapping[1]-at); split.append((at,data[:n])); at+=n; data=data[n:]
        core,manifest=make_capture(d,mappings,split)
        with ProcessMemory(core,manifest) as memory:
            yield StateReader(memory,RuntimeBudget(limits or RuntimeLimits()))


def put(blob, address, fmt, *v): struct.pack_into('<'+fmt,blob,address-0x1000,*v)
def descriptor(blob, address, kind=2, size=8, *, name=0x500, flags=0):
    put(blob,address,'QQIBBBBQQii',size,0,0,flags,8,8,kind,0,0,name,0)


def fixture_image(blob, *, file_size=None, memory_size=None, extra_loads=()):
    file_size=len(blob) if file_size is None else file_size
    memory_size=file_size if memory_size is None else memory_size
    loads=((0,0x1000,file_size,memory_size,6,4096),)+extra_loads
    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
    put(blob,0x1000,'16sHHIQQQIHHHHHH',ident,2,62,1,0x1000,64,0,0,64,56,len(loads),0,0,0)
    file_ranges=[]
    for i,(off,va,filesz,memsz,flags,align) in enumerate(loads):
        put(blob,0x1040+56*i,'IIQQQQQQ',1,flags,off,va,0,filesz,memsz,align)
        if filesz: file_ranges.append(ImageLoad(va,va+filesz,off,flags))
    return ImageRecord('fixture-image',0x1000,0,'/app',b'/app',tuple(file_ranges),0x1040,len(loads),56,0x1000)


def module(version='go1.26.10', **kw):
    ranges={'types':(0x2000,0x2800),'type_descriptors':(0x2000,0x2800), 'itabs':(0,0), 'image_readable:0':(0x1000,0x3000)}
    ranges.update(kw.pop('ranges',{}))
    return RuntimeModule(0x1100,ranges=ranges,fields=kw.pop('fields',{}),
        slices=kw.pop('slices',{'typelinks':sl(0x1800,1)}),status='valid',**kw)


class TypeTests(unittest.TestCase):
    def blob(self):
        b=bytearray(0x2000); put(b,0x1800,'i',0); b[0x1500:0x1505]=b'\x00\x03int'; return b

    def recover(self,b,m=None,version='go1.26.10',gaps=(),limits=None):
        with memory_reader(b,gaps,limits) as r: return recover_types(r,(m or module(),),_PROFILES[version])

    def test_signed_typelink_and_nested_cycle(self):
        b=self.blob(); put(b,0x1800,'i',-0x100); descriptor(b,0x1f00,22); put(b,0x1f30,'Q',0x2000)
        descriptor(b,0x2000,23); put(b,0x2030,'Q',0x1f00)
        m=module(ranges={'types':(0x1f00,0x2800),'type_descriptors':(0x1f00,0x2800)})
        # A negative signed offset must remain negative and be rejected, not wrap.
        c=self.recover(b,m); self.assertFalse(c.enumeration_complete); self.assertTrue(c.invalid)
        put(b,0x1800,'i',0); c=self.recover(b,m)
        self.assertEqual(set(c.records),{(0x1100,0x1f00),(0x1100,0x2000)})
        self.assertEqual(c.records[0x1100,0x2000].references['Elem'],(0x1100,0x1f00))
        self.assertTrue(c.enumeration_complete)

    def test_scalar_fields_and_name_zero_missing_are_distinct(self):
        b=self.blob(); descriptor(b,0x2000,size=0)
        c=self.recover(b); t=c.records[0x1100,0x2000]
        self.assertEqual(t.size,0); self.assertIn('typelinks',t.fields); self.assertTrue(t.fields['typelinks'][0].read.complete); self.assertEqual(t.name,'int'); self.assertEqual(t.fields['GCData'].value,0)
        c=self.recover(b,gaps=((0x1008,0x1010),)); t=c.records[0x1100,0x2000]
        self.assertEqual(t.size,0); self.assertIsNone(t.fields['PtrBytes'].value); self.assertEqual(t.status,'partial')

    def test_127_contiguous_descriptor_formula_and_names_after_typedesclen(self):
        b=self.blob(); descriptor(b,0x2008,19,flags=1); put(b,0x2038,'HH',1,0x8001)
        put(b,0x2040,'IHHII',0,1,0,32,0); put(b,0x2050,'QQ',0x2070,0x2070)
        put(b,0x2060,'iiii',0,0x70,-1,-1); descriptor(b,0x2070)
        m=module('go1.27.3',ranges={'type_descriptors':(0x2000,0x20a0)},slices={})
        c=self.recover(b,m,'go1.27.3'); self.assertTrue(c.enumeration_complete,c.issues)
        t=c.records[0x1100,0x2008]; self.assertEqual(t.fields['descriptor_size'],104)
        self.assertEqual(t.references['inputs'],((0x1100,0x2070),)); self.assertTrue(t.fields['variadic'])
        self.assertEqual(t.name,'int'); self.assertEqual(t.fields['uncommon']['Mcount'].value,1)

    def test_127_middle_gap_stops_without_resynchronization(self):
        b=self.blob(); descriptor(b,0x2008); descriptor(b,0x2038); descriptor(b,0x2068)
        m=module('go1.27.3',ranges={'type_descriptors':(0x2000,0x2098)},slices={})
        c=self.recover(b,m,'go1.27.3',gaps=((0x1038,0x1040),))
        self.assertIn((0x1100,0x2008),c.records); self.assertNotIn((0x1100,0x2068),c.records)
        self.assertFalse(c.enumeration_complete)

    def test_bad_extension_length_stops_127(self):
        b=self.blob(); descriptor(b,0x2008,25); put(b,0x2040,'QQQ',0x2058,(1<<63),1<<63)
        m=module('go1.27.3',ranges={'type_descriptors':(0x2000,0x2100)},slices={})
        c=self.recover(b,m,'go1.27.3'); self.assertFalse(c.enumeration_complete); self.assertTrue(c.invalid)

    def test_struct_names_tags_offsets_and_outside_reference(self):
        b=self.blob(); descriptor(b,0x2000,25,size=16); put(b,0x2038,'QQQ',0x2100,1,1)
        put(b,0x2100,'QQQ',0x2510,0x9000,8); b[0x1510:0x151b]=b'\x02\x01X\x06json:x'
        c=self.recover(b); t=c.records[0x1100,0x2000]; f=t.fields['struct_fields'][0]
        self.assertEqual((f['name'],f['tag'],f['Offset'].value),('X','json:x',8))
        self.assertEqual(t.references['struct_fields'],(None,)); self.assertTrue(c.unresolved)
        self.assertFalse(c.enumeration_complete)

    def test_native_map_layout_both_versions(self):
        for v,kind_size in [('go1.26.10',112),('go1.27.3',136)]:
            b=self.blob(); a=0x2008 if '27' in v else 0x2000; descriptor(b,a,21)
            put(b,a+48,'QQQQQ',a,a,a,0,128)
            if '27' in v: put(b,a+88,'QQQQQI',8,8,72,8,8,0)
            else: put(b,a+88,'QQI',16,8,0)
            m=module(v,ranges={'type_descriptors':(0x2000,a+kind_size)},slices={} if '27' in v else {'typelinks':sl(0x1800,1)})
            t=self.recover(b,m,v).records[0x1100,a]
            self.assertEqual(t.fields['descriptor_size'],kind_size)
            self.assertEqual(t.fields['KeyStride' if '27' in v else 'SlotSize'].value,8 if '27' in v else 16)

    def test_type_budget_stops_cycle_without_dropping_prefix(self):
        b=self.blob(); descriptor(b,0x2000,22); put(b,0x2030,'Q',0x2100); descriptor(b,0x2100)
        c=self.recover(b,limits=RuntimeLimits(max_types=1)); self.assertEqual(len(c.records),1)
        self.assertFalse(c.enumeration_complete); self.assertTrue(c.unresolved)

    def test_missing_type_range_never_reads_arbitrary_roots(self):
        b=self.blob(); descriptor(b,0x2000)
        c=self.recover(b,module(ranges={'types':(None,None)}))
        self.assertEqual(c.records,{}); self.assertFalse(c.enumeration_complete)

    def test_kind_flag_is_invalid_in_both_exact_versions(self):
        for v,a in [('go1.26.10',0x2000),('go1.27.3',0x2008)]:
            b=self.blob(); descriptor(b,a,34)
            m=module(v,ranges={'type_descriptors':(0x2000,a+48)},slices={} if '27' in v else {'typelinks':sl(0x1800,1)})
            c=self.recover(b,m,v); self.assertTrue(c.invalid); self.assertFalse(c.enumeration_complete)

    def test_missing_nested_struct_offset_is_partial(self):
        b=self.blob(); descriptor(b,0x2000,25,size=16); put(b,0x2038,'QQQ',0x2100,1,1)
        put(b,0x2100,'QQQ',0x2510,0x2000,8); b[0x1510:0x1513]=b'\x00\x01X'
        c=self.recover(b,gaps=((0x1110,0x1118),))
        self.assertEqual(c.records[0x1100,0x2000].status,'partial'); self.assertFalse(c.enumeration_complete)

    def test_itab_roots_preserve_concrete_interface_and_functions(self):
        b=self.blob(); descriptor(b,0x2000); descriptor(b,0x2100,20)
        put(b,0x2138,'QQQ',0x2200,1,1); put(b,0x2200,'ii',0x510,0)
        b[0x1510:0x1513]=b'\x00\x01M'; put(b,0x1880,'Q',0x2300)
        put(b,0x2300,'QQI',0x2100,0x2000,0); put(b,0x2318,'Q',0x8000)
        m=module(slices={'typelinks':sl(0x1800,1),'itablinks':sl(0x1880,1)})
        c=self.recover(b,m); self.assertIn((0x1100,0x2100),c.records)
        it=c.references[0]; self.assertEqual(it['Inter'],(0x1100,0x2100)); self.assertEqual(it['Type'],(0x1100,0x2000))
        self.assertEqual(it['functions'][0].value,0x8000); self.assertEqual(it['status'],'valid')

    def test_method_nil_unreachable_sentinels_vs_missing_and_other_negative(self):
        for off in (0,-1):
            b=self.blob(); descriptor(b,0x2000,flags=1)
            put(b,0x2030,'IHHII',0,1,0,16,0); put(b,0x2040,'iiii',0,off,-1,-1)
            c=self.recover(b); self.assertTrue(c.enumeration_complete,c.unresolved)
            t=c.records[0x1100,0x2000]
            self.assertEqual(t.references['methods'],(None,)); self.assertEqual(t.fields['methods'][0]['Mtyp'].value,off)
            self.assertEqual(t.fields['methods'][0]['type_status'],'nil' if off==0 else 'unreachable')
        c=self.recover(b,gaps=((0x1044,0x1048),)); self.assertFalse(c.enumeration_complete); self.assertTrue(c.unresolved)
        put(b,0x2044,'i',-2); c=self.recover(b); self.assertFalse(c.enumeration_complete); self.assertTrue(c.unresolved)

    def test_typemap_substitution_is_explicitly_unsupported(self):
        b=self.blob(); descriptor(b,0x2000)
        c=self.recover(b,module(fields={'typemap':obs(0x1900)}))
        self.assertFalse(c.enumeration_complete); self.assertTrue(any('typemap' in i for i in c.issues))

    def test_zero_member_length_with_negative_capacity_is_invalid(self):
        b=self.blob(); descriptor(b,0x2000,25); put(b,0x2038,'Qqq',0,0,-1)
        c=self.recover(b); self.assertTrue(c.invalid); self.assertFalse(c.enumeration_complete)
        self.assertEqual(c.records[0x1100,0x2000].fields['Fields']['capacity'].value,-1)

    def test_outside_itab_pointer_retained_without_dereference(self):
        b=self.blob(); descriptor(b,0x2000); descriptor(b,0x2100,20)
        put(b,0x2138,'QQQ',0x2200,1,1); put(b,0x2200,'ii',0x510,0)
        b[0x1510:0x1513]=b'\x00\x01M'; put(b,0x1880,'Q',0x2900)
        put(b,0x2900,'QQI',0x2100,0x2000,0); put(b,0x2918,'Q',0x8000)
        m=module(ranges={'image_readable:0':(0x1000,0x2800)},slices={'typelinks':sl(0x1800,1),'itablinks':sl(0x1880,1)})
        c=self.recover(b,m); entry=c.references[0]
        self.assertNotEqual(entry['status'],'valid'); self.assertEqual(entry['address'],0x2900)
        self.assertEqual(entry['link'].value,0x2900); self.assertNotIn('fields',entry)
        self.assertNotIn((0x1100,0x2100),c.records)

    def test_outside_typelink_and_itablink_tables_are_not_read(self):
        b=self.blob(); descriptor(b,0x2000); put(b,0x1800,'Q',0x2300)
        m=module(ranges={'image_readable:0':(0x2000,0x2800)},slices={'typelinks':sl(0x1800,1),'itablinks':sl(0x1880,1)})
        with memory_reader(b) as r:
            c=recover_types(r,(m,),_PROFILES['go1.26.10']); self.assertEqual(r.budget.decode_bytes,0)
        self.assertFalse(c.enumeration_complete); self.assertTrue(c.unresolved)

    def test_observed_nil_empty_itablinks_require_no_table_bytes(self):
        b=self.blob(); descriptor(b,0x2000)
        m=module(slices={'typelinks':sl(0x1800,1),'itablinks':sl(0,0)})
        c=self.recover(b,m); self.assertTrue(c.enumeration_complete,c.unresolved)
        self.assertEqual(c.references,())


class ModuleTests(unittest.TestCase):
    def test_ranges_descriptor_vs_type_data_and_overflow(self):
        b=bytearray(0x3000); a=0x1100
        # Explicit literal source offsets; not generated from the production profile.
        for off,v in [(296,0x2000),(304,0x80),(312,0x2800),(320,0x100),(328,0x40),(344,0x2900)]: put(b,a+off,'Q',v)
        image=fixture_image(b)
        meta=MetadataReport('go1.27.3','complete',(ModuleResult(ModuleRecord(a,HeaderRecord(0x1800))),),image_id=image.image_id)
        with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.ranges['type_descriptors'],(0x2000,0x2080)); self.assertEqual(m.ranges['types'],(0x2000,0x2800))
        self.assertEqual(m.ranges['itabs'],(0x2100,0x2140)); self.assertEqual(m.ranges['gofunc'],(0x2900,0x4000))
        put(b,a+304,'Q',(1<<64)-1)
        with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.checks['type_descriptors'],'invalid'); self.assertEqual(m.ranges['type_descriptors'],(None,None))

    def test_other_image_gofunc_is_not_authorized(self):
        b=bytearray(0x3000); a=0x1100
        put(b,a+344,'Q',0x9000)
        image=fixture_image(b)
        meta=MetadataReport('go1.27.3','complete',(ModuleResult(ModuleRecord(a,HeaderRecord(0x1800))),),image_id=image.image_id)
        with memory_reader(b) as r:
            m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.ranges['gofunc'],(None,None)); self.assertEqual(m.checks['gofunc'],'partial')

    def test_type_data_outside_selected_image_is_not_authorized(self):
        b=bytearray(0x3000); a=0x1100
        for off,v in ((296,0x9000),(304,0x80),(312,0x9800)): put(b,a+off,'Q',v)
        image=fixture_image(b)
        meta=MetadataReport('go1.27.3','complete',(ModuleResult(ModuleRecord(a,HeaderRecord(0x1800))),),image_id=image.image_id)
        with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.ranges['types'],(None,None)); self.assertEqual(m.checks['types'],'invalid')

    def scope_fixture(self):
        b=bytearray(0x4000); a=0x1100
        for off,v in ((208,0x3100),(216,0x3200),(224,0x3200),(232,0x3800),
                      (296,0x2000),(304,8),(312,0x2800),(320,0x100),(328,0),(344,0x2900)):
            put(b,a+off,'Q',v)
        image=fixture_image(b,file_size=0x2000,memory_size=0x3000)
        meta=MetadataReport('go1.27.3','complete',(ModuleResult(ModuleRecord(a,HeaderRecord(0x1800))),),image_id=image.image_id)
        return b,image,meta

    def test_globals_require_selected_image_provenance(self):
        b,image,meta=self.scope_fixture()
        with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'])[0]
        self.assertEqual(m.fields['data'].value,0x3100); self.assertEqual(m.ranges['data'],(None,None))
        with memory_reader(b) as r: m=extend_modules(r,replace(meta,image_id='other'),_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.ranges['bss'],(None,None))

    def test_heap_same_filename_and_other_image_globals_are_not_authorized(self):
        b,image,meta=self.scope_fixture(); put(b,0x1100+208,'QQ',0x4500,0x4600)
        with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.ranges['data'],(None,None)); self.assertEqual(m.checks['data'],'invalid')
        self.assertEqual(m.fields['data'].value,0x4500)

    def test_anonymous_bss_tail_and_zero_filesz_load_are_authorized(self):
        for zero_file_load in (False,True):
            b,image,meta=self.scope_fixture()
            if zero_file_load:
                image=fixture_image(b,file_size=0x2000,memory_size=0x2000,
                    extra_loads=((0x2000,0x3000,0,0x1000,6,4096),))
            mappings=[(0x1000,0x3000,6,b'/app',0),(0x3000,0x5000,6,b'',0)]
            with memory_reader(b,mappings=mappings) as r:
                m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
            self.assertEqual(m.ranges['bss'],(0x3200,0x3800)); self.assertEqual(m.checks['bss'],'pass')
            self.assertEqual(m.ranges['gofunc'],(0x2900,0x3000))

    def test_missing_or_changed_program_headers_withhold_ranges(self):
        b,image,meta=self.scope_fixture()
        for missing in (True,False):
            if not missing: put(b,0x1044,'I',4)
            with memory_reader(b,gaps=((0x40,0x78),) if missing else ()) as r:
                m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
            self.assertEqual(m.ranges['data'],(None,None)); self.assertEqual(m.ranges['types'],(None,None))
            self.assertEqual(m.ranges['gofunc'],(None,None)); self.assertEqual(m.fields['gofunc'].value,0x2900)

    def test_types_and_gofunc_cannot_use_same_filename_outside_load(self):
        b,image,meta=self.scope_fixture()
        for off,v in ((296,0x4500),(312,0x4800),(344,0x4900)): put(b,0x1100+off,'Q',v)
        with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
        self.assertEqual(m.ranges['types'],(None,None)); self.assertEqual(m.ranges['gofunc'],(None,None))

    def test_bad_memory_geometry_overlap_alignment_and_count_withhold_scope(self):
        for defect in ('size','overlap','alignment','count'):
            b,image,meta=self.scope_fixture()
            if defect=='size': put(b,0x1068,'Q',0x1fff)
            elif defect=='alignment': put(b,0x1070,'Q',3)
            elif defect=='overlap':
                image=fixture_image(b,file_size=0x2000,memory_size=0x2000,
                    extra_loads=((0x2000,0x2f00,0,0x200,6,1),))
            else: image=replace(image,phnum=1025)
            with memory_reader(b) as r: m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
            self.assertEqual(m.checks['selected_image'],'partial',defect)
            self.assertEqual(m.ranges['bss'],(None,None),defect)

    def test_module_and_header_origins_are_bound_to_selected_loads(self):
        b,image,meta=self.scope_fixture(); md=meta.modules[0].module
        for bad in (replace(md,address=0x4500),replace(md,header=HeaderRecord(0x4500))):
            changed=replace(meta,modules=(ModuleResult(bad),))
            with memory_reader(b) as r: m=extend_modules(r,changed,_PROFILES['go1.27.3'],image=image)[0]
            self.assertEqual(m.checks['selected_image'],'partial'); self.assertEqual(m.ranges['bss'],(None,None))

    def test_phdr_read_uses_same_atomic_runtime_budget(self):
        b,image,meta=self.scope_fixture()
        with memory_reader(b,limits=RuntimeLimits(max_decode_bytes=55)) as r:
            m=extend_modules(r,meta,_PROFILES['go1.27.3'],image=image)[0]
            self.assertLessEqual(r.budget.decode_bytes,55); self.assertTrue(r.budget.exhausted)
        self.assertEqual(m.checks['selected_image'],'partial'); self.assertEqual(m.ranges['bss'],(None,None))

if __name__=='__main__': unittest.main()
