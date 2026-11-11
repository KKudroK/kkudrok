import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from go_runtime_analyzer.memory_input import ProcessMemory, InputLimits
from go_runtime_analyzer.memory_input.images import discover_images, build_scan_ranges
from tests.go_runtime.fixtures import make_capture, resident_image


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)

    def inspect(self, mappings, chunks, **kwargs):
        core, manifest=make_capture(self.temp.name,mappings,chunks,**kwargs)
        memory=ProcessMemory.open(core,manifest); self.addCleanup(memory.close)
        return memory,discover_images(memory,InputLimits())

    def test_exec_and_pie_main(self):
        for kind in (2,3):
            with self.subTest(kind=kind):
                memory, report=self.inspect(*resident_image(kind=kind))
                self.assertEqual(report.main_image_id,report.images[0].image_id)
                self.assertEqual(report.images[0].load_bias,0 if kind==2 else 0x400000)
                ranges=build_scan_ranges(memory,report)
                self.assertEqual((ranges[0].start,ranges[0].end,ranges[0].purpose),(0x402000,0x403000,'main'))

    def test_same_path_different_bias_is_distinct_and_ambiguous(self):
        m,c=resident_image(kind=3); m2,c2=resident_image(0x800000,kind=3)
        _,r=self.inspect(m+m2,c+c2)
        self.assertEqual(len(r.images),2); self.assertIsNone(r.main_image_id)
        self.assertEqual(r.main_status,'unbound')

    def test_heap_elf_copy_not_main(self):
        m,c=resident_image(path=b'')
        _,r=self.inspect(m,c)
        self.assertFalse(r.images); self.assertIsNone(r.main_image_id)

    def test_missing_resident_header_unbound(self):
        m,c=resident_image(); _,r=self.inspect(m,c[1:])
        self.assertIsNone(r.main_image_id); self.assertTrue(r.issues)

    def test_auxv_executable_conflict(self):
        m,c=resident_image();m2,c2=resident_image(0x800000,kind=3,path=b'/plugin')
        _,r=self.inspect(m+m2,c+c2,auxv=((3,0x800040),(4,56),(5,2),(9,0x800200)))
        self.assertEqual(r.main_status,'conflict');self.assertIsNone(r.main_image_id)

    def test_auxv_selects_main_without_path(self):
        _,r=self.inspect(*resident_image(),executable=None,auxv=((3,0x400040),(4,56),(5,2),(9,0x400200)))
        self.assertIsNotNone(r.main_image_id)

    def test_deleted_path_preserves_raw(self):
        _,r=self.inspect(*resident_image(path=b'/app (deleted)'))
        self.assertIsNotNone(r.main_image_id)
        self.assertEqual(r.images[0].raw_path,b'/app (deleted)')

    def test_bss_excluded_from_main_search(self):
        memory,r=self.inspect(*resident_image(bss=4096))
        self.assertEqual(sum(s.end-s.start for s in r.main_search_ranges),8192)
        self.assertTrue(any(s.start==0x403000 and s.purpose=='unbound' for s in build_scan_ranges(memory,r)))

    def test_main_capture_gap_is_distinct_from_unscanned(self):
        m,c=resident_image();va,blob=c[1];c[1]=(va,blob[:128])
        _,r=self.inspect(m,c)
        self.assertEqual([(g.start,g.end) for g in r.search_coverage],[(0x402080,0x403000)])

    def test_nt_file_offset_mismatch_rejects_image(self):
        m,c=resident_image();a,b,f,p,_=m[1];m[1]=(a,b,f,p,0x2000)
        _,r=self.inspect(m,c)
        self.assertFalse(r.images)

    def test_external_executable_never_opened(self):
        core,manifest=make_capture(self.temp.name,*resident_image())
        allowed={core,manifest}; original=Path.open
        def guarded(path,*args,**kwargs):
            if path not in allowed: raise AssertionError('external file access')
            return original(path,*args,**kwargs)
        with patch.object(Path,'open',guarded),ProcessMemory.open(core,manifest) as memory:
            self.assertIsNotNone(discover_images(memory,InputLimits()).main_image_id)

    def test_program_headers_in_noncontiguous_load(self):
        import struct
        m,c=resident_image()
        header=bytearray(c[0][1]); rw=bytearray(c[1][1])
        rw[:112]=header[64:176];header[64:176]=bytes(112)
        struct.pack_into('<Q',header,32,0x1000)
        c=[(c[0][0],bytes(header)),(c[1][0],bytes(rw))]
        _,r=self.inspect(m,c,auxv=((3,0x402000),(4,56),(5,2),(9,0x400200)))
        self.assertIsNotNone(r.main_image_id)
        self.assertEqual(r.images[0].phdr_va,0x402000)

    def test_uncaptured_same_path_anchor_prevents_false_unique_main(self):
        m,c=resident_image(kind=3);m2,c2=resident_image(0x800000,kind=3)
        _,r=self.inspect(m+m2,c[1:]+c2)
        self.assertIsNone(r.main_image_id)
        # Complete AUXV may resolve this ambiguity using captured image evidence.
        _,r=self.inspect(m+m2,c[1:]+c2,auxv=((3,0x800040),(4,56),(5,2),(9,0x800200)))
        self.assertIsNotNone(r.main_image_id)
        self.assertEqual(next(i.header_va for i in r.images if i.image_id==r.main_image_id),0x800000)
