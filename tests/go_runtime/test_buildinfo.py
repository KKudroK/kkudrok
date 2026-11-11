import tempfile
import unittest
import sys

from go_runtime_analyzer.memory_input import ProcessMemory, InputLimits
from go_runtime_analyzer.memory_input.images import discover_images
from go_runtime_analyzer.memory_input.buildinfo import decode_buildinfo, scan_buildinfo, DecodeBudget
from go_runtime_analyzer.memory_input.buildinfo_text import parse_build_settings
from tests.go_runtime.fixtures import make_capture, resident_image, build_blob


class BuildInfoTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)

    def memory(self,m,c):
        core,manifest=make_capture(self.temp.name,m,c)
        mem=ProcessMemory.open(core,manifest);self.addCleanup(mem.close);return mem

    def scan(self,blob,limits=None):
        limits=limits or InputLimits()
        mem=self.memory(*resident_image(blob=blob))
        return scan_buildinfo(mem,discover_images(mem,limits),limits=limits)

    def decode(self,blob,limits=None,address=0x1000):
        limits=limits or InputLimits()
        mem=self.memory([(address,address+len(blob),6,b'',0)],[(address,blob)])
        return decode_buildinfo(mem,address,limits=limits,budget=DecodeBudget(limits.max_decode_bytes))

    def test_no_runtime_metadata_dependency(self):
        for version in ('go1.26.10','go1.27.3'):
            r=self.scan(build_blob(version));c=r.candidates[0]
            self.assertEqual(c.raw_version,version);self.assertEqual(c.version_status,'valid')
            self.assertIsNotNone(c.image_id);self.assertTrue(r.main_scan_complete)
        self.assertFalse(any(n in sys.modules for n in ('runtime_discovery','runtime_recovery','shared.runtime_state')))

    def test_version_survives_missing_modinfo(self):
        c=self.decode(build_blob()[:-1]);self.assertEqual(c.raw_version,'go1.27.3')
        self.assertEqual(c.version_status,'valid');self.assertEqual(c.settings_status,'unavailable')

    def test_empty_and_invalid_modinfo(self):
        self.assertEqual(self.decode(build_blob()).settings_status,'empty')
        c=self.decode(build_blob(framed=b'broken'))
        self.assertEqual(c.raw_version,'go1.27.3');self.assertEqual(c.settings_status,'invalid')

    def test_quoted_duplicate_settings(self):
        settings,issues=parse_build_settings('build\t"GOOS"="linux"\nbuild\tGOOS=linux\nbuild\tflags="a b=c\\tq"\nbuild\tbroken\n')
        self.assertEqual(settings,[('GOOS','linux'),('GOOS','linux'),('flags','a b=c\tq')])
        self.assertTrue(issues)
        c=self.decode(build_blob(settings='build\tGOOS=linux\nbuild\tGOOS=darwin\n'))
        self.assertEqual(c.settings_status,'settings_conflict')

    def test_experiment_suffix_preserved(self):
        for text,expected in [('x,y','matching_text'),('y,x','unverified_difference')]:
            c=self.decode(build_blob('go1.27.3 X:x,y',settings='build\tGOEXPERIMENT='+text+'\n'))
            self.assertEqual(c.release,'go1.27.3');self.assertEqual(c.experiment_suffix,'x,y')
            self.assertEqual(c.experiment_consistency,expected)
        for version in ('go1.27rc1','go1.27beta1','devel go1.28-abc','go1.27.3-custom'):
            self.assertIsNone(self.decode(build_blob(version)).release)

    def test_magic_at_chunk_and_segment_boundaries(self):
        blob=bytes(16)+build_blob()
        for split in (20,25):
            m,c=resident_image(blob=blob);va,data=c.pop();c.extend([(va,data[:split]),(va+split,data[split:])])
            mem=self.memory(m,c);limits=InputLimits(scan_chunk_bytes=23)
            r=scan_buildinfo(mem,discover_images(mem,limits),limits=limits)
            self.assertEqual([c.address for c in r.candidates],[0x402010])

    def test_gap_cannot_create_magic(self):
        blob=build_blob();m=[(0x1000,0x1100,6,b'',0)]
        mem=self.memory(m,[(0x1000,blob[:7]),(0x1008,blob[7:])]);limits=InputLimits()
        self.assertFalse(scan_buildinfo(mem,discover_images(mem,limits),limits=limits).candidates)

    def test_invalid_alignment_header_varint_and_lengths(self):
        cases=[(build_blob(),0x1001,'rejected'),(build_blob()[:20],0x1000,'unavailable'),
               (build_blob()[:32]+b'\xff'*9+b'\x02',0x1000,'invalid'),
               (build_blob()[:32]+b'\x81\x01',0x1000,'limited')]
        for blob,address,want in cases:
            with self.subTest(want=want):self.assertEqual(self.decode(blob,address=address).version_status,want)
        pointer=bytearray(build_blob());pointer[15]=0
        self.assertEqual(self.decode(bytes(pointer)).version_status,'unsupported_format')

    def test_decode_budget_preserves_read_version(self):
        c=self.decode(build_blob(),InputLimits(max_decode_bytes=41))
        self.assertEqual(c.raw_version,'go1.27.3');self.assertEqual(c.settings_status,'partial')
        r=self.scan(build_blob(),InputLimits(max_decode_bytes=32))
        self.assertEqual(r.usage.decode_bytes,32);self.assertFalse(r.main_scan_complete)

    def test_scan_and_candidate_limits(self):
        r=self.scan(build_blob(),InputLimits(max_scan_bytes=64))
        self.assertEqual(r.usage.scan_bytes,64);self.assertFalse(r.main_scan_complete);self.assertTrue(r.unscanned_ranges)
        r=self.scan(build_blob()+bytes(6)+build_blob(),InputLimits(max_candidates=1))
        self.assertEqual(len(r.candidates),1);self.assertFalse(r.main_scan_complete)

    def test_version_association_requires_whole_extent(self):
        blob=build_blob();m,c=resident_image()
        va,data=c[1];c[1]=(va,data[:-32]+blob[:32]);m.append((va+4096,va+8192,6,b'',0));c.append((va+4096,blob[32:]+bytes(4096-len(blob[32:]))))
        mem=self.memory(m,c);limits=InputLimits();r=scan_buildinfo(mem,discover_images(mem,limits),limits=limits)
        self.assertTrue(r.candidates);self.assertIsNone(r.candidates[0].image_id)

    def test_custom_version_observed_without_stable_release(self):
        c=self.decode(build_blob('custom-toolchain'))
        self.assertEqual(c.raw_version,'custom-toolchain');self.assertEqual(c.version_status,'valid')
        self.assertIsNone(c.release)

    def test_decode_evidence_keeps_fragment_file_offsets(self):
        blob=build_blob();mem=self.memory([(0x1000,0x1100,6,b'',0)],[(0x1000,blob[:20]),(0x1014,blob[20:])])
        c=decode_buildinfo(mem,0x1000,limits=InputLimits(),budget=DecodeBudget(1024))
        self.assertEqual(c.raw_version,'go1.27.3')
        header=[e for e in c.evidence if e.role=='header']
        self.assertEqual([(e.address,e.size) for e in header],[(0x1000,20),(0x1014,12)])
        self.assertNotEqual(header[0].file_offset+20,header[1].file_offset)

    def test_scan_priority_preserves_magic_across_resident_load_boundary(self):
        import struct
        from go_runtime_analyzer.memory_input.routing import select_backend
        m,c=resident_image()
        text=bytearray(c[0][1])+bytearray(8)
        rw=bytearray(0xff8)
        struct.pack_into('<Q',text,64+32,0x1008)
        struct.pack_into('<Q',text,64+40,0x1008)
        struct.pack_into('<IIQQQQQQ',text,120,1,6,0x1008,0x401008,0,0xff8,0xff8,1)
        crossing=build_blob('go1.27.3'); text[0x1000:]=crossing[:8]; rw[:len(crossing)-8]=crossing[8:]
        other=build_blob('go1.26.10');rw[0xf8:0xf8+len(other)]=other
        m=[(0x400000,0x401000,5,b'/app',0),(0x401000,0x402000,6,b'/app',0x1000)]
        mem=self.memory(m,[(0x400000,bytes(text[:4096])),(0x401000,bytes(text[4096:])+bytes(rw))])
        limits=InputLimits();images=discover_images(mem,limits);r=scan_buildinfo(mem,images,limits=limits)
        self.assertEqual(sorted(c.address for c in r.candidates),[0x401000,0x401100])
        self.assertEqual(select_backend(mem.capture,images,r).status,'conflict')

    def test_truncation_does_not_expand_read_attempts_past_scan_budget(self):
        from unittest.mock import patch
        mem=self.memory(*resident_image(blob=build_blob()));limits=InputLimits(max_scan_bytes=1)
        images=discover_images(mem,limits)
        with mem._core.path.open('r+b') as stream:stream.truncate(0)
        calls=[];original=mem.read_va_partial
        def counted(address,size):calls.append((address,size));return original(address,size)
        with patch.object(mem,'read_va_partial',counted):r=scan_buildinfo(mem,images,limits=limits)
        self.assertLessEqual(len(calls),1);self.assertEqual(r.usage.scan_bytes,0)
        self.assertLessEqual(len(r.unscanned_ranges),2);self.assertFalse(r.main_scan_complete)

    def test_settings_outside_image_do_not_override_image_bound_version(self):
        from go_runtime_analyzer.memory_input.routing import select_backend
        m,c=resident_image();va,data=c[1];data=bytearray(data)
        blob=build_blob(settings='build\tGOARCH=arm64\n');inside=0x30
        data[-inside:]=blob[:inside];tail=blob[inside:]
        c[1]=(va,bytes(data));m.append((0x403000,0x404000,6,b'',0))
        c.append((0x403000,tail+bytes(4096-len(tail))))
        mem=self.memory(m,c);limits=InputLimits();images=discover_images(mem,limits)
        r=scan_buildinfo(mem,images,limits=limits);candidate=r.candidates[0]
        self.assertEqual(candidate.image_id,images.main_image_id)
        self.assertEqual(candidate.settings,(('GOARCH','arm64'),))
        self.assertEqual(candidate.settings_status,'unbound')
        self.assertEqual(select_backend(mem.capture,images,r).status,'selected')
