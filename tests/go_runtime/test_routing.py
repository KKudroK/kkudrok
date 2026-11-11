import tempfile
import unittest
from dataclasses import replace

from go_runtime_analyzer.memory_input import ProcessMemory, InputLimits
from go_runtime_analyzer.memory_input.images import discover_images
from go_runtime_analyzer.memory_input.buildinfo import scan_buildinfo
from go_runtime_analyzer.memory_input.routing import select_backend
from tests.go_runtime.fixtures import make_capture, resident_image, build_blob


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)

    def reports(self,blob=None,*,limits=None,heap=None,plugin=None,gap=False,executable='/app'):
        limits=limits or InputLimits()
        m,c=resident_image(blob=blob if blob is not None else build_blob())
        if gap:va,b=c[1];c[1]=(va,b[:128])
        if plugin:
            pm,pc=resident_image(0x800000,kind=3,path=b'/plugin',blob=plugin);m+=pm;c+=pc
        if heap is not None:
            m.append((0xa00000,0xa01000,6,b'',0));c.append((0xa00000,heap))
        core,manifest=make_capture(self.temp.name,m,c,executable=executable)
        memory=ProcessMemory.open(core,manifest);self.addCleanup(memory.close)
        images=discover_images(memory,limits);builds=scan_buildinfo(memory,images,limits=limits)
        return memory.capture,images,builds

    def test_exact_allowlist_and_unvalidated_layout(self):
        cases=[('go1.26.0','selected','go126-linux-amd64'),('go1.26.10','selected','go126-linux-amd64'),
               ('go1.27.0','selected','go127-linux-amd64'),('go1.27.3','selected','go127-linux-amd64'),
               *[(v,'unsupported',None) for v in ('go1.26.11','go1.27.4','go1.25.5','go1.27rc1',
                 'go1.27beta1','devel go1.28-abc','custom-toolchain','go1.27.03')]]
        for version,status,backend in cases:
            with self.subTest(version=version):
                r=select_backend(*self.reports(build_blob(version)))
                self.assertEqual((r.status,r.backend_key,r.version),(status,backend,version))
                self.assertEqual((r.metadata_validation,r.runtime_validation),('not_run','not_run'))

    def test_other_image_and_heap_versions_do_not_override_main(self):
        reports=self.reports(build_blob('go1.26.10'),plugin=build_blob('go1.27.3'),heap=build_blob('go1.25.5'))
        r=select_backend(*reports);self.assertEqual(r.status,'selected');self.assertEqual(r.version,'go1.26.10')
        self.assertEqual(len(reports[2].candidates),3)

    def test_same_image_conflicting_versions_or_settings(self):
        cases=[build_blob('go1.27.3')+bytes(6)+build_blob('go1.26.10'),
               build_blob(settings='build\tGOOS=linux\nbuild\tGOOS=darwin\n'),
               build_blob(settings='build\tGOARCH=arm64\n'),build_blob(settings='build\tGOOS=windows\n')]
        for blob in cases:
            with self.subTest(blob=blob):self.assertEqual(select_backend(*self.reports(blob)).status,'conflict')

    def test_same_version_candidates_preserve_addresses(self):
        r=select_backend(*self.reports(build_blob()+bytes(6)+build_blob()))
        self.assertEqual(r.status,'selected');self.assertEqual(r.candidate_addresses,(0x402000,0x402030))

    def test_settings_errors_alone_do_not_discard_valid_version(self):
        for blob in (build_blob(framed=b'broken'),build_blob(settings='build\tbad\n')):
            with self.subTest(blob=blob):self.assertEqual(select_backend(*self.reports(blob)).status,'selected')

    def test_unknown_and_unbound_are_explicit(self):
        self.assertEqual(select_backend(*self.reports(b'')).status,'unknown')
        self.assertEqual(select_backend(*self.reports(executable=None)).status,'unbound')
        # An identified main with ONLY a heap copy still has no observed main version.
        self.assertEqual(select_backend(*self.reports(b'',heap=build_blob())).status,'unknown')

    def test_main_gap_budget_or_input_change_is_incomplete(self):
        for reports in (self.reports(gap=True),self.reports(limits=InputLimits(max_scan_bytes=64)),
                        self.reports(limits=InputLimits(max_decode_bytes=32))):
            self.assertEqual(select_backend(*reports).status,'incomplete')
        capture,images,builds=self.reports()
        self.assertEqual(select_backend(replace(capture,input_changed=True),images,builds).status,'incomplete')

    def test_partial_heap_and_after_main_budget_keep_main_selection(self):
        for limits in (InputLimits(),InputLimits(max_scan_bytes=8192)):
            self.assertEqual(select_backend(*self.reports(heap=b'x'*128,limits=limits)).status,'selected')

    def test_experiment_suffix_raw_difference_is_not_a_conflict(self):
        for raw in ('x,y','y,x'):
            reports=self.reports(build_blob('go1.27.3 X:x,y',settings='build\tGOEXPERIMENT='+raw+'\n'))
            self.assertEqual(select_backend(*reports).status,'selected')

    def test_conflict_precedes_incomplete(self):
        reports=self.reports(build_blob(settings='build\tGOARCH=arm64\n'),gap=True)
        self.assertEqual(select_backend(*reports).status,'conflict')

    def test_nonrouting_settings_conflict_is_retained(self):
        reports=self.reports(build_blob(settings='build\t-tag=a\nbuild\t-tag=b\n'))
        self.assertEqual(reports[2].candidates[0].settings_status,'settings_conflict')
        self.assertEqual(select_backend(*reports).status,'selected')
