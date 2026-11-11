"""Pipeline/CLI contracts using only synthetic captured Core and manifest bytes."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from go_runtime_analyzer.memory_input import InputChangedError, prepare_input
from go_runtime_analyzer.memory_input.models import ImageLoad, RoutingDecision
from go_runtime_analyzer.runtime_metadata import recover_metadata
from go_runtime_analyzer.runtime_metadata.__main__ import main
from go_runtime_analyzer.runtime_metadata.models import MetadataLimits
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime import test_metadata_functions as fn
from tests.go_runtime import test_metadata_moduledata as md

BASE, HEADER, MODULE, TEXT = 0x400000, 0x402100, 0x402800, 0x400200


def cli_capture(directory, version='go1.26.4', *, metadata=True, bad_name=False, gap=None):
    maps, chunks = resident_image(BASE, blob=build_blob(version) if version is not None else b'')
    rw = bytearray(chunks[1][1])
    if metadata:
        struct.pack_into('<IBBBB8Q', rw, 0x100, 0xfffffff1, 0, 0, 1, 8,
                         2, 2, 0, 72, 96, 112, 128, 160)
        rw[0x148:0x156] = b'main.a\0main.b\0'
        struct.pack_into('<IIIII', rw, 0x1a0, 0, 24, 0x40, 68, 0x80)
        for i in range(2):
            struct.pack_into('<IiiIIIIIIiBBBB', rw, 0x1a0+24+i*44,
                             i*0x40, 99 if bad_name and i == 0 else i*7,
                             0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)
        for offset, value in ((0, HEADER), (160, TEXT), (168, TEXT+128),
                              (176, TEXT), (184, TEXT+128)):
            struct.pack_into('<Q', rw, 0x800+offset, value)
        for offset, values in ((8, (HEADER+72,24,24)), (32,(HEADER+96,4,4)),
                               (56,(HEADER+112,16,16)), (80,(HEADER+128,32,32)),
                               (104,(HEADER+160,128,128)), (128,(HEADER+160,3,3)),
                               (360 if version and version.startswith('go1.27.') else 336,(0,0,0))):
            struct.pack_into('<QQQ', rw, 0x800+offset, *values)
    chunks[1] = (BASE+0x2000, bytes(rw))
    if gap:
        lo, hi = gap
        chunks[1:] = [(BASE+0x2000, bytes(rw[:lo])), (BASE+0x2000+hi, bytes(rw[hi:]))]
    return make_capture(directory, maps, chunks)


class MetadataPipelineTests(unittest.TestCase):
    memory = md.ModuleTests.memory

    def prepared(self, raw=None, *, gaps=(), code=True, routing=md.ROUTING, loads=None):
        raw = fn.fixture() if raw is None else raw
        chunks, cursor = [], 0
        for lo, hi in sorted(gaps):
            if lo > cursor:
                chunks.append((md.HEADER+cursor, bytes(raw[cursor:lo])))
            cursor = hi
        chunks.append((md.HEADER+cursor, bytes(raw[cursor:])))
        if code:
            chunks.append((md.TEXT, bytes(128)))
        return self.memory(chunks=chunks, routing=routing, loads=loads)

    def test_complete_retains_raw_evidence_and_input_routing(self):
        p = self.prepared()
        report = recover_metadata(p)
        self.assertEqual(report.status, 'complete', report.issues)
        self.assertEqual(report.go_version, 'go1.26.4')
        self.assertEqual([f.name for f in report.modules[0].functions], ['main.a','main.b'])
        self.assertTrue(report.modules[0].functions[0].name_read.fragments)
        self.assertTrue(report.modules[0].module.header.fields['nfunc'].read.fragments)
        self.assertEqual(report.image_id, 'main')
        self.assertEqual(report.scope, 'selected main image only')
        self.assertEqual(len(report.usage.scan_results), 2)
        self.assertFalse(report.usage.exhausted)
        self.assertEqual(p.routing, md.ROUTING)

    def test_code_body_availability_does_not_drive_metadata_status(self):
        loads=(ImageLoad(md.HEADER, md.MODULE, 0, 4), ImageLoad(md.MODULE,0x2400,0x1000,6))
        report = recover_metadata(self.prepared(code=False, loads=loads))
        self.assertEqual(report.status, 'complete', report.issues)
        self.assertEqual([f.code_capture for f in report.modules[0].functions], ['unavailable']*2)

    def test_valid_functions_do_not_hide_incomplete_header_scan(self):
        report = recover_metadata(self.prepared(gaps=((0x500,0x504),)))
        self.assertEqual(report.status, 'partial')
        self.assertEqual([f.validation for f in report.modules[0].functions], ['valid']*2)
        self.assertFalse(report.usage.scan_results[0].complete)

    def test_header_scan_complete_does_not_hide_incomplete_pointer_scan(self):
        # Header pass consumes exactly all captured scope; pointer pass has no budget.
        report = recover_metadata(self.prepared(), limits=MetadataLimits(max_scan_bytes=0x1480))
        self.assertEqual(report.status, 'partial')
        self.assertTrue(report.usage.scan_results[0].complete)
        self.assertFalse(report.usage.scan_results[1].complete)
        self.assertTrue(report.usage.exhausted)
        self.assertIsNone(report.modules[0].module.address)

    def test_function_limit_preserves_expected_count_and_partial_status(self):
        report = recover_metadata(self.prepared(), limits=MetadataLimits(max_functions=1))
        self.assertEqual(report.status, 'partial')
        self.assertEqual(report.modules[0].module.header.nfunc, 2)
        self.assertEqual(len(report.modules[0].functions), 1)
        self.assertTrue(report.usage.exhausted)

    def test_module_partial_survives_independent_valid_functions(self):
        report = recover_metadata(self.prepared(gaps=((96,100),)))
        self.assertEqual(report.status, 'partial')
        self.assertEqual([f.validation for f in report.modules[0].functions], ['valid']*2)
        self.assertEqual(report.modules[0].module.validation, 'partial')

    def test_function_invalid_and_partial_preserve_other_function(self):
        for gaps, offset in ((((188,192),), None), ((), 99)):
            with self.subTest(gaps=gaps, offset=offset):
                raw = fn.fixture()
                if offset:
                    struct.pack_into('<i', raw, 188, offset)
                report = recover_metadata(self.prepared(raw, gaps=gaps))
                self.assertEqual(report.status, 'partial')
                self.assertIsNone(report.modules[0].functions[0].name)
                self.assertEqual(report.modules[0].functions[1].name, 'main.b')

    def test_unbound_valid_header_is_explicit(self):
        raw = fn.fixture()
        raw[0x1000:0x1400] = bytes(0x400)
        report = recover_metadata(self.prepared(raw))
        self.assertEqual(report.status, 'partial')
        self.assertEqual(len(report.modules), 1)
        self.assertIsNone(report.modules[0].module.address)
        self.assertEqual(report.modules[0].functions, ())
        self.assertTrue(report.modules[0].module.issues)

    def test_credible_partial_header_preserved_without_promoting_magic_only(self):
        raw = fn.fixture()
        raw[0x1000:0x1400] = bytes(0x400)
        report = recover_metadata(self.prepared(raw, gaps=((40,48),)))
        self.assertEqual(report.status, 'partial')
        self.assertEqual(len(report.modules), 1)
        weak = recover_metadata(self.prepared(), limits=MetadataLimits(max_decode_bytes=4))
        self.assertEqual(weak.status, 'partial')
        self.assertEqual(weak.modules, ())
        self.assertTrue(weak.headers)

    def test_rejected_headers_not_promoted_into_modules(self):
        raw = fn.fixture()
        struct.pack_into('<B', raw, 7, 4)
        report = recover_metadata(self.prepared(raw))
        self.assertEqual(report.status, 'not_found')
        self.assertEqual(report.modules, ())
        self.assertEqual(report.headers[0].validation, 'invalid')
        self.assertTrue(any('reject' in i for i in report.issues))

    def test_rejected_module_not_used_as_functions_or_ambiguity(self):
        raw = fn.fixture()
        raw[0x1200:0x1400] = raw[0x1000:0x1200]
        struct.pack_into('<Q', raw, 0x1200+168, md.TEXT+0x70)
        report = recover_metadata(self.prepared(raw))
        self.assertEqual(report.status, 'complete', report.issues)
        self.assertEqual([r.module.address for r in report.modules], [md.MODULE])
        self.assertEqual([m.validation for m in report.module_candidates], ['valid','invalid'])
        self.assertTrue(any('reject' in i for i in report.issues))

    def test_pointer_only_partial_module_is_retained_without_false_ambiguity(self):
        raw = fn.fixture()
        struct.pack_into('<Q', raw, 0x1200, md.HEADER)
        report = recover_metadata(self.prepared(raw, gaps=((0x1208,0x1400),)))
        self.assertEqual(report.status, 'partial')  # search scope has a gap
        self.assertEqual([r.module.address for r in report.modules], [md.MODULE])
        self.assertEqual(len(report.module_candidates), 2)
        self.assertEqual(report.module_candidates[1].validation, 'partial')
        self.assertFalse(any('multiple' in i for i in report.issues))
        self.assertTrue(any('weak' in i for i in report.issues))

    def test_two_plausible_module_candidates_remain_explicit_and_partial(self):
        raw = fn.fixture()
        raw[0x1200:0x1400] = raw[0x1000:0x1200]
        report = recover_metadata(self.prepared(raw))
        self.assertEqual(report.status, 'partial')
        self.assertEqual([r.module.address for r in report.modules], [md.MODULE,md.MODULE+0x200])
        self.assertEqual([len(r.functions) for r in report.modules], [2,2])
        self.assertTrue(any('multiple' in i for i in report.issues))

    def test_empty_complete_scope_is_not_found_but_gap_is_partial(self):
        raw = bytearray(0x1400)
        for gaps, status in (((), 'not_found'), (((0x500,0x504),),'partial')):
            with self.subTest(gaps=gaps):
                report = recover_metadata(self.prepared(raw, gaps=gaps))
                self.assertEqual(report.status, status)
                self.assertEqual(report.modules, ())

    def test_non_selected_routing_never_runs_decoders(self):
        for routing, status in ((RoutingDecision('unknown'), 'not_run'),
                                (RoutingDecision('conflict'), 'not_run'),
                                (RoutingDecision('incomplete'), 'not_run'),
                                (RoutingDecision('unsupported', version='go1.25.0'), 'unsupported'),
                                (replace(md.ROUTING, layout_key='unregistered'), 'unsupported')):
            with self.subTest(routing=routing):
                report = recover_metadata(self.prepared(routing=routing))
                self.assertEqual(report.status, status)
                self.assertEqual(report.modules, ())
                self.assertIsNone(report.usage)
                self.assertTrue(report.issues)

    def test_zero_size_function_is_metadata_complete(self):
        raw = fn.fixture(entries=(0,0x40,0x40,0x80), offsets=(28,72,116), names=b'main.a\0main.b\0main.c\0')
        struct.pack_into('<QQQ', raw, 0x1068, fn.PCLN, 160, 160)
        report = recover_metadata(self.prepared(raw))
        self.assertEqual(report.status, 'complete', report.issues)
        self.assertEqual([f.name for f in report.modules[0].functions], ['main.a','main.b','main.c'])
        self.assertEqual(report.modules[0].functions[1].code_capture, 'not_applicable')
        self.assertEqual(report.modules[0].functions[1].code_ranges, ())

    def test_observations_remain_usable_after_input_context_closes(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        core, manifest = cli_capture(tmp.name)
        with prepare_input(core, manifest) as prepared:
            report = recover_metadata(prepared)
        self.assertEqual(report.status, 'complete')
        self.assertTrue(report.modules[0].module.header.fields['nfunc'].read.fragments)
        self.assertEqual(b''.join(f.data for f in report.modules[0].functions[0].name_read.fragments), b'main.a\0')
        self.assertEqual(report.to_dict()['modules'][0]['functions'][0]['name'], 'main.a')

    def test_changed_input_propagates_before_any_route_or_result(self):
        for selected in (True, False):
            p = self.prepared(routing=md.ROUTING if selected else RoutingDecision('unknown'))
            p.memory._manifest_path.write_text(p.memory._manifest_path.read_text()+' ')
            with self.assertRaises(InputChangedError):
                recover_metadata(p)




if __name__ == '__main__':
    unittest.main()
