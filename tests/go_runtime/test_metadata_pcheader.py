"""Synthetic PodDump tests; headers are constructed independently of profiles."""
from dataclasses import replace
import struct
import tempfile
import unittest

from go_runtime_analyzer.memory_input import ProcessMemory
from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.memory_input.models import (BuildInfoReport, ImageLoad, ImageRecord, ImageReport,
                                 InputLimits, PreparedInput, RoutingDecision, ScanRange)
from go_runtime_analyzer.runtime_metadata.models import MetadataBudget, MetadataLimits
from go_runtime_analyzer.runtime_metadata.profiles import select_profile
from tests.go_runtime.fixtures import make_capture
from go_runtime_analyzer.runtime_metadata.pcheader import find_headers, parse_header
from go_runtime_analyzer.runtime_metadata.scan import scan_bytes

BASE = 0x1000
ROUTING = RoutingDecision('selected', 'go126-linux-amd64', 'go1.26.0-linux-amd64', 'main', 'go1.26.4')
PROFILE = select_profile(ROUTING)


def header(**changes):
    values = dict(magic=0xfffffff1, pad1=0, pad2=0, minLC=1, ptrSize=8,
                  nfunc=2, nfiles=2, reserved=0, funcnameOffset=72,
                  cuOffset=100, filetabOffset=120, pctabOffset=130, pclnOffset=150)
    values.update(changes)
    return struct.pack('<IBBBB8Q', *values.values())


class HeaderTests(unittest.TestCase):
    def memory(self, chunks, *, end=0x1400, loads=None, mappings=None, limits=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        maps = mappings or [(BASE, end, 4, b'/app', 0)]
        core, manifest = make_capture(tmp.name, maps, chunks)
        memory = ProcessMemory(core, manifest, limits=limits)
        self.addCleanup(memory.close)
        loads = loads or (ImageLoad(BASE, end, 0, 4),)
        image = ImageRecord('main', BASE, 0, '/app', b'/app', loads, BASE, 1, 56, BASE)
        prepared = PreparedInput(memory, ImageReport((image,), 'main', 'identified'), BuildInfoReport(), ROUTING)
        return prepared

    def test_complete_header_fields_and_file_provenance(self):
        p = self.memory([(BASE, header())])
        b = MetadataBudget()
        record = parse_header(p.memory, BASE, PROFILE, budget=b)
        self.assertEqual(record.validation, 'valid')
        self.assertEqual((record.nfunc, record.nfiles), (2, 2))
        self.assertEqual(record.table_offsets['pclnOffset'], 150)
        obs = record.fields['nfunc']
        self.assertEqual(obs.address, BASE + 8)
        self.assertEqual(obs.value, 2)
        self.assertTrue(obs.read.complete)
        self.assertGreater(obs.read.fragments[0].file_offset, 0)
        self.assertEqual(b.decode_bytes, 72)

    def test_invalid_fields_do_not_exhaust_budget(self):
        cases = [dict(magic=0), dict(pad1=1), dict(pad2=1), dict(minLC=2),
                 dict(ptrSize=4), dict(nfunc=0), dict(nfunc=1 << 63),
                 dict(nfunc=1 << 62), dict(funcnameOffset=8), dict(cuOffset=73, filetabOffset=72),
                 dict(nfiles=11), dict(pclnOffset=(1 << 64) - 1)]
        for change in cases:
            with self.subTest(change=change):
                p = self.memory([(BASE, header(**change))])
                b = MetadataBudget()
                rec = parse_header(p.memory, BASE, PROFILE, budget=b)
                self.assertEqual(rec.validation, 'invalid')
                self.assertTrue(rec.issues)
                self.assertFalse(b.exhausted)

    def test_partial_header_preserves_zero_and_missing(self):
        p = self.memory([(BASE, header()[:20])])
        rec = parse_header(p.memory, BASE, PROFILE, budget=MetadataBudget())
        self.assertEqual(rec.validation, 'partial')
        self.assertEqual(rec.nfunc, 2)
        self.assertIsNone(rec.nfiles)
        self.assertEqual(rec.fields['pad1'].value, 0)
        self.assertEqual(rec.fields['nfiles'].read.status, 'partial')
        self.assertIsNone(rec.fields['pclnOffset'].value)

    def test_known_offsets_still_require_order_across_missing_field(self):
        data = header(funcnameOffset=100, filetabOffset=80)
        p = self.memory([(BASE, data[:40]), (BASE + 48, data[48:])])
        rec = parse_header(p.memory, BASE, PROFILE, budget=MetadataBudget())
        self.assertIsNone(rec.fields['cuOffset'].value)
        self.assertEqual(rec.validation, 'invalid')
        self.assertIn('offset order: filetabOffset', rec.issues)

    def test_large_structurally_possible_count_is_not_a_validity_budget(self):
        p = self.memory([(BASE, header(nfunc=1000))])
        b = MetadataBudget(MetadataLimits(max_functions=1))
        rec = parse_header(p.memory, BASE, PROFILE, budget=b)
        self.assertEqual(rec.validation, 'valid')
        self.assertFalse(b.exhausted)
        self.assertEqual(b.functions, 0)

    def test_changed_input_during_scan_and_decode_propagates(self):
        for operation in ('scan', 'decode'):
            with self.subTest(operation=operation):
                p = self.memory([(BASE, header())], end=BASE + 72)
                original = p.memory._core.pread
                def mutate(offset, size):
                    result = original(offset, size)
                    with p.memory._manifest_path.open('a') as f:
                        f.write(' ')
                    return result
                p.memory._core.pread = mutate
                with self.assertRaises(InputChangedError):
                    if operation == 'scan':
                        find_headers(p, PROFILE, budget=MetadataBudget())
                    else:
                        parse_header(p.memory, BASE, PROFILE, budget=MetadataBudget())

    def test_invalid_discovered_candidates_are_charged_and_preserved(self):
        data = header(pad1=1) + bytes(8) + header(pad2=1)
        p = self.memory([(BASE, data)], end=BASE + len(data))
        b = MetadataBudget()
        records = find_headers(p, PROFILE, budget=b)
        self.assertEqual([r.validation for r in records], ['invalid', 'invalid'])
        self.assertEqual(b.candidates, 2)
        self.assertFalse(b.exhausted)
        self.assertTrue(b.scan_results[0].complete)

    def test_decode_budget_is_partial_and_preserves_observed_fields(self):
        p = self.memory([(BASE, header())])
        b = MetadataBudget(MetadataLimits(max_decode_bytes=16))
        rec = parse_header(p.memory, BASE, PROFILE, budget=b)
        self.assertEqual(rec.validation, 'partial')
        self.assertEqual(rec.nfunc, 2)
        self.assertIsNone(rec.nfiles)
        self.assertEqual(b.decode_bytes, 16)
        self.assertTrue(b.exhausted)

    def test_header_overflow_rejected_without_read(self):
        p = self.memory([(BASE, header())])
        b = MetadataBudget()
        rec = parse_header(p.memory, (1 << 64) - 8, PROFILE, budget=b)
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(b.decode_bytes, 0)

    def test_boundary_magic_once_for_tiny_chunks_and_adjacent_capture(self):
        data = bytes(6) + header() + bytes(12)
        p = self.memory([(BASE, data[:8]), (BASE + 8, data[8:])])
        for chunk in (1, 2, 3, 7, 8, 64):
            with self.subTest(chunk=chunk):
                b = MetadataBudget(MetadataLimits(scan_chunk_bytes=chunk))
                records = find_headers(p, PROFILE, budget=b)
                self.assertEqual([r.address for r in records], [BASE + 6])
                # Alignment is checked separately; magic discovery is exhaustive.
                self.assertEqual(len(b.scan_results), 1)
                self.assertEqual(b.scan_results[0].matches, (BASE + 6,))
                self.assertFalse(b.scan_results[0].complete)  # remaining load is uncaptured
                self.assertEqual(b.scan_bytes, len(data))
                self.assertEqual(p.routing.version, 'go1.26.4')

    def test_magic_across_gap_is_never_joined(self):
        p = self.memory([(BASE, b'\xf1\xff'), (BASE + 3, b'\xff\xff' + bytes(80))])
        b = MetadataBudget()
        self.assertEqual(find_headers(p, PROFILE, budget=b), ())
        scan = b.scan_results[0]
        self.assertFalse(scan.complete)
        self.assertIn((BASE + 2, BASE + 3), [(r.start, r.end) for r in scan.unscanned_ranges])

    def test_only_image_mapping_capture_intersection_is_scanned(self):
        maps = [(BASE, BASE + 100, 4, b'/app', 0),
                (BASE + 100, BASE + 300, 4, b'/app', 100),
                (BASE + 300, BASE + 400, 4, b'/other', 0)]
        p = self.memory([(BASE, header() + bytes(28)), (BASE + 100, header() + bytes(128)),
                         (BASE + 300, header() + bytes(28))],
                        end=BASE + 400, mappings=maps,
                        loads=(ImageLoad(BASE + 100, BASE + 300, 100, 4),))
        # A manifest-excluded mapping is not a selected-image scan input.
        p.memory.mappings = (replace(p.memory.mappings[0], selected=False), *p.memory.mappings[1:])
        b = MetadataBudget()
        self.assertEqual([r.address for r in find_headers(p, PROFILE, budget=b)], [BASE + 100])
        self.assertEqual(b.scan_bytes, 200)
        self.assertTrue(b.scan_results[0].complete)

    def test_partially_excluded_image_keeps_incomplete_scope(self):
        maps = [(BASE, BASE + 100, 4, b'/app', 0),
                (BASE + 100, BASE + 200, 4, b'/app', 100)]
        p = self.memory([(BASE, header() + bytes(28)),
                         (BASE + 100, header() + bytes(28))],
                        end=BASE + 200, mappings=maps)
        p.memory.mappings = (p.memory.mappings[0], replace(p.memory.mappings[1], selected=False))
        b = MetadataBudget()
        self.assertEqual([r.address for r in find_headers(p, PROFILE, budget=b)], [BASE])
        self.assertFalse(b.scan_results[0].complete)
        self.assertEqual(b.scan_results[0].unscanned_ranges,
                         (ScanRange(BASE + 100, BASE + 200, 'main', 'metadata'),))
        self.assertEqual(b.scan_bytes, 100)
        self.assertFalse(b.exhausted)

    def test_all_excluded_image_keeps_incomplete_scope_without_reads(self):
        p = self.memory([(BASE, header())], end=BASE + 72)
        p.memory.mappings = tuple(replace(m, selected=False) for m in p.memory.mappings)
        b = MetadataBudget()
        self.assertEqual(find_headers(p, PROFILE, budget=b), ())
        self.assertFalse(b.scan_results[0].complete)
        self.assertEqual(b.scan_results[0].unscanned_ranges,
                         (ScanRange(BASE, BASE + 72, 'main', 'metadata'),))
        self.assertEqual(b.scan_bytes, 0)
        self.assertFalse(b.exhausted)

    def test_missing_image_identity_is_incomplete_without_invented_addresses(self):
        p = self.memory([(BASE, header())], end=BASE + 72)
        p = replace(p, images=ImageReport())
        b = MetadataBudget()
        self.assertEqual(find_headers(p, PROFILE, budget=b), ())
        self.assertFalse(b.scan_results[0].complete)
        self.assertEqual(b.scan_results[0].unscanned_ranges, ())
        self.assertTrue(b.scan_results[0].issues)
        self.assertEqual(b.scan_bytes, 0)
        self.assertFalse(b.exhausted)

    def test_impossible_count_rejected_even_when_pcln_offset_is_missing(self):
        p = self.memory([(BASE, header(nfunc=1 << 62)[:64])])
        b = MetadataBudget()
        rec = parse_header(p.memory, BASE, PROFILE, budget=b)
        self.assertEqual(rec.validation, 'invalid')
        self.assertIn('ftab range overflow', rec.issues)
        self.assertIsNone(rec.table_offsets['pclnOffset'])
        self.assertIsNone(rec.fields['pclnOffset'].value)
        self.assertEqual(rec.fields['pclnOffset'].read.status, 'unavailable')
        self.assertFalse(b.exhausted)

    def test_zero_match_scan_budget_records_partial_unscanned_tail(self):
        p = self.memory([(BASE, bytes(100))], end=BASE + 100)
        b = MetadataBudget(MetadataLimits(max_scan_bytes=17, scan_chunk_bytes=10))
        self.assertEqual(find_headers(p, PROFILE, budget=b), ())
        self.assertEqual(b.scan_bytes, 17)
        self.assertFalse(b.scan_results[0].complete)
        self.assertEqual(b.scan_results[0].unscanned_ranges, (ScanRange(BASE + 17, BASE + 100, 'main', 'metadata'),))
        self.assertIn('scan_bytes budget exhausted', b.issues)

    def test_candidate_budget_retains_rejected_hit_as_unscanned(self):
        data = header() + bytes(8) + header()
        p = self.memory([(BASE, data)], end=BASE + len(data))
        b = MetadataBudget(MetadataLimits(max_candidates=1))
        records = find_headers(p, PROFILE, budget=b)
        self.assertEqual([r.address for r in records], [BASE])
        self.assertFalse(b.scan_results[0].complete)
        self.assertEqual(b.scan_results[0].unscanned_ranges[0].start, BASE + 80)
        self.assertEqual(b.candidates, 1)
        self.assertIn('candidates budget exhausted', b.issues)

    def test_exact_budget_complete_and_shared_second_pass_partial(self):
        p = self.memory([(BASE, bytes(100))], end=BASE + 100)
        b = MetadataBudget(MetadataLimits(max_scan_bytes=100))
        find_headers(p, PROFILE, budget=b)
        self.assertTrue(b.scan_results[0].complete)
        self.assertFalse(b.exhausted)
        second = scan_bytes(p.memory, (ScanRange(BASE, BASE + 100, 'main', 'pointer'),), b'1234', budget=b)
        self.assertFalse(second.complete)
        self.assertEqual(len(b.scan_results), 2)

    def test_input_read_cap_honored_for_scan_and_header(self):
        p = self.memory([(BASE, header())], end=BASE + 72, limits=InputLimits(max_read_bytes=1))
        b = MetadataBudget(MetadataLimits(scan_chunk_bytes=1 << 40))
        records = find_headers(p, PROFILE, budget=b)
        self.assertEqual(records[0].validation, 'valid')
        self.assertTrue(b.scan_results[0].complete)
        self.assertEqual(b.scan_bytes, 72)

    def test_changed_input_raises_before_scan_and_parse(self):
        p = self.memory([(BASE, header())])
        with p.memory._core.path.open('ab') as f:
            f.write(b'changed')
        for action in (lambda: find_headers(p, PROFILE, budget=MetadataBudget()),
                       lambda: parse_header(p.memory, BASE, PROFILE, budget=MetadataBudget())):
            with self.assertRaises(InputChangedError):
                action()

    def test_pointer_scanner_deduplicates_overlapping_ranges(self):
        p = self.memory([(BASE, b'xx1234xx')], end=BASE + 8)
        b = MetadataBudget(MetadataLimits(scan_chunk_bytes=3))
        scan = scan_bytes(p.memory, (ScanRange(BASE, BASE + 6, 'main', 'pointer'),
                                     ScanRange(BASE + 2, BASE + 8, 'main', 'pointer')),
                          b'1234', budget=b)
        self.assertEqual(scan.matches, (BASE + 2,))
        self.assertTrue(scan.complete)
        self.assertEqual(b.scan_bytes, 8)


if __name__ == '__main__':
    unittest.main()
