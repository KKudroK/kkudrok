"""Independent synthetic amd64 moduledata fixtures; no original executable input."""
from dataclasses import replace
import struct
import tempfile
import unittest

from go_runtime_analyzer.memory_input import ProcessMemory
from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.memory_input.models import (BuildInfoReport, ImageLoad, ImageRecord, ImageReport,
                                 InputLimits, PreparedInput, RoutingDecision)
from go_runtime_analyzer.runtime_metadata.models import MetadataBudget, MetadataLimits
from go_runtime_analyzer.runtime_metadata.pcheader import parse_header
from go_runtime_analyzer.runtime_metadata.profiles import select_profile
from tests.go_runtime.fixtures import make_capture
from go_runtime_analyzer.runtime_metadata.moduledata import find_modules, parse_module, text_address

HEADER, MODULE, TEXT = 0x1000, 0x2000, 0x4000
ROUTING = RoutingDecision('selected', 'go126-linux-amd64', 'go1.26.0-linux-amd64', 'main', 'go1.26.4')
PROFILE = select_profile(ROUTING)


def fixture(*, module=MODULE, sections=(), textsect_offset=336, changes=None):
    raw = bytearray(0x1400)
    struct.pack_into('<IBBBB8Q', raw, 0, 0xfffffff1, 0, 0, 1, 8,
                     2, 2, 0, 72, 96, 112, 128, 160)
    descriptors = {'funcnametab': (HEADER+72, 24, 24), 'cutab': (HEADER+96, 4, 4),
                   'filetab': (HEADER+112, 16, 16), 'pctab': (HEADER+128, 32, 32),
                   'pclntable': (HEADER+160, 128, 128), 'ftab': (HEADER+160, 3, 3),
                   'textsectmap': (HEADER+0x300 if sections else 0, len(sections), len(sections))}
    scalar = {'pcHeader': HEADER, 'minpc': TEXT, 'maxpc': TEXT+0x80,
              'text': TEXT, 'etext': TEXT+0x80}
    offsets = {'pcHeader': 0, 'funcnametab': 8, 'cutab': 32, 'filetab': 56,
               'pctab': 80, 'pclntable': 104, 'ftab': 128, 'minpc': 160,
               'maxpc': 168, 'text': 176, 'etext': 184, 'textsectmap': textsect_offset}
    for key, value in (changes or {}).items():
        (descriptors if key in descriptors else scalar)[key] = value
    start = module-HEADER
    for name, value in scalar.items():
        struct.pack_into('<Q', raw, start+offsets[name], value)
    for name, value in descriptors.items():
        struct.pack_into('<QQQ', raw, start+offsets[name], *value)
    struct.pack_into('<IIIII', raw, 160, 0, 24, 0x40, 68, 0x80)
    for i, section in enumerate(sections):
        struct.pack_into('<QQQ', raw, 0x300+i*24, *section)
    return raw


class ModuleTests(unittest.TestCase):
    def memory(self, raw=None, *, chunks=None, mappings=None, loads=None, routing=ROUTING, limits=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        maps = mappings or [(HEADER, 0x2000, 4, b'/app', 0),
                            (0x2000, 0x2400, 6, b'/app', 0x1000),
                            (TEXT, TEXT+0x80, 5, b'/app', 0x2000)]
        data = fixture() if raw is None else raw
        pieces = []
        for start, blob in chunks or [(HEADER, bytes(data))]:
            for lo, hi, *_ in maps:
                a, b = max(start, lo), min(start+len(blob), hi)
                if a < b:
                    pieces.append((a, bytes(blob[a-start:b-start])))
        core, manifest = make_capture(tmp.name, maps, pieces)
        memory = ProcessMemory(core, manifest, limits=limits)
        self.addCleanup(memory.close)
        image = ImageRecord('main', HEADER, 0, '/app', b'/app', loads or (
            ImageLoad(HEADER, 0x2000, 0, 4), ImageLoad(0x2000, 0x2400, 0x1000, 6),
            ImageLoad(TEXT, TEXT+0x80, 0x2000, 5)), HEADER, 1, 56, TEXT)
        prepared = PreparedInput(memory, ImageReport((image,), 'main', 'identified'), BuildInfoReport(), routing)
        return prepared

    def parse(self, prepared, *, address=MODULE, profile=PROFILE, budget=None):
        budget = budget or MetadataBudget()
        h = parse_header(prepared.memory, HEADER, profile, budget=budget)
        return parse_module(prepared.memory, address, h, profile, budget=budget)

    def test_valid_prefix_links_endpoints_and_provenance(self):
        p = self.memory()
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'valid', rec.issues)
        self.assertEqual(rec.slices['cutab'].length.value, 4)
        self.assertEqual(rec.scalars['ftab_terminal'].value, 0x80)
        self.assertTrue(rec.scalars['ftab_terminal'].read.complete)
        self.assertEqual(text_address(rec, 0x40), TEXT+0x40)
        self.assertEqual(text_address(rec, 0x80, terminal=True), TEXT+0x80)
        with self.assertRaises(ValueError):
            text_address(rec, 0x80)

    def test_observed_structural_mismatches_are_invalid(self):
        cases = [dict(pcHeader=HEADER+8), dict(ftab=(HEADER+164, 3, 3)),
                 dict(ftab=(HEADER+160, 2, 3)), dict(pclntable=(HEADER+160, 19, 19)),
                 dict(cutab=(HEADER+96, 5, 4)), dict(cutab=(HEADER+96, 5, 5)),
                 dict(funcnametab=(HEADER+73, 23, 23)), dict(minpc=TEXT+1),
                 dict(maxpc=TEXT+0x70), dict(text=TEXT+0x80),
                 dict(pctab=(HEADER+128, 32, (1<<64)-1))]
        for changes in cases:
            with self.subTest(changes=changes):
                rec = self.parse(self.memory(fixture(changes=changes)))
                self.assertEqual(rec.validation, 'invalid', rec.issues)

    def test_independent_slice_words_survive_partial_capture(self):
        raw = fixture()
        p = self.memory(chunks=[(HEADER, raw[:MODULE-HEADER+16]),
                                (MODULE+24, raw[MODULE-HEADER+24:])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'partial', rec.issues)
        names = rec.slices['funcnametab']
        self.assertEqual(names.data.value, HEADER+72)
        self.assertIsNone(names.length.value)
        self.assertEqual(names.capacity.value, 24)
        self.assertEqual(rec.checks['ftab_link'], 'pass')
        self.assertEqual(rec.checks['slice:funcnametab'], 'partial')

    def test_known_slice_overflow_stays_invalid_with_missing_length(self):
        raw = fixture(changes={'funcnametab': (HEADER+72, 24, (1<<64)-1)})
        p = self.memory(chunks=[(HEADER, raw[:MODULE-HEADER+16]),
                                (MODULE+24, raw[MODULE-HEADER+24:])])
        rec = self.parse(p)
        self.assertIsNone(rec.slices['funcnametab'].length.value)
        self.assertEqual(rec.validation, 'invalid')

    def test_only_sentinel_four_bytes_are_required(self):
        raw = fixture()
        # Four absent bytes immediately after the final entryoff; all descriptor
        # lengths/capacities still describe mapped memory.
        p = self.memory(chunks=[(HEADER, raw[:180]), (HEADER+184, raw[184:])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'valid', rec.issues)
        self.assertEqual(rec.scalars['ftab_terminal'].value, 0x80)

    def test_unmapped_sentinel_tail_is_not_required_by_ftab_capacity(self):
        raw = fixture(changes={'pclntable': (HEADER+160, 20, 20)})
        p = self.memory(raw, mappings=[(HEADER, HEADER+180, 4, b'/app', 0),
                                      (MODULE, MODULE+0x400, 6, b'/app', 0x1000),
                                      (TEXT, TEXT+0x80, 5, b'/app', 0x2000)],
                        chunks=[(HEADER, raw[:180]), (MODULE, raw[0x1000:])])
        rec = self.parse(p)
        # The first _func points outside pclntable: independent of phantom tail.
        self.assertEqual(rec.checks['slice:ftab'], 'pass')
        self.assertEqual(rec.checks['ftab_storage'], 'pass')
        self.assertEqual(rec.checks['ftab_first_funcoff'], 'invalid')

    def test_uncaptured_name_bytes_keep_structure_and_partial_functions_safe(self):
        raw = fixture()
        p = self.memory(chunks=[(HEADER, raw[:72]), (HEADER+96, raw[96:])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'partial', rec.issues)
        self.assertEqual(rec.checks['table:funcnametab'], 'pass')
        self.assertEqual(rec.checks['capture:funcnametab'], 'partial')
        self.assertEqual(rec.checks['ftab_link'], 'pass')

    def test_invalid_link_remains_invalid_despite_missing_other_bytes(self):
        raw = fixture(changes={'pcHeader': HEADER+8})
        p = self.memory(chunks=[(HEADER, raw[:MODULE-HEADER+16])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(rec.checks['pcHeader'], 'invalid')
        self.assertEqual(rec.slices['funcnametab'].data.value, HEADER+72)

    def test_discovery_retains_multiple_candidates_and_ignores_unaligned_matches(self):
        raw = fixture()
        other = fixture(module=MODULE+0x200)
        raw[0x1200:] = other[0x1200:]
        struct.pack_into('<Q', raw, 0x1181, HEADER)
        p = self.memory(raw)
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=b)
        records = find_modules(p, (h,), PROFILE, budget=b)
        self.assertEqual([m.address for m in records], [MODULE, MODULE+0x200])
        self.assertEqual([m.validation for m in records], ['valid', 'valid'])
        self.assertEqual(b.scan_bytes, 0x400)

    def test_discovery_keeps_excluded_writable_scope(self):
        p = self.memory()
        p.memory.mappings = tuple(replace(m, selected=False) if m.writable else m
                                  for m in p.memory.mappings)
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=b)
        self.assertEqual(find_modules(p, (h,), PROFILE, budget=b), ())
        self.assertFalse(b.scan_results[-1].complete)
        self.assertEqual([(r.start, r.end) for r in b.scan_results[-1].unscanned_ranges], [(MODULE, 0x2400)])
        self.assertEqual(b.scan_bytes, 0)

    def test_discovery_keeps_uncaptured_writable_image_extent(self):
        raw = fixture()
        p = self.memory(chunks=[(HEADER, raw[:0x1000])])
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=b)
        self.assertEqual(find_modules(p, (h,), PROFILE, budget=b), ())
        self.assertFalse(b.scan_results[-1].complete)
        self.assertEqual(b.scan_results[-1].unscanned_ranges[0].start, MODULE)

    def test_multiple_sections_translation_gap_and_terminal(self):
        sections = ((0, 0x40, TEXT), (0x50, 0x80, TEXT+0x50))
        rec = self.parse(self.memory(fixture(sections=sections)))
        self.assertEqual(rec.validation, 'valid', rec.issues)
        self.assertEqual(text_address(rec, 0x60), TEXT+0x60)
        with self.assertRaises(ValueError):
            text_address(rec, 0x48)
        with self.assertRaises(ValueError):
            text_address(rec, 0x40, terminal=True)
        self.assertEqual(text_address(rec, 0x80, terminal=True), TEXT+0x80)

    def test_relocated_sections_use_actual_mapping(self):
        sections = ((0, 0x40, TEXT), (0x40, 0x80, TEXT+0x100))
        raw = fixture(sections=sections, changes={'maxpc': TEXT+0x140, 'etext': TEXT+0x140})
        p = self.memory(raw, mappings=[(HEADER, 0x2000, 4, b'/app', 0),
                                      (MODULE, 0x2400, 6, b'/app', 0x1000),
                                      (TEXT, TEXT+0x40, 5, b'/app', 0x2000),
                                      (TEXT+0x100, TEXT+0x140, 5, b'/app', 0x2100)])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'valid', rec.issues)
        self.assertEqual(text_address(rec, 0x60), TEXT+0x120)

    def test_bad_section_order_overlap_and_overflow_are_invalid(self):
        cases = [((0x40, 0x80, TEXT+0x40), (0, 0x40, TEXT)),
                 ((0, 0x50, TEXT), (0x40, 0x80, TEXT+0x40)),
                 ((0, 0x40, TEXT), (0x40, 0x80, TEXT+0x20)),
                 ((0, 0x40, TEXT), (0x40, 0x80, (1<<64)-1))]
        for sections in cases:
            with self.subTest(sections=sections):
                rec = self.parse(self.memory(fixture(sections=sections)))
                self.assertEqual(rec.validation, 'invalid', rec.issues)
                with self.assertRaises(ValueError):
                    text_address(rec, 0)

    def test_missing_multisection_words_never_fall_back_to_text_plus_offset(self):
        raw = fixture(sections=((0, 0x40, TEXT), (0x40, 0x80, TEXT+0x40)))
        p = self.memory(chunks=[(HEADER, raw[:0x320]), (HEADER+0x328, raw[0x328:])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'partial', rec.issues)
        self.assertIsNone(rec.scalars['textsectmap[1].end'].value)
        self.assertEqual(rec.scalars['textsectmap[1].baseaddr'].value, TEXT+0x40)
        with self.assertRaises(ValueError):
            text_address(rec, 0x60)

    def test_adjacent_executable_mappings_cover_single_text(self):
        maps = [(HEADER, MODULE, 4, b'/app', 0), (MODULE, 0x2400, 6, b'/app', 0x1000),
                (TEXT, TEXT+0x40, 5, b'/app', 0x2000),
                (TEXT+0x40, TEXT+0x80, 5, b'/app', 0x2040)]
        rec = self.parse(self.memory(mappings=maps))
        self.assertEqual(rec.validation, 'valid', rec.issues)

    def test_section_limit_is_partial_without_unbounded_reads(self):
        raw = fixture(changes={'textsectmap': (HEADER+0x300, 4097, 4097)})
        rec = self.parse(self.memory(raw), budget=MetadataBudget(MetadataLimits(max_text_sections=1)))
        # Descriptor names a mapped-extent contradiction as well as a budget
        # truncation; the contradiction must remain invalid.
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(rec.checks['text'], 'partial')

    def test_profile_127_uses_its_own_textsectmap_offset(self):
        routing = RoutingDecision('selected', 'go127-linux-amd64',
                                  'go1.27-metadata-linux-amd64-candidate', 'main', 'go1.27.0')
        profile = select_profile(routing)
        p = self.memory(fixture(textsect_offset=360), routing=routing)
        self.assertEqual(self.parse(p, profile=profile).validation, 'valid')

    def test_decode_budget_partial_and_input_change_propagates(self):
        p = self.memory(limits=InputLimits(max_read_bytes=1))
        b = MetadataBudget(MetadataLimits(max_decode_bytes=100))
        rec = self.parse(p, budget=b)
        self.assertEqual(rec.validation, 'partial')
        self.assertEqual(rec.scalars['pcHeader'].value, HEADER)
        self.assertTrue(b.exhausted)
        with p.memory._manifest_path.open('a') as handle:
            handle.write(' ')
        with self.assertRaises(InputChangedError):
            self.parse(p)

    def test_partial_endpoints_preserve_independent_checks_and_safe_text(self):
        raw = fixture()
        for offset in (160, 176):
            with self.subTest(offset=offset):
                p = self.memory(chunks=[(HEADER, raw[:offset]), (HEADER+offset+4, raw[offset+4:])])
                rec = self.parse(p)
                self.assertEqual(rec.validation, 'partial', rec.issues)
                missing, kept = ('ftab_minpc', 'ftab_maxpc') if offset == 160 else ('ftab_maxpc', 'ftab_minpc')
                self.assertEqual(rec.checks[missing], 'partial')
                self.assertEqual(rec.checks[kept], 'pass')
                for name in ('pcHeader', 'slice:ftab', 'slice:pclntable', 'table:pclntable',
                             'ftab_link', 'ftab_count', 'ftab_storage', 'text'):
                    self.assertEqual(rec.checks[name], 'pass', name)
                self.assertEqual(text_address(rec, 0x40), TEXT+0x40)

    def test_invalid_endpoint_is_not_hidden_by_another_missing_endpoint(self):
        raw = fixture(changes={'minpc': TEXT+1})
        p = self.memory(chunks=[(HEADER, raw[:176]), (HEADER+180, raw[180:])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(rec.checks['ftab_minpc'], 'invalid')
        self.assertEqual(rec.checks['ftab_maxpc'], 'partial')

    def test_capacity_width_overflow_is_known_even_when_data_word_is_missing(self):
        raw = fixture(changes={'cutab': (HEADER+96, 4, 1<<63)})
        p = self.memory(chunks=[(HEADER, raw[:MODULE-HEADER+32]),
                                (MODULE+40, raw[MODULE-HEADER+40:])])
        rec = self.parse(p)
        self.assertIsNone(rec.slices['cutab'].data.value)
        self.assertEqual(rec.slices['cutab'].capacity.value, 1<<63)
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(rec.checks['slice:cutab'], 'invalid')

    def test_observed_pc_bounds_outside_text_are_invalid_with_missing_ftab_bytes(self):
        raw = fixture(changes={'minpc': TEXT-8})
        p = self.memory(chunks=[(HEADER, raw[:160]), (HEADER+180, raw[180:])])
        rec = self.parse(p)
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(rec.checks['pc_text_bounds'], 'invalid')

    def test_mapped_section_count_limit_is_partial_without_decoding_array(self):
        raw = fixture(sections=((0, 0x40, TEXT), (0x40, 0x80, TEXT+0x40)))
        rec = self.parse(self.memory(raw), budget=MetadataBudget(MetadataLimits(max_text_sections=1)))
        self.assertEqual(rec.validation, 'partial', rec.issues)
        self.assertEqual(rec.checks['slice:textsectmap'], 'pass')
        self.assertEqual(rec.checks['text'], 'partial')
        self.assertFalse(any(k.startswith('textsectmap[') for k in rec.scalars))

    def test_missing_mapping_still_preserves_writable_image_scope(self):
        p = self.memory(mappings=[(HEADER, MODULE, 4, b'/app', 0),
                                  (TEXT, TEXT+0x80, 5, b'/app', 0x2000)])
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=b)
        self.assertEqual(find_modules(p, (h,), PROFILE, budget=b), ())
        self.assertFalse(b.scan_results[-1].complete)
        self.assertEqual([(r.start, r.end) for r in b.scan_results[-1].unscanned_ranges], [(MODULE, 0x2400)])

    def test_empty_writable_scope_is_incomplete(self):
        p = self.memory(loads=(ImageLoad(HEADER, MODULE, 0, 4),))
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=b)
        self.assertEqual(find_modules(p, (h,), PROFILE, budget=b), ())
        self.assertFalse(b.scan_results[-1].complete)
        self.assertIn('scan scope unavailable', b.scan_results[-1].issues)

    def test_module_address_overflow_is_invalid_without_decode(self):
        p = self.memory()
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=MetadataBudget())
        rec = parse_module(p.memory, (1<<64)-8, h, PROFILE, budget=b)
        self.assertEqual(rec.validation, 'invalid')
        self.assertEqual(b.decode_bytes, 0)

    def test_text_decode_budget_stops_iteration_after_preserving_current_words(self):
        raw = fixture(sections=((0, 0x40, TEXT), (0x40, 0x80, TEXT+0x40)))
        b = MetadataBudget(MetadataLimits(max_decode_bytes=72+208+16))
        rec = self.parse(self.memory(raw), budget=b)
        self.assertEqual(rec.validation, 'partial', rec.issues)
        self.assertEqual(rec.scalars['textsectmap[0].vaddr'].value, 0)
        self.assertEqual(rec.scalars['textsectmap[0].end'].value, 0x40)
        self.assertIsNone(rec.scalars['textsectmap[0].baseaddr'].value)
        self.assertNotIn('textsectmap[1].vaddr', rec.scalars)
        self.assertEqual(rec.checks['text'], 'partial')
        self.assertTrue(b.exhausted)

    def test_discovery_retains_rejected_candidate_beside_valid_candidate(self):
        raw = fixture()
        other = fixture(module=MODULE+0x200, changes={'maxpc': TEXT+0x70})
        raw[0x1200:] = other[0x1200:]
        p = self.memory(raw)
        b = MetadataBudget()
        h = parse_header(p.memory, HEADER, PROFILE, budget=b)
        records = find_modules(p, (h,), PROFILE, budget=b)
        self.assertEqual([m.address for m in records], [MODULE, MODULE+0x200])
        self.assertEqual([m.validation for m in records], ['valid', 'invalid'])
        self.assertEqual(records[1].checks['ftab_maxpc'], 'invalid')

    def test_observed_section_contradiction_survives_missing_base_word(self):
        for sections in (((0x50, 0x40, TEXT), (0x40, 0x80, TEXT+0x40)),
                         ((0, 0x50, TEXT), (0x40, 0x80, TEXT+0x40))):
            with self.subTest(sections=sections):
                raw = fixture(sections=sections)
                p = self.memory(chunks=[(HEADER, raw[:0x310]), (HEADER+0x318, raw[0x318:])])
                rec = self.parse(p)
                self.assertIsNone(rec.scalars['textsectmap[0].baseaddr'].value)
                self.assertEqual(rec.validation, 'invalid')
                self.assertEqual(rec.checks['text'], 'invalid')

    def test_known_scalar_contradictions_survive_unrelated_missing_words(self):
        cases = [({'minpc': TEXT-8}, (168,), 'pc_text_bounds'),
                 ({'maxpc': TEXT+0x88}, (160,), 'pc_text_bounds'),
                 ({'minpc': TEXT+0x80}, (168, 176), 'pc_text_bounds'),
                 ({'maxpc': TEXT}, (160, 184), 'pc_text_bounds'),
                 ({'minpc': 0}, (168,), 'pc_bounds'),
                 ({'maxpc': 0}, (160,), 'pc_bounds'),
                 ({'text': 0}, (184,), 'text_bounds'),
                 ({'etext': 0}, (176,), 'text_bounds')]
        for changes, missing, check in cases:
            with self.subTest(changes=changes, missing=missing):
                raw = fixture(changes=changes)
                # Hide both ftab endpoint entryoffs to isolate scalar evidence.
                holes = [(HEADER+160, HEADER+164), (HEADER+176, HEADER+180)]
                holes.extend((MODULE+offset, MODULE+offset+8) for offset in missing)
                cursor, chunks = HEADER, []
                for lo, hi in sorted(holes):
                    chunks.append((cursor, raw[cursor-HEADER:lo-HEADER]))
                    cursor = hi
                chunks.append((cursor, raw[cursor-HEADER:]))
                rec = self.parse(self.memory(chunks=chunks))
                self.assertEqual(rec.validation, 'invalid', rec.issues)
                self.assertEqual(rec.checks[check], 'invalid')

    def test_impossible_endpoint_translation_is_invalid_without_comparison_pc(self):
        cases = [('maxpc', 168, 176, 0x90), ('minpc', 160, 160, 0x80)]
        for name, scalar_offset, ftab_offset, entry in cases:
            with self.subTest(name=name):
                raw = fixture()
                struct.pack_into('<I', raw, ftab_offset, entry)
                hole = MODULE-HEADER+scalar_offset
                p = self.memory(chunks=[(HEADER, raw[:hole]), (HEADER+hole+8, raw[hole+8:])])
                rec = self.parse(p)
                self.assertIsNone(rec.scalars[name].value)
                self.assertEqual(rec.checks['text'], 'pass')
                self.assertEqual(rec.validation, 'invalid', rec.issues)
                self.assertEqual(rec.checks['ftab_'+name], 'invalid')

    def test_possible_endpoint_translation_keeps_missing_comparison_partial(self):
        for name, offset in (('minpc', 160), ('maxpc', 168)):
            with self.subTest(name=name):
                raw = fixture()
                hole = MODULE-HEADER+offset
                p = self.memory(chunks=[(HEADER, raw[:hole]), (HEADER+hole+8, raw[hole+8:])])
                rec = self.parse(p)
                self.assertEqual(rec.validation, 'partial', rec.issues)
                self.assertEqual(rec.checks['ftab_'+name], 'partial')


if __name__ == '__main__':
    unittest.main()
