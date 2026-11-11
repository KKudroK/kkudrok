"""Function identities from independent ftab/_func/name and capture facts."""
from dataclasses import replace
import struct
import unittest

from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.memory_input.models import InputLimits
from go_runtime_analyzer.runtime_metadata.models import MetadataBudget, MetadataLimits
from go_runtime_analyzer.runtime_metadata.functions import recover_functions
from tests.go_runtime import test_metadata_moduledata as md

PCLN = md.HEADER + 160


def fixture(*, entries=(0, 0x40, 0x80), offsets=None, names=b'main.a\0main.b\0', sections=()):
    count = len(entries)-1
    raw = md.fixture(sections=sections)
    struct.pack_into('<Q', raw, 8, count)
    struct.pack_into('<QQQ', raw, 0x1080, PCLN, count+1, count+1)
    raw[72:96] = names.ljust(24, b'!')
    offsets = offsets or (24, 68)[:count]
    for i in range(count):
        struct.pack_into('<II', raw, 160+i*8, entries[i], offsets[i])
        if 160+offsets[i]+44 <= len(raw):
            # runtime _func fixed 44-byte prefix; signed nameOff/args/startLine.
            struct.pack_into('<IiiIIIIIIiBBBB', raw, 160+offsets[i],
                             entries[i], i*7, -8, 0, 0, 0, 0, 0, 0xffffffff, -1, 0, 0, 0, 0)
    struct.pack_into('<I', raw, 160+count*8, entries[-1])
    return raw


class FunctionTests(unittest.TestCase):
    memory = md.ModuleTests.memory
    parse = md.ModuleTests.parse

    def recover(self, raw=None, *, gaps=(), code=(), budget=None, mappings=None, profile=md.PROFILE):
        raw = fixture() if raw is None else raw
        chunks, cursor = [], 0
        for start, end in sorted(gaps):
            chunks.append((md.HEADER+cursor, raw[cursor:start]))
            cursor = end
        chunks.append((md.HEADER+cursor, raw[cursor:]))
        chunks = [(a, b) for a, b in chunks if b] + list(code)
        p = self.memory(raw, chunks=chunks, mappings=mappings)
        module = self.parse(p, profile=profile)
        return recover_functions(p.memory, module, profile, budget=budget or MetadataBudget()), module, p

    def test_names_metadata_signed_fields_addresses_and_raw_evidence(self):
        records, module, _ = self.recover(code=((md.TEXT, bytes(128)),))
        self.assertEqual(module.validation, 'valid', module.issues)
        self.assertEqual([r.name for r in records], ['main.a', 'main.b'])
        self.assertEqual(records[0].metadata_address, PCLN+24)
        self.assertEqual(records[0].entry_address, 0x4000)
        self.assertEqual(records[0].end_address_upper_bound, 0x4040)
        self.assertEqual(records[0].code_ranges, ((0x4000, 0x4040),))
        self.assertEqual(records[0].code_capture, 'complete')
        self.assertEqual(records[0].fields['args'].value, -8)
        self.assertEqual(records[0].fields['startLine'].value, -1)
        self.assertEqual(b''.join(f.data for f in records[0].name_read.fragments), b'main.a\0')
        self.assertTrue(records[0].evidence)
        self.assertFalse(records[0].issues, records[0].issues)
        self.assertEqual(records[0].validation, 'valid')

    def test_one_function_four_byte_sentinel_without_phantom_funcoff(self):
        records, module, _ = self.recover(fixture(entries=(0, 0x80), offsets=(16,)), gaps=((172, 176),))
        self.assertEqual(module.validation, 'valid', module.issues)
        self.assertEqual(records[0].name, 'main.a')
        self.assertEqual(records[0].fields['ftab.nextEntryOff'].read.size, 4)

    def test_minimum_func_offset_is_nfunc_times_eight_plus_four(self):
        records, module, _ = self.recover(fixture(entries=(0, 0x80), offsets=(12,)))
        self.assertEqual(module.validation, 'valid', module.issues)
        self.assertEqual(records[0].metadata_address, PCLN+12)
        self.assertEqual(records[0].name, 'main.a')

    def test_invalid_module_and_missing_prerequisite_cannot_authorize_functions(self):
        _, module, p = self.recover()
        for changed in (replace(module, validation='invalid'),
                        replace(module, checks={**module.checks, 'ftab_maxpc': 'invalid'}),
                        replace(module, checks={k:v for k,v in module.checks.items() if k != 'pcHeader'})):
            with self.subTest(module=changed):
                self.assertEqual(recover_functions(p.memory, changed, md.PROFILE, budget=MetadataBudget()), ())

    def test_invalid_func_offset_does_not_erase_other_function(self):
        for offset in (16, 65, 88, 128):
            with self.subTest(offset=offset):
                raw = fixture()
                struct.pack_into('<I', raw, 172, offset)
                records, _, _ = self.recover(raw)
                self.assertIsNone(records[1].metadata_address)
                self.assertIsNone(records[1].name)
                self.assertTrue(any('invalid _func offset' in i for i in records[1].issues))
                self.assertEqual(records[1].entry_address, 0x4040)
                self.assertEqual(records[0].name, 'main.a')

    def test_func_entry_mismatch_rejects_name_but_preserves_independent_fields(self):
        raw = fixture()
        struct.pack_into('<I', raw, 184, 1)
        records, _, _ = self.recover(raw)
        self.assertIsNone(records[0].name)
        self.assertEqual(records[0].entry_address, 0x4000)
        self.assertEqual(records[0].fields['entryOff'].value, 1)
        self.assertEqual(records[1].name, 'main.b')
        self.assertEqual(records[0].validation, 'invalid')
        self.assertTrue(any('entry mismatch' in s for s in records[0].issues))

    def test_each_ftab_word_survives_other_missing_words(self):
        for gap, wanted in (((160,164), (None,24,0x40)),
                            ((164,168), (0,None,0x40)),
                            ((168,172), (0,24,None))):
            with self.subTest(gap=gap):
                records, module, _ = self.recover(gaps=(gap,))
                self.assertEqual(module.validation, 'partial', module.issues)
                self.assertEqual(tuple(records[0].fields[k].value for k in
                                       ('ftab.entryOff','ftab.funcoff','ftab.nextEntryOff')), wanted)
                self.assertEqual(records[1].metadata_address, PCLN+68)
                if gap != (168,172):
                    self.assertEqual(records[1].name, 'main.b')
                if gap != (160,164):
                    self.assertEqual(records[0].entry_address, 0x4000)

    def test_independent_func_fields_survive_one_missing_word(self):
        records, _, _ = self.recover(gaps=((188,192),))
        self.assertIsNone(records[0].fields['nameOff'].value)
        self.assertEqual(records[0].fields['entryOff'].value, 0)
        self.assertEqual(records[0].fields['args'].value, -8)
        self.assertEqual(records[0].entry_address, 0x4000)
        self.assertEqual(records[1].name, 'main.b')

    def test_missing_func_record_preserves_ftab_address_and_other_function(self):
        records, _, _ = self.recover(gaps=((184,228),))
        self.assertEqual(records[0].entry_address, 0x4000)
        self.assertEqual(records[0].end_address_upper_bound, 0x4040)
        self.assertIsNone(records[0].name)
        self.assertEqual(records[1].name, 'main.b')

    def test_known_entry_mismatch_detected_despite_missing_name(self):
        raw = fixture()
        struct.pack_into('<I', raw, 184, 3)
        records, _, _ = self.recover(raw, gaps=((188,192),))
        self.assertTrue(any('entry mismatch' in s for s in records[0].issues))

    def test_known_offset_invalid_despite_missing_entry_and_next(self):
        raw = fixture()
        struct.pack_into('<I', raw, 172, 65)
        records, _, _ = self.recover(raw, gaps=((168,172),(176,180)))
        self.assertTrue(any('invalid _func offset' in s for s in records[1].issues))

    def test_reversed_entries_are_issues_even_if_metadata_missing(self):
        raw = fixture()
        struct.pack_into('<I', raw, 168, 0x90)
        records, _, _ = self.recover(raw, gaps=((228,272),))
        self.assertTrue(any('entry order' in s for s in records[1].issues))
        self.assertIsNone(records[1].name)

    def test_interior_zero_size_alias_preserves_metadata_and_following_function(self):
        raw=fixture(entries=(0,0x40,0x40,0x80), offsets=(28,72,116),
                    names=b'main.a\0main.b\0main.c\0')
        struct.pack_into('<QQQ',raw,0x1068,PCLN,192,192)
        records, module, _=self.recover(raw)
        self.assertEqual(module.validation,'valid',module.issues)
        self.assertEqual([r.validation for r in records],['valid']*3)
        self.assertEqual([r.name for r in records],['main.a','main.b','main.c'])
        self.assertEqual(records[1].entry_address,0x4040)
        self.assertEqual(records[1].end_address_upper_bound,0x4040)
        self.assertEqual(records[1].code_ranges,())
        self.assertEqual(records[1].code_capture,'not_applicable')
        self.assertEqual(records[2].code_ranges,((0x4040,0x4080),))

    def test_equal_known_entries_with_missing_middle_remain_partial_not_invalid(self):
        raw=fixture(entries=(0,0,0,0x80), offsets=(28,72,116),
                    names=b'main.a\0main.b\0main.c\0')
        struct.pack_into('<QQQ',raw,0x1068,PCLN,192,192)
        records, module, _=self.recover(raw,gaps=((168,172),))
        self.assertEqual(module.validation,'partial',module.issues)
        self.assertEqual([r.validation for r in records],['partial','partial','valid'])
        self.assertFalse(any('entry order' in s for r in records for s in r.issues))
        self.assertEqual(records[0].fields['ftab.entryOff'].value,0)
        self.assertIsNone(records[1].fields['ftab.entryOff'].value)
        self.assertEqual(records[2].fields['ftab.entryOff'].value,0)
        self.assertEqual(records[2].name,'main.c')

    def test_terminal_zero_size_alias_preserves_entry_and_preceding_upper_bound(self):
        records, module, _ = self.recover(fixture(entries=(0,0x80,0x80)))
        self.assertEqual(module.validation, 'valid', module.issues)
        self.assertEqual([r.validation for r in records], ['valid','valid'])
        self.assertEqual([r.name for r in records], ['main.a','main.b'])
        self.assertEqual(records[0].end_address_upper_bound, 0x4080)
        self.assertEqual(records[0].code_ranges, ((0x4000,0x4080),))
        self.assertEqual(records[1].entry_address, 0x4080)
        self.assertEqual(records[1].end_address_upper_bound, 0x4080)
        self.assertEqual(records[1].code_ranges, ())
        self.assertEqual(records[1].code_capture, 'not_applicable')

    def test_terminal_zero_size_alias_uses_final_relocated_section_end(self):
        raw = fixture(entries=(0,0x80,0x80), sections=((0,0x40,0x4000),(0x40,0x80,0x5000)))
        struct.pack_into('<Q', raw, 0x10a8, 0x5040)
        struct.pack_into('<Q', raw, 0x10b8, 0x5040)
        maps=[(md.HEADER,0x2000,4,b'/app',0),(0x2000,0x2400,6,b'/app',0x1000),
              (0x4000,0x4040,5,b'/app',0x2000),(0x5000,0x5040,5,b'/app',0x3000)]
        records, module, _ = self.recover(raw, mappings=maps)
        self.assertEqual(module.validation, 'valid', module.issues)
        self.assertEqual([r.validation for r in records], ['valid','valid'])
        self.assertEqual(records[0].end_address_upper_bound, 0x5040)
        self.assertEqual(records[0].code_ranges, ((0x4000,0x4040),(0x5000,0x5040)))
        self.assertEqual(records[1].name, 'main.b')
        self.assertEqual(records[1].entry_address, 0x5040)
        self.assertEqual(records[1].end_address_upper_bound, 0x5040)
        self.assertEqual(records[1].code_ranges, ())
        self.assertEqual(records[1].code_capture, 'not_applicable')

    def test_terminal_entry_survives_missing_following_word_without_complete_range(self):
        records, module, _ = self.recover(fixture(entries=(0,0x80,0x80)), gaps=((176,180),))
        self.assertEqual(module.validation, 'partial', module.issues)
        self.assertEqual(records[0].validation, 'valid')
        self.assertEqual(records[0].end_address_upper_bound, 0x4080)
        self.assertEqual(records[1].validation, 'partial')
        self.assertEqual(records[1].name, 'main.b')
        self.assertEqual(records[1].entry_address, 0x4080)
        self.assertIsNone(records[1].end_address_upper_bound)
        self.assertEqual(records[1].code_ranges, ())
        self.assertEqual(records[1].code_capture, 'not_checked')

    def test_reversed_known_entries_across_missing_middle_remain_invalid(self):
        raw=fixture(entries=(0,0x40,0x20,0x10,0x80), offsets=(36,80,124,168),
                    names=b'main.a\0main.b\0main.c\0x\0')
        struct.pack_into('<QQQ',raw,0x1068,PCLN,224,224)
        records, module, _=self.recover(raw,gaps=((176,180),))
        self.assertEqual(module.validation,'partial',module.issues)
        self.assertEqual(records[2].validation,'invalid')
        self.assertEqual(records[3].validation,'invalid')
        self.assertTrue(any('entry order' in s for s in records[2].issues))

    def test_name_offset_negative_or_outside_actual_slice_is_rejected(self):
        for offset in (-1, 24, 30):
            with self.subTest(offset=offset):
                raw = fixture()
                struct.pack_into('<i', raw, 188, offset)
                records, _, _ = self.recover(raw)
                self.assertIsNone(records[0].name)
                self.assertTrue(any('name offset' in s for s in records[0].issues))
                self.assertEqual(records[1].name, 'main.b')

    def test_name_does_not_use_padding_after_live_slice(self):
        raw = fixture(names=b'X'*24)
        # Live slice ends before cutab at96; its padding at92 includes a NUL.
        struct.pack_into('<QQQ', raw, 0x1008, md.HEADER+72, 20, 20)
        raw[92] = 0
        records, _, _ = self.recover(raw)
        self.assertIsNone(records[0].name)
        self.assertEqual(records[0].name_read.size, 20)
        self.assertTrue(any('NUL' in s for s in records[0].issues))

    def test_invalid_utf8_preserves_original_bytes_without_replacement(self):
        records, _, _ = self.recover(fixture(names=b'bad\xff\0xxmain.b\0'))
        self.assertIsNone(records[0].name)
        self.assertEqual(b''.join(f.data for f in records[0].name_read.fragments), b'bad\xff\0')
        self.assertTrue(any('UTF-8' in s for s in records[0].issues))
        self.assertEqual(records[1].name, 'main.b')

    def test_partial_name_does_not_join_across_hole_or_erase_other_name(self):
        records, _, _ = self.recover(gaps=((74,75),))
        self.assertIsNone(records[0].name)
        self.assertFalse(records[0].name_read.complete)
        self.assertEqual(records[0].validation, 'partial')
        self.assertTrue(records[0].name_read.gaps)
        self.assertEqual(records[0].entry_address, 0x4000)
        self.assertEqual(records[1].name, 'main.b')

    def test_observed_bad_name_offset_survives_missing_descriptor_words(self):
        for offset, gap in ((-1, (0x1010,0x1018)), (24,(0x1018,0x1020)), (24,(0x1010,0x1018))):
            with self.subTest(offset=offset):
                raw=fixture()
                struct.pack_into('<i', raw, 188, offset)
                records, module, _ = self.recover(raw, gaps=(gap,))
                self.assertEqual(module.validation, 'partial', module.issues)
                self.assertEqual(records[0].validation, 'invalid')
                self.assertTrue(any('name offset' in s for s in records[0].issues))

    def test_name_nul_before_later_gap_still_completes_name(self):
        records, _, _ = self.recover(gaps=((90,91),))
        self.assertEqual(records[0].name, 'main.a')
        self.assertEqual(records[1].name, 'main.b')
        self.assertTrue(records[0].name_read.complete)
        self.assertEqual(records[0].validation, 'valid')

    def test_missing_func_entry_keeps_other_fields_without_trusting_name(self):
        records, _, _ = self.recover(gaps=((184,188),))
        self.assertIsNone(records[0].fields['entryOff'].value)
        self.assertEqual(records[0].fields['nameOff'].value, 0)
        self.assertEqual(records[0].entry_address, 0x4000)
        self.assertIsNone(records[0].name)
        self.assertEqual(records[0].validation, 'partial')
        self.assertEqual(records[1].name, 'main.b')

    def test_name_longer_than_one_read_chunk_is_recovered(self):
        raw=fixture(entries=(0,0x80), offsets=(16,))
        # Place names in the mapped table span without changing pclntable/ftab.
        # Header and descriptor links move every later table to leave 96 bytes.
        for pos, value in ((40,168),(48,184),(56,200),(64,232)):
            struct.pack_into('<Q', raw, pos, value)
        original=bytes(raw[160:288])
        raw[72:168]=b'A'*70+b'\0'+b'!'*25
        raw[232:360]=original
        for pos, value in ((0x1008,md.HEADER+72),(0x1010,96),(0x1018,96),
                           (0x1020,md.HEADER+168),(0x1038,md.HEADER+184),
                           (0x1050,md.HEADER+200),(0x1068,md.HEADER+232),
                           (0x1080,md.HEADER+232)):
            struct.pack_into('<Q', raw, pos, value)
        records, module, _=self.recover(raw)
        self.assertEqual(module.validation,'valid',module.issues)
        self.assertEqual(records[0].name,'A'*70)
        self.assertEqual(records[0].name_read.size,71)

    def test_empty_name_is_reported(self):
        records, _, _ = self.recover(fixture(names=b'\0xxxxxxmain.b\0'))
        self.assertIsNone(records[0].name)
        self.assertTrue(any('empty' in s for s in records[0].issues))

    def test_name_limit_and_shared_decode_budget(self):
        budget = MetadataBudget(MetadataLimits(max_name_bytes=3))
        records, _, _ = self.recover(budget=budget)
        self.assertIsNone(records[0].name)
        self.assertEqual(records[0].name_read.size, 3)
        self.assertTrue(any('name limit' in s for s in records[0].issues))
        budget = MetadataBudget(MetadataLimits(max_decode_bytes=9))
        records, _, _ = self.recover(budget=budget)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].fields['ftab.entryOff'].value, 0)
        self.assertEqual(records[0].fields['ftab.funcoff'].value, 24)
        self.assertTrue(budget.exhausted)
        self.assertLessEqual(budget.decode_bytes, 9)

    def test_function_budget_is_shared_and_reports_truncation(self):
        budget = MetadataBudget(MetadataLimits(max_functions=1))
        records, _, p = self.recover(budget=budget)
        self.assertEqual(len(records), 1)
        self.assertEqual(budget.functions, 1)
        self.assertTrue(budget.exhausted)
        # A second call with the same budget must not start another function.
        self.assertEqual(recover_functions(p.memory, self.parse(p), md.PROFILE, budget=budget), ())

    def test_code_capture_is_independent_complete_partial_unavailable(self):
        for code, expected in ((((md.TEXT, bytes(128)),),'complete'),
                               (((md.TEXT+16, bytes(16)),),'partial'), ((),'unavailable')):
            with self.subTest(expected=expected):
                records, _, _ = self.recover(code=code)
                self.assertEqual(records[0].code_capture, expected)
                self.assertEqual(records[0].validation, 'valid')
                self.assertEqual(records[0].name, 'main.a')
                self.assertEqual(records[0].entry_address, 0x4000)

    def test_capture_after_metadata_gap_does_not_change_code_status(self):
        records, _, _ = self.recover(gaps=((188,192),), code=((md.TEXT, bytes(128)),))
        self.assertEqual(records[0].code_capture, 'complete')

    def test_multiple_text_sections_keep_relocated_intervals_and_upper_bound(self):
        raw = fixture(entries=(0,0x60,0x80), sections=((0,0x40,0x4000),(0x40,0x80,0x5000)))
        struct.pack_into('<Q', raw, 0x10a8, 0x5040)
        struct.pack_into('<Q', raw, 0x10b8, 0x5040)
        maps=[(md.HEADER,0x2000,4,b'/app',0),(0x2000,0x2400,6,b'/app',0x1000),
              (0x4000,0x4040,5,b'/app',0x2000),(0x5000,0x5040,5,b'/app',0x3000)]
        records, module, _ = self.recover(raw, mappings=maps,
                                         code=((0x4000,bytes(64)),(0x5000,bytes(64))))
        self.assertEqual(module.validation, 'valid', module.issues)
        self.assertEqual(records[0].code_ranges, ((0x4000,0x4040),(0x5000,0x5020)))
        self.assertEqual(records[0].end_address_upper_bound, 0x5020)
        self.assertEqual(records[0].code_capture, 'complete')
        self.assertTrue(any('multiple text sections' in s for s in records[0].issues))
        self.assertEqual(records[1].end_address_upper_bound, 0x5040)

    def test_adjacent_executable_mappings_are_one_valid_function_extent(self):
        maps=[(md.HEADER,0x2000,4,b'/app',0),(0x2000,0x2400,6,b'/app',0x1000),
              (0x4000,0x4020,5,b'/app',0x2000),(0x4020,0x4080,5,b'/app',0x2020)]
        records, _, _ = self.recover(mappings=maps, code=((0x4000,bytes(128)),))
        self.assertEqual(records[0].code_capture, 'complete')
        self.assertEqual(records[0].code_ranges, ((0x4000,0x4040),))

    def test_small_input_reads_and_changed_input_propagate(self):
        p = self.memory(fixture(), limits=InputLimits(max_read_bytes=1))
        module = self.parse(p)
        records = recover_functions(p.memory, module, md.PROFILE, budget=MetadataBudget())
        self.assertEqual(records[0].name, 'main.a')
        p.memory._manifest_path.write_text('changed')
        with self.assertRaises(InputChangedError):
            recover_functions(p.memory, module, md.PROFILE, budget=MetadataBudget())

    def test_go127_profile_uses_same_function_fixed_prefix(self):
        profile=md.select_profile(replace(md.ROUTING, backend_key='go127-linux-amd64',
                                          layout_key='go1.27-metadata-linux-amd64-candidate'))
        raw=fixture()
        raw[0x1000+360:0x1000+384]=raw[0x1000+336:0x1000+360]
        records, _, _ = self.recover(raw, profile=profile)
        self.assertEqual(records[0].name, 'main.a')
