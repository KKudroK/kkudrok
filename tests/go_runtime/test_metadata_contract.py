"""Metadata layer contracts; literal expected values come from the agreed JSON."""
import json
import struct
import unittest
from dataclasses import fields

from go_runtime_analyzer.memory_input.models import MemoryGap, ReadResult, RoutingDecision
from go_runtime_analyzer.runtime_metadata.models import (
    FieldObservation, FunctionRecord, HeaderRecord, MetadataBudget, MetadataLimits,
    MetadataReport, ModuleRecord, ModuleResult, ScanResult, SliceObservation, TextSection,
)
from go_runtime_analyzer.runtime_metadata.profiles import select_profile


class MetadataContractTests(unittest.TestCase):
    def test_summary_has_only_agreed_keys_and_hex_addresses(self):
        header = HeaderRecord(0x500000, nfunc=1, nfiles=1)
        module = ModuleRecord(0x600000, header,
            scalars={'text': FieldObservation(value=0x401000),
                     'etext': FieldObservation(value=0x401100)},
            slices={'funcnametab': SliceObservation(data=FieldObservation(value=0x500048)),
                    'pclntable': SliceObservation(data=FieldObservation(value=0x500100))})
        function = FunctionRecord(0, name='main.main', metadata_address=0x500110,
            entry_address=0x401000, end_address_upper_bound=0x401100, code_capture='complete')
        report = MetadataReport('go1.26.10', 'complete',
            modules=(ModuleResult(module, (function,)),), image_id='main',
            usage=MetadataBudget(), scope='main image only')
        self.assertEqual(json.loads(json.dumps(report.to_dict())), {
            'go_version': 'go1.26.10', 'status': 'complete', 'modules': [{
                'pc_header': {'address': '0x500000', 'function_count': 1, 'file_count': 1},
                'moduledata': {'address': '0x600000', 'funcnametab': '0x500048',
                    'pclntable': '0x500100', 'text_start': '0x401000', 'text_end': '0x401100'},
                'functions': [{'index': 0, 'name': 'main.main',
                    'metadata_address': '0x500110', 'entry_address': '0x401000',
                    'end_address_upper_bound': '0x401100', 'code_capture': 'complete',
                    'issues': []}], 'issues': []}], 'issues': []})

    def test_missing_module_keeps_header_and_nulls_with_reason(self):
        result = ModuleResult(ModuleRecord(None, HeaderRecord(0xABCDEF, nfunc=0),
            issues=('moduledata not captured',)))
        value = MetadataReport(None, 'partial', (result,), ('search incomplete',)).to_dict()
        module = value['modules'][0]
        self.assertEqual(module['pc_header'],
            {'address': '0xabcdef', 'function_count': 0, 'file_count': None})
        self.assertEqual(module['moduledata'], dict.fromkeys(
            ('address', 'funcnametab', 'pclntable', 'text_start', 'text_end')))
        self.assertEqual(module['functions'], [])
        self.assertEqual(module['issues'], ['moduledata not captured'])
        self.assertEqual(value['issues'], ['search incomplete'])

    def test_observed_zero_and_unknown_remain_distinct_in_partial_fields(self):
        missing = ReadResult(0x1008, 8, (), (MemoryGap(0x1008, 0x1010, 'not captured'),))
        words = SliceObservation(data=FieldObservation(0x1000, 0),
            length=FieldObservation(0x1008, None, missing, ('not captured',)),
            capacity=FieldObservation(0x1010, 4))
        module = ModuleRecord(0, HeaderRecord(0, 0, 0),
            scalars={'text': FieldObservation(value=0)}, slices={'funcnametab': words})
        function = FunctionRecord(0, metadata_address=0, issues=('name unavailable',))
        value = MetadataReport(None, 'partial', (ModuleResult(module, (function,)),)).to_dict()
        item = value['modules'][0]
        self.assertEqual(item['moduledata']['address'], '0x0')
        self.assertEqual(item['moduledata']['funcnametab'], '0x0')
        self.assertIsNone(item['moduledata']['pclntable'])
        self.assertEqual(item['functions'][0]['metadata_address'], '0x0')
        self.assertIsNone(item['functions'][0]['entry_address'])
        self.assertIs(type(item['pc_header']['function_count']), int)
        self.assertIs(type(item['functions'][0]['index']), int)
        self.assertEqual(item['functions'][0]['issues'], ['name unavailable'])
        self.assertIs(words.length.read, missing)
        self.assertEqual(words.capacity.value, 4)

    def test_internal_text_sections_code_ranges_and_scan_gaps_stay_internal(self):
        module = ModuleRecord(0x200, HeaderRecord(0x100),
            text_sections=(TextSection(0, 16, 0x4000), TextSection(16, 32, 0x8000)))
        function = FunctionRecord(0, code_ranges=((0x4000, 0x4010), (0x8000, 0x8010)))
        item = MetadataReport(None, 'partial', (ModuleResult(module, (function,)),)).to_dict()
        self.assertNotIn('text_sections', item['modules'][0])
        self.assertNotIn('code_ranges', item['modules'][0]['functions'][0])
        scan = ScanResult((0x100,), False, issues=('scan budget exhausted',))
        self.assertFalse(scan.complete)
        self.assertEqual(scan.matches, (0x100,))


class MetadataProfileTests(unittest.TestCase):
    def routing(self, version):
        if version == 126:
            return RoutingDecision('selected', 'go126-linux-amd64',
                'go1.26.0-linux-amd64', 'main', 'go1.26.10')
        return RoutingDecision('selected', 'go127-linux-amd64',
            'go1.27-metadata-linux-amd64-candidate', 'main', 'go1.27.3')

    def test_profiles_decode_the_required_versioned_layout(self):
        for version, text_offset in ((126, 336), (127, 360)):
            with self.subTest(version=version):
                profile = select_profile(self.routing(version))
                self.assertEqual((profile.byte_order, profile.ptr_size, profile.min_lc),
                                 ('little', 8, 1))
                self.assertEqual((profile.header_size, profile.func_size), (72, 44))
                self.assertEqual((profile.slice_size, profile.ftab_entry_size,
                                  profile.ftab_sentinel_size, profile.textsect_size), (24, 8, 4, 24))
                header = struct.pack('<IBBBBQQQQQQQQ', 0xfffffff1, 0, 0, 1, 8,
                    2, 3, 0, 72, 80, 88, 96, 104)
                for name, want in (('nfunc', 2), ('nfiles', 3), ('funcnameOffset', 72),
                                   ('cuOffset', 80), ('filetabOffset', 88),
                                   ('pctabOffset', 96), ('pclnOffset', 104)):
                    offset, width = profile.header_offsets[name], profile.header_widths[name]
                    self.assertEqual(int.from_bytes(header[offset:offset+width], 'little'), want)
                module = bytearray(384)
                for offset, value in ((0, 0x1000), (8, 0x2000), (104, 0x3000),
                    (128, 0x4000), (160, 0x5000), (168, 0x6000),
                    (176, 0x7000), (184, 0x8000), (text_offset, 0x9000)):
                    struct.pack_into('<Q', module, offset, value)
                for name, want in (('pcHeader', 0x1000), ('funcnametab', 0x2000),
                    ('pclntable', 0x3000), ('ftab', 0x4000), ('minpc', 0x5000),
                    ('maxpc', 0x6000), ('text', 0x7000), ('etext', 0x8000),
                    ('textsectmap', 0x9000)):
                    self.assertEqual(struct.unpack_from('<Q', module,
                        profile.module_offsets[name])[0], want)
                self.assertEqual(set(profile.module_offsets),
                    {'pcHeader', 'funcnametab', 'cutab', 'filetab', 'pctab',
                     'pclntable', 'ftab', 'minpc', 'maxpc', 'text', 'etext', 'textsectmap'})
                func = struct.pack('<Ii', 0x20, -4) + bytes(36)
                self.assertEqual(struct.unpack_from('<I', func, profile.func_offsets['entryOff'])[0], 0x20)
                self.assertEqual(struct.unpack_from('<i', func, profile.func_offsets['nameOff'])[0], -4)
                self.assertEqual(profile.magic, b'\xf1\xff\xff\xff')

    def test_unsupported_unselected_or_unbound_routing_does_not_select(self):
        for status in ('unsupported', 'unknown', 'unbound', 'conflict', 'incomplete'):
            with self.subTest(status=status):
                self.assertIsNone(select_profile(RoutingDecision(status,
                    'go126-linux-amd64', 'go1.26.0-linux-amd64', 'main')))
        self.assertIsNone(select_profile(RoutingDecision('selected',
            'go126-linux-amd64', 'wrong-layout', 'main')))
        self.assertIsNone(select_profile(RoutingDecision('selected',
            'go126-linux-amd64', 'go1.26.0-linux-amd64')))


class MetadataBudgetTests(unittest.TestCase):
    def test_defaults_bound_the_required_work(self):
        limits = MetadataLimits()
        self.assertEqual([getattr(limits, f.name) for f in fields(limits)],
            [512 << 20, 256 << 20, 256, 200000, 4096, 16 << 10, 1 << 20])

    def test_invalid_options_are_rejected_before_use(self):
        for item in fields(MetadataLimits):
            for value in (-1, 0, True, False, 1.5, '1', None, 1 << 65):
                with self.subTest(option=item.name, value=value), self.assertRaises(ValueError):
                    MetadataLimits(**{item.name: value})

    def test_scan_passes_and_candidates_share_one_budget(self):
        budget = MetadataBudget(MetadataLimits(max_scan_bytes=10, max_decode_bytes=8,
            max_candidates=2, max_functions=3))
        self.assertTrue(budget.consume('scan_bytes', 6))  # first magic pass
        self.assertTrue(budget.consume('scan_bytes', 4))  # pointer pass
        self.assertFalse(budget.exhausted)  # exact boundary is not unfinished work
        self.assertFalse(budget.consume('scan_bytes', 1))
        self.assertFalse(budget.consume('scan_bytes', 1))
        self.assertEqual(budget.scan_bytes, 10)
        self.assertTrue(budget.exhausted)
        self.assertEqual(budget.issues, ['scan_bytes budget exhausted'])
        self.assertTrue(budget.consume('candidates', 1))
        self.assertTrue(budget.consume('decode_bytes', 4))
        self.assertTrue(budget.consume('functions', 2))
        self.assertTrue(budget.consume('candidates', 1))
        self.assertTrue(budget.consume('decode_bytes', 4))
        self.assertTrue(budget.consume('functions', 1))
        for key in ('candidates', 'decode_bytes', 'functions'):
            self.assertEqual(budget.remaining(key), 0)
            self.assertFalse(budget.consume(key, 1))
        self.assertEqual((budget.candidates, budget.decode_bytes, budget.functions), (2, 8, 3))
        self.assertEqual(len(budget.issues), 4)

    def test_budget_rejects_invalid_charges_without_mutation(self):
        budget = MetadataBudget()
        for amount in (-1, True, False, 1.5, None):
            with self.subTest(amount=amount), self.assertRaises(ValueError):
                budget.consume('scan_bytes', amount)
        with self.assertRaises(ValueError):
            budget.consume('bogus', 1)
        self.assertTrue(budget.consume('scan_bytes', 0))
        self.assertEqual(budget.scan_bytes, 0)
        self.assertFalse(budget.exhausted)


if __name__ == '__main__':
    unittest.main()
