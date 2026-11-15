import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from kernel_analyzer.common.capture import EvidenceError
from kernel_analyzer.recovery.file_selection import availability_row, save_selected, source_plans
from kernel_analyzer.recovery.mapped_file_recovery import PageWalker, recover_group, save_json


PAGE = 4096


class MemoryCase:
    """Synthetic captured physical pages, with explicit omitted-page coverage."""
    def __init__(self, directory):
        self.memory = bytearray(0x20000)
        self.omitted = set()
        self.directory = directory
        directory.mkdir(exist_ok=True)
        self.image = directory / 'synthetic-physical.bin'
        self.manifest = {'lime_sha256': 'synthetic'}

    def spans(self, address, size):
        result = []
        while size:
            length = min(size, PAGE - address % PAGE)
            status = 'policy_excluded' if address // PAGE in self.omitted else 'selected'
            result.append({'physical_address': hex(address), 'bytes': length,
                           'status': status, 'file_offset': hex(address) if status == 'selected' else None})
            size -= length
            address += length
        return result

    def read_physical(self, address, size):
        for span in self.spans(address, size):
            if span['status'] != 'selected':
                raise EvidenceError('Physical data unavailable: ' + str(span))
        if address + size > len(self.memory):
            raise EvidenceError('Synthetic physical range outside memory')
        return bytes(self.memory[address:address + size])

    def provenance(self):
        return {'lime_sha256': 'synthetic', 'manifest_sha256': 'synthetic', 'ranges_sha256': 'synthetic'}

    def put_entry(self, at, value):
        struct.pack_into('<Q', self.memory, at, value)

    def mapping(self, payload=b'A' * PAGE, second=b'B' * PAGE):
        # VA 0x400000 -> PML4 0 -> PDPT 0 -> PD 2 -> PT 0 and 1.
        for address, value in ((0x1000, 0x2007), (0x2000, 0x3007), (0x3010, 0x4007),
                               (0x4000, 0x8007), (0x4008, 0x9007)):
            self.put_entry(address, value)
        self.memory[0x8000:0x9000] = payload
        self.memory[0x9000:0xa000] = second


def group(size=8192, file_offset=0):
    return {'size': size, 'paths': ['/synthetic.bin'], 'page_table_root_physical': 0x1000,
            'mappings': [{'start': '0x400000', 'end': '0x402000', 'file_offset_bytes': file_offset,
                          'vma_address': '0x100000'}]}


class MappedStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / 'scan'
        self.root.mkdir()
        (self.root / 'files').mkdir()
        self.case = MemoryCase(self.root.parent / 'input')
        self.case.mapping()

    def tearDown(self):
        self.temp.cleanup()

    def recover(self, record=None, limit=16384, scan_only=False):
        record = record or group()
        walker = PageWalker(self.case, io.StringIO())
        budget = {'read_remaining': 65536, 'output_remaining': limit}
        recover_group(record, walker, self.root, Path('files'), budget, 65536, scan_only=scan_only)
        return record

    def test_output_limit_keeps_verified_first_page(self):
        result = self.recover(limit=4096)
        self.assertEqual(result['status'], 'output_limit')
        self.assertEqual(result['recovered_bytes'], 4096)
        self.assertEqual(result['missing_file_ranges'], [[4096, 8192]])
        self.assertEqual(result['available_but_not_exported_ranges'], [[4096, 8192]])
        self.assertEqual((self.root / result['exports'][0]['output']).read_bytes(), b'A' * PAGE)

    def test_limited_scan_can_be_saved_with_same_provenance(self):
        result = self.recover(limit=4096, scan_only=True)
        self.case.image.write_bytes(self.case.memory)
        save_json(self.root / 'report.json', {'input': self.case.provenance()})
        save_json(self.root / 'files/report.json', result)
        row = availability_row(dict(result, route='process_mapping', report='files/report.json'), 0)
        row.update(id='1', record_id='synthetic-view')
        (self.root / 'files.jsonl').write_text(json.dumps(row) + '\n', encoding='utf-8')
        plans = source_plans(self.root, row)
        self.assertEqual(sum(c['bytes'] for c in plans[0]['source_chunks']), PAGE)
        receipt = save_selected(self.case, self.root, ['1'], self.root.parent / 'saved')
        export = receipt['files'][0]['exports'][0]
        self.assertEqual((self.root.parent / 'saved' / export['output']).read_bytes(), b'A' * PAGE)

    def test_omitted_payload_is_not_zero_filled(self):
        self.case.omitted.add(9)
        result = self.recover()
        self.assertEqual(result['failure_counts'], {'payload_not_captured': 1})
        self.assertEqual(result['missing_file_ranges'], [[4096, 8192]])
        self.assertEqual(result['pages'][1]['failure_stage'], 'payload')

    def test_nonpresent_and_missing_page_table_are_distinct(self):
        self.case.put_entry(0x4008, 0)
        result = self.recover(scan_only=True)
        self.assertEqual(result['failure_counts'], {'nonpresent_pte': 1})
        self.assertEqual(result['pages'][1]['failure_details']['entry_value'], '0x0')
        self.case.omitted.add(4)
        result = self.recover(scan_only=True)
        self.assertEqual(result['failure_counts'], {'page_table_not_captured': 2})
        self.assertEqual(result['recovered_bytes'], 0)

    def test_huge_pmd_mapping_and_nonzero_file_offset(self):
        # A present 2 MiB PMD maps VA 0x400000 to PA 0, including its offset.
        self.case.put_entry(0x3010, 0x87)
        self.case.memory[:PAGE] = b'H' * PAGE
        record = group(size=12288, file_offset=8192)
        result = self.recover(record)
        self.assertEqual(result['missing_file_ranges'], [[0, 8192]])
        self.assertEqual(result['exports'][0]['file_offset'], 8192)
        self.assertEqual((self.root / result['exports'][0]['output']).read_bytes(), b'H' * PAGE)

    def test_eof_is_not_padded_to_a_page(self):
        result = self.recover(group(size=4103))
        self.assertEqual(result['status'], 'complete_mapped_content')
        content = (self.root / result['complete_file']).read_bytes()
        self.assertEqual(content, b'A' * PAGE + b'B' * 7)
        self.assertEqual(hashlib.sha256(content).hexdigest(), result['exports'][0]['sha256'])

    def test_conflicts_are_not_promoted_under_output_limit(self):
        record = group(size=4096)
        record['mappings'].append({'start': '0x401000', 'end': '0x402000', 'file_offset_bytes': 0,
                                   'vma_address': '0x200000'})
        result = self.recover(record, limit=4096)
        self.assertEqual(result['status'], 'conflicting_mapped_content')
        self.assertEqual(result['conflict_ranges'], [[0, 4096]])
        self.assertTrue(result['output_limit_reached'])
        self.assertEqual(result['exports'], [])
        self.assertEqual(result['recovered_bytes'], 0)

    def test_budget_can_keep_later_short_eof_chunk(self):
        result = self.recover(group(size=4103), limit=7)
        self.assertEqual(result['recovered_bytes'], 7)
        self.assertEqual(result['exports'][0]['file_offset'], 4096)
        self.assertEqual(result['missing_file_ranges'], [[0, 4096]])
        self.assertEqual((self.root / result['exports'][0]['output']).read_bytes(), b'B' * 7)


if __name__ == '__main__':
    unittest.main()
