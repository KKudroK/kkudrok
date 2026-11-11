import json
import hashlib
import struct
import tempfile
import unittest

from go_runtime_analyzer.memory_input import InputFormatError, MemoryReadError, ProcessMemory, InputLimits, InputChangedError
from tests.go_runtime.fixtures import edit_manifest, make_fixture, patch


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.core, self.manifest = make_fixture(self.temp.name)

    def open_memory(self, **kwargs):
        memory = ProcessMemory.open(self.core, self.manifest, **kwargs)
        self.addCleanup(memory.close)
        return memory

    def test_read_translates_va_and_crosses_noncontiguous_file_offsets(self):
        memory = self.open_memory()
        self.assertEqual(memory.read_va(0x1ffc, 8), b'AAAABBBB')
        self.assertEqual(memory.read_va(0x4000, 8), bytes(8))

    def test_mapping_is_not_capture(self):
        memory = self.open_memory()
        self.assertTrue(memory.is_mapped(0x2ffc, 8))
        self.assertFalse(memory.is_captured(0x2ffc, 8))
        self.assertFalse(memory.is_mapped(0x5000, 1))
        mapping = memory.find_mapping(0x1000)
        self.assertTrue(mapping.readable)
        self.assertTrue(mapping.executable)
        self.assertFalse(mapping.writable)

    def test_strict_read_reports_request_and_missing_spans(self):
        memory = self.open_memory()
        with self.assertRaises(MemoryReadError) as raised:
            memory.read_va(0x2ffc, 0x1008)
        error = raised.exception
        self.assertEqual((error.address, error.size), (0x2ffc, 0x1008))
        self.assertEqual([(g.start, g.end) for g in error.result.gaps], [(0x3000, 0x4000)])

    def test_partial_read_preserves_addresses_and_real_zero_bytes(self):
        result = self.open_memory().read_va_partial(0x2ffc, 0x1008)
        self.assertEqual(result.status, 'partial')
        self.assertEqual([(f.address, f.data, f.file_offset) for f in result.fragments],
                         [(0x2ffc, b'BBBB', 0x4ffc), (0x4000, bytes(4), 0x6000)])
        self.assertEqual(result.gaps[0].reason, 'excluded:uncommitted_anonymous_prot_none')

    def test_unmapped_and_failed_capture_are_distinguished(self):
        memory = self.open_memory()
        result = memory.read_va_partial(0x5000, 8)
        self.assertEqual((result.status, result.gaps[0].reason), ('unavailable', 'unmapped'))
        memory.close()
        self.core, self.manifest = make_fixture(self.temp.name, failed=True)
        memory = self.open_memory()
        self.assertFalse(memory.capture_complete)
        result = memory.read_va_partial(0x3000, 8)
        self.assertEqual(result.gaps[0].reason, 'read_error')
        self.assertEqual(result.gaps[0].errno, 5)
        self.assertEqual(memory.read_va(0x4000, 2), b'\0\0')

    def test_thread_registers_fp_state_and_file_offset_units(self):
        memory = self.open_memory()
        self.assertEqual([t.tid for t in memory.threads], [42, 43])
        self.assertEqual(memory.threads[0].registers['rip'], 0x103a)
        self.assertEqual(memory.threads[0].registers['rsp'], 0x4800)
        self.assertEqual(memory.threads[1].fp_registers, bytes([43]) * 512)
        self.assertEqual(memory.threads[0].xstate, bytes([42]) * 576)
        mapping = memory.file_mappings[0]
        self.assertEqual((mapping.start, mapping.end, mapping.file_offset, mapping.path),
                         (0x1000, 0x3000, 0x5000, '/app'))
        self.assertTrue(any(n.owner == b'OTHER' and n.data == b'opaque' for n in memory.notes))

    def test_invalid_address_size_and_bounded_read(self):
        memory = self.open_memory(limits=InputLimits(max_read_bytes=8192))
        for address, size in [(-1, 1), (0, -1), (2**64, 1), (2**64-1, 2), (0, 8193)]:
            with self.subTest(address=address, size=size), self.assertRaises(ValueError):
                memory.read_va(address, size)
        self.assertEqual(memory.read_va(0x5000, 0), b'')

    def test_close_prevents_reads(self):
        memory = self.open_memory()
        memory.close()
        with self.assertRaises(ValueError):
            memory.read_va(0x1000, 1)

    def test_core_shortened_after_open_is_explicit_read_failure(self):
        memory = self.open_memory()
        with self.core.open('r+b') as f:
            f.truncate(0x6002)
        result = memory.read_va_partial(0x4000, 8)
        self.assertEqual(result.fragments[0].data, bytes(2))
        self.assertEqual((result.gaps[0].start, result.gaps[0].end), (0x4002, 0x4008))

    def test_wrong_pid_starttime_or_thread_census_rejected(self):
        edits = [lambda p: p['identity'].update(pid=99),
                 lambda p: p['identity'].update(starttime=101),
                 lambda p: p['details'].update(tids=[42]),
                 lambda p: p.update(file='another.core')]
        for edit in edits:
            with self.subTest(edit=edit):
                self.core, self.manifest = make_fixture(self.temp.name)
                edit_manifest(self.manifest, edit)
                with self.assertRaises(InputFormatError): self.open_memory()

    def test_manifest_coverage_and_mapping_disagreement_rejected(self):
        edits = [lambda p: p['details']['coverage'].update(captured_bytes=1),
                 lambda p: p['details']['coverage']['captured_runs'][0].update(file_offset=0x3000),
                 lambda p: p['details']['ranges'][0].update(flags=4),
                 lambda p: p['details']['ranges'][1].update(start=0x2000),
                 lambda p: p['details']['ranges'][0].update(selected=False)]
        for edit in edits:
            with self.subTest(edit=edit):
                self.core, self.manifest = make_fixture(self.temp.name)
                edit_manifest(self.manifest, edit)
                with self.assertRaises(InputFormatError): self.open_memory()

    def test_bad_elf_header_loads_and_note_lengths_rejected(self):
        # ELF fields, then LOAD fields, then first note's declared descriptor size.
        mutations = [(18, '<H', 183), (16, '<H', 2), (5, '<B', 2),
                     (54, '<H', 55), (64+56+32, '<Q', 0x10000000),
                     (64+56*2+16, '<Q', 0x1000), (0x204, '<I', 0xffffffff)]
        for offset, fmt, value in mutations:
            with self.subTest(offset=offset):
                self.core, self.manifest = make_fixture(self.temp.name)
                patch(self.core, offset, fmt, value)
                with self.assertRaises(InputFormatError): self.open_memory()

    def test_truncated_core_rejected_at_open(self):
        with self.core.open('r+b') as f: f.truncate(0x6001)
        with self.assertRaises(InputFormatError): self.open_memory()

    def test_missing_required_metadata_fails_instead_of_inventing_mappings(self):
        edit_manifest(self.manifest, lambda p: p['details'].pop('ranges'))
        with self.assertRaises(InputFormatError): self.open_memory()

    def test_duplicate_manifest_process_and_json_keys_rejected(self):
        obj = json.loads(self.manifest.read_text())
        obj['processes'] *= 2
        self.manifest.write_text(json.dumps(obj))
        with self.assertRaises(InputFormatError): self.open_memory()
        self.manifest.write_text('{"schema":2,"schema":2}')
        with self.assertRaises(InputFormatError): self.open_memory()

    def test_partial_capture_allowed(self):
        self.core, self.manifest = make_fixture(self.temp.name, failed=True)
        partial = self.core.with_suffix('.core.partial')
        self.core.rename(partial)
        edit_manifest(self.manifest, lambda p: p.update(file=None, partial_file=partial.name))
        self.core = partial
        self.assertFalse(self.open_memory().capture.capture_complete)

    def test_note_auxv_and_raw_path(self):
        self.core, self.manifest = make_fixture(self.temp.name,
            auxv=struct.pack('<6Q', 3, 0x1040, 9, 0x1100, 0, 17), raw_path=b'/app\xff')
        memory = self.open_memory()
        self.assertEqual(dict(memory.auxv), {3: 0x1040, 9: 0x1100})
        self.assertEqual(memory.file_mappings[0].path_bytes, b'/app\xff')

    def test_invalid_auxv_rejected(self):
        for raw in (b'x', struct.pack('<2Q', 3, 1),
                    struct.pack('<6Q', 3, 1, 3, 2, 0, 0),
                    struct.pack('<4Q', 0, 0, 3, 1)):
            with self.subTest(raw=raw):
                self.core, self.manifest = make_fixture(self.temp.name, auxv=raw)
                with self.assertRaises(InputFormatError): self.open_memory()

    def test_manifest_hash_uses_parsed_bytes_and_mutation_blocks_routing(self):
        original = self.manifest.read_bytes()
        memory = self.open_memory()
        self.assertEqual(memory.capture.manifest_sha256, hashlib.sha256(original).hexdigest())
        self.manifest.write_bytes(original + b' ')
        with self.assertRaises(InputChangedError): memory.verify_unchanged()
        self.assertTrue(memory.capture.input_changed)
        self.assertEqual(memory.capture.manifest_sha256, hashlib.sha256(original).hexdigest())

    def test_core_hash_and_change_detection(self):
        memory = self.open_memory()
        self.assertEqual(memory.capture.core_hash_status, 'not_computed')
        self.assertEqual(memory.compute_core_hash(), hashlib.sha256(self.core.read_bytes()).hexdigest())
        self.assertEqual(memory.capture.core_hash_status, 'computed')
        with self.core.open('r+b') as f: f.truncate(100)
        with self.assertRaises(InputChangedError): memory.verify_unchanged()
        self.assertTrue(memory.capture.input_changed)

    def test_time_metadata_preserved_and_invalid_interval_rejected(self):
        obj = json.loads(self.manifest.read_text())
        obj.update(boot_id='test-boot', timebase={'clock':'CLOCK_MONOTONIC'},
                   clock_correlation={'begin':{'monotonic_ns':10,'wall_ns':20}},
                   durability={'fsync':True})
        obj['processes'][0]['details'].update(attach_begin_ns=100, all_threads_stopped_ns=110,
            memory_pinned_ns=120, capture_complete_ns=130, detach_complete_ns=140)
        self.manifest.write_text(json.dumps(obj))
        memory = self.open_memory()
        self.assertEqual(memory.capture.interval['attach_begin_ns'], 100)
        self.assertEqual(memory.capture.collection['boot_id'], 'test-boot')
        self.assertEqual(memory.capture.executable, '/app')
        self.assertEqual(memory.capture.timebase['clock'], 'CLOCK_MONOTONIC')
        obj['processes'][0]['details']['capture_complete_ns'] = 90
        self.manifest.write_text(json.dumps(obj))
        with self.assertRaises(InputFormatError): self.open_memory()

    def test_invalid_limits(self):
        for value in (False, 0, -1, 1.0, (256<<20)+1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                InputLimits(max_read_bytes=value)

    def test_duplicate_tids_rejected(self):
        edit_manifest(self.manifest, lambda p: p['details'].update(tids=[42,42]))
        with self.assertRaises(InputFormatError): self.open_memory()
