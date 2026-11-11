"""Runtime-private boundaries, using real input evidence and literal expectations."""
import json
import tempfile
import unittest
from unittest.mock import patch as mock_patch
from dataclasses import fields, replace
from pathlib import Path

from go_runtime_analyzer.memory_input import ProcessMemory, prepare_input
from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.memory_input.models import InputLimits
from tests.go_runtime.fixtures import build_blob, make_capture, make_fixture, resident_image

from go_runtime_analyzer.runtime_state.models import (FieldObservation, HeapReport, ObjectView,
    RuntimeBudget, RuntimeLimits, RuntimeStateReport)
from go_runtime_analyzer.runtime_state.profiles import select_runtime_profile
from go_runtime_analyzer.runtime_state.reader import StateReader


SETTINGS = ('path\tfixture\n'
            'build\t-buildmode=exe\n'
            'build\t-compiler=gc\n'
            'build\tCGO_ENABLED=0\n'
            'build\tGOARCH=amd64\n'
            'build\tGOOS=linux\n'
            'build\tGOAMD64=v1\n')


class RuntimeProfileTests(unittest.TestCase):
    def select(self, version='go1.26.10', settings=SETTINGS, edit=None):
        with tempfile.TemporaryDirectory() as directory:
            mappings, chunks = resident_image(blob=build_blob(version, settings))
            core, manifest = make_capture(directory, mappings, chunks)
            with prepare_input(core, manifest) as prepared:
                if edit:
                    prepared = edit(prepared)
                return select_runtime_profile(prepared)

    def test_exact_baselines_select_source_verified_not_core_validated(self):
        for version in ('go1.26.10', 'go1.27.3'):
            with self.subTest(version=version):
                decision = self.select(version)
                self.assertEqual(decision.status, 'selected')
                self.assertEqual(decision.profile.release, version)
                self.assertEqual(decision.layout_validation, 'source_verified')
                self.assertEqual(decision.runtime_validation, 'not_run')

    def test_other_patch_never_uses_private_layout(self):
        for version in ('go1.26.0', 'go1.26.9', 'go1.27.0', 'go1.27.2'):
            with self.subTest(version=version):
                decision = self.select(version)
                self.assertEqual(decision.status, 'unsupported')
                self.assertIsNone(decision.profile)

    def test_every_required_setting_is_required(self):
        for setting in ('-buildmode=exe', '-compiler=gc', 'CGO_ENABLED=0',
                        'GOARCH=amd64', 'GOOS=linux', 'GOAMD64=v1'):
            with self.subTest(setting=setting):
                decision = self.select(settings=SETTINGS.replace('build\t'+setting+'\n', ''))
                self.assertEqual(decision.status, 'unsupported')
                self.assertIsNone(decision.profile)

    def test_changed_build_settings_and_experiments_are_unsupported(self):
        for old, new in (('CGO_ENABLED=0', 'CGO_ENABLED=1'), ('GOAMD64=v1', 'GOAMD64=v3'),
                         ('-compiler=gc', '-compiler=gccgo'), ('-buildmode=exe', '-buildmode=pie')):
            with self.subTest(new=new):
                self.assertEqual(self.select(settings=SETTINGS.replace(old, new)).status, 'unsupported')
        self.assertEqual(self.select(settings=SETTINGS+'build\tGOEXPERIMENT=none\n').status, 'unsupported')
        self.assertEqual(self.select('go1.26.10 X:foo').status, 'unsupported')

    def test_default_experiment_absence_requires_complete_settings(self):
        self.assertEqual(self.select(settings=None).status, 'unsupported')
        def incomplete(prepared):
            candidate = replace(prepared.buildinfo.candidates[0], settings_status='partial')
            return replace(prepared, buildinfo=replace(prepared.buildinfo, candidates=(candidate,)))
        self.assertEqual(self.select(edit=incomplete).status, 'unsupported')

    def test_settings_from_another_image_cannot_authorize_private_layout(self):
        def foreign(prepared):
            candidate = replace(prepared.buildinfo.candidates[0], settings_image_id='other')
            return replace(prepared, buildinfo=replace(prepared.buildinfo, candidates=(candidate,)))
        decision = self.select(edit=foreign)
        self.assertEqual(decision.status, 'unsupported')
        self.assertIsNone(decision.profile)

    def test_conflicting_same_image_versions_and_settings_are_conflict(self):
        def versions(prepared):
            candidate = replace(prepared.buildinfo.candidates[0], address=0x402100,
                                raw_version='go1.27.3', release='go1.27.3')
            return replace(prepared, buildinfo=replace(prepared.buildinfo,
                candidates=(*prepared.buildinfo.candidates, candidate)))
        def settings(prepared):
            original = prepared.buildinfo.candidates[0]
            candidate = replace(original, settings=(*original.settings, ('CGO_ENABLED', '1')))
            return replace(prepared, buildinfo=replace(prepared.buildinfo, candidates=(candidate,)))
        for edit in (versions, settings):
            self.assertEqual(self.select(edit=edit).status, 'conflict')

    def test_routing_version_must_agree_with_observed_version(self):
        def disagree(prepared):
            return replace(prepared, routing=replace(prepared.routing, version='go1.27.3'))
        self.assertEqual(self.select(edit=disagree).status, 'conflict')

    def test_routing_backend_cannot_authorize_another_version_layout(self):
        def disagree(prepared):
            return replace(prepared, routing=replace(prepared.routing, backend_key='go127-linux-amd64'))
        self.assertEqual(self.select(edit=disagree).status, 'conflict')

    def test_unselected_input_does_not_run_private_decoder(self):
        def unrouted(prepared):
            return replace(prepared, routing=replace(prepared.routing, status='incomplete'))
        self.assertEqual(self.select(edit=unrouted).status, 'not_run')

    def test_incomplete_same_image_search_is_not_a_layout_conflict(self):
        def incomplete(prepared):
            return replace(prepared, buildinfo=replace(prepared.buildinfo, main_scan_complete=False))
        self.assertEqual(self.select(edit=incomplete).status, 'not_run')

    def test_registered_fields_and_widths_match_independent_dwarf(self):
        for version in ('go1.26.10', 'go1.27.3'):
            profile = self.select(version).profile
            oracle = json.loads((Path(__file__).parent/'oracles'/'runtime_layout'/version/'layout.json').read_text())
            for full_name, structure in oracle['types'].items():
                name = full_name.rsplit('.', 1)[1]
                if name not in profile.layouts:
                    continue
                expected = {item['name']: (item['offset'], item['size']) for item in structure['fields']}
                self.assertEqual(profile.sizes[name], structure['size'], (version, name))
                for field_name, layout in profile.layouts[name].items():
                    self.assertEqual(layout, expected[field_name], (version, name, field_name))
            self.assertEqual(profile.layouts['mspan']['largeType'], (152, 8))
            self.assertEqual(profile.layouts['mheap']['allspans'], (65864, 24))
            self.assertEqual(profile.sizes['mspan'], 160)
            self.assertEqual(profile.sizes['mheap'], 93464)

    def test_constants_match_matching_sdk_const_evaluation(self):
        for version in ('go1.26.10', 'go1.27.3'):
            profile = self.select(version).profile
            root = Path(__file__).parent/'oracles'/'runtime_layout'/version
            oracle = json.loads((root/'constants.json').read_text())
            for package in ('abi', 'gc', 'runtime'):
                for name, value in oracle['packages'][package]['values'].items():
                    self.assertEqual(profile.constants[package][name], int(value), (version, package, name))
            self.assertEqual(profile.constants['gc']['SizeClassToSize'][26:28], (512, 576))
            self.assertTrue(profile.constants['experiments']['GreenTeaGC'])

    def test_selected_profile_layouts_and_constants_are_deeply_immutable(self):
        profile = self.select().profile
        for mapping, key, value in ((profile.layouts['g'], 'goid', (0, 8)),
                                    (profile.sizes, 'g', 8),
                                    (profile.constants['gc'], 'PageSize', 1)):
            with self.assertRaises(TypeError):
                mapping[key] = value


class RuntimeBudgetTests(unittest.TestCase):
    def test_limits_reject_bool_zero_negative_overflow_and_nonintegers(self):
        for item in fields(RuntimeLimits):
            for value in (True, False, 0, -1, 1.5, 1 << 64):
                with self.subTest(name=item.name, value=value), self.assertRaises(ValueError):
                    RuntimeLimits(**{item.name: value})

    def test_cumulative_limits_are_atomic_and_exact_boundary_is_not_exhaustion(self):
        budget = RuntimeBudget(RuntimeLimits(max_decode_bytes=8, max_candidates=2))
        self.assertTrue(budget.consume('decode_bytes', 3))
        self.assertTrue(budget.consume('decode_bytes', 5))
        self.assertFalse(budget.exhausted)
        self.assertFalse(budget.consume('decode_bytes', 1))
        self.assertEqual(budget.decode_bytes, 8)
        self.assertEqual(budget.remaining('decode_bytes'), 0)
        self.assertTrue(budget.exhausted)
        self.assertTrue(budget.consume('candidates', 2))
        self.assertFalse(budget.consume('candidates', 1))
        self.assertEqual(budget.candidates, 2)

    def test_budget_rejects_bool_negative_unknown_and_overflow_charge(self):
        budget = RuntimeBudget()
        for kind, amount in (('decode_bytes', True), ('decode_bytes', -1),
                             ('decode_bytes', 1 << 64), ('unknown', 1)):
            with self.subTest(kind=kind, amount=amount), self.assertRaises(ValueError):
                budget.consume(kind, amount)
        self.assertEqual(budget.decode_bytes, 0)


class StateReaderTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.core, self.manifest = make_fixture(self.directory.name)
        self.memory = ProcessMemory.open(self.core, self.manifest,
                                        limits=InputLimits(max_read_bytes=3))
        self.addCleanup(self.memory.close)

    def test_split_reads_preserve_fragments_and_charge_requested_bytes(self):
        budget = RuntimeBudget()
        result = StateReader(self.memory, budget).read(0x1ffc, 8)
        self.assertTrue(result.complete)
        self.assertEqual(b''.join(fragment.data for fragment in result.fragments), b'AAAABBBB')
        self.assertEqual([fragment.address for fragment in result.fragments], [0x1ffc, 0x1fff, 0x2000, 0x2002])
        self.assertEqual(budget.decode_bytes, 8)

    def test_missing_bytes_never_become_zero_and_actual_gap_reason_is_preserved(self):
        budget = RuntimeBudget()
        result = StateReader(self.memory, budget).read(0x2ffe, 4, purpose='scan')
        self.assertEqual(result.status, 'partial')
        self.assertEqual(b''.join(f.data for f in result.fragments), b'BB')
        self.assertEqual({g.reason for g in result.gaps}, {'excluded:uncommitted_anonymous_prot_none'})
        self.assertEqual(budget.scan_bytes, 4)
        self.assertEqual(budget.decode_bytes, 0)

    def test_atomic_budget_denial_returns_explicit_gap_without_reading_prefix(self):
        budget = RuntimeBudget(RuntimeLimits(max_decode_bytes=2))
        result = StateReader(self.memory, budget).read(0x1000, 3)
        self.assertFalse(result.complete)
        self.assertEqual(result.fragments, ())
        self.assertEqual([(g.start, g.end, g.reason) for g in result.gaps],
                         [(0x1000, 0x1003, 'runtime_budget:decode_bytes')])
        self.assertEqual(budget.decode_bytes, 0)

    def test_observed_zero_signed_negative_and_missing_are_distinct(self):
        reader = StateReader(self.memory, RuntimeBudget())
        self.assertEqual(reader.field(0x4000, 8).value, 0)
        self.assertEqual(reader.field(0x1000, 1, signed=True).value, 65)
        missing = reader.field(0x3000, 8)
        self.assertIsNone(missing.value)
        self.assertIsNotNone(missing.read)
        self.assertEqual(missing.read.status, 'unavailable')
        with self.core.open('r+b') as stream:
            stream.seek(0x6000)
            stream.write(b'\xff'*8)
        with ProcessMemory.open(self.core, self.manifest) as reopened:
            self.assertEqual(StateReader(reopened, RuntimeBudget()).field(0x4000, 8, signed=True).value, -1)

    def test_reader_rejects_invalid_request_without_charging(self):
        budget = RuntimeBudget()
        reader = StateReader(self.memory, budget)
        for address, size in ((True, 1), (0x1000, True), (-1, 1), (0, -1), ((1 << 64)-1, 2)):
            with self.subTest(address=address, size=size), self.assertRaises(ValueError):
                reader.read(address, size)
        with self.assertRaises(ValueError):
            reader.read(0x1000, 1, purpose='other')
        with self.assertRaises(ValueError):
            reader.field(0x1000, 0)
        self.assertEqual(budget.decode_bytes, 0)

    def test_changed_input_propagates_even_at_budget_denial_boundary(self):
        reader = StateReader(self.memory, RuntimeBudget(RuntimeLimits(max_decode_bytes=1)))
        with self.core.open('ab') as stream:
            stream.write(b'x')
        with self.assertRaises(InputChangedError):
            reader.read(0x1000, 8)

    def test_io_error_remains_io_error_with_errno_and_requested_charge(self):
        budget = RuntimeBudget()
        with mock_patch.object(self.memory._core, 'pread', side_effect=OSError(5, 'test read failure')):
            result = StateReader(self.memory, budget).read(0x1000, 2)
        self.assertEqual([(gap.reason, gap.errno) for gap in result.gaps], [('io_error', 5)])
        self.assertEqual(budget.decode_bytes, 2)

    def test_mutation_during_read_is_detected_at_exit(self):
        original = self.memory._core.pread
        def mutate_after_read(offset, size):
            data = original(offset, size)
            with self.core.open('ab') as stream:
                stream.write(b'x')
            return data
        with mock_patch.object(self.memory._core, 'pread', side_effect=mutate_after_read):
            with self.assertRaises(InputChangedError):
                StateReader(self.memory, RuntimeBudget()).read(0x1000, 2)


class RuntimeSummaryTests(unittest.TestCase):
    def test_public_keys_addresses_and_scalar_zero_without_evidence_leak(self):
        view = ObjectView(address=0, type_id=(0x10, 0x20), extent=8, type_name='main.Item',
                          fields={'zero': FieldObservation(value=0), 'missing': FieldObservation()},
                          evidence=('private evidence',))
        report = RuntimeStateReport(None, 'partial', objects=(view,), heap=HeapReport())
        value = json.loads(json.dumps(report.to_dict()))
        self.assertEqual(set(value), {'go_version', 'status', 'threads', 'goroutines',
                                     'heap', 'objects', 'references', 'issues'})
        self.assertEqual(value['objects'][0]['address'], '0x0')
        self.assertEqual(value['objects'][0]['fields'], {'zero': 0, 'missing': None})
        self.assertNotIn('evidence', value['objects'][0])
        self.assertNotIn('private evidence', json.dumps(value))
        self.assertIsNone(value['go_version'])

    def test_same_address_different_type_and_extent_have_different_view_identity(self):
        first = ObjectView(address=0x1000, type_id=(0x10, 0x20), extent=8)
        second = replace(first, type_id=(0x10, 0x30))
        third = replace(first, extent=16)
        self.assertNotEqual(first.id, second.id)
        self.assertNotEqual(first.id, third.id)
        self.assertEqual(first.identity, (0x1000, (0x10, 0x20), 8))

    def test_go_fields_named_raw_evidence_or_pc_keep_their_scalar_values(self):
        view = ObjectView(address=0x1000, fields={'raw': 1, 'evidence': 0, 'pc': 123,
                                                'child': {'read': 4, 'address': 0}})
        value = RuntimeStateReport(None, 'partial', objects=(view,)).to_dict()
        self.assertEqual(value['objects'][0]['fields'],
                         {'raw': 1, 'evidence': 0, 'pc': 123, 'child': {'read': 4, 'address': 0}})


if __name__ == '__main__':
    unittest.main()
