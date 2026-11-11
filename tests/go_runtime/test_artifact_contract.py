import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from tests.go_runtime import test_code_pipeline as cp
import go_runtime_analyzer.code_reconstruction as code_reconstruction
try:
    import go_runtime_analyzer.artifact_extraction as ae
except ImportError:
    ae = None


class ArtifactContractTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(ae, 'artifact extraction API must exist')
        self.fixture = cp.PipelineTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_ownership_and_pure_exclusive_export(self):
        prepared, runtime = self.fixture.setup_input()
        code = code_reconstruction.recover_code(prepared, runtime)
        self.assertIs(code.source_runtime, runtime)
        report = ae.extract_artifacts(prepared, runtime, code)
        with self.assertRaises(ValueError):
            ae.extract_artifacts(prepared, replace(runtime), code)
        other, _ = self.fixture.setup_input()
        with self.assertRaises(ValueError):
            ae.extract_artifacts(other, runtime, code)
        prepared.memory.close()
        payload = report.to_dict()
        self.assertFalse(payload['execution_history'])
        self.assertEqual(json.loads(json.dumps(payload)), payload)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'artifacts.json'
            ae.save_artifact_report(report, p)
            self.assertEqual(json.loads(p.read_text()), payload)
            with self.assertRaises(FileExistsError):
                ae.save_artifact_report(report, p)

    def test_tiny_budget_and_positioned_evidence(self):
        from go_runtime_analyzer.memory_input.models import ReadResult, MemoryFragment, MemoryGap
        report = ae.ArtifactReport('go1.26.10', limits=ae.ArtifactLimits(max_records=1, max_bytes=2))
        read = ReadResult(0x1000, 5, (MemoryFragment(0x1000, b'abc', 0x80),),
                          (MemoryGap(0x1003, 0x1005, 'not captured'),))
        eid = report.add_evidence(read)
        row = report.evidence[eid]
        self.assertEqual(row['fragments'][0]['address'], '0x1000')
        self.assertEqual(row['fragments'][0]['file_offset'], 0x80)
        self.assertEqual(row['fragments'][0]['hex'], '6162')
        self.assertEqual(row['gaps'][0]['start'], '0x1003')
        self.assertTrue(row['bytes_omitted'])
        report.add_artifact('test', {'zero': 0}, source_object='one')
        self.assertIsNone(report.add_artifact('test', {'zero': 1}, source_object='two'))
        self.assertEqual(len(report.artifacts), 1)
        self.assertTrue(report.issues)

    def test_bad_limits_rejected(self):
        for value in (0, -1, True, 1.5):
            with self.assertRaises(ValueError):
                ae.ArtifactLimits(max_records=value)

    def test_nested_capture_and_shared_evidence_do_not_expand_repeatedly(self):
        from types import MappingProxyType
        from go_runtime_analyzer.runtime_state.models import ObjectView
        from go_runtime_analyzer.runtime_metadata.models import FieldObservation
        prepared, runtime = self.fixture.setup_input()
        prepared.memory.capture = replace(prepared.memory.capture,
            interval=MappingProxyType({'stages':MappingProxyType({'stop':[1,2]})}))
        code = code_reconstruction.recover_code(prepared, runtime)
        report = ae.extract_artifacts(prepared, runtime, code)
        self.assertEqual(json.loads(json.dumps(report.to_dict()))['capture']['interval'],
                         {'stages':{'stop':[1,2]}})
        report = ae.ArtifactReport('go1.26.10',limits=ae.ArtifactLimits(max_steps=30))
        view = ObjectView(1,evidence=tuple(FieldObservation(i,i) for i in range(5)))
        ids = report.witnesses((view,))
        initial = report.usage['steps']
        for _ in range(4):
            self.assertEqual(report.witnesses((view,)), ids)
        self.assertLessEqual(report.usage['steps']-initial, 8)
        self.assertFalse(report.issues)

    def test_input_change_exception_is_never_a_partial_worker_failure(self):
        from unittest.mock import patch
        from go_runtime_analyzer.memory_input.errors import InputChangedError
        prepared, runtime = self.fixture.setup_input()
        code = code_reconstruction.recover_code(prepared, runtime)
        with patch('go_runtime_analyzer.artifact_extraction.links.link_artifacts', side_effect=InputChangedError('changed')):
            with self.assertRaises(InputChangedError):
                ae.extract_artifacts(prepared, runtime, code)
