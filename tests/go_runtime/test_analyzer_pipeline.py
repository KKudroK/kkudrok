import os
"""Single-session pipeline behavior over small real PodDump inputs."""
from contextlib import contextmanager, redirect_stdout, redirect_stderr
import importlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from go_runtime_analyzer.memory_input import InputChangedError, InputLimits, prepare_input
from go_runtime_analyzer.runtime_state import RuntimeLimits, recover_runtime_state
from go_runtime_analyzer.code_reconstruction import CodeLimits, recover_code
from go_runtime_analyzer.artifact_extraction import ArtifactLimits, extract_artifacts
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime.test_runtime_contract import SETTINGS


class AnalyzerPipelineTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('go_runtime_analyzer.runtime_analyzer'),
                             'the unified analyzer must be implemented')
        self.api = importlib.import_module('go_runtime_analyzer.runtime_analyzer')

    def fixture(self, directory, version='go1.26.10'):
        mappings, chunks = resident_image(blob=build_blob(version, SETTINGS))
        return make_capture(directory, mappings, chunks)

    def test_both_exact_versions_produce_five_real_reports_without_stdout(self):
        for version in ('go1.26.10', 'go1.27.3'):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                core, manifest = self.fixture(directory, version)
                output = Path(directory) / 'results'
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    report = self.api.analyze(core, manifest, output, hash_core=True)
                self.assertEqual(stdout.getvalue(), '')
                summary = report.to_dict()
                self.assertEqual(summary['go_version'], version)
                self.assertEqual(summary['status'], 'partial')
                self.assertEqual(len(summary['layers']), 5)
                self.assertEqual({p.name for p in output.iterdir()}, {
                    'memory-input.json', 'metadata.json', 'runtime-state.json',
                    'code-reconstruction.json', 'artifacts.json'})
                for layer in summary['layers'].values():
                    saved = json.loads(Path(layer['output']).read_text())
                    self.assertIsInstance(saved, dict)
                memory = json.loads((output / 'memory-input.json').read_text())
                self.assertEqual(len(memory['capture']['core_sha256']), 64)
                artifacts = json.loads((output / 'artifacts.json').read_text())
                self.assertEqual(artifacts['capture']['core_sha256'], memory['capture']['core_sha256'])
                self.assertFalse(artifacts['execution_history'])
                self.assertTrue(summary['issues'])

    def test_native_reports_limits_and_metadata_reused_exactly_once(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory)
            limits = (InputLimits(max_scan_bytes=1 << 20), RuntimeLimits(max_views=2),
                      CodeLimits(max_functions=2), ArtifactLimits(max_records=2))
            actual = {}

            def runtime(prepared, **kwargs):
                actual['prepared'] = prepared
                actual['runtime'] = recover_runtime_state(prepared, **kwargs)
                return actual['runtime']

            def code(prepared, runtime_report, **kwargs):
                self.assertIs(prepared, actual['prepared'])
                self.assertIs(runtime_report, actual['runtime'])
                actual['code'] = recover_code(prepared, runtime_report, **kwargs)
                return actual['code']

            def artifacts(prepared, runtime_report, code_report, **kwargs):
                self.assertIs(prepared, actual['prepared'])
                self.assertIs(runtime_report, actual['runtime'])
                self.assertIs(code_report, actual['code'])
                return extract_artifacts(prepared, runtime_report, code_report, **kwargs)

            from go_runtime_analyzer.runtime_state import recover_metadata
            with patch.object(self.api, 'prepare_input', wraps=prepare_input) as p, \
                 patch.object(self.api, 'recover_runtime_state', side_effect=runtime) as r, \
                 patch.object(self.api, 'recover_code', side_effect=code) as c, \
                 patch.object(self.api, 'extract_artifacts', side_effect=artifacts) as a, \
                 patch('go_runtime_analyzer.runtime_state.recover_metadata', wraps=recover_metadata) as m:
                output = Path(directory) / 'results'
                self.api.analyze(core, manifest, output, input_limits=limits[0],
                    runtime_limits=limits[1], code_limits=limits[2], artifact_limits=limits[3])
            p.assert_called_once_with(core, manifest, limits=limits[0], hash_core=False)
            r.assert_called_once_with(actual['prepared'], limits=limits[1])
            c.assert_called_once_with(actual['prepared'], actual['runtime'], limits=limits[2])
            a.assert_called_once_with(actual['prepared'], actual['runtime'], actual['code'], limits=limits[3])
            m.assert_called_once_with(actual['prepared'])
            self.assertEqual(json.loads((output / 'metadata.json').read_text()),
                             actual['runtime'].metadata.to_dict())
            with self.assertRaises(ValueError):
                actual['prepared'].memory.verify_unchanged()

    def test_real_positioned_function_bytes_survive_pipeline_serialization(self):
        # Upstream metadata is a real decoded test fixture; downstream code and
        # artifact extraction execute normally over the exact same open memory.
        from tests.go_runtime.test_code_decode import CodeDecodeTests
        fixture = CodeDecodeTests('test_real_bytes_provenance_and_existing_instruction_shape')
        self.addCleanup(fixture.doCleanups)
        prepared, runtime = fixture.fixture(b'\x48\x8d\x43\x08\xc3')

        @contextmanager
        def selected_input(*args, **kwargs):
            try:
                yield prepared
            finally:
                prepared.memory.close()

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'results'
            with patch.object(self.api, 'prepare_input', side_effect=selected_input), \
                 patch.object(self.api, 'recover_runtime_state', return_value=runtime):
                summary = self.api.analyze('fixture.core', 'fixture.manifest', output)
            self.assertEqual(summary.counts['identified_functions'], 2)
            self.assertEqual(summary.counts['code_functions'], 2)
            code = json.loads((output / 'code-reconstruction.json').read_text())
            self.assertEqual([i['mnemonic'] for i in code['functions'][0]['instructions']], ['lea', 'ret'])
            self.assertTrue(code['functions'][0]['instructions'][0]['provenance'])
            self.assertNotIn('source_runtime', code)

    def test_unsupported_profile_retains_five_partial_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory, 'go1.27.2')
            report = self.api.analyze(core, manifest, Path(directory) / 'results')
            self.assertEqual(report.status, 'partial')
            self.assertEqual(report.layers['runtime_state']['status'], 'unsupported')
            self.assertEqual(report.layers['code_reconstruction']['status'], 'unsupported')
            self.assertEqual(report.layers['artifacts']['status'], 'partial')
            self.assertEqual(len(report.layers), 5)

    def test_incomplete_capture_retains_input_routing_status(self):
        with tempfile.TemporaryDirectory() as directory:
            mappings, chunks = resident_image(blob=build_blob('go1.26.10', SETTINGS))
            address, raw = chunks[-1]
            chunks[-1] = (address, raw[:-8])
            core, manifest = make_capture(directory, mappings, chunks)
            report = self.api.analyze(core, manifest, Path(directory) / 'results')
            self.assertEqual(report.layers['memory_input']['status'], 'incomplete')
            self.assertTrue(any('incompletely captured' in issue for issue in report.issues))

    def test_existing_output_is_untouched_before_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'results'
            output.mkdir()
            marker = output / 'keep'
            marker.write_text('keep')
            with patch.object(self.api, 'prepare_input') as prepare:
                with self.assertRaises(FileExistsError):
                    self.api.analyze(Path(directory) / 'absent', Path(directory) / 'absent', output)
                prepare.assert_not_called()
            self.assertEqual(marker.read_text(), 'keep')

    def test_bad_input_and_serialization_failure_leave_no_success_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'results'
            with self.assertRaises(OSError):
                self.api.analyze(Path(directory) / 'missing', Path(directory) / 'missing', output)
            self.assertFalse(output.exists())
            core, manifest = self.fixture(directory)
            def fail(report, path):
                Path(path).write_text('{"incomplete":')
                raise OSError('disk unavailable')
            with patch.object(self.api, 'save_code_report', side_effect=fail):
                with self.assertRaisesRegex(OSError, 'disk unavailable'):
                    self.api.analyze(core, manifest, output)
            self.assertFalse(output.exists())

    def test_mutation_during_last_layer_propagates_and_saves_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory)
            output = Path(directory) / 'results'
            def mutate(prepared, runtime, code, **kwargs):
                report = extract_artifacts(prepared, runtime, code, **kwargs)
                manifest.write_text('mutated')
                return report
            with patch.object(self.api, 'extract_artifacts', side_effect=mutate):
                with self.assertRaises(InputChangedError):
                    self.api.analyze(core, manifest, output)
            self.assertFalse(output.exists())

    def test_cli_prints_one_final_summary_and_one_failure_diagnostic(self):
        cli = importlib.import_module('go_runtime_analyzer.runtime_analyzer.__main__')
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory)
            stdout, stderr = io.StringIO(), io.StringIO()
            args = ['--format', 'json', '--core', str(core), '--manifest', str(manifest), '--out', str(Path(directory)/'out')]
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = cli.main(args)
            self.assertEqual(exit_code, 2)
            self.assertEqual(stderr.getvalue(), '')
            self.assertEqual(len(stdout.getvalue().splitlines()), 1)
            self.assertEqual(len(json.loads(stdout.getvalue())['layers']), 5)
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = cli.main(args)
            self.assertEqual(exit_code, 1)
            self.assertEqual(stdout.getvalue(), '')
            self.assertEqual(json.loads(stderr.getvalue())['error']['type'], 'FileExistsError')

    def test_legacy_modules_only_explain_migration_without_analysis(self):
        for name in ('memory_input', 'runtime_metadata', 'runtime_state'):
            with self.subTest(name=name):
                cli = importlib.import_module('go_runtime_analyzer.' + name + '.__main__')
                stdout, stderr = io.StringIO(), io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    result = cli.main([])
                self.assertEqual(result, 2)
                self.assertEqual(stdout.getvalue(), '')
                self.assertIn('python -m runtime_analyzer', stderr.getvalue())

    def test_cli_closed_stdout_exits_one_without_shutdown_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory, 'go1.27.2')
            process = subprocess.Popen([sys.executable, '-m', 'go_runtime_analyzer.runtime_analyzer', '--format', 'json',
                '--core', str(core), '--manifest', str(manifest),
                '--out', str(Path(directory) / 'results')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={**os.environ, "PYTHONUTF8": "1"})
            process.stdout.close()
            error = process.stderr.read().decode()
            process.stderr.close()
            self.assertEqual(process.wait(), 1)
            self.assertIn(json.loads(error)['error']['type'], ('BrokenPipeError', 'OSError') if os.name == 'nt' else ('BrokenPipeError',))
            self.assertNotIn('Exception ignored', error)

    def test_summary_bounds_issue_samples_and_preserves_full_layer_reasons(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory, 'go1.27.2')
            def many_issues(prepared, runtime, code, **kwargs):
                report = extract_artifacts(prepared, runtime, code, **kwargs)
                for index in range(100):
                    report.issue('specific omission ' + str(index))
                return report
            output = Path(directory) / 'results'
            with patch.object(self.api, 'extract_artifacts', side_effect=many_issues):
                summary = self.api.analyze(core, manifest, output)
            self.assertLessEqual(len(summary.issues), 32)
            self.assertEqual(summary.counts['issues'], len(summary.issues) + summary.counts['omitted_summary_issues'])
            full = json.loads((output / 'artifacts.json').read_text())
            self.assertIn('specific omission 99', full['issues'])

    def test_summary_includes_code_failure_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = self.fixture(directory, 'go1.27.2')
            def fail_code(prepared, runtime, **kwargs):
                report = recover_code(prepared, runtime, **kwargs)
                report.status = 'failed'
                report.failures.append(dict(stage='decode', reason='disassembler unavailable'))
                return report
            with patch.object(self.api, 'recover_code', side_effect=fail_code):
                report = self.api.analyze(core, manifest, Path(directory) / 'results')
            self.assertEqual(report.status, 'failed')
            self.assertTrue(any('disassembler unavailable' in issue for issue in report.issues))
