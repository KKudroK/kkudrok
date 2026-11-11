import os
from contextlib import redirect_stdout, redirect_stderr
import importlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from go_runtime_analyzer.runtime_analyzer import analyze
from tests.go_runtime import test_analyzer_pipeline as pipeline


class ProgressTests(unittest.TestCase):
    def test_progress_uses_real_stage_order_and_preserves_five_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = pipeline.AnalyzerPipelineTests().fixture(directory)
            reference = Path(directory) / 'before'
            output = Path(directory) / 'after'
            analyze(core, manifest, reference)
            events = []
            def progress(stage, status, details):
                events.append((stage, status, details))
                if stage == 'saving' and status == 'complete':
                    self.assertEqual(len(list(output.iterdir())), 5)
            self.assertIn('progress', __import__('inspect').signature(analyze).parameters)
            result = analyze(core, manifest, output, progress=progress)
            stages = ['memory_input', 'metadata', 'runtime_state', 'code_reconstruction', 'artifacts', 'saving']
            self.assertEqual([e[0] for e in events if e[1] == 'running'], stages)
            self.assertEqual([e[0] for e in events], [s for stage in stages for s in (stage, stage)])
            self.assertEqual(events[-1][1], 'complete')
            self.assertIsInstance(result.display, dict)
            self.assertNotIn('display', result.to_dict())
            for file in reference.iterdir():
                self.assertEqual(file.read_bytes(), (output / file.name).read_bytes(), file.name)

    def test_save_failure_never_reports_completed_saving(self):
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = pipeline.AnalyzerPipelineTests().fixture(directory)
            events = []
            self.assertIn('progress', __import__('inspect').signature(analyze).parameters)
            with patch('go_runtime_analyzer.runtime_analyzer.save_code_report', side_effect=OSError('disk failed')):
                with self.assertRaises(OSError):
                    analyze(core, manifest, Path(directory) / 'out', progress=lambda *e: events.append(e))
            self.assertIn(('saving', 'running'), [(e[0], e[1]) for e in events])
            self.assertNotIn(('saving', 'complete'), [(e[0], e[1]) for e in events])
            self.assertFalse((Path(directory) / 'out').exists())

    def test_default_cli_text_and_explicit_json(self):
        cli = importlib.import_module('go_runtime_analyzer.runtime_analyzer.__main__')
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = pipeline.AnalyzerPipelineTests().fixture(directory)
            for fmt in ('text', 'json'):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = cli.main(['--core', str(core), '--manifest', str(manifest),
                        '--out', str(Path(directory) / fmt), '--format', fmt])
                self.assertEqual(code, 2)
                self.assertNotIn('\x1b', out.getvalue() + err.getvalue())
                if fmt == 'json':
                    self.assertEqual(len(json.loads(out.getvalue())['layers']), 5)
                    self.assertEqual(err.getvalue(), '')
                else:
                    self.assertEqual(out.getvalue().count('분석 요약'), 1)
                    self.assertIn('복원된 함수', out.getvalue())
                    self.assertIn('발견된 파일', out.getvalue())
                    self.assertIn('네트워크 연결 관측', out.getvalue())
                    self.assertIn('Step 1/5', err.getvalue())
                    self.assertIn('Step 5/5', err.getvalue())
                    self.assertNotIn('[SUCCESS]', out.getvalue())

class CLIFailureTests(unittest.TestCase):
    def test_interrupt_has_no_final_summary_and_json_diagnostic_stays_parseable(self):
        cli = importlib.import_module('go_runtime_analyzer.runtime_analyzer.__main__')
        for fmt in ('text', 'json'):
            with self.subTest(fmt=fmt):
                out, err = io.StringIO(), io.StringIO()
                def interrupted(*args, **kwargs):
                    if 'progress' in kwargs:
                        kwargs['progress']('metadata', 'running', {})
                    raise KeyboardInterrupt
                with patch.object(cli, 'analyze', side_effect=interrupted), redirect_stdout(out), redirect_stderr(err):
                    result = cli.main(['--core','unused','--manifest','unused','--out','unused', '--format', fmt])
                self.assertEqual(result, 130)
                self.assertEqual(out.getvalue(), '')
                self.assertNotIn('[SUCCESS]', err.getvalue())
                if fmt == 'json':
                    self.assertEqual(json.loads(err.getvalue())['error']['type'], 'KeyboardInterrupt')
                else:
                    self.assertIn('KeyboardInterrupt', err.getvalue())

    def test_human_cli_closed_stdout_has_no_shutdown_traceback(self):
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as directory:
            core, manifest = pipeline.AnalyzerPipelineTests().fixture(directory)
            process = subprocess.Popen([sys.executable, '-m', 'go_runtime_analyzer.runtime_analyzer',
                '--core', str(core), '--manifest', str(manifest), '--out', str(Path(directory) / 'out')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={**os.environ, "PYTHONUTF8": "1"})
            process.stdout.close()
            error = process.stderr.read().decode()
            process.stderr.close()
            self.assertEqual(process.wait(), 1)
            self.assertTrue(any(kind in error for kind in (('BrokenPipeError', 'OSError') if os.name == 'nt' else ('BrokenPipeError',))))
            self.assertNotIn('Exception ignored', error)
            self.assertNotIn('Traceback', error)


if __name__ == '__main__':
    unittest.main()
