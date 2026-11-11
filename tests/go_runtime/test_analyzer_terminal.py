import importlib
import importlib.util
import io
import os
import unittest
from unittest.mock import patch

from go_runtime_analyzer.runtime_analyzer import AnalysisReport


class TTY(io.StringIO):
    def isatty(self):
        return True


class TerminalTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('go_runtime_analyzer.runtime_analyzer.terminal'))
        self.terminal = importlib.import_module('go_runtime_analyzer.runtime_analyzer.terminal')

    def test_plain_summary_keeps_all_identities_and_escapes_dump_controls(self):
        stream = io.StringIO()
        display = dict(counts=dict(restored_functions=2, pseudocode_functions=1, files=2, sockets=1),
            functions=[dict(id=f'fn_{i}', name='main.bad\x1b[2J\nname', entry='0x10', status='partial',
                            expression='go_like') for i in range(2)],
            files=[dict(id=f'file_{i}', name='/tmp/same\rFAKE', fd=fd, status='candidate', source_object=f'obj{i}')
                   for i, fd in enumerate((0, -1))],
            sockets=[dict(id='sock1', net='tcp', fd=0, local='[::1]:80', remote='미복원',
                          connected=False, status='candidate', source_object='sockobj', local_status='partial', remote_status='unavailable')])
        report = AnalysisReport('go1.27.3', 'partial', {'identified_functions': 5, 'issues': 3},
            {'artifacts': {'status':'partial', 'output':'/tmp/out/artifacts.json'}}, (), display)
        self.terminal.render_summary(report, 1.25, stream)
        text = stream.getvalue()
        self.assertNotIn('\x1b', text)
        self.assertNotIn('\r', text)
        self.assertIn('\\x1b[2J\\nname', text)
        for identity in ('fn_0', 'fn_1', 'file_0', 'file_1', 'sock1'):
            self.assertIn(identity, text)
        self.assertIn('FD=0', text)
        self.assertIn('FD=-1', text)
        self.assertIn('isConnected=false', text)
        self.assertIn('주소 상태: partial -> unavailable', text)
        self.assertIn('[PARTIAL]', text)
        self.assertNotIn('[SUCCESS]', text)

    def test_progress_plain_has_no_controls_and_no_thread(self):
        stream = io.StringIO()
        with self.terminal.TerminalProgress(stream, 'in.core', 'manifest.json', 'out') as progress:
            progress('memory_input', 'running', {})
            progress('memory_input', 'complete', {'go_version':'go1.26.10'})
        text = stream.getvalue()
        self.assertIn('Step 1/5', text)
        self.assertNotIn('\x1b', text)
        self.assertNotIn('\r', text)
        self.assertIsNone(progress.thread)

    def test_tty_exception_stops_spinner_and_no_color_is_respected(self):
        stream = TTY()
        with patch.dict(os.environ, {'TERM':'xterm-256color', 'NO_COLOR':'1'}):
            with self.assertRaisesRegex(ValueError, 'test'):
                with self.terminal.TerminalProgress(stream, 'in', 'manifest', 'out') as progress:
                    progress('metadata', 'running', {})
                    raise ValueError('test')
        self.assertIsNone(progress.thread)
        self.assertNotIn('\x1b[36m', stream.getvalue())
        self.assertNotIn('[SUCCESS]', stream.getvalue())

    def test_dumb_tty_uses_plain_output(self):
        stream = TTY()
        with patch.dict(os.environ, {'TERM': 'dumb'}):
            with self.terminal.TerminalProgress(stream, 'in', 'manifest', 'out') as progress:
                progress('metadata', 'running', {})
                progress('metadata', 'not_found', {})
        self.assertNotIn('\x1b', stream.getvalue())
        self.assertNotIn('\r', stream.getvalue())

if __name__ == '__main__':
    unittest.main()
