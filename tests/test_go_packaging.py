"""The installed analyzer must work without the original checkout or import aliases."""

import subprocess
import sys


def test_bundled_pipeline_runs_in_an_isolated_interpreter(tmp_path):
    (tmp_path / "invalid.core").write_bytes(b"not an ELF core")
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    script = """
from pathlib import Path
import sys
from go_runtime_analyzer.runtime_analyzer import analyze
from go_runtime_analyzer.memory_input import InputFormatError
try:
    analyze('invalid.core', 'manifest.json', 'result')
except InputFormatError:
    assert not Path('result').exists()
else:
    raise AssertionError('invalid input was accepted')
assert not {'memory_input', 'runtime_state', 'code_reconstruction'} & sys.modules.keys()
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", script], cwd=tmp_path,
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
