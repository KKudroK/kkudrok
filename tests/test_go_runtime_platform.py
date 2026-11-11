"""Host file metadata must not change the meaning of captured Linux bytes."""

import os
from types import SimpleNamespace

import pytest

from go_runtime_analyzer.memory_input import InputChangedError, ProcessMemory
from tests.go_runtime.fixtures import make_fixture


def test_different_descriptor_and_path_ctime_does_not_invent_input_mutation(tmp_path, monkeypatch):
    core, manifest = make_fixture(tmp_path)
    original = os.fstat
    changed = [False]

    def windows_fstat(fd):
        stat = original(fd)
        return SimpleNamespace(st_dev=stat.st_dev, st_ino=stat.st_ino, st_size=stat.st_size,
                               st_mtime_ns=stat.st_mtime_ns,
                               st_ctime_ns=stat.st_ctime_ns + 100 + int(changed[0]))

    monkeypatch.setattr(os, 'fstat', windows_fstat)
    with ProcessMemory.open(core, manifest) as memory:
        memory.verify_unchanged()
        assert memory.read_va(0x1ffc, 8) == b'AAAABBBB'
        # Keep descriptor-side change detection even when path ctime is birthtime.
        changed[0] = True
        with pytest.raises(InputChangedError):
            memory.verify_unchanged()


@pytest.mark.parametrize('changed', ['core', 'manifest'])
def test_real_host_mutation_is_still_rejected(tmp_path, changed):
    core, manifest = make_fixture(tmp_path)
    with ProcessMemory.open(core, manifest) as memory:
        memory.verify_unchanged()
        with (core if changed == 'core' else manifest).open('ab') as stream:
            stream.write(b'changed')
        with pytest.raises(InputChangedError):
            memory.verify_unchanged()


def test_windows_closed_stdout_oserror_does_not_flush_again(tmp_path, monkeypatch):
    import errno
    import io
    from contextlib import redirect_stderr, redirect_stdout

    from go_runtime_analyzer.runtime_analyzer import __main__ as cli

    class ClosedPipe(io.StringIO):
        def write(self, text):
            raise OSError(errno.EINVAL, 'closed Windows pipe')

        def fileno(self):
            return 1

    calls = []
    monkeypatch.setattr(cli, 'analyze', lambda *a, **k: SimpleNamespace(to_dict=dict, status='complete'))
    monkeypatch.setattr(os, 'dup2', lambda source, target: calls.append(target))
    with redirect_stdout(ClosedPipe()), redirect_stderr(io.StringIO()):
        assert cli.main(['--core', str(tmp_path / 'core'), '--manifest', str(tmp_path / 'manifest'),
                         '--out', str(tmp_path / 'out'), '--format', 'json']) == 1
    assert calls == [1]
