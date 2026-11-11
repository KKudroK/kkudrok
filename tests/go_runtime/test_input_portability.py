"""Portable positional reads against real files; no Windows availability claim."""
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from go_runtime_analyzer.memory_input import InputFormatError, ProcessMemory
from go_runtime_analyzer.memory_input.elf import CoreFile
from tests.go_runtime.fixtures import make_fixture
from tests.go_runtime.test_input import MemoryTests


class PortableReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        directory = Path(self.temp.name)/'한글 입력 dump'
        directory.mkdir()
        self.core, self.manifest = make_fixture(directory)

    def fallback(self):
        with patch.object(os, 'pread', None, create=True):
            try:
                memory = ProcessMemory.open(self.core, self.manifest)
            except (AttributeError, TypeError) as exc:
                self.fail(f'input cannot open without native pread: {exc}')
        self.addCleanup(memory.close)
        return memory

    def test_missing_pread_reads_same_virtual_bytes_and_hash(self):
        memory = self.fallback()
        self.assertEqual(memory.read_va(0x1ffc, 8), b'AAAABBBB')
        self.assertEqual(memory.compute_core_hash(), hashlib.sha256(self.core.read_bytes()).hexdigest())

    def test_binary_bytes_large_offsets_eof_and_invalid_size(self):
        payload = bytes(range(256))
        offset = (1 << 32) + 37
        with self.core.open('r+b', buffering=0) as file:
            file.seek(offset)
            file.write(payload)
        core = self.fallback()._core
        self.assertEqual(core.pread(offset, len(payload)), payload)
        self.assertEqual(core.pread(offset+250, 20), payload[250:])
        self.assertEqual(core.pread(offset+256, 1), b'')
        self.assertEqual(core.pread(offset, 0), b'')
        with self.assertRaises(OSError) as caught:
            core.pread(0, -1)
        self.assertEqual(caught.exception.errno, errno.EINVAL)
        with self.assertRaises(TypeError):
            core.pread(0, None)
        with self.assertRaises(TypeError):
            core.pread(0, 1.5)
        with self.assertRaises(OSError):
            core.pread(-1, 1)

    def test_parallel_positional_reads_do_not_share_seek_position(self):
        core = self.fallback()._core
        offsets = [(0x2000, b'A'*64), (0x4000, b'B'*64), (0x6000, bytes(4))]*300
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda pair: core.pread(pair[0], len(pair[1])), offsets))
        self.assertEqual(results, [pair[1] for pair in offsets])

    @unittest.skipUnless(callable(getattr(os, 'pread', None)), 'native pread unavailable')
    def test_native_reader_uses_positional_system_call(self):
        with patch.object(os, 'pread', wraps=os.pread) as native:
            core = CoreFile(self.core)
            self.addCleanup(core.close)
            native.reset_mock()
            self.assertEqual(core.pread(0x2000, 4), b'AAAA')
            native.assert_called_once_with(core.fd, 4, 0x2000)

    def test_read_and_close_are_serialized(self):
        core = self.fallback()._core
        original = core._file
        entered, resume, closing, closed = (threading.Event() for _ in range(4))

        class PausedFile:
            def seek(self, offset):
                result = original.seek(offset)
                entered.set()
                if not resume.wait(5):
                    raise TimeoutError('test did not resume read')
                return result

            def read(self, size):
                return original.read(size)

            def close(self):
                return original.close()

        core._file = PausedFile()
        def close():
            closing.set()
            core.close()
            closed.set()
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = pool.submit(core.pread, 0x2000, 4)
            try:
                self.assertTrue(entered.wait(5))
                closer = pool.submit(close)
                self.assertTrue(closing.wait(5))
                self.assertFalse(closed.wait(.05))
            finally:
                resume.set()
            self.assertEqual(pending.result(timeout=5), b'AAAA')
            closer.result(timeout=5)
        core.close()
        with self.assertRaises(ValueError):
            core.pread(0, 1)

    def test_oserror_still_becomes_io_error_gap(self):
        memory = self.fallback()
        with patch.object(memory._core._file, 'read', side_effect=OSError(errno.EIO, 'injected')):
            result = memory.read_va_partial(0x1000, 4)
        self.assertEqual(result.fragments, ())
        self.assertEqual((result.gaps[0].start, result.gaps[0].end,
                          result.gaps[0].reason, result.gaps[0].errno),
                         (0x1000, 0x1004, 'io_error', errno.EIO))

    def test_invalid_elf_closes_opened_handle(self):
        self.core.write_bytes(b'invalid')
        opened = []
        original = Path.open
        def observe(path, *args, **kwargs):
            file = original(path, *args, **kwargs)
            opened.append(file)
            return file
        with patch.object(Path, 'open', observe), patch.object(os, 'pread', None, create=True):
            with self.assertRaises(InputFormatError):
                CoreFile(self.core)
        self.assertTrue(opened)
        self.assertTrue(all(file.closed for file in opened))


class FallbackMemoryTests(MemoryTests):
    """The entire existing input contract also runs through the fallback reader."""
    def setUp(self):
        fallback = patch.object(os, 'pread', None, create=True)
        fallback.start()
        self.addCleanup(fallback.stop)
        super().setUp()
