import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from go_runtime_analyzer.memory_input import prepare_input, ProcessMemory, InputLimits
from tests.go_runtime.fixtures import make_capture, resident_image, build_blob


class InputCLITests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.core,self.manifest=make_capture(self.temp.name,*resident_image(blob=build_blob()))






    def test_change_during_scan_preserves_observations_but_blocks_routing(self):
        from go_runtime_analyzer.memory_input import scan_buildinfo as real_scan
        def mutate(memory,images,*,limits):
            result=real_scan(memory,images,limits=limits)
            with self.core.open('ab') as f:f.write(b'x')
            return result
        with patch('go_runtime_analyzer.memory_input.scan_buildinfo',mutate),prepare_input(self.core,self.manifest) as prepared:
            self.assertTrue(prepared.memory.capture.input_changed)
            self.assertEqual(prepared.routing.status,'incomplete')
            self.assertEqual(prepared.buildinfo.candidates[0].raw_version,'go1.27.3')
        with self.assertRaises(ValueError):prepared.memory.read_va(0x400000,1)

    def test_change_while_hashing_prevents_selection(self):
        original=ProcessMemory.compute_core_hash
        def mutate(memory):
            with self.core.open('ab') as f:f.write(b'x')
            return original(memory)
        with patch.object(ProcessMemory,'compute_core_hash',mutate),prepare_input(self.core,self.manifest,hash_core=True) as p:
            self.assertEqual(p.routing.status,'incomplete');self.assertEqual(p.memory.capture.core_hash_status,'failed')

    def test_fatal_after_open_closes_descriptor(self):
        from go_runtime_analyzer.memory_input import discover_images as original
        seen=[]
        def fail(memory,limits):
            seen.append(memory)
            raise OSError('simulated reader failure')
        with patch('go_runtime_analyzer.memory_input.discover_images',fail),self.assertRaises(OSError):
            with prepare_input(self.core,self.manifest):pass
        with self.assertRaises(ValueError):seen[0].read_va(0x400000,1)

