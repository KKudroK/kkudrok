"""Descriptor bytes prove package identity; short display names never do."""
import unittest

from go_runtime_analyzer.runtime_state.profiles import _PROFILES
from go_runtime_analyzer.runtime_state.types import _Decoder
from tests.go_runtime.test_runtime_types import descriptor, memory_reader, module, put


class ArtifactTypePackageTests(unittest.TestCase):
    versions = ('go1.26.10', 'go1.27.3')

    def fixture(self, version, *, kind=25, native='os', uncommon='os', named=True):
        blob = bytearray(0x2000)
        address = 0x2008 if version == 'go1.27.3' else 0x2000
        flags = 5 if named else 0
        descriptor(blob, address, kind, name=0x500, flags=flags)
        blob[0x1500:0x1509] = b'\x00\x07os.file'
        base = 80 if kind in (20, 25) else 48
        if kind in (20, 25):
            put(blob, address + 48, 'Q', 0 if native is None else 0x2600)
            put(blob, address + 56, 'QQQ', 0, 0, 0)
        if named:
            put(blob, address + base, 'iHHII', 0 if uncommon is None else 0x680, 0, 0, 0, 0)
        for value, at in ((native, 0x2600), (uncommon, 0x2680)):
            if value is not None:
                raw = value.encode()
                blob[at - 0x1000:at - 0x1000 + 2 + len(raw)] = bytes((0, len(raw))) + raw
        selected = module(version, ranges={'type_descriptors': (0x2000, address + base + (16 if named else 0))})
        return blob, address, selected

    def decode(self, version, *, gaps=(), **kwargs):
        blob, address, selected = self.fixture(version, **kwargs)
        with memory_reader(blob, gaps) as reader:
            record, _ = _Decoder(reader, _PROFILES[version]).record(selected, address)
        return record

    def test_native_struct_and_interface_paths_agree_with_named_uncommon(self):
        for version in self.versions:
            for kind in (20, 25):
                with self.subTest(version=version, kind=kind):
                    record = self.decode(version, kind=kind)
                    self.assertEqual(record.fields.get('package_path'), 'os')
                    self.assertEqual(record.fields['PkgPath'].value, 0x2600)
                    self.assertEqual(record.fields['uncommon']['PkgPath'].value, 0x680)
                    self.assertEqual(record.name, 'os.file')
                    self.assertEqual(record.status, 'valid', record.issues)
                    self.assertTrue(any(read.address == 0x2602 for read in record.evidence))
                    self.assertTrue(any(read.address == 0x2682 for read in record.evidence))

    def test_named_scalar_uses_uncommon_and_unnamed_struct_uses_native(self):
        for version in self.versions:
            with self.subTest(version=version):
                named = self.decode(version, kind=2, uncommon='example.org/custom')
                self.assertEqual(named.fields.get('package_path'), 'example.org/custom')
                unnamed = self.decode(version, named=False, native='example.org/custom')
                self.assertEqual(unnamed.fields.get('package_path'), 'example.org/custom')
                exported_only = self.decode(version, native=None, uncommon='net')
                self.assertEqual(exported_only.fields.get('package_path'), 'net')

    def test_conflicting_packages_do_not_confirm_either_identity(self):
        for version in self.versions:
            with self.subTest(version=version):
                record = self.decode(version, native='os', uncommon='example.org/custom')
                self.assertNotIn('package_path', record.fields)
                self.assertIn('conflicting package paths', record.fields.get('package_issues', ()))
                self.assertEqual(record.status, 'valid', record.issues)
                self.assertEqual(record.name, 'os.file')

    def test_missing_optional_package_keeps_type_usable_without_name_guess(self):
        for version in self.versions:
            for kwargs, gaps in (({'named': False, 'native': None}, ()),
                                 ({'named': False}, ((0x1602, 0x1604),)),
                                 ({'native': None}, ((0x1682, 0x1684),)),
                                 ({}, ((0x1682, 0x1684),))):
                with self.subTest(version=version, kwargs=kwargs, gaps=gaps):
                    record = self.decode(version, gaps=gaps, **kwargs)
                    self.assertNotIn('package_path', record.fields)
                    self.assertTrue(record.fields.get('package_issues'))
                    self.assertEqual(record.status, 'valid', record.issues)
                    self.assertEqual(record.fields['Str'].value, 0x500)
                    self.assertEqual(record.name, 'os.file')

    def test_negative_nameoff_is_signed_and_cannot_escape_selected_module(self):
        for version in self.versions:
            with self.subTest(version=version):
                blob, address, selected = self.fixture(version, native=None)
                put(blob, address + 80, 'i', -0x100)
                with memory_reader(blob) as reader:
                    record, _ = _Decoder(reader, _PROFILES[version]).record(selected, address)
                self.assertEqual(record.fields['uncommon']['PkgPath'].value, -0x100)
                self.assertNotIn('package_path', record.fields)
                self.assertTrue(record.fields.get('package_issues'))
                self.assertEqual(record.status, 'valid', record.issues)
                self.assertTrue(all(0x2000 <= read.address < 0x2800 for read in record.evidence))


if __name__ == '__main__':
    unittest.main()
