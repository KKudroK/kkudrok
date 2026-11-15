import io
import struct
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from kernel_analyzer.common.capture import EvidenceError
from kernel_analyzer.common.linux import ISFTypes, KernelSymbols, LinuxBackend, file_mode_profile
from kernel_analyzer.recovery.page_cache import Probe
from kernel_analyzer.recovery.page_layout import PageLayout


def fixture(count='_folio_nr_pages', offset=100, legacy=False):
    base = {name: {'size': size, 'endian': 'little', 'kind': 'int', 'signed': False}
            for name, size in (('pointer', 8), ('u64', 8), ('u32', 4), ('u8', 1))}
    def field(at, name):
        return {'offset': at, 'type': {'kind': 'base', 'name': name}}
    common = {name: field(at, typ) for name, at, typ in (
        ('flags', 0, 'u64'), ('mapping', 24, 'u64'), ('index', 32, 'u64'), ('_refcount', 52, 'u32'))}
    users = {'page': {'kind': 'struct', 'size': 64, 'fields': dict(common,
             compound_head=field(8, 'u64'), compound_order=field(17, 'u8'),
             unused_bad_field=field(63, 'u64'))}}
    if not legacy:
        users['folio'] = {'kind': 'struct', 'size': 128, 'fields': dict(common)}
        if count:
            users['folio']['fields'][count] = field(offset, 'u32')
    types = ISFTypes({'base_types': base, 'user_types': users, 'symbols': {}})
    memory = bytearray(8192)
    def read(address, size):
        if address + size > len(memory):
            raise EvidenceError('Uncollected metadata')
        return bytes(memory[address:address + size])
    layer = SimpleNamespace(read=read, address_mask=(1 << 48) - 1)
    kernel = KernelSymbols(types, layer, 0)
    b = SimpleNamespace(kernel=kernel, obj=lambda kind, ptr: kernel.object(kind, ptr),
                        norm=lambda x: x & layer.address_mask, layer=layer, bytes_at=read)
    return PageLayout(types), b, memory


class PageLayoutTests(unittest.TestCase):
    def test_backported_count_locations_and_renamed_field(self):
        for member, offset in (('_folio_nr_pages', 92), ('_folio_nr_pages', 96),
                               ('_folio_nr_pages', 100), ('_nr_pages', 120)):
            with self.subTest(member=member, offset=offset):
                layout, b, memory = fixture(member, offset)
                struct.pack_into('<I', memory, 1024 + offset, 16)
                pages, refs = layout.page_count(b, 1024, True, lambda obj: obj.vol.offset)
                self.assertEqual((pages, refs), (16, [1024 + offset]))

    def test_legacy_compound_reads_first_tail(self):
        layout, b, memory = fixture(legacy=True)
        struct.pack_into('<Q', memory, 1024 + 64 + 8, 1025)
        memory[1024 + 64 + 17] = 4
        self.assertEqual(layout.page_count(b, 1024, True, lambda obj: obj.vol.offset),
                         (16, [1096, 1105]))
        memory[1105] = 0
        with self.assertRaises(EvidenceError):
            layout.page_count(b, 1024, True, lambda obj: obj.vol.offset)
        memory[1105] = 4
        struct.pack_into('<Q', memory, 1096, 2049)
        with self.assertRaises(EvidenceError):
            layout.page_count(b, 1024, True, lambda obj: obj.vol.offset)

    def test_base_page_needs_no_large_metadata(self):
        layout, b, _ = fixture(count=None)
        self.assertEqual(layout.page_count(b, 9000, False, lambda _: self.fail()), (1, []))
        with self.assertRaises(EvidenceError):
            layout.page_count(b, 1024, True, lambda obj: obj.vol.offset)

    def test_bad_or_uncollected_count_is_rejected(self):
        layout, b, memory = fixture()
        for count in (0, 1, 3, 262145):
            struct.pack_into('<I', memory, 1124, count)
            with self.assertRaises(EvidenceError):
                layout.page_count(b, 1024, True, lambda obj: obj.vol.offset)
        with self.assertRaises(EvidenceError):
            layout.page_count(b, 8192, True, lambda obj: obj.vol.offset)

    def test_full_recovery_preserves_missing_ranges_for_each_layout(self):
        for legacy, member in ((True, None), (False, '_folio_nr_pages'), (False, '_nr_pages')):
            with self.subTest(legacy=legacy, member=member), tempfile.TemporaryDirectory() as folder:
                layout, b, memory = fixture(member, legacy=legacy)
                ptr, mapping = 1024, 4096
                struct.pack_into('<Q', memory, ptr, 1 << 6 | 1 << 3)
                struct.pack_into('<Q', memory, ptr + 24, mapping)
                struct.pack_into('<I', memory, ptr + 52, 1)
                if legacy:
                    struct.pack_into('<Q', memory, ptr + 72, ptr | 1)
                    memory[ptr + 81] = 1
                else:
                    struct.pack_into('<I', memory, ptr + 100, 2)
                ino = SimpleNamespace(vol=SimpleNamespace(offset=2048),
                      i_mapping=SimpleNamespace(dereference=lambda: SimpleNamespace(
                          host=2048, vol=SimpleNamespace(offset=mapping))))
                original_obj = b.obj
                b.obj = lambda kind, address: ino if kind == 'inode' else original_obj(kind, address)
                payload = b'A' * 4096
                metadata_read = b.layer.read
                b.layer.read = lambda address, size, pad=False: (payload[:size] if address >= 0x10000
                                                                 else metadata_read(address, size))
                probe = Probe.__new__(Probe)
                probe.b, probe.page_layout, probe.page_size = b, layout, 64
                probe.output, probe.scan_only = Path(folder), False
                (probe.output / 'files').mkdir()
                probe.vmemmap, probe.direct = ptr, 0x10000
                probe.flags = {'PG_head': 6, 'PG_uptodate': 3, 'PG_dirty': 4}
                probe.offsets = {'folio': layout.offsets, 'page': {'compound_head': 8}}
                probe.counters = Counter(recovered_bytes=0)
                probe.max_pages = probe.max_recovered_bytes = None
                probe.ev = lambda *args: 1
                probe.tree = lambda *args: iter([(ptr, 0, 1)])
                probe.path_hint = lambda row: {}
                probe.physical = lambda spans: payload
                probe.case = SimpleNamespace(locate=lambda p: True, spans=lambda p, n: [
                    {'status': 'selected', 'bytes': 4096, 'physical_address': '0x0', 'file_offset': '0x0'},
                    {'status': 'policy_excluded', 'bytes': 4096, 'physical_address': '0x1000'}])
                row = dict(inode='0x800', inode_number=1, superblock='0x100', fs_type='test',
                           fs_id='test', size=8192, nlink=1, nrpages=2, file_identity={'test': True})
                result = probe._recover(row, io.BytesIO())['_record']
                self.assertEqual(result['recovered_bytes'], 4096)
                self.assertEqual(result['missing_file_ranges'], [[4096, 8192]])
                self.assertEqual(result['folios'][0]['pages'], 2)
                self.assertEqual(result['issues'], [])
                self.assertEqual((probe.output / result['extents'][0]['output']).read_bytes(), payload)

    def test_exact_vendor_profiles(self):
        for release in ('4.18.0-553.184.1.el8_10.x86_64', '5.14.0-687.65.1.el9_8.x86_64',
                        '5.14.0-687.66.1.el9_8.x86_64', '6.12.0-211.73.1.el10_2.x86_64',
                        '6.12.0-211.74.1.el10_2.x86_64'):
            profile = file_mode_profile('Linux version ' + release + ' test')
            self.assertEqual(profile['fmode_backing'], 1 << 25)
            self.assertEqual(profile['basis'], 'exact_vendor_header_review')
        self.assertIsNone(file_mode_profile('Linux version 4.18.0-unknown')['fmode_backing'])
        self.assertEqual(file_mode_profile('Linux version 6.12.105')['fmode_backing'], 1 << 24)

    def test_backing_file_and_nonotify_are_not_confused(self):
        backend = LinuxBackend.__new__(LinuxBackend)
        backend.file_mode_profile = file_mode_profile('Linux version 5.14.0-687.65.1.el9_8.x86_64')
        backend.kernel = SimpleNamespace(get_type=lambda kind: SimpleNamespace(relative_child_offset=lambda name: 16))
        calls = []
        def obj(kind, address):
            calls.append((kind, address))
            return SimpleNamespace(user_path='user mount')
        backend.obj = obj
        file = SimpleNamespace(f_mode=1 << 26, f_path='underlying mount', vol=SimpleNamespace(offset=1024))
        self.assertEqual(backend.mapped_path(file), ('underlying mount', 'file.f_path'))
        self.assertEqual(calls, [])
        file.f_mode = 1 << 25
        self.assertEqual(backend.mapped_path(file), ('user mount', 'backing_file.user_path'))
        self.assertEqual(calls, [('backing_file', 1008)])

    def special_path_fixture(self, callback=0x500, mode=0o140777):
        b = LinuxBackend.__new__(LinuxBackend)
        symbols = {'simple_dname': 0x400, 'sockfs_dname': 0x500}
        b.kernel = SimpleNamespace(offset=0, get_symbol=lambda name: SimpleNamespace(address=symbols[name]))
        b.norm = lambda value: value & ((1 << 48) - 1)
        b.errors = (EvidenceError, AttributeError, KeyError, TypeError, ValueError)
        b.evidence = lambda value: {'observed': int(value)}
        objects = {
            ('dentry', 0x100): SimpleNamespace(d_op=0x200, d_parent=0x100, d_inode=0x600,
                vol=SimpleNamespace(offset=0x100), has_member=lambda name: name == 'd_op'),
            ('dentry_operations', 0x200): SimpleNamespace(d_dname=callback, has_member=lambda name: name == 'd_dname'),
            ('vfsmount', 0x300): SimpleNamespace(mnt_root=0x900),
            ('inode', 0x600): SimpleNamespace(i_mode=mode, i_ino=12345),
        }
        b.obj = lambda kind, address: objects[(kind, address)]
        return b, SimpleNamespace(dentry=0x100, mnt=0x300), objects

    def test_socket_label_uses_verified_callback_and_inode(self):
        backend, path, _ = self.special_path_fixture()
        result = backend.resolve_special_path(path)
        self.assertEqual(result['path'], 'socket:[12345]')
        self.assertEqual(result['kind'], 'synthetic')
        self.assertEqual(result['callback_symbol'], 'sockfs_dname')
        self.assertIn('inode_number', result['evidence'])

    def test_socket_label_rejects_unknown_callback_or_wrong_inode(self):
        for callback, mode in ((0x501, 0o140777), (0x500, 0o100644)):
            backend, path, _ = self.special_path_fixture(callback, mode)
            result = backend.resolve_special_path(path)
            self.assertIsNone(result['path'])
            self.assertEqual(result['status'], 'special_path_unrendered')

    def test_mounted_root_does_not_render_special_label(self):
        backend, path, objects = self.special_path_fixture()
        objects[('vfsmount', 0x300)].mnt_root = 0x100
        self.assertIsNone(backend.resolve_special_path(path))


if __name__ == '__main__':
    unittest.main()
