"""Differential checks against the unchanged Python reader, including failures."""
import copy
import hashlib
import io
import json
import random
import struct
import threading

import pytest

from kernel_analyzer.common.capture import DumpCase, EvidenceError, Range
from kernel_analyzer.common.linux import LinuxBackend, X64Memory
from kernel_analyzer.recovery.page_cache import Probe
from memory_analyzer.sdk.memory import native_backend


@pytest.fixture
def image_case(tmp_path):
    # Non-adjacent captured pages and explicit policy holes. No real input copied.
    created = []

    def create(*, leaf_shift=12, flag=3, omitted=None):
        pages = {n: bytearray(4096) for n in (0x1000, 0x2000, 0x3000, 0x4000)}
        struct.pack_into('<Q', pages[0x1000], 0, 0x2003)
        struct.pack_into('<Q', pages[0x1000], 256*8, 0x2003)
        struct.pack_into('<Q', pages[0x2000], 0, 0x3003)
        struct.pack_into('<Q', pages[0x3000], 2*8, 0x4003)
        if leaf_shift == 12:
            base = 0x9000
            struct.pack_into('<Q', pages[0x4000], 0, base | flag)
            struct.pack_into('<Q', pages[0x4000], 8, base + 4096 | flag)
        else:
            base = 1 << leaf_shift
            if leaf_shift == 21:
                struct.pack_into('<Q', pages[0x3000], 2*8, base | flag | 128)
            else:
                struct.pack_into('<Q', pages[0x2000], 0, base | flag | 128)
                base += 0x400000
        pages[base] = bytearray(bytes(range(256))*16)
        pages[base+4096] = bytearray(bytes(reversed(range(256)))*16)
        content, ranges = bytearray(), []
        for pa, data in sorted(pages.items()):
            if pa == omitted:
                ranges.append(Range(pa, pa+4096, 'policy_excluded'))
            else:
                ranges.append(Range(pa, pa+4096, 'selected', len(content)))
                content += struct.pack('<IIQQQ', 0x4C694D45, 1, pa, pa+4095, 0) + data
        path = tmp_path/f'capture_{len(created)}.lime'
        path.write_bytes(content)
        case = DumpCase.__new__(DumpCase)
        case.image, case.ranges = path, ranges
        case.starts = [r.start for r in ranges]
        case._image_stream = case._native = None
        case._read_lock = threading.RLock()
        case._test_clones = []
        created.append(case)
        return case

    yield create
    for case in created:
        for clone in case._test_clones:
            clone.close()
        case.close()


def readers(case, monkeypatch):
    result = []
    for backend in ('python', 'rust'):
        monkeypatch.setenv('KKUDROK_BACKEND', backend)
        selected_case = case
        if backend == 'python':
            # The Python half must stay pure even after the test selects Rust.
            selected_case = copy.copy(case)
            selected_case.native_capture = lambda: None
            selected_case._image_stream = selected_case._native = None
            case._test_clones.append(selected_case)
        layer = X64Memory(selected_case, 0x1000)
        assert (layer.native is not None) == (backend == 'rust')
        result.append(layer)
    return result


def outcome(function):
    try:
        return ('value', function())
    except (EvidenceError, TypeError, ValueError, OverflowError) as exc:
        return (type(exc).__name__, str(exc))


@pytest.mark.parametrize('shift', [12, 21, 30])
@pytest.mark.parametrize('flag', [3, 3 | (1 << 63) | (1 << 58), 0])
def test_native_matches_pages_large_pages_software_bits_and_absent_entries(image_case, monkeypatch, shift, flag):
    case = image_case(leaf_shift=shift, flag=flag)
    pair = readers(case, monkeypatch)
    try:
        for va in (0x400000, 0x400fff, 0x401000, 0xffff800000400008, 0x800000400008):
            assert outcome(lambda va=va: pair[0].translate(va)) == outcome(lambda va=va: pair[1].translate(va))
            for size in (0, 1, 8, 19, 4096):
                assert outcome(lambda va=va, size=size: pair[0].read(va, size)) == outcome(lambda va=va, size=size: pair[1].read(va, size))
    finally:
        for layer in pair:
            layer.close()


@pytest.mark.parametrize('omitted', [None, 0x1000, 0x2000, 0x4000, 0x9000, 0xa000])
def test_missing_tables_and_payloads_keep_exact_error_and_evidence(image_case, monkeypatch, omitted):
    case = image_case(omitted=omitted)
    pair = readers(case, monkeypatch)
    try:
        backends = []
        for layer in pair:
            b = LinuxBackend.__new__(LinuxBackend)
            b.layer, b.case, b.errors = layer, case, (EvidenceError, AttributeError, KeyError, TypeError, ValueError)
            backends.append(b)
        for va, size in ((0x400000, 8), (0x400fff, 9), (0x401000, 16)):
            assert backends[0].evidence_at(va, size) == backends[1].evidence_at(va, size)
    finally:
        for layer in pair:
            layer.close()


@pytest.mark.parametrize('address,size,pad', [(-1, 1, False), (1 << 64, 1, False),
    ((1 << 64)-1, 2, False), (0x1000000000000, 1, False), (0x400000, -1, False),
    (0x400000, 256*1024**2+1, False), (0x400000, 8, True), (True, 1, False), (1.5, 0, False)])
def test_native_preserves_read_validation(image_case, monkeypatch, address, size, pad):
    pair = readers(image_case(), monkeypatch)
    try:
        assert outcome(lambda: pair[0].read(address, size, pad)) == outcome(lambda: pair[1].read(address, size, pad))
    finally:
        for layer in pair:
            layer.close()


@pytest.mark.parametrize('address', [-1, 1 << 64, (1 << 64)-4096])
def test_physical_page_address_errors_match(image_case, monkeypatch, address):
    pair = readers(image_case(), monkeypatch)
    try:
        assert outcome(lambda: pair[0].physical_page(address)) == outcome(lambda: pair[1].physical_page(address))
    finally:
        for layer in pair:
            layer.close()


@pytest.mark.parametrize('shift,flag', [(21, 3 | 8192), (30, 3 | 8192)])
def test_reserved_huge_page_bits_are_not_accepted(image_case, monkeypatch, shift, flag):
    pair = readers(image_case(leaf_shift=shift, flag=flag), monkeypatch)
    try:
        expected = ('EvidenceError', 'Reserved bits set in large-page address')
        assert outcome(lambda: pair[0].translate(0x400000)) == expected
        assert outcome(lambda: pair[1].translate(0x400000)) == expected
    finally:
        for layer in pair:
            layer.close()


def test_random_page_crossing_reads_spans_and_file_offsets(image_case, monkeypatch):
    case = image_case()
    pair = readers(case, monkeypatch)
    native = case.native_capture()
    before = hashlib.sha256(case.image.read_bytes()).hexdigest()
    randomizer = random.Random(512)
    try:
        for _ in range(120):
            offset = randomizer.randrange(8192)
            size = randomizer.randrange(min(8192-offset, 256)+1)
            assert pair[0].read(0x400000+offset, size) == pair[1].read(0x400000+offset, size)
        for pa, size in ((0, 9), (0x9003, 100), (0x9fff, 9), (0x4fff, 0x5002)):
            assert native.spans(pa, size) == case.spans(pa, size)
        assert native.read_file(32, 16) == case.image.read_bytes()[32:48]
        assert hashlib.sha256(case.image.read_bytes()).hexdigest() == before
    finally:
        for layer in pair:
            layer.close()


def test_capture_checks_still_run_before_native_reader(inputs, monkeypatch):
    monkeypatch.setenv('KKUDROK_BACKEND', 'rust')
    with DumpCase(inputs.kernel_dump_dir) as case:
        assert case.native_capture() is not None
        assert len(case.read_physical(0, 32)) == 32
        with pytest.raises(EvidenceError, match='policy_excluded'):
            case.read_physical(4096, 1)
    image = inputs.kernel_dump_dir/'memory.lime'
    image.write_bytes(image.read_bytes()[:-1])
    with pytest.raises(EvidenceError, match='LiME SHA256 mismatch'):
        DumpCase(inputs.kernel_dump_dir)


def test_native_index_rejects_bad_spans(tmp_path):
    from memory_analyzer._native import Capture, NativeError
    path = tmp_path/'bytes.bin'
    path.write_bytes(b'x'*32)
    for spans in ([(0, 33, 'selected', 0)], [(0, 2, 'selected', None)],
                  [(0, 4, 'policy_excluded', 0)], [(0, 4, 'made_up', None)],
                  [(0, 3, 'selected', 0), (2, 4, 'selected', 4)]):
        with pytest.raises(NativeError):
            Capture(path, spans)


def test_backend_selection_does_not_silently_hide_deployment_errors(monkeypatch):
    native_backend._load.cache_clear()
    def missing(name):
        raise ModuleNotFoundError('missing', name=name)
    monkeypatch.setattr(native_backend.importlib, 'import_module', missing)
    try:
        monkeypatch.setenv('KKUDROK_BACKEND', 'auto')
        assert native_backend.backend_info()['reason'] == 'extension_not_installed'
        monkeypatch.setenv('KKUDROK_BACKEND', 'rust')
        with pytest.raises(ModuleNotFoundError):
            native_backend.extension()
        monkeypatch.setenv('KKUDROK_BACKEND', 'typo')
        with pytest.raises(RuntimeError):
            native_backend.extension()
    finally:
        native_backend._load.cache_clear()


@pytest.mark.parametrize('shift', [12, 21, 30])
@pytest.mark.parametrize('omitted', [None, 0x1000, 0x9000])
def test_fused_record_preserves_json_bytes_last_evidence_and_failure(image_case, monkeypatch, shift, omitted):
    case = image_case(leaf_shift=shift, omitted=omitted)
    pair = readers(case, monkeypatch)
    probes = []
    try:
        for layer in pair:
            backend = LinuxBackend.__new__(LinuxBackend)
            backend.layer, backend.case = layer, layer.case
            backend.errors = (EvidenceError, AttributeError, KeyError, TypeError, ValueError)
            probe = Probe.__new__(Probe)
            probe.b, probe.case = backend, layer.case
            probe.native = layer.case.native_capture()
            probe.image = case.image.open('rb')
            probe.evf = io.StringIO()
            probe.evidence_count = probe.evidence_bytes = 0
            probes.append(probe)
        for address, size in ((0x400000, 0), (0x400000, 64), (0x400fff, 33), (0x401000, 4096)):
            left = outcome(lambda address=address, size=size: probes[0].ev(address, size))
            right = outcome(lambda address=address, size=size: probes[1].ev(address, size))
            assert left == right
            assert probes[0].evf.getvalue() == probes[1].evf.getvalue()
            assert probes[0].evidence_count == probes[1].evidence_count
            assert probes[0].evidence_bytes == probes[1].evidence_bytes
            if left[0] == 'value':
                assert probes[0].last_evidence == probes[1].last_evidence
                assert json.loads(probes[1].evf.getvalue().splitlines()[-1]) == probes[1].last_evidence
    finally:
        for probe in probes:
            probe.image.close()
        for layer in pair:
            layer.close()
