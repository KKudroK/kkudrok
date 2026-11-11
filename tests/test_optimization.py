import gzip
import hashlib
import json
import lzma
import os
import random

import pytest

from kernel_analyzer.forensics import shared
from kernel_analyzer.relations.kernel_io import AnalysisError, Cache, Layout
from memory_analyzer.sdk.util import sha256


@pytest.mark.parametrize("length", [0, 1, 65535, 65536, 65537, 262143, 262144, 262145, 4 * 1024**2 + 17])
def test_hash_covers_entire_file_at_buffer_boundaries(tmp_path, length):
    data = random.Random(length).randbytes(length)
    path = tmp_path / "data.bin"
    path.write_bytes(data)
    assert sha256(path) == hashlib.sha256(data).hexdigest()
    path.write_bytes(data + b"changed")
    assert sha256(path) == hashlib.sha256(data + b"changed").hexdigest()


def test_hash_does_not_hide_read_errors(tmp_path):
    with pytest.raises(OSError):
        sha256(tmp_path / "missing")


def test_preparation_reuses_decoding_without_leaking_mutable_layouts(inputs, monkeypatch):
    original = shared.read_isf
    reads = []

    def read(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(shared, "read_isf", read)
    args = (inputs.isf_path, {"list_head": "next"}, ("init_task",))
    with shared.preparation_scope():
        base, layout = shared._capture_layouts(*args)
        expected_base, expected_layout = base.off("task_struct", "pid"), layout.off("list_head", "next")
        base.fields["task_struct.pid"]["offset"] = 999
        layout.fields["list_head.next"]["offset"] = 999
        again_base, again_layout = shared._capture_layouts(*args)
        assert again_base.off("task_struct", "pid") == expected_base
        assert again_layout.off("list_head", "next") == expected_layout
        _, different = shared._capture_layouts(inputs.isf_path, {"list_head": "prev"}, ("_stext",))
        assert different.has("list_head", "prev") and not different.has("list_head", "next")
        assert "_stext" in different.symbols and "init_task" not in different.symbols
        assert len(reads) == 1
    with shared.preparation_scope():
        shared._capture_layouts(*args)
    assert len(reads) == 2 and shared._preparation.get() is None


@pytest.mark.parametrize(
    "suffix,compress", [(".json", lambda x: x), (".json.gz", gzip.compress), (".json.xz", lzma.compress)]
)
def test_layout_compilation_matches_loader_and_reloads_changed_symbols(inputs, tmp_path, suffix, compress):
    raw = json.loads(inputs.isf_path.read_text(encoding="utf-8"))
    path = tmp_path / ("symbols" + suffix)

    def save():
        previous = path.stat().st_mtime_ns if path.exists() else None
        path.write_bytes(compress(json.dumps(raw).encode()))
        if previous is not None:
            # Test metadata-based invalidation without depending on filesystem
            # timestamp granularity when equally sized files are rewritten rapidly.
            os.utime(path, ns=(previous + 1_000_000_000, previous + 1_000_000_000))

    save()
    loaded, _ = Layout.load(path, Cache(None))
    assert loaded.data == Layout.compile(raw).data
    with shared.preparation_scope():
        first, _ = shared._capture_layouts(path, {}, ())
        old = first.off("task_struct", "pid")
        raw["user_types"]["task_struct"]["fields"]["pid"]["offset"] = old + 128
        save()
        second, _ = shared._capture_layouts(path, {}, ())
        assert second.off("task_struct", "pid") == old + 128
        raw["base_types"]["pointer"]["size"] = 4
        save()
        with pytest.raises(AnalysisError, match="64-bit"):
            shared._capture_layouts(path, {}, ())


def test_preparation_scope_restores_outer_state_on_error(inputs):
    with shared.preparation_scope():
        shared._capture_layouts(inputs.isf_path, {}, ())
        outer = shared._preparation.get()
        with pytest.raises(RuntimeError), shared.preparation_scope():
            assert shared._preparation.get() is not outer
            raise RuntimeError("cancelled")
        assert shared._preparation.get() is outer
    assert shared._preparation.get() is None and outer == {}
