import gzip
import json
import lzma
import os
import sqlite3
from dataclasses import replace

import pytest

from kernel_analyzer.common import isf
from kernel_analyzer.common.capture import DumpCase, EvidenceError
from kernel_analyzer.relations.kernel_io import Cache, Layout, RelationLayout
from memory_analyzer.presentation.browse import observation_tone
from memory_analyzer.sdk import query
from memory_analyzer.sdk.contracts import QueryFilter
from memory_analyzer.sdk.ingest.context import build_target_context
from memory_analyzer.sdk.ingest.validate import validate_request


@pytest.mark.parametrize("suffix,compress", [(".json", bytes), (".gz", gzip.compress), (".xz", lzma.compress)])
def test_shared_isf_matches_uncached_and_keeps_layouts_independent(inputs, tmp_path, monkeypatch, suffix, compress):
    raw = json.loads(inputs.isf_path.read_text())
    raw["enums"] = {"example": {"size": 4, "constants": {"A": 3}}}
    path = tmp_path / ("symbols" + suffix)
    path.write_bytes(compress(json.dumps(raw).encode()))
    reads = []
    original = isf._read

    def read(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(isf, "_read", read)
    with isf.isf_scope():
        first, _ = Layout.load(path, Cache(None))
        assert first.data == Layout.compile(raw).data
        # Exercise a second compiler using the same decoded file.
        fn = lambda data: RelationLayout.compile(data, {"list_head": "next"}, ("init_task",))
        a = isf.compile_isf(path, fn)
        a.data["enums"]["example"]["constants"]["A"] = 999
        b = isf.compile_isf(path, fn)
        assert b.data == fn(raw).data and b.data["enums"]["example"]["constants"]["A"] == 3
        assert len(reads) == 1
    isf.compile_isf(path, fn)
    assert len(reads) == 2


def test_shared_isf_reloads_replaced_file_and_bounds_storage(tmp_path):
    paths = [tmp_path / name for name in ("a.json", "b.json")]
    for p in paths:
        p.write_text('{"value":1}')
    with isf.isf_scope():
        assert isf.compile_isf(paths[0], dict) == {"value": 1}
        before = paths[0].stat().st_mtime_ns
        paths[0].write_text('{"value":2}')
        os.utime(paths[0], ns=(before + 10**9, before + 10**9))
        assert isf.compile_isf(paths[0], dict) == {"value": 2}
        isf.compile_isf(paths[1], dict)
        state = isf._decoded.get()
        assert state["identity"][0] == str(paths[1].resolve())
        assert set(state) == {"identity", "raw"}
    assert state == {} and isf._decoded.get() is None


def test_shared_isf_rejects_change_during_decode_and_propagates_errors(tmp_path, monkeypatch):
    path = tmp_path / "isf.json"
    path.write_text('{"v":1}')
    read = isf._read

    def changed(path):
        data = read(path)
        path.write_text('{"v":123}')
        return data

    with isf.isf_scope():
        monkeypatch.setattr(isf, "_read", changed)
        with pytest.raises(OSError, match="changed while decoding"):
            isf.compile_isf(path, dict)
        assert isf._decoded.get() == {}
        monkeypatch.setattr(isf, "_read", read)
        path.write_text('invalid')
        with pytest.raises(json.JSONDecodeError):
            isf.compile_isf(path, dict)


def test_shared_isf_nested_scope_and_compiler_failure(tmp_path):
    path = tmp_path / "isf.json"
    path.write_text('{}')
    with isf.isf_scope():
        isf.compile_isf(path, dict)
        outer = isf._decoded.get()
        with pytest.raises(KeyError), isf.isf_scope():
            isf.compile_isf(path, lambda data: data["missing"])
        assert isf._decoded.get() is outer
    assert outer == {}


def test_lime_file_and_folder_select_same_validated_input(inputs):
    request = replace(inputs, kernel_dump_dir=inputs.kernel_dump_dir / "memory.lime")
    validate_request(request)
    context, case, _ = build_target_context(request)
    try:
        assert context.kernel_dump_dir == inputs.kernel_dump_dir
        assert case.image == request.kernel_dump_dir
    finally:
        case.close()


@pytest.mark.parametrize("filename", ["manifest.json", "ranges.jsonl", "other.lime", "memory.lime.partial"])
def test_named_file_must_match_manifest_artifact(inputs, filename):
    path = inputs.kernel_dump_dir / filename
    if not path.exists():
        path.write_bytes(b"wrong input")
    with pytest.raises(EvidenceError, match="Requested file"):
        build_target_context(replace(inputs, kernel_dump_dir=path))
    with pytest.raises(EvidenceError, match="Requested file"):
        DumpCase(path)


def test_process_inventory_includes_indexed_views_and_obeys_source_and_paging(bundle):
    with sqlite3.connect(bundle.output_dir / "analysis.db") as db:
        key = db.execute("SELECT process_key FROM processes WHERE host_pid=42").fetchone()[0]
        db.execute(
            "INSERT INTO kernel_fds(process_key,host_pid,fd,file_address,detail_file,json_pointer,binding_pointer) "
            "VALUES(?,42,3,'0x1000','details/core_metadata.json','','')", (key,),
        )
    request = QueryFilter(bundle.output_dir, "process", selector="42")
    result = query(request)
    rows = {(r["section"], r["engine"]): r for r in result.records}
    assert rows["fds", "kernel"]["items"] > 0
    assert rows["threads", "core"]["items"] > 0
    for engine in ("kernel", "core", "runtime"):
        filtered = query(replace(request, engine=engine))
        assert all(r["engine"] == engine for r in filtered.records)
        if engine == "core":
            assert "fds" not in filtered.detail_payload["counts"]
        if engine == "runtime":
            assert filtered.detail_payload["counts"].get("code", 0) == 0
    page = query(replace(request, limit=1, offset=1))
    assert page.total == result.total and page.records == result.records[1:2]


@pytest.mark.parametrize("status", ["OBSERVED", "ISOLATED", "IDENTITY_OR_LOADER_ANOMALY_OBSERVED"])
def test_observation_words_do_not_define_severity(status):
    assert observation_tone(status) == "bright_cyan"


def test_failure_states_are_not_colored_as_ordinary_observations():
    assert observation_tone("READ ERROR") == "red"
    assert observation_tone("UNKNOWN") == "bright_yellow"
