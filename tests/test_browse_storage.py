import json
import sqlite3
from dataclasses import replace

import pytest

from memory_analyzer.cli import main
from memory_analyzer.sdk import query
from memory_analyzer.sdk.contracts import EngineResult, QueryFilter
from memory_analyzer.sdk.engine_contracts import CapturedBlob, EvidenceRecord, ResultBatch
from memory_analyzer.sdk.query.reader import ResultReader
from memory_analyzer.sdk.storage.writer import StorageWriter
from memory_analyzer.sdk.util import SDKError, load_json, now, sha256


def test_default_show_and_source_availability(bundle, capsys):
    assert main(["show", "--out", str(bundle.output_dir)]) == 2
    text = capsys.readouterr().out
    assert "Saved analysis" in text and "NOT CONNECTED" in text and "PARTIAL" not in text
    result = query(QueryFilter(bundle.output_dir, "code", engine="runtime"))
    assert result.detail_payload["state"] == "NOT CONNECTED"


def test_process_sections_without_original_memory(inputs, bundle):
    inputs.poddump_core_dirs[0].rename(inputs.poddump_core_dirs[0].with_name("not_available"))
    result = query(QueryFilter(bundle.output_dir, "process", selector="42", section="execution"))
    assert result.detail_payload["observations"][0]["engine"] == "core"
    assert result.detail_payload["observations"][0]["data"]["notes"]["threads"][0]["tid"] == 42
    assert query(QueryFilter(bundle.output_dir, "process", selector="42", engine="runtime")).records == ()


def test_old_schema_is_read_without_migration(bundle):
    with sqlite3.connect(bundle.output_dir / "analysis.db") as conn:
        conn.execute("PRAGMA user_version=1")
    digest = sha256(bundle.output_dir / "analysis.db")
    result = query(QueryFilter(bundle.output_dir, "process", selector="42", section="execution"))
    assert result.detail_payload["observations"][0]["data"]["notes"]["threads"]
    assert sha256(bundle.output_dir / "analysis.db") == digest


def test_new_cli_recognizes_detail_options_and_memory_filter(bundle, capsys):
    assert main(["show", "--json", "process", "42", "--out", str(bundle.output_dir)]) == 2
    assert json.loads(capsys.readouterr().out)["category"] == "process"
    assert main(["show", "threads", "--pid", "42", "--detail", "--out", str(bundle.output_dir), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["records"][0]["detail_payload"]
    assert main(["show", "memory_reads", "--input-id", "core:42:7", "--out", str(bundle.output_dir), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["total"] == 0


@pytest.mark.parametrize(
    "value,limit,code",
    [
        ('{"a":1,"a":2}', 100, "duplicate_json_key"),
        ('{"a":NaN}', 100, "invalid_json_number"),
        ('{"a":1}', 6, "json_size_limit"),
    ],
)
def test_json_validation_survives_bounded_read(tmp_path, value, limit, code):
    path = tmp_path / "input.json"
    path.write_text(value)
    with pytest.raises(SDKError) as caught:
        load_json(path, limit)
    assert caught.value.code == code


def test_record_tamper_detected(bundle):
    with sqlite3.connect(bundle.output_dir / "analysis.db") as conn:
        row = conn.execute("SELECT path,byte_offset FROM record_refs LIMIT 1").fetchone()
    with (bundle.output_dir / row[0]).open("r+b") as stream:
        stream.seek(row[1])
        stream.write(b"!")
    with pytest.raises(SDKError, match="바뀌었"):
        query(QueryFilter(bundle.output_dir, "process", selector="42", section="execution"))


def runtime_batch():
    payload = {
        "text": "func unknown() { /* unresolved */ }",
        "original_source": False,
        "generated_names": True,
        "blob_ids": ["runtime:bytes"],
        "line_map": [{"line": 1, "origins": [{"input_id": "core:42:7", "file_offset": 4096}]}],
        "gaps": [{"address": 4099, "length": 2, "reason": "not_captured"}],
        "unprocessed": [{"address": 4101, "length": 4, "reason": "budget"}],
        "extension": {"unknown_future_field": [1, "keep", None]},
    }
    return ResultBatch(
        records=(EvidenceRecord("runtime:code", "code", payload, "42:7", "core:42:7"),),
        blobs=(CapturedBlob("runtime:bytes", "core:42:7", "process_virtual", 4096, 4096, b"\x00AB"),),
        tables={
            "code_units": [
                {
                    "unit_id": "runtime:f1",
                    "target_id": "42:7",
                    "input_id": "core:42:7",
                    "module_id": "example",
                    "name": "main.same_name",
                    "kind": "function",
                    "record_id": "runtime:code",
                }
            ],
            "code_ranges": [
                {
                    "unit_id": "runtime:f1",
                    "ordinal": 0,
                    "address_space": "process_virtual",
                    "start_addr": 4096,
                    "end_addr": 4104,
                }
            ],
            "code_representations": [
                {
                    "representation_id": "runtime:rep1",
                    "unit_id": "runtime:f1",
                    "kind": "pseudocode",
                    "producer": "contract_fixture",
                    "producer_version": "1",
                    "status": "partial",
                    "record_id": "runtime:code",
                }
            ],
        },
    )


@pytest.fixture
def writing_bundle(bundle):
    # Simulate the writer phase without rerunning unrelated kernel/core fixtures.
    with sqlite3.connect(bundle.output_dir / "analysis.db") as conn:
        conn.execute("UPDATE analysis_runs SET overall_status='running'")
    return bundle


def test_runtime_contract_roundtrip_preserves_code_gaps_and_unknown_fields(writing_bundle):
    bundle = writing_bundle
    batch = runtime_batch()
    with StorageWriter(bundle.output_dir) as writer:
        writer.write_engine_result(EngineResult("runtime", "partial", now(), now(), batches=iter([batch])))
    with ResultReader(bundle.output_dir) as reader:
        assert reader.record("runtime:code") == batch.records[0].payload
        assert reader.blob("runtime:bytes")["data"] == "004142"
        result = reader.query(QueryFilter(bundle.output_dir, "code", selector="runtime:f1", section="pseudo"))
        assert result.detail_payload["observations"][0]["data"] == batch.records[0].payload
        assert reader.query(QueryFilter(bundle.output_dir, "code", engine="kernel")).total == 0


def test_invalid_batch_rolls_back_rows_and_status(writing_bundle):
    bundle = writing_bundle
    batch = runtime_batch()
    invalid = replace(batch, tables={**batch.tables, "not_a_table": [{"x": 1}]})
    with StorageWriter(bundle.output_dir) as writer:
        with pytest.raises(SDKError):
            writer.write_engine_result(EngineResult("runtime", "complete", now(), now(), batches=[invalid]))
        assert writer.conn.execute("SELECT count(*) FROM record_refs WHERE engine='runtime'").fetchone()[0] == 0
        assert (
            writer.conn.execute("SELECT status FROM engine_runs WHERE engine_name='runtime'").fetchone()[0]
            == "unconnected"
        )


def test_address_range_keeps_full_unsigned_precision(writing_bundle):
    bundle = writing_bundle
    batch = runtime_batch()
    batch.tables["code_ranges"][0].update(start_addr=2**64 - 16, end_addr=2**64 - 1)
    with StorageWriter(bundle.output_dir) as writer:
        writer.write_engine_result(EngineResult("runtime", "partial", now(), now(), batches=[batch]))
        row = writer.conn.execute("SELECT start_addr,end_addr FROM code_ranges").fetchone()
        assert int.from_bytes(row[0], "big") == 2**64 - 16
        assert int.from_bytes(row[1], "big") == 2**64 - 1


@pytest.mark.parametrize("selector", ["missing", "43", "' OR 1=1 --"])
def test_unknown_process_never_defaults_to_first(bundle, selector):
    with pytest.raises(SDKError, match="Select one"):
        query(QueryFilter(bundle.output_dir, "process", selector=selector))


def test_batch_insert_preserves_defaults_nulls_order_and_constraints(bundle):
    with StorageWriter(bundle.output_dir) as writer:
        with writer.conn:
            writer.insert_records(
                {
                    "goroutines": iter(
                        [
                            {"target_id": "42:7", "goid": "1", "detail_file": "x", "json_pointer": ""},
                            {"target_id": "42:7", "goid": "2", "detail_file": "x", "json_pointer": "", "top_pc": None},
                            {"target_id": "42:7", "goid": "3", "detail_file": "x", "json_pointer": ""},
                        ]
                    )
                }
            )
        assert [r[0] for r in writer.conn.execute("SELECT goid FROM goroutines ORDER BY id")] == ["1", "2", "3"]
        assert writer.conn.execute("SELECT sum(frame_count) FROM goroutines").fetchone()[0] == 0


def test_invalid_evidence_rolls_back_appended_bytes(writing_bundle):
    bundle = writing_bundle
    path = bundle.output_dir / "records/details.jsonl"
    before = path.read_bytes()
    batch = runtime_batch()
    batch.tables["code_units"][0]["record_id"] = "missing"
    with StorageWriter(bundle.output_dir) as writer:
        with pytest.raises(SDKError, match="Evidence"):
            writer.write_engine_result(EngineResult("runtime", "complete", now(), now(), batches=[batch]))
        assert writer.conn.execute("SELECT count(*) FROM blob_refs").fetchone()[0] == 0
    assert path.read_bytes() == before
    assert (bundle.output_dir / "blobs/captured.bin").stat().st_size == 0


def test_finished_bundle_does_not_accept_untracked_pack_append(bundle):
    with StorageWriter(bundle.output_dir) as writer, pytest.raises(SDKError, match="during analysis"):
        writer.write_engine_result(EngineResult("runtime", "complete", now(), now(), batches=[runtime_batch()]))


def test_core_and_kernel_threads_paginate_after_source_filter(writing_bundle):
    bundle = writing_bundle
    with StorageWriter(bundle.output_dir) as writer, writer.conn:
        key = writer.conn.execute("SELECT process_key FROM processes").fetchone()[0]
        writer.insert_records(
            {
                "kernel_threads": [
                    {"process_key": key, "tid": 40, "source": "kernel_task", "detail_file": "x", "json_pointer": ""}
                ]
            }
        )
    result = query(QueryFilter(bundle.output_dir, "process", selector="42", section="threads", engine="core", limit=1))
    assert result.total == 1 and result.records[0]["tid"] == 42


def test_common_runtime_section_and_code_bytes_use_saved_records(writing_bundle):
    bundle = writing_bundle
    batch = runtime_batch()
    batch.tables["target_observations"] = [
        {"target_id": "42:7", "section": "memory", "record_id": "runtime:code", "status": "available"}
    ]
    with StorageWriter(bundle.output_dir) as writer:
        writer.write_engine_result(EngineResult("runtime", "partial", now(), now(), batches=[batch]))
    result = query(QueryFilter(bundle.output_dir, "process", selector="42", section="memory", engine="runtime"))
    assert result.detail_payload["observations"][0]["data"] == batch.records[0].payload
    result = query(QueryFilter(bundle.output_dir, "code", selector="runtime:f1", section="bytes"))
    assert result.detail_payload["observations"][0]["data"]["saved_blobs"][0]["data"] == "004142"


def test_runtime_before_kernel_pipeline_contract(inputs):
    from memory_analyzer.sdk import analyze
    from memory_analyzer.sdk.engine_contracts import Capability
    from memory_analyzer.sdk.runner.registry import AnalyzerRegistry

    class Adapter:
        name = "runtime"

        def run(self, context, memory, request):
            return EngineResult(
                self.name,
                "partial",
                now(),
                now(),
                batches=iter([runtime_batch()]),
                capabilities=(Capability("code", "available", "42:7"),),
            )

    registry = AnalyzerRegistry()
    registry.register(Adapter())
    result = analyze(replace(inputs, engines=("runtime",)), registry=registry)
    assert result.status == "partial"
    assert query(QueryFilter(result.output_dir, "code", engine="runtime")).total == 1
    manifest = load_json(result.output_dir / "manifest.json")
    assert {p["path"] for p in manifest["packs"]} == {"records/details.jsonl", "blobs/captured.bin"}
    for pack in manifest["packs"]:
        assert sha256(result.output_dir / pack["path"]) == pack["sha256"]


def test_case_insensitive_find(bundle):
    r1 = query(QueryFilter(bundle.output_dir, "find", search_text="demo"))
    r2 = query(QueryFilter(bundle.output_dir, "find", search_text="DEMO"))
    assert r1.total == r2.total and r1.total > 0


def test_evidence_links_in_objects_and_runtime_counts(writing_bundle):
    bundle = writing_bundle
    batch = runtime_batch()
    batch.tables["runtime_objects"] = [
        {
            "object_id": "runtime:obj1",
            "target_id": "42:7",
            "input_id": "core:42:7",
            "address": 8192,
            "type_name": "example.State",
            "object_kind": "struct",
            "status": "valid",
            "record_id": "runtime:code",
        }
    ]
    batch.tables["evidence_links"] = [
        {
            "link_id": "link:1",
            "source_id": "runtime:obj1",
            "target_id": "runtime:f1",
            "relationship": "method_receiver",
            "status": "confirmed",
            "record_id": "runtime:code",
        }
    ]
    with StorageWriter(bundle.output_dir) as writer:
        writer.write_engine_result(EngineResult("runtime", "partial", now(), now(), batches=[batch]))
    res = query(QueryFilter(bundle.output_dir, "objects", selector="runtime:obj1"))
    assert res.detail_payload["links"][0]["relationship"] == "method_receiver"
    proc_res = query(QueryFilter(bundle.output_dir, "process", selector="42", engine="runtime"))
    assert proc_res.detail_payload["counts"].get("objects") == 1


def test_json_preserves_credentials_while_escaping_control_bytes():
    from memory_analyzer.presentation.renderers import render_json

    value = {"environ": {"TOKEN": "test-secret"}, "terminal": "\x1b[2J"}
    rendered = render_json(value)
    assert "\x1b" not in rendered and json.loads(rendered) == value

