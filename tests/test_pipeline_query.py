import json
import shutil
from dataclasses import replace

import pytest

from memory_analyzer import sdk
from memory_analyzer.cli import main
from memory_analyzer.presentation.renderers import render_json
from memory_analyzer.sdk import read_memory
from memory_analyzer.sdk.contracts import EngineResult, QueryFilter, ReadRequest
from memory_analyzer.sdk.runner.registry import AnalyzerRegistry
from memory_analyzer.sdk.util import SDKError, now


def test_default_runtime_pending_is_not_empty_success(bundle):
    assert bundle.status == "partial" and bundle.post_analysis_hash_verified
    result = sdk.query(QueryFilter(bundle.output_dir, "goroutines"))
    assert result.run_status == "unconnected" and result.total == 0
    assert result.diagnostics[0]["code"] == "runtime_unconnected"


def test_query_does_not_reopen_originals_and_bundle_is_movable(inputs, bundle, tmp_path):
    for p in (inputs.kernel_dump_dir, inputs.poddump_core_dirs[0], inputs.isf_path.parent):
        p.rename(p.with_name(p.name + "_unavailable"))
    moved = tmp_path / "moved"
    shutil.copytree(bundle.output_dir, moved)
    assert sdk.get_run_status(moved).detail_payload["counts"]["processes"] == 1
    for cat in ("processes", "threads"):
        result = sdk.query(QueryFilter(moved, cat, include_raw_detail=True))
        assert result.total == 1 and result.records[0]["detail_payload"]
    assert callable(sdk.query)  # subpackage loading must not shadow the public function.
    address = sdk.query(QueryFilter(moved, "address", host_pid=42, address=0x1000, size=4))
    assert address.diagnostics[0]["code"] == "bytes_not_saved"


def test_explicit_read_then_saved_query(inputs, bundle):
    result = read_memory(bundle.output_dir, ReadRequest("core:42:7", "process_virtual", 0x1000, 4))
    assert result.extents[0].data == b"ABCD"
    inputs.poddump_core_dirs[0].rename(inputs.poddump_core_dirs[0].with_name("unavailable"))
    query = sdk.query(QueryFilter(bundle.output_dir, "address", host_pid=42, address=0x1000, size=4))
    assert query.detail_payload["saved_reads"][0]["extents"][0]["data"] == "41424344"


def test_changed_original_is_rejected_on_explicit_read(inputs, bundle):
    with (inputs.poddump_core_dirs[0] / "42_7.core").open("r+b") as stream:
        stream.seek(4096)
        stream.write(b"Z")
    with pytest.raises(RuntimeError, match="SHA-256"):
        read_memory(bundle.output_dir, ReadRequest("core:42:7", "process_virtual", 4096, 4))


def test_changed_detail_is_rejected(bundle):
    p = bundle.output_dir / "details/core_metadata.json"
    p.write_text(p.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(SDKError, match="바뀌었"):
        sdk.query(QueryFilter(bundle.output_dir, "processes", include_raw_detail=True))


@pytest.mark.parametrize("path", ["../outside.json", "C:/outside.json", "details/../../outside.json"])
def test_raw_pointer_cannot_escape(bundle, path):
    with pytest.raises(SDKError):
        sdk.query(QueryFilter(bundle.output_dir, "raw_pointer", detail_file=path, json_pointer=""))


def test_query_parameter_is_not_sql(bundle):
    result = sdk.query(QueryFilter(bundle.output_dir, "processes", target_id="' OR 1=1 --"))
    assert result.total == 0
    assert sdk.query(QueryFilter(bundle.output_dir, "processes")).total == 1


def test_unknown_engine_does_not_reserve_output(inputs, registry):
    with pytest.raises(SDKError, match="등록하지"):
        sdk.analyze(replace(inputs, engines=("not-real",)), registry=registry)
    assert not inputs.output_dir.exists()


def test_engine_failure_persists_status_and_traceback(inputs):
    class Failing:
        name = "fixture"

        def run(self, *args):
            raise RuntimeError("fixture intentional failure")

    reg = AnalyzerRegistry()
    reg.register(Failing())
    result = sdk.analyze(replace(inputs, engines=("fixture",)), registry=reg)
    assert result.status == "failed"
    assert (result.output_dir / "logs/fixture_failure.log").is_file()
    assert sdk.get_run_status(result.output_dir).diagnostics[0]["code"] == "engine_failed"


def test_mutated_input_after_engine_forces_failure(inputs):
    class Mutating:
        name = "fixture"

        def run(self, context, memory, request):
            with context.lime_path.open("r+b") as f:
                f.seek(32)
                f.write(b"!")
            stamp = now()
            return EngineResult(self.name, "complete", stamp, stamp)

    reg = AnalyzerRegistry()
    reg.register(Mutating())
    result = sdk.analyze(replace(inputs, engines=("fixture",)), registry=reg)
    assert result.status == "failed" and not result.post_analysis_hash_verified
    assert any(r["code"] == "input_changed" for r in sdk.get_run_status(result.output_dir).diagnostics)


def test_cancel_finalizes_and_releases_lock(inputs):
    class Cancelling:
        name = "fixture"

        def run(self, *args):
            raise KeyboardInterrupt()

    reg = AnalyzerRegistry()
    reg.register(Cancelling())
    result = sdk.analyze(replace(inputs, engines=("fixture",)), registry=reg)
    assert result.status == "failed"
    assert not (result.output_dir / ".run.lock").exists()
    assert sdk.get_run_status(result.output_dir).detail_payload["engines"][0]["status"] == "failed"


def test_partial_row_insert_rolls_back_entire_engine(inputs):
    class Invalid:
        name = "fixture"

        def run(self, *args):
            stamp = now()
            return EngineResult(
                self.name,
                "complete",
                stamp,
                stamp,
                {
                    "processes": [
                        {
                            "process_key": "bad",
                            "host_pid": 999,
                            "match_status": "kernel_only",
                            "detail_file": "missing",
                            "json_pointer": "",
                        },
                        {"unknown_field": 42},
                    ]
                },
            )

    reg = AnalyzerRegistry()
    reg.register(Invalid())
    result = sdk.analyze(replace(inputs, engines=("fixture",)), registry=reg)
    assert result.status == "failed"
    assert sdk.query(QueryFilter(result.output_dir, "processes", host_pid=999)).total == 0


def test_preserve_environment_values():
    value = json.loads(render_json({"nested": {"environ": {"PASSWORD": "secret"}, "address": "0xffffffffffffffff"}}))
    assert value["nested"]["environ"] == {"PASSWORD": "secret"}
    assert value["nested"]["address"] == "0xffffffffffffffff"


def test_raw_pointer_environment_selection_preserves_evidence():
    from memory_analyzer.sdk.contracts import QueryResult

    value = QueryResult(
        "raw_pointer",
        "complete",
        records=({"json_pointer": "/processes/42/environ/SECRET"},),
        detail_payload="sensitive_value",
    )
    assert json.loads(render_json(value))["detail_payload"] == "sensitive_value"


def test_cli_exit_codes_and_machine_json(bundle, capsys):
    rc = main(["show", "goroutines", "--out", str(bundle.output_dir), "--json"])
    captured = capsys.readouterr()
    assert rc == 2 and json.loads(captured.out)["run_status"] == "unconnected"
    rc = main(["show", "processes", "--out", str(bundle.output_dir), "--limit", "0", "--json"])
    assert rc == 1 and json.loads(capsys.readouterr().out)["code"] == "invalid_pagination"


def test_saved_user_virtual_reads_keep_page_tables_separate(inputs, bundle, monkeypatch, capsys):
    from memory_analyzer.sdk.memory.read_api import MemoryRouter

    monkeypatch.setattr(MemoryRouter, "prepare_kernel", lambda *args: None)

    def translate(self, address, *, user=False, pgd=None):
        assert address == 0x1000
        return (pgd // 4096 * 4 if user else 0), "fixture_translation"

    monkeypatch.setattr("memory_analyzer.sdk.memory.kernel_translator.KernelTranslator.translate", translate)
    for pgd in (4096, 8192):
        read_memory(bundle.output_dir, ReadRequest("lime:primary", "user_virtual_via_kernel", 0x1000, 4, pgd))
    read_memory(bundle.output_dir, ReadRequest("lime:primary", "kernel_virtual", 0x1000, 4))
    read_memory(bundle.output_dir, ReadRequest("lime:primary", "physical", 0, 4))
    read_memory(bundle.output_dir, ReadRequest("core:42:7", "process_virtual", 0x1000, 4))
    for path in (inputs.kernel_dump_dir, inputs.poddump_core_dirs[0], inputs.isf_path.parent):
        path.rename(path.with_name(path.name + "_unavailable"))
    for pgd, expected in ((4096, "04050607"), (8192, "08090a0b")):
        result = sdk.query(
            QueryFilter(
                bundle.output_dir,
                "address",
                input_id="lime:primary",
                address_space="user_virtual_via_kernel",
                address=0x1000,
                size=4,
                mm_pgd_physical=pgd,
            )
        )
        saved = result.detail_payload["saved_reads"]
        assert result.detail_payload["process"] is None
        assert len(saved) == 1 and saved[0]["extents"][0]["data"] == expected
    for space, address in (("kernel_virtual", 0x1000), ("physical", 0)):
        result = sdk.query(
            QueryFilter(
                bundle.output_dir,
                "address",
                input_id="lime:primary",
                address_space=space,
                address=address,
                size=4,
            )
        )
        assert len(result.detail_payload["saved_reads"]) == 1
        assert result.detail_payload["saved_reads"][0]["extents"][0]["data"] == "00010203"
    core = sdk.query(QueryFilter(bundle.output_dir, "address", host_pid=42, address=0x1000, size=4))
    assert len(core.detail_payload["saved_reads"]) == 1
    assert core.detail_payload["saved_reads"][0]["extents"][0]["data"] == "41424344"
    code = main(
        [
            "show",
            "address",
            "--out",
            str(bundle.output_dir),
            "--input-id",
            "lime:primary",
            "--space",
            "user_virtual_via_kernel",
            "--pgd",
            "0x1000",
            "--va",
            "0x1000",
            "--size",
            "4",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)["detail_payload"]
    assert code == 2 and len(payload["saved_reads"]) == 1
    assert callable(sdk.read_memory) and callable(sdk.query)


@pytest.mark.parametrize(
    "fields,code",
    [
        ({"input_id": "core:42:7", "address_space": "physical"}, "unknown_kernel_input"),
        ({"address_space": "physical"}, "unknown_kernel_input"),
        ({"input_id": "lime:primary", "address_space": "physical", "host_pid": 42}, "unverified_process_association"),
        ({"input_id": "lime:primary", "address_space": "user_virtual_via_kernel"}, "invalid_page_table_root"),
        (
            {"input_id": "lime:primary", "address_space": "user_virtual_via_kernel", "mm_pgd_physical": 1},
            "invalid_page_table_root",
        ),
        ({"input_id": "lime:primary", "address_space": "physical", "mm_pgd_physical": 4096}, "unsupported_filter"),
        ({"host_pid": 42, "input_id": "lime:primary"}, "wrong_address_space"),
        ({"host_pid": 99, "target_id": "42:7"}, "conflicting_process_filter"),
    ],
)
def test_address_query_rejects_ambiguous_or_wrong_context(bundle, fields, code):
    with pytest.raises(SDKError) as error:
        sdk.query(QueryFilter(bundle.output_dir, "address", address=0x1000, size=4, **fields))
    assert error.value.code == code
