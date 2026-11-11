import json

import pytest

from memory_analyzer.sdk import query
from memory_analyzer.sdk.contracts import QueryFilter
from memory_analyzer.sdk.ingest.context import build_target_context
from memory_analyzer.sdk.storage.indexer import index_kernel, socket_row
from memory_analyzer.sdk.util import SDKError


def test_real_fd_numbers_and_per_observation_overrides(inputs, tmp_path):
    c, case, _ = build_target_context(inputs)
    try:
        out = tmp_path / "result"
        out.mkdir()
        addr = "0xffffffffffffffff"
        doc = {
            "schema_version": 7,
            "coverage": {},
            "processes": {
                "42": {
                    "host_pid": 42,
                    "task_address": "0xffff888000001000",
                    "process_name": "test",
                    "start_boottime_ns": 70000000,
                    "pod_uid": "pod-test",
                    "container_id": "container-test",
                    "files": [{"file_address": addr, "path": "", "fd_refs": ["/fd_bindings/0"]}],
                }
            },
            "files": {addr: {"file_address": addr, "path": "common", "inode_address": addr, "inode": 2**64 - 1}},
            "fd_bindings": [{"pid": 42, "fds": [3, 9], "tids": [42], "file_address": addr}],
        }
        p = out / "relations.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        rows = index_kernel(out, c, {"relations": str(p)}, 100)
        assert rows["processes"][0]["match_status"] == "matched"
        assert [r["fd"] for r in rows["kernel_fds"]] == [3, 9]
        assert all(r["path"] == "" and r["inode_number"] == str(2**64 - 1) for r in rows["kernel_fds"])
        doc["processes"]["42"]["start_boottime_ns"] = 80000000
        p.write_text(json.dumps(doc), encoding="utf-8")
        assert index_kernel(out, c, {"relations": str(p)}, 100)["processes"][0]["target_id"] is None
    finally:
        case.close()


def test_flat_and_nested_network_fields():
    flat = socket_row(
        {
            "sock_address": "0xffff1",
            "protocol_name": "TCP",
            "state_name": "LISTEN",
            "local_ip": "127.0.0.1",
            "local_port": 8080,
            "remote_ip": "0.0.0.0",
            "remote_port": 0,
        },
        {},
        [42],
    )
    nested = socket_row(
        {
            "sk_address": "0xffff1",
            "protocol": 6,
            "state": 10,
            "local": {"address": "127.0.0.1", "port": 8080},
            "remote": {"address": "0.0.0.0", "port": 0},
        },
        {},
        [42],
    )
    for key in ("sock_address", "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "owner_pids_json"):
        assert flat[key] == nested[key]


@pytest.mark.parametrize(
    "category,kw",
    [
        ("files", {"host_pid": 42}),
        ("fds", {"protocol": "TCP"}),
        ("summary", {"pod_uid": "x"}),
        ("sockets", {"port": 65536}),
        ("threads", {"thread_id": -1}),
    ],
)
def test_irrelevant_filters_never_silently_ignored(bundle, category, kw):
    with pytest.raises(SDKError):
        query(QueryFilter(bundle.output_dir, category, **kw))


def test_unrequested_is_not_no_findings(bundle):
    result = query(QueryFilter(bundle.output_dir, "files"))
    assert result.run_status == "not_requested"


@pytest.mark.parametrize(
    "ns,matched", [(60_000_000, False), (70_000_000, True), (79_999_999, True), (80_000_000, False)]
)
def test_start_ticks_agree_across_identity_reader_and_index(inputs, tmp_path, ns, matched):
    from kernel_analyzer.relations.process_identity import match_manifest
    from memory_analyzer.sdk.memory.elf_backend import CoreIndex

    context, case, _ = build_target_context(inputs)
    try:
        index = CoreIndex.from_paths(
            [*inputs.poddump_core_dirs, *inputs.poddump_manifests],
            case_dir=inputs.kernel_dump_dir,
            auto_discover_sibling=False,
        )
        entry, _ = index.match_process(42, ns)
        assert (entry is not None) == matched
        process = {"pod_uid": "pod-test", "container_id": "container-test", "start_boottime_ns": ns}
        manifest = {
            "identity": {"starttime": 7, "container_id": "container-test"},
            "pod_uid": "pod-test",
            "node": context.node_name,
            "boot_id": context.boot_id,
        }
        identity = match_manifest(process, process, [manifest], case.manifest["source"], 100)
        assert (identity[0]["match_status"] == "matched") == matched
        out = tmp_path / "indexed"
        out.mkdir()
        report = out / "relations.json"
        report.write_text(json.dumps({"schema_version": 7, "processes": {"42": process}}), encoding="utf-8")
        row = index_kernel(out, context, {"relations": report}, 100)["processes"][0]
        assert (row["match_status"] == "matched") == matched
    finally:
        case.close()
