import base64
import hashlib
import json
import struct

import pytest

from memory_analyzer.sdk.contracts import AnalysisRequest, EngineResult, ReadRequest
from memory_analyzer.sdk.runner.registry import AnalyzerRegistry
from memory_analyzer.sdk.runner.runtime_adapter import RuntimeAdapter
from memory_analyzer.sdk.util import now


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def inputs(tmp_path):
    kernel, pod, symbols = (tmp_path / n for n in ("kernel", "pod", "symbols"))
    for p in (kernel, pod, symbols):
        p.mkdir()
    payload = bytes(range(256)) * 16
    lime = struct.pack("<IIQQQ", 0x4C694D45, 1, 0, 4095, 0) + payload
    (kernel / "memory.lime").write_bytes(lime)
    rows = [
        {"physical_start": 0, "bytes": 4096, "status": "selected", "file_offset": 0, "sha256": digest(payload)},
        {"physical_start": 4096, "bytes": 4096, "status": "policy_excluded"},
    ]
    ledger = "".join(json.dumps(r) + "\n" for r in rows).encode()
    (kernel / "ranges.jsonl").write_bytes(ledger)
    banner = b"Linux version synthetic\n"
    km = {
        "tool": "kerneldump",
        "schema": 2,
        "scope": "kernel-focused",
        "status": "complete_for_policy",
        "artifact": "memory.lime",
        "lime_sha256": digest(lime),
        "ranges_sha256": digest(ledger),
        "ram_ranges": [[0, 8192]],
        "chunk_bytes": 4096,
        "file_bytes": len(lime),
        "payload_bytes": 4096,
        "policy_excluded_bytes": 4096,
        "unavailable_bytes": 0,
        "ranges": 2,
        "expected_ram_bytes": 8192,
        "accounted_bytes": 8192,
        "unprocessed_bytes": 0,
        "unprocessed_ranges": [],
        "errors": [],
        "source": {"node": "test-node", "boot_id": "test-boot", "kernel_banner": banner.decode()},
        "start_ns": 100,
        "end_ns": 200,
    }
    write_json(kernel / "manifest.json", km)

    def note(kind, desc):
        return struct.pack("<III", 5, len(desc), kind) + b"CORE\0\0\0\0" + desc + b"\0" * ((-len(desc)) % 4)

    pr = bytearray(336)
    struct.pack_into("<i", pr, 32, 42)
    struct.pack_into("<Q", pr, 112 + 16 * 8, 0x1000)
    ps = bytearray(136)
    struct.pack_into("<i", ps, 24, 42)
    ps[40:44] = b"demo"
    notes = note(1, pr) + note(3, ps)
    core = bytearray(8196)
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    struct.pack_into("<16sHHIQQQIHHHHHH", core, 0, ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", core, 64, 4, 0, 256, 0, 0, len(notes), len(notes), 4)
    struct.pack_into("<IIQQQQQQ", core, 120, 1, 5, 4096, 0x1000, 0, 4, 4096, 4096)
    struct.pack_into("<IIQQQQQQ", core, 176, 1, 6, 8192, 0x3000, 0, 4, 4, 4096)
    core[256 : 256 + len(notes)] = notes
    core[4096:4100] = b"ABCD"
    core[8192:8196] = b"WXYZ"
    (pod / "42_7.core").write_bytes(core)
    pm = {
        "schema": 2,
        "tool": "PodDump",
        "node": "test-node",
        "boot_id": "test-boot",
        "pod_uid": "pod-test",
        "begin_ns": 300,
        "end_ns": 400,
        "processes": [
            {
                "identity": {"pid": 42, "starttime": 7, "container_id": "container-test"},
                "file": "42_7.core",
                "status": "complete",
                "details": {
                    "core_sha256": digest(core),
                    "tids": [42],
                    "coverage": {
                        "complete": True,
                        "captured_runs": [
                            {"start": 4096, "end": 4100, "file_offset": 4096},
                            {"start": 12288, "end": 12292, "file_offset": 8192},
                        ],
                    },
                },
            }
        ],
    }
    write_json(pod / "manifest.json", pm)
    from kernel_analyzer.relations.kernel_io import Layout

    types = {}
    for name, fields in {**Layout.REQUIRED, "css_set": ("dfl_cgrp",)}.items():
        types[name] = {
            "size": 4096 if name == "task_struct" else 16,
            "fields": {f: {"offset": i * 8, "type": {"kind": "base", "name": "pointer"}} for i, f in enumerate(fields)},
        }
    symbols_doc = {
        n: {"address": 0xFFFFFFFF81000000 + i * 0x1000}
        for i, n in enumerate(("init_task", "linux_banner", "phys_base", "page_offset_base", "_stext"))
    }
    symbols_doc["linux_banner"]["constant_data"] = base64.b64encode(banner).decode()
    write_json(
        symbols / "isf.json",
        {
            "base_types": {"pointer": {"size": 8}, "int": {"size": 4, "endian": "little"}},
            "user_types": types,
            "symbols": symbols_doc,
        },
    )
    return AnalysisRequest(
        kernel, symbols / "isf.json", (pod / "manifest.json",), (pod,), tmp_path / "out", engines=("fixture", "runtime")
    )


class FixtureEngine:
    name = "fixture"

    def run(self, context, memory, request):
        assert memory.read(ReadRequest("core:42:7", "process_virtual", 0x1000, 4)).extents[0].data == b"ABCD"
        stamp = now()
        return EngineResult(self.name, "complete", stamp, stamp)


@pytest.fixture
def registry():
    registry = AnalyzerRegistry()
    registry.register(FixtureEngine())
    registry.register(RuntimeAdapter())
    return registry


@pytest.fixture
def bundle(inputs, registry):
    from memory_analyzer.sdk import analyze

    return analyze(inputs, registry=registry)
