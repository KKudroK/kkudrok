"""JSON-only, bounded result transfer between installed analyzers and parent."""

import json
from dataclasses import fields, replace
from pathlib import Path

from ..contracts import AnalysisRequest, EngineResult, InputRecord, ProcessTarget, TargetContext
from ..engine_contracts import Capability, CapturedBlob, EvidenceRecord, ResultBatch
from ..memory.elf_backend import CoreProcessEntry
from ..util import SDKError, atomic_json, jsonable, load_json, sha256

MAX_BATCH_BYTES = 128 * 1024 * 1024


def write_batch(path, batch):
    count = len(batch.records) + len(batch.blobs) + sum(map(len, batch.tables.values()))
    if count > 10000:
        raise SDKError("batch_size_limit", "Deliver at most 10,000 items per batch")
    raw = json.dumps(jsonable(batch), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(raw) > MAX_BATCH_BYTES:
        raise SDKError("batch_size_limit", "Worker transfer exceeds 128 MiB")
    path.write_bytes(raw)
    return {"name": path.name, "size": len(raw), "sha256": sha256(path)}


class SpoolBatches:
    def __init__(self, directory, manifest):
        self.directory, self.manifest = Path(directory), manifest

    def __iter__(self):
        for item in self.manifest:
            path = self.directory / item["name"]
            if path.parent.resolve() != self.directory.resolve() or not path.name.startswith("batch_"):
                raise SDKError("unsafe_batch_path", "Invalid worker batch path")
            if path.stat().st_size != item["size"] or sha256(path) != item["sha256"]:
                raise SDKError("worker_result_changed", "Worker batch changed after completion")
            value = load_json(path, MAX_BATCH_BYTES)
            yield ResultBatch(
                records=tuple(EvidenceRecord(**row) for row in value["records"]),
                blobs=tuple(CapturedBlob(**{**row, "data": bytes.fromhex(row["data"])}) for row in value["blobs"]),
                tables=value["tables"],
            )


def spool_batches(directory, batches):
    directory.mkdir(parents=True, exist_ok=True)
    manifest = []
    for number, batch in enumerate(batches):
        manifest.append(write_batch(directory / f"batch_{number:08d}.json", batch))
    return SpoolBatches(directory, manifest)


def write_result(directory, result):
    spool = spool_batches(directory, result.batches)
    value = jsonable(replace(result, batches=()))
    value["batches"] = spool.manifest
    atomic_json(directory / "result.json", value)


def read_result(directory, artifact_root):
    value = load_json(directory / "result.json", 16 * 1024 * 1024)
    paths = {key: Path(path).resolve(strict=True) for key, path in value["detail_files"].items()}
    for path in paths.values():
        if not path.is_relative_to(artifact_root.resolve()) or not path.is_file():
            raise SDKError("wrong_artifact_owner", "Worker may only publish its own result files")
    value.update(detail_files=paths, batches=SpoolBatches(directory, value["batches"]),
                 capabilities=tuple(Capability(**row) for row in value["capabilities"]),
                 errors=tuple(value["errors"]), warnings=tuple(value["warnings"]))
    return EngineResult(**value)


def encode_inputs(context, entries, request):
    entry_values = {}
    for key, entry in entries.items():
        value = {f.name: getattr(entry, f.name) for f in fields(entry) if f.init}
        value.update(_hash_stat=entry._hash_stat, _sha256=entry._sha256)
        entry_values[key] = value
    return {"context": context, "entries": entry_values, "request": request}


def decode_inputs(value):
    def paths(row, names):
        return {key: Path(v) if key in names and v is not None else v for key, v in row.items()}

    raw = value["context"]
    context = TargetContext(**{
        **paths(raw, {"kernel_dump_dir", "lime_path", "ranges_path", "isf_path"}),
        "processes": {key: ProcessTarget(**paths(row, {"core_path", "manifest_path"}))
                      for key, row in raw["processes"].items()},
        "inputs": tuple(InputRecord(**paths(row, {"file_path"})) for row in raw["inputs"]),
        "warnings": tuple(raw["warnings"]),
    })
    raw = paths(value["request"], {"kernel_dump_dir", "isf_path", "output_dir"})
    for name in ("poddump_manifests", "poddump_core_dirs"):
        raw[name] = tuple(Path(p) for p in raw[name])
    for name in ("engines", "kernel_submodes"):
        raw[name] = tuple(raw[name])
    request = AnalysisRequest(**raw)
    entries = {}
    for key, row in value["entries"].items():
        row = paths(row, {"core_path", "manifest_path"})
        signature, digest = row.pop("_hash_stat"), row.pop("_sha256")
        for name in ("captured_runs", "expected_segments"):
            if row[name] is not None:
                row[name] = [tuple(span) for span in row[name]]
        entry = CoreProcessEntry(**row)
        entry._hash_stat = tuple(signature) if signature is not None else None
        entry._sha256 = digest
        entries[key] = entry
    return context, entries, request
