import json
from dataclasses import replace

import pytest

from memory_analyzer.sdk.ingest.context import build_target_context
from memory_analyzer.sdk.ingest.validate import validate_request
from memory_analyzer.sdk.util import SDKError, load_json


def mutate(path, fn):
    data = json.loads(path.read_text(encoding="utf-8"))
    fn(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_real_contract_and_separate_times(inputs):
    c, case, entries = build_target_context(inputs)
    try:
        assert list(c.processes) == ["42:7"]
        assert c.kernel_capture_started_at == "100"
        assert entries["42:7"].begin_ns == 300
        assert len(c.inputs) == 6
    finally:
        case.close()


@pytest.mark.parametrize("field,value", [("node", "other-node"), ("boot_id", "other-boot")])
def test_wrong_capture_identity_rejected(inputs, field, value):
    mutate(inputs.poddump_manifests[0], lambda d: d.update({field: value}))
    with pytest.raises(SDKError, match="노드 또는 부팅"):
        build_target_context(inputs)


def test_core_hash_mismatch(inputs):
    path = inputs.poddump_core_dirs[0] / "42_7.core"
    with path.open("r+b") as stream:
        stream.seek(4096)
        stream.write(b"X")
    with pytest.raises(RuntimeError, match="SHA-256"):
        build_target_context(inputs)


def test_lime_hash_mismatch(inputs):
    path = inputs.kernel_dump_dir / "memory.lime"
    with path.open("r+b") as stream:
        stream.seek(32)
        stream.write(b"X")
    with pytest.raises(Exception, match="SHA256"):
        build_target_context(inputs)


def test_original_has_no_hash_is_not_fake_verified(inputs):
    mutate(inputs.poddump_manifests[0], lambda d: d["processes"][0]["details"].pop("core_sha256"))
    c, case, _ = build_target_context(inputs)
    try:
        assert c.warnings[0]["code"] == "acquisition_core_hash_absent"
    finally:
        case.close()


@pytest.mark.parametrize("name", ["../42_7.core", "C:/42_7.core", "other.core"])
def test_manifest_path_escape(inputs, name):
    mutate(inputs.poddump_manifests[0], lambda d: d["processes"][0].update(file=name))
    with pytest.raises(SDKError, match="파일명"):
        build_target_context(inputs)


def test_duplicate_generations(inputs):
    mutate(inputs.poddump_manifests[0], lambda d: d["processes"].append(d["processes"][0].copy()))
    with pytest.raises(SDKError, match="여러 개"):
        build_target_context(inputs)


def test_coverage_offset_mismatch(inputs):
    mutate(
        inputs.poddump_manifests[0],
        lambda d: d["processes"][0]["details"]["coverage"]["captured_runs"][0].update(file_offset=4097),
    )
    with pytest.raises(RuntimeError, match="PT_LOAD"):
        build_target_context(inputs)


def test_output_cannot_overwrite_or_enter_input(inputs):
    with pytest.raises(SDKError, match="입력 폴더 밖"):
        validate_request(replace(inputs, output_dir=inputs.kernel_dump_dir / "out"))
    inputs.output_dir.mkdir()
    with pytest.raises(SDKError, match="이미"):
        validate_request(inputs)


def test_duplicate_json_fields_rejected(tmp_path):
    p = tmp_path / "duplicate.json"
    p.write_text('{"a":1,"a":2}')
    with pytest.raises(SDKError, match="중복"):
        load_json(p)


def test_relocated_core_retains_manifest_identity(inputs, tmp_path):
    from memory_analyzer.sdk.memory.elf_backend import CoreIndex

    root = tmp_path / "relocated"
    root.mkdir()
    (inputs.poddump_core_dirs[0] / "42_7.core").rename(root / "42_7.core")
    req = replace(inputs, poddump_core_dirs=(root,))
    c, case, _ = build_target_context(req)
    try:
        assert c.processes["42:7"].core_path == root / "42_7.core"
        index = CoreIndex.from_paths(
            [root, inputs.poddump_manifests[0]], case_dir=inputs.kernel_dump_dir, auto_discover_sibling=False
        )
        assert len(index.by_pid[42]) == 1
        assert index.by_pid[42][0].manifest_path == inputs.poddump_manifests[0]
        assert index.by_pid[42][0].expected_sha256 is not None
    finally:
        case.close()


@pytest.mark.parametrize("relocate", ["isf", "manifest", "both"])
def test_input_files_in_working_root_allow_sibling_outputs(inputs, registry, tmp_path, relocate):
    from memory_analyzer.sdk import analyze
    from memory_analyzer.sdk.util import sha256

    req = inputs
    if relocate in ("isf", "both"):
        path = tmp_path / "isf.json"
        path.write_bytes(inputs.isf_path.read_bytes())
        req = replace(req, isf_path=path)
    if relocate in ("manifest", "both"):
        path = tmp_path / "manifest.json"
        path.write_bytes(inputs.poddump_manifests[0].read_bytes())
        req = replace(req, poddump_manifests=(path,))
    req = replace(req, output_dir=tmp_path / "outputs/run1")
    paths = [req.isf_path, *req.poddump_manifests]
    before = {p: sha256(p) for p in paths}
    result = analyze(req, registry=registry)
    assert result.post_analysis_hash_verified and result.status == "partial"
    assert before == {p: sha256(p) for p in paths}


@pytest.mark.parametrize("kind", ["isf_directory", "core_directory", "manifest_file", "isf_file"])
def test_protected_input_paths_are_still_rejected(inputs, kind):
    if kind == "isf_directory":
        req = replace(inputs, isf_path=inputs.isf_path.parent, output_dir=inputs.isf_path.parent / "out")
    elif kind == "core_directory":
        req = replace(inputs, output_dir=inputs.poddump_core_dirs[0] / "out")
    else:
        req = replace(inputs, output_dir=inputs.isf_path if kind == "isf_file" else inputs.poddump_manifests[0])
    with pytest.raises(SDKError) as error:
        validate_request(req)
    assert error.value.code == "output_inside_input"
