"""Explicit new evidence read; deliberately separate from saved-result queries."""

from pathlib import Path
from uuid import uuid4

from ..contracts import AnalysisRequest
from ..ingest.context import build_target_context
from ..query.reader import ResultReader
from ..storage.writer import StorageWriter
from ..util import SDKError, atomic_json, sha256
from .read_api import MemoryRouter


def read_memory(output_dir, request):
    out = Path(output_dir).resolve(strict=True)
    if (out / ".run.lock").exists():
        raise SDKError("run_in_progress", "분석이 실행 중입니다. 완료 후 추가 바이트를 읽으세요.")
    lock = out / ".read.lock"
    try:
        handle = lock.open("x")
    except FileExistsError as exc:
        raise SDKError("read_in_progress", "다른 추가 읽기가 진행 중입니다.") from exc
    case = None
    try:
        handle.close()
        with ResultReader(out) as reader:
            raw = reader.detail("details/request.json")
            old = {r["input_id"]: r["sha256"] for r in reader.conn.execute("SELECT input_id,sha256 FROM inputs")}
        for key in ("kernel_dump_dir", "isf_path", "output_dir"):
            raw[key] = Path(raw[key])
        raw["output_dir"] = out
        for key in ("poddump_manifests", "poddump_core_dirs"):
            raw[key] = tuple(Path(p) for p in raw[key])
        context, case, entries = build_target_context(AnalysisRequest(**raw))
        if {r.input_id: r.sha256 for r in context.inputs} != old:
            raise SDKError("different_original_input", "원래 분석에 쓴 입력과 현재 파일이 다릅니다.")
        with MemoryRouter(context, case, entries) as memory:
            if request.address_space in ("kernel_virtual", "user_virtual_via_kernel"):
                memory.prepare_kernel(out / "cache")
            response = memory.read(request)
        for r in context.inputs:
            if r.sha256.startswith("stat:"):
                st = r.file_path.stat()
                if f"stat:{st.st_size}:{st.st_mtime_ns}" != r.sha256:
                    raise SDKError("input_changed", "추가 읽기 중 입력이 바뀌었습니다. 읽은 값을 저장하지 않았습니다.")
            elif sha256(r.file_path) != r.sha256:
                raise SDKError("input_changed", "추가 읽기 중 입력이 바뀌었습니다. 읽은 값을 저장하지 않았습니다.")
        path = out / "details/memory_reads" / f"{uuid4().hex}.json"
        atomic_json(path, response)
        with StorageWriter(out) as writer, writer.conn:
            rel = writer.register_artifact(path, "memory_read")
            writer.insert_records(
                {
                    "memory_reads": [
                        {
                            "input_id": request.input_id,
                            "address_space": request.address_space,
                            "address": hex(request.address),
                            "length": request.length,
                            "status": response.status,
                            "detail_file": rel,
                        }
                    ]
                }
            )
        return response
    finally:
        if case:
            case.close()
        lock.unlink(missing_ok=True)
