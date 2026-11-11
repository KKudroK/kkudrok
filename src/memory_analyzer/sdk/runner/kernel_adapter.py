import os
import sys
from pathlib import Path

from ..contracts import EngineResult
from ..storage.indexer import index_kernel
from ..util import atomic_json, load_json, now
from .process_control import spawn, wait


class KernelAdapter:
    name = "kernel"

    def run(self, context, memory, request):
        started = now()
        out = Path(request.output_dir).resolve()
        config = out / "details/kernel_request.json"
        core_dirs = list(dict.fromkeys(str(t.core_path.parent) for t in context.processes.values()))
        atomic_json(
            config,
            {
                "output_dir": str(out),
                "kernel_dump_dir": str(context.kernel_dump_dir),
                "isf_path": str(context.isf_path),
                "poddump_manifests": list(dict.fromkeys(str(t.manifest_path) for t in context.processes.values())),
                "poddump_core_dirs": core_dirs,
                "pids": [p.host_pid for p in context.processes.values()],
                "kernel_submodes": request.kernel_submodes,
            },
        )
        env = dict(os.environ)
        # Derive the installed/source package root; never depend on sibling repos.
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[3])
        env["PYTHONUTF8"] = "1"
        env["KERNEL_ANALYZER_CACHE_DIR"] = str(out / "cache")
        (out / "logs").mkdir(exist_ok=True)
        with (out / "logs/kernel_worker.log").open("wb") as log:
            process = spawn(
                [sys.executable, "-m", "memory_analyzer.sdk.runner.kernel_worker", str(config)],
                stdout=log,
                stderr=log,
                env=env,
                cwd=out,
                owner_ready=out / "cache/kernel_owner_ready.json",
            )
            seen = None

            def poll():
                nonlocal seen
                path = out / "cache/kernel_progress.json"
                if path.is_file():
                    event = load_json(path)
                    if event != seen:
                        memory.report_progress(stage="engine_progress", detail=event)
                        seen = event

            code = wait(process, memory, request.timeout_seconds, poll)
        manifest = out / "details/kernel_worker_result.json"
        if code != 0 or not manifest.is_file():
            return EngineResult(
                "kernel",
                "failed",
                started,
                now(),
                errors=(
                    {
                        "code": "kernel_worker_failed",
                        "message": f"커널 분석 작업 실패 (exit={code}). logs/kernel_worker.log를 확인하세요.",
                    },
                ),
            )
        data = load_json(manifest)
        states = [m["status"] for m in data["modules"].values()]
        status = (
            "failed"
            if not states or all(s == "failed" for s in states)
            else "partial"
            if any(s != "complete" for s in states)
            else "complete"
        )
        errors = tuple(
            {
                "code": "kernel_module_" + name,
                "message": str(m.get("error", m.get("errors", "하위 분석 일부 실패"))),
                "module": name,
                "status": m["status"],
            }
            for name, m in data["modules"].items()
            if m["status"] == "failed"
        )
        warnings = tuple(
            {"code": "kernel_module_partial", "message": f"{name}의 일부 자료만 확보했습니다.", "module": name}
            for name, m in data["modules"].items()
            if m["status"] == "partial"
        )
        records = index_kernel(out, context, data["reports"], request.clock_ticks)
        # Only completed kernel-owned roots and immutable common inputs. Runtime
        # workers may still be writing in details/runtime at this point.
        paths = [out / "details" / name for name in (
            "context.json", "core_metadata.json", "request.json", "translation.json", "kernel_worker_result.json",
        )]
        for name in ("kernel", "kernel_forensics"):
            paths.extend((out / "details" / name).rglob("*"))
        artifacts = {
            p.relative_to(out).as_posix(): p
            for p in paths
            if p.is_file() and "cache" not in p.parts and p != config and p.name != "result.json.tmp"
        }
        return EngineResult("kernel", status, started, now(), records, artifacts, errors, warnings)
