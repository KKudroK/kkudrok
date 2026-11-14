"""Launch an explicitly registered module without importing it in the CLI."""

import os
import sys
from dataclasses import replace
from pathlib import Path

from ..util import SDKError, atomic_json, now
from .process_control import spawn, wait
from .worker_protocol import encode_inputs, read_result


class ProcessAdapter:
    def __init__(self, name, factory):
        module, separator, attribute = factory.partition(":")
        if not separator or not all(p.isidentifier() for p in module.split(".")) or not attribute.isidentifier():
            raise SDKError("invalid_adapter_factory", "Use an importable module:factory")
        self.name, self.factory = name, factory

    def run(self, context, memory, request):
        return self._execute(context, memory, request, "analyze")

    def link_results(self, context, memory, request):
        return self._execute(context, memory, request, "link")

    def _execute(self, context, memory, request, phase):
        out = Path(request.output_dir)
        directory = out / "cache/jobs" / self.name / phase
        directory.mkdir(parents=True)
        artifact_root = out / "details" / self.name
        artifact_root.mkdir(parents=True, exist_ok=True)
        config = encode_inputs(context, memory.core.source_entries, replace(request, output_dir=artifact_root))
        config.update(factory=self.factory, engine=self.name, phase=phase, bundle_dir=str(out),
                      started_at=now())
        atomic_json(directory / "request.json", config)
        env = dict(os.environ)
        roots = [str(Path(__file__).resolve().parents[3]), *[p for p in sys.path if p]]
        env.update(PYTHONPATH=os.pathsep.join(dict.fromkeys(roots)), PYTHONUTF8="1")
        (out / "logs").mkdir(exist_ok=True)
        from ..util import load_json

        with (out / "logs" / f"{self.name}_{phase}_worker.log").open("wb") as log:
            process = spawn([sys.executable, "-m", "memory_analyzer.sdk.runner.engine_worker",
                             str(directory / "request.json")], stdout=log, stderr=log, env=env, cwd=out,
                            owner_ready=directory / "owner_ready.json")
            seen_targets = {}
            progress_dir = directory / "progress_targets"

            def poll():
                if (directory / "translation_needed.json").is_file() and not (directory / "translation.json").exists():
                    future = memory.kernel_future()
                    if future.done():
                        try:
                            atomic_json(directory / "translation.json", {"config": future.result()})
                        except Exception as exc:  # noqa: BLE001 -- analyzer boundary; failure and traceback remain visible
                            atomic_json(directory / "translation.json", {
                                "error": {"code": getattr(exc, "code", "kernel_preparation_failed"), "message": str(exc)},
                            })
                if phase == "analyze" and progress_dir.is_dir():
                    for pfile in sorted(progress_dir.glob("*.json")):
                        if pfile.name.startswith("."):
                            continue
                        try:
                            event = load_json(pfile)
                        except (OSError, ValueError, SDKError):
                            continue
                        if not isinstance(event, dict):
                            continue
                        if event != seen_targets.get(pfile.name):
                            seen_targets[pfile.name] = event
                            payload = dict(event)
                            ev_stage = payload.pop("stage", "engine_progress")
                            memory.report_progress(stage=ev_stage, **payload)

            code = wait(process, memory, request.timeout_seconds, poll)
            poll()
        if code != 0 or not (directory / "result.json").is_file():
            raise SDKError("engine_worker_failed", f"{self.name} worker exited without a complete result (exit={code})")
        return read_result(directory, artifact_root)
