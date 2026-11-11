"""Run one native Go session per validated PodDump target inside the worker."""

import shutil
import traceback

from go_runtime_analyzer.memory_input import InputChangedError, InputFormatError
from go_runtime_analyzer.runtime_analyzer import analyze

from ...contracts import EngineResult
from ...engine_contracts import Capability
from ...runner.worker_protocol import spool_batches
from ...util import SDKError, now
from .projection import iter_target_batches

FEATURES = ("code", "objects", "goroutines", "frames", "types")


def availability(status, count, issues=()):
    if count:
        return "available"
    if any("budget" in str(issue) or "limit" in str(issue) for issue in issues):
        return "limit_reached"
    return {"unsupported": "unsupported", "failed": "failed", "not_run": "not_run",
            "unavailable": "not_captured", "invalid": "parse_error", "conflict": "parse_error",
            "partial": "not_captured"}.get(status, "no_match")


class GoAdapter:
    name = "runtime"

    def run(self, context, memory, request):
        started = now()
        details, spools, statuses, capabilities, errors, warnings = {}, [], [], [], [], []
        for target in context.processes.values():
            folder = request.output_dir / f"p{target.host_pid}_s{target.starttime_ticks}"
            if folder.exists():
                raise SDKError("output_exists", f"Go target output already exists: {folder}")
            target_capabilities = []
            target_status = []
            spool = None

            def ready(prepared, runtime, code, artifacts, *, target=target, folder=folder,
                      target_capabilities=target_capabilities, target_status=target_status):
                nonlocal spool
                capture = prepared.memory.capture
                if (capture.identity["pid"], capture.identity["starttime"]) != (target.host_pid, target.starttime_ticks):
                    raise SDKError("wrong_target_input", "Go input identity differs from validated SDK target")
                if capture.core_sha256 != target.core_sha256:
                    raise InputChangedError("Go core differs from the validated SDK input")
                counts = (len(code.functions), len(runtime.objects), len(runtime.goroutines.records),
                          sum(len(g.frames) for g in runtime.goroutines.records), len(runtime.types.records))
                native = (code.status, runtime.status, runtime.goroutines.status,
                          runtime.goroutines.status, runtime.types.status)
                for feature, count, status in zip(FEATURES, counts, native, strict=True):
                    if runtime.status == "unsupported" and feature != "code":
                        status = "unsupported"
                    target_capabilities.append(Capability(feature, availability(status, count, runtime.issues),
                                                          target.target_id))
                target_status.append("unsupported" if runtime.status == "unsupported" and not any(counts) else None)
                spool = spool_batches(folder / "_delivery", iter_target_batches(
                    target, prepared, runtime, code, artifacts, detail_dir=folder,
                ))

            try:
                report = analyze(target.core_path, target.manifest_path, folder,
                                 hash_core=True, reports_ready=ready)
                statuses.append(target_status[0] or report.status)
                capabilities.extend(target_capabilities)
                spools.append(spool)
                for path in sorted(folder.glob("*.json")):
                    details[f"{target.target_id}/{path.name}"] = path
                warnings.extend({"code": "go_analysis_incomplete", "target_id": target.target_id, "message": issue}
                                for issue in report.issues)
            except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
                traceback.print_exc()
                shutil.rmtree(folder, ignore_errors=True)
                statuses.append("failed")
                code = ("input_changed" if isinstance(exc, InputChangedError) else
                        "parse_error" if isinstance(exc, InputFormatError) else
                        "read_error" if isinstance(exc, OSError) else getattr(exc, "code", "go_analysis_failed"))
                errors.append({"code": code, "target_id": target.target_id, "message": str(exc),
                               "error_type": type(exc).__name__})
                state = code if code in ("parse_error", "read_error") else "failed"
                capabilities.extend(Capability(feature, state, target.target_id) for feature in FEATURES)

        def batches():
            try:
                for spool in spools:
                    yield from spool
            finally:
                for spool in spools:
                    shutil.rmtree(spool.directory, ignore_errors=True)

        states = set(statuses)
        status = next(iter(states)) if len(states) == 1 else "partial" if states else "unsupported"
        return EngineResult(self.name, status, started, now(), detail_files=details,
                            errors=tuple(errors), warnings=tuple(warnings), batches=batches(),
                            capabilities=tuple(capabilities))
