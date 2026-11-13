"""Run one native Go session per validated PodDump target inside the worker."""

from go_runtime_analyzer.memory_input import InputChangedError
from go_runtime_analyzer.runtime_analyzer import analyze

from ...engine_contracts import Capability
from ...runner.worker_protocol import spool_batches
from ...util import SDKError, now
from ..target_backend import FEATURES, TargetOutcome, availability, failed_outcome, join_outcomes
from .projection import iter_target_batches


class GoBackend:
    runtime = "go"

    def analyze_target(self, target, folder, identity=None):
        capabilities, state, spools = [], [], []

        def ready(prepared, runtime, code, artifacts):
            capture = prepared.memory.capture
            if (capture.identity["pid"], capture.identity["starttime"]) != (target.host_pid, target.starttime_ticks):
                raise SDKError("wrong_target_input", "Go input identity differs from validated SDK target")
            if capture.core_sha256 is not None and not str(target.core_sha256).startswith("stat:") and capture.core_sha256 != target.core_sha256:
                raise InputChangedError("Go core differs from the validated SDK input")
            counts = (len(code.functions), len(runtime.objects), len(runtime.goroutines.records),
                      sum(len(g.frames) for g in runtime.goroutines.records), len(runtime.types.records))
            native = (code.status, runtime.status, runtime.goroutines.status,
                      runtime.goroutines.status, runtime.types.status)
            for feature, count, status in zip(FEATURES, counts, native, strict=True):
                if runtime.status == "unsupported" and feature != "code":
                    status = "unsupported"
                capabilities.append(Capability(feature, availability(status, count, runtime.issues),
                                               target.target_id))
            state.append("unsupported" if runtime.status == "unsupported" and not any(counts) else None)
            spools.append(spool_batches(folder / "_delivery", iter_target_batches(
                target, prepared, runtime, code, artifacts, detail_dir=folder, identification=identity,
            )))

        try:
            report = analyze(target.core_path, target.manifest_path, folder,
                             hash_core=False, reports_ready=ready)
        except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
            return failed_outcome(target, exc, folder, "go")
        return TargetOutcome(
            state[0] or report.status, capabilities, spools[0],
            {f"{target.target_id}/{path.name}": path for path in sorted(folder.glob("*.json"))},
            [{"code": "go_analysis_incomplete", "target_id": target.target_id, "message": issue}
             for issue in report.issues])


class GoAdapter:
    """Go-only engine: every target is analyzed as Go. The default engine is the dispatcher."""

    name = "runtime"

    def run(self, context, memory, request):
        started = now()
        backend, outcomes = GoBackend(), []
        for target in context.processes.values():
            folder = request.output_dir / f"p{target.host_pid}_s{target.starttime_ticks}"
            if folder.exists():
                raise SDKError("output_exists", f"Go target output already exists: {folder}")
            outcomes.append(backend.analyze_target(target, folder))
        return join_outcomes(self.name, started, outcomes)
