"""Run one native (C/C++) session for a validated PodDump target inside the worker."""

from go_runtime_analyzer.memory_input import InputChangedError
from native_runtime_analyzer.runtime_analyzer import VERSION, analyze

from ...engine_contracts import Capability
from ...runner.worker_protocol import spool_batches
from ...util import SDKError
from ..target_backend import TargetOutcome, availability, failed_outcome
from .projection import iter_target_batches


def check_input(target, prepared, runtime):
    """The analyzer must have read the same process and bytes that the SDK validated."""
    capture = prepared.memory.capture
    if (capture.identity["pid"], capture.identity["starttime"]) != (target.host_pid, target.starttime_ticks):
        raise SDKError("wrong_target_input", f"{runtime} input identity differs from validated SDK target")
    if capture.core_sha256 is not None and not str(target.core_sha256).startswith("stat:") and capture.core_sha256 != target.core_sha256:
        raise InputChangedError(f"{runtime} core differs from the validated SDK input")


class NativeBackend:
    runtime = "native"

    def analyze_target(self, target, folder, identity=None):
        capabilities, spools = [], []

        def ready(prepared, metadata, state, code, artifacts):
            check_input(target, prepared, "Native")
            decoded = sum(bool(f.instructions) for f in code.functions)
            frames = sum(len(t["frames"]) for t in state["threads"])
            objects = len(state["cpp_objects"]) + len(state.get("heap_blocks", ()))
            heap = state.get("heap") or {}
            objects_status = "unsupported" if (heap.get("foreign_heap") and not objects) else "complete"
            for feature, count, status, issues in (
                ("code", decoded, code.status, code.issues),
                ("objects", objects, objects_status, heap.get("issues", ())),
                ("frames", frames, state["status"], state["issues"]),
                ("types", len(state["cpp_objects"]), objects_status, ()),
            ):
                capabilities.append(Capability(feature, availability(status, count, issues), target.target_id))
            # C and C++ have no goroutines; threads are shown under frames.
            capabilities.append(Capability("goroutines", "unsupported", target.target_id))
            spools.append(spool_batches(folder / "_delivery", iter_target_batches(
                target, prepared, metadata, state, code, artifacts, detail_dir=folder, identity=identity,
                version=VERSION,
            )))

        try:
            report = analyze(target.core_path, target.manifest_path, folder, hash_core=False, reports_ready=ready)
        except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
            return failed_outcome(target, exc, folder, "native")
        return TargetOutcome(
            report.status, capabilities, spools[0],
            {f"{target.target_id}/{path.name}": path for path in sorted(folder.glob("*.json"))},
            [{"code": "native_analysis_incomplete", "target_id": target.target_id, "message": issue}
             for issue in report.issues[:64]])
