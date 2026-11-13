"""Run one Rust session for a validated PodDump target inside the worker."""

from rust_runtime_analyzer.runtime_analyzer import VERSION, analyze

from ...engine_contracts import Capability
from ...runner.worker_protocol import spool_batches
from ..native_runtime.adapter import check_input
from ..target_backend import TargetOutcome, availability, failed_outcome
from .projection import iter_target_batches


class RustBackend:
    runtime = "rust"

    def analyze_target(self, target, folder, identity=None):
        capabilities, spools = [], []

        def ready(prepared, metadata, runtime, code, artifacts):
            check_input(target, prepared, "Rust")
            decoded = sum(bool(f.instructions) for f in code.functions)
            frames = sum(len(t["frames"]) for t in runtime["threads"])
            objects = len(runtime["objects"]) + len(runtime["tasks"])
            types = len({o["type"] for o in runtime["objects"]}) + len(runtime["vtables"])
            for feature, count, status, issues in (
                ("code", decoded, code.status, code.issues),
                ("objects", objects, runtime["status"], runtime["issues"]),
                ("frames", frames, runtime["status"], runtime["issues"]),
                ("types", types, runtime["status"], runtime["issues"]),
            ):
                capabilities.append(Capability(feature, availability(status, count, issues), target.target_id))
            # Rust has no goroutines. OS threads are under frames; tokio tasks are under tasks and objects.
            capabilities.append(Capability("goroutines", "unsupported", target.target_id))
            capabilities.append(Capability(
                "tasks", "available" if runtime["tasks"] else "no_match", target.target_id))
            spools.append(spool_batches(folder / "_delivery", iter_target_batches(
                target, prepared, metadata, runtime, code, artifacts, detail_dir=folder, identity=identity,
                version=VERSION,
            )))

        try:
            report = analyze(target.core_path, target.manifest_path, folder, hash_core=False, reports_ready=ready)
        except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
            return failed_outcome(target, exc, folder, "rust")
        return TargetOutcome(
            report.status, capabilities, spools[0],
            {f"{target.target_id}/{path.name}": path for path in sorted(folder.glob("*.json"))},
            [{"code": "rust_analysis_incomplete", "target_id": target.target_id, "message": issue}
             for issue in report.issues[:64]])
