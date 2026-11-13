"""Run one CPython session for a validated PodDump target inside the worker."""

from __future__ import annotations

from cpython_runtime_analyzer import VERSION, analyze

from ...engine_contracts import Capability
from ...runner.worker_protocol import spool_batches
from ..target_backend import TargetOutcome, availability, failed_outcome
from .projection import iter_target_batches


class CPythonBackend:
    runtime = "cpython"

    def analyze_target(self, target, folder, identity=None):
        capabilities, spools = [], []

        def ready(prepared, ident_doc, state_doc, code_doc, artifacts_doc):
            capture = prepared.memory.capture
            if (capture.identity.get("pid"), capture.identity.get("starttime")) != (
                target.host_pid,
                target.starttime_ticks,
            ):
                raise RuntimeError("CPython input identity differs from validated SDK target")
            decoded = len(code_doc.get("functions", ()))
            frames = sum(len(t.get("frames", ())) for t in state_doc.get("threads", ()))
            objects = len(state_doc.get("objects", ()))
            types_count = len({o.get("type") for o in state_doc.get("objects", ()) if o.get("type")})
            status = ident_doc.get("status", "partial")
            issues = tuple(ident_doc.get("issues", ()))
            for feature, count in (
                ("code", decoded),
                ("objects", objects),
                ("frames", frames),
                ("types", types_count),
            ):
                capabilities.append(Capability(feature, availability(status, count, issues), target.target_id))
            capabilities.append(Capability("goroutines", "unsupported", target.target_id))
            spools.append(
                spool_batches(
                    folder / "_delivery",
                    iter_target_batches(
                        target,
                        ident_doc,
                        state_doc,
                        code_doc,
                        artifacts_doc,
                        detail_dir=folder,
                        identity=identity,
                        version=VERSION,
                    ),
                )
            )

        try:
            report = analyze(target.core_path, target.manifest_path, folder, hash_core=False, reports_ready=ready)
        except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
            return failed_outcome(target, exc, folder, "cpython")
        return TargetOutcome(
            report["status"],
            capabilities,
            spools[0],
            {f"{target.target_id}/{path.name}": path for path in sorted(folder.glob("*.json"))},
            [
                {"code": "cpython_analysis_incomplete", "target_id": target.target_id, "message": issue}
                for issue in report.get("issues", ())[:64]
            ],
        )
