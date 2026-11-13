"""Honest unsupported outcome backend for identified managed runtimes without deep analyzers."""

from __future__ import annotations

from ..engine_contracts import Capability, EvidenceRecord, ResultBatch
from ..runner.worker_protocol import spool_batches
from .target_backend import FEATURES, TargetOutcome


class UnsupportedManagedBackend:
    """Records runtime identity and marks deep runtime features as unsupported without guessing."""

    def __init__(self, runtime_kind: str):
        self.runtime = runtime_kind

    def analyze_target(self, target, folder, identity=None):
        folder.mkdir(parents=True, exist_ok=True)
        ident_id = f"runtime:{target.core_input_id}:identity"
        payload = {
            "runtime": self.runtime,
            "version": (identity or {}).get("version"),
            "status": "unsupported",
            "routing": {"status": "unsupported", "reasons": (identity or {}).get("basis", [])},
            "identification": identity or {},
            "capture_status": target.capture_status,
            "issues": [f"Managed runtime '{self.runtime}' identified; deep memory analyzer is unsupported in this release"],
        }
        rec = EvidenceRecord(ident_id, "identity", payload, target.target_id, target.core_input_id, None, None)
        batch = ResultBatch(
            records=(rec,),
            tables={
                "target_observations": [
                    {"target_id": target.target_id, "section": "identity", "record_id": ident_id, "status": "unsupported"}
                ]
            },
        )
        spool = spool_batches(folder / "_delivery", [batch])
        caps = [Capability(feat, "unsupported", target.target_id) for feat in FEATURES]
        return TargetOutcome(
            "unsupported",
            caps,
            spool,
            warnings=[
                {
                    "code": "unsupported_runtime",
                    "target_id": target.target_id,
                    "runtime": self.runtime,
                    "message": payload["issues"][0],
                }
            ],
        )
