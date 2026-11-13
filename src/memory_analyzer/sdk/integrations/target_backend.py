"""Shared shape of one runtime backend: analyze one validated PodDump target.

Go, Rust and native (C/C++) analysis differ in what they read, not in how the
result reaches storage. Each backend returns a TargetOutcome; the dispatcher
joins the outcomes of all targets into one EngineResult.
"""

import shutil
import traceback
from dataclasses import dataclass, field

from go_runtime_analyzer.memory_input import InputChangedError, InputFormatError

from ..contracts import EngineResult
from ..engine_contracts import Capability
from ..util import now

FEATURES = ("code", "objects", "goroutines", "frames", "types")


@dataclass
class TargetOutcome:
    status: str
    capabilities: list = field(default_factory=list)
    spool: object | None = None
    details: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    errors: list = field(default_factory=list)


def availability(status, count, issues=()):
    """Feature state for one target: a count above zero is always available."""
    if count:
        return "available"
    if any("budget" in str(issue) or "limit" in str(issue) for issue in issues):
        return "limit_reached"
    return {"unsupported": "unsupported", "failed": "failed", "not_run": "not_run",
            "unavailable": "not_captured", "invalid": "parse_error", "conflict": "parse_error",
            "partial": "not_captured"}.get(status, "no_match")


def failed_outcome(target, exc, folder, code_prefix):
    """Keep the traceback in the worker log and the failure in the result; peers continue."""
    traceback.print_exc()
    if folder is not None:
        shutil.rmtree(folder, ignore_errors=True)
    code = ("input_changed" if isinstance(exc, InputChangedError) else
            "parse_error" if isinstance(exc, InputFormatError) else
            "read_error" if isinstance(exc, OSError) else getattr(exc, "code", code_prefix + "_analysis_failed"))
    state = code if code in ("parse_error", "read_error") else "failed"
    return TargetOutcome(
        "failed", [Capability(feature, state, target.target_id) for feature in FEATURES],
        errors=[{"code": code, "target_id": target.target_id, "message": str(exc),
                 "error_type": type(exc).__name__}])


def join_outcomes(engine_name, started, outcomes):
    """One EngineResult for all targets; spooled batches are streamed and then removed."""
    spools = [o.spool for o in outcomes if o.spool is not None]

    def batches():
        try:
            for spool in spools:
                yield from spool
        finally:
            for spool in spools:
                shutil.rmtree(spool.directory, ignore_errors=True)

    states = {o.status for o in outcomes}
    status = next(iter(states)) if len(states) == 1 else "partial" if states else "unsupported"
    details = {}
    for outcome in outcomes:
        details.update(outcome.details)
    return EngineResult(
        engine_name, status, started, now(), detail_files=details,
        errors=tuple(e for o in outcomes for e in o.errors),
        warnings=tuple(w for o in outcomes for w in o.warnings), batches=batches(),
        capabilities=tuple(c for o in outcomes for c in o.capabilities))
