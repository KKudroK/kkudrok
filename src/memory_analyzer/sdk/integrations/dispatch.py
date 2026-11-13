"""The runtime engine: identify each PodDump target and run the analyzer for its runtime.

One Pod often holds different programs (a Go service, a Rust sidecar, a C
helper). Each target is identified on its own and analyzed by one backend. A
failure in one target is recorded for that target and the others continue.
"""

from ..util import SDKError, now
from .go_runtime.adapter import GoBackend
from .identify import identify_runtime
from .native_runtime.adapter import NativeBackend
from .rust_runtime.adapter import RustBackend
from .target_backend import failed_outcome, join_outcomes


class RuntimeDispatchAdapter:
    name = "runtime"

    def __init__(self):
        self.backends = {backend.runtime: backend for backend in (GoBackend(), RustBackend(), NativeBackend())}

    def run(self, context, memory, request):
        started = now()
        outcomes = []
        for target in context.processes.values():
            folder = request.output_dir / f"p{target.host_pid}_s{target.starttime_ticks}"
            if folder.exists():
                raise SDKError("output_exists", f"Runtime target output already exists: {folder}")
            try:
                identity = identify_runtime(target)
            except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
                outcomes.append(failed_outcome(target, exc, None, "runtime_identification"))
                continue
            outcome = self.backends[identity["kind"]].analyze_target(target, folder, identity)
            # A failure record names the analyzer that ran, so "failed" is not read as "not Go".
            outcome.errors = [{**error, "runtime": identity["kind"]} for error in outcome.errors]
            outcomes.append(outcome)
        return join_outcomes(self.name, started, outcomes)
