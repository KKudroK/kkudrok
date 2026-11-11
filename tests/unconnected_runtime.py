from memory_analyzer.sdk.contracts import EngineResult
from memory_analyzer.sdk.engine_contracts import Capability
from memory_analyzer.sdk.util import now


class UnconnectedRuntime:
    name = "runtime"

    def run(self, context, memory, request):
        stamp = now()
        return EngineResult(
            self.name,
            "unconnected",
            stamp,
            stamp,
            warnings=(
                {
                    "code": "runtime_pending_integration",
                    "message": "통합 런타임 분석기는 아직 연결하지 않았습니다. 런타임 종류·버전·고루틴을 분석하지 않았습니다.",
                    "target_count": len(context.processes),
                },
            ),
            capabilities=tuple(Capability(name, "unconnected") for name in
                               ("code", "objects", "goroutines", "frames", "types")),
        )
