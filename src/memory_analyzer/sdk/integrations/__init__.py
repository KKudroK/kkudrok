"""Optional integration boundary. No tool or server is invoked automatically."""

from typing import Protocol

from ..contracts import EngineResult, TargetContext


class ExternalAnalyzer(Protocol):
    name: str

    def run_artifacts(self, context: TargetContext, artifacts: dict[str, str]) -> EngineResult: ...
