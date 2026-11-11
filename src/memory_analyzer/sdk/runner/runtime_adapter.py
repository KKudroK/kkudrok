"""The built-in Go analyzer occupies kkudrok's existing runtime slot."""

from .process_adapter import ProcessAdapter


class RuntimeAdapter(ProcessAdapter):
    def __init__(self):
        super().__init__("runtime", "memory_analyzer.sdk.integrations.go_runtime.adapter:GoAdapter")
