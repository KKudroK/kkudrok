"""The built-in runtime engine occupies kkudrok's runtime slot.

It identifies each target (Go, Rust or native C/C++) and runs that analyzer.
"""

from .process_adapter import ProcessAdapter


class RuntimeAdapter(ProcessAdapter):
    def __init__(self):
        super().__init__("runtime", "memory_analyzer.sdk.integrations.dispatch:RuntimeDispatchAdapter")
