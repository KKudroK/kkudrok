import re
from typing import Protocol

from ..util import SDKError


class AnalyzerAdapter(Protocol):
    name: str

    def run(self, context, memory, request): ...


class AnalyzerRegistry:
    def __init__(self):
        self._adapters = {}

    def register(self, adapter):
        if not isinstance(adapter.name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", adapter.name) or adapter.name in self._adapters:
            raise SDKError("duplicate_engine", "분석기 이름이 비었거나 이미 등록됐습니다.")
        self._adapters[adapter.name] = adapter

    def register_process(self, name, factory):
        from .process_adapter import ProcessAdapter

        self.register(ProcessAdapter(name, factory))

    def get(self, name):
        if name not in self._adapters:
            raise SDKError("unknown_engine", f"등록하지 않은 분석기입니다: {name}")
        return self._adapters[name]


def default_registry():
    from .kernel_adapter import KernelAdapter
    from .runtime_adapter import RuntimeAdapter

    registry = AnalyzerRegistry()
    registry.register(KernelAdapter())
    from importlib.metadata import entry_points

    installed = list(entry_points(group="kkudrok.analyzers", name="runtime"))
    if len(installed) > 1:
        raise SDKError("duplicate_engine", "Multiple installed runtime adapters")
    if installed:
        registry.register_process("runtime", installed[0].value)
    else:
        registry.register(RuntimeAdapter())
    return registry
