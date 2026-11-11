"""Runtime correlation bridge for linking KernelDump evidence with user-space Core (CPython, Native C/C++/Rust, Go) analyzers."""
from .bridge import KernelRuntimeBridge, build_runtime_bridge_bundle

__all__ = ['KernelRuntimeBridge', 'build_runtime_bridge_bundle']
