"""Runtime correlation bridge for linking KernelDump evidence with user-space Core (Go, Rust, Native C/C++) analyzers."""
from .bridge import KernelRuntimeBridge, build_runtime_bridge_bundle

__all__ = ['KernelRuntimeBridge', 'build_runtime_bridge_bundle']
