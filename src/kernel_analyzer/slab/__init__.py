"""Kernel-memory SLAB dead-task, orphan namespace, and VFS residual recovery."""

from .scanner import main, scan_slab_recovery
from .vfs_residuals import CapturePolicySummary, inspect_capture_policy, scan_vfs_unlinked_and_tmpfs

__all__ = [
    'CapturePolicySummary',
    'inspect_capture_policy',
    'main',
    'scan_slab_recovery',
    'scan_vfs_unlinked_and_tmpfs',
]
