"""Read-only PodDump input. Version routing does not execute runtime analysis."""
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .errors import InputChangedError, InputFormatError, MemoryReadError
from .memory import ProcessMemory
from .models import (BuildInfoCandidate, BuildInfoReport, CaptureInfo, CapturedRange,
                     FileMapping, ImageRecord, ImageReport, InputLimits, MemoryFragment,
                     MemoryGap, MemoryMapping, Note, PreparedInput, ReadResult,
                     RoutingDecision, ScanRange, ThreadContext)
from .images import discover_images, build_scan_ranges
from .buildinfo import scan_buildinfo
from .routing import select_backend


@contextmanager
def prepare_input(core: Path, manifest: Path, *, limits: InputLimits | None = None,
                  hash_core: bool = False) -> Iterator[PreparedInput]:
    """Keep memory open for the caller; always close it on failure or context exit."""
    limits = limits or InputLimits()
    with ProcessMemory.open(core, manifest, limits=limits) as memory:
        images, builds = ImageReport(), BuildInfoReport()
        try:
            memory.verify_unchanged()
            images = discover_images(memory, limits)
            builds = scan_buildinfo(memory, images, limits=limits)
            memory.verify_unchanged()
            if hash_core:
                memory.compute_core_hash()
                memory.verify_unchanged()
        except InputChangedError:
            # The reader records input_changed; preserve any observations made
            # before the mutation and let the pure selector withhold a backend.
            pass
        routing = select_backend(memory.capture, images, builds)
        yield PreparedInput(memory, images, builds, routing)
