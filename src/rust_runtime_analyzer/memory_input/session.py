"""Input session
"""
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from rust_runtime_analyzer.memory_input.errors import InputChangedError
from rust_runtime_analyzer.memory_input.models import ImageReport, InputLimits, PreparedInput, RustEvidenceReport
from go_runtime_analyzer.memory_input.memory import ProcessMemory
from go_runtime_analyzer.memory_input.images import discover_images
from rust_runtime_analyzer.memory_input.toolchain import scan_rust_evidence
from rust_runtime_analyzer.memory_input.routing import select_backend


@contextmanager
def prepare_input(core: Path, manifest: Path, *, limits: InputLimits | None = None,
                  hash_core: bool = False) -> Iterator[PreparedInput]:
    """Keep memory open for the caller; always close it on failure or context exit."""
    limits = limits or InputLimits()
    with ProcessMemory.open(core, manifest, limits=limits) as memory:
        images, rust = ImageReport(), RustEvidenceReport()
        try:
            memory.verify_unchanged()
            images = discover_images(memory, limits)
            rust = scan_rust_evidence(memory, images, limits=limits)
            memory.verify_unchanged()
            if hash_core:
                memory.compute_core_hash()
                memory.verify_unchanged()
        except InputChangedError:
            # The reader records input_changed; keep earlier observations and
            # let the pure selector withhold a backend.
            pass
        routing = select_backend(memory.capture, images, rust)
        yield PreparedInput(memory, images, rust, routing)
        # Validate the entire analysis session, including reads after preparation.
        memory.verify_unchanged()
