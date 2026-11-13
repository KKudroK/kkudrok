"""Input records and limits
"""
from dataclasses import dataclass, field, fields
from typing import Mapping
# Core, manifest and image records are the same facts for every runtime, so they
# come from the shared PodDump input layer. Only Rust evidence is defined here.
from go_runtime_analyzer.memory_input.models import (
    CaptureInfo, CapturedRange, EvidenceRange, FileMapping, ImageLoad,
    ImageRecord, ImageReport, InputLimits, MemoryFragment, MemoryGap,
    MemoryMapping, Note, ReadResult, RoutingDecision, ScanRange,
    ScanUsage, ThreadContext)


@dataclass(frozen=True)
class ToolchainCandidate:
    """One rustc commit hash observed in captured image bytes (std source paths)."""
    commit_hash: str
    image_id: str | None = None
    release: str | None = None
    release_status: str = 'unregistered'
    occurrences: int = 0
    evidence: tuple[EvidenceRange, ...] = ()


@dataclass(frozen=True)
class CrateObservation:
    """A dependency source path; observation of compiled-in panic locations, not a lockfile."""
    name: str
    version: str
    source: str
    image_id: str | None = None
    registry: str | None = None
    occurrences: int = 0
    evidence: tuple[EvidenceRange, ...] = ()


@dataclass(frozen=True)
class RustMarker:
    marker: str
    image_id: str | None
    occurrences: int
    first_address: int


@dataclass(frozen=True)
class LibcEvidence:
    family: str
    basis: tuple[str, ...] = ()


@dataclass(frozen=True)
class RustEvidenceReport:
    toolchains: tuple[ToolchainCandidate, ...] = ()
    crates: tuple[CrateObservation, ...] = ()
    markers: tuple[RustMarker, ...] = ()
    libc: LibcEvidence = field(default_factory=lambda: LibcEvidence('not_assessed'))
    scan_complete: bool = False
    main_scan_complete: bool = False
    main_search_coverage_complete: bool = False
    usage: ScanUsage = field(default_factory=ScanUsage)
    unscanned_ranges: tuple[ScanRange, ...] = ()
    issues: tuple[str, ...] = ()


def _json_value(value):
    """Serialize report metadata; raw core/notes/fragments are never passed here."""
    if hasattr(value, '__dataclass_fields__'):
        return {f.name: _json_value(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, Mapping):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


@dataclass(frozen=True)
class PreparedInput:
    memory: 'ProcessMemory'
    images: ImageReport
    rustinfo: RustEvidenceReport
    routing: RoutingDecision

    def to_dict(self) -> dict:
        memory = self.memory
        capture = _json_value(memory.capture)
        capture.update(core=str(memory._core.path), manifest=str(memory._manifest_path),
            identity_validation='manifest filename/starttime + ELF PID/TIDs; no independent ELF starttime',
            hash_scope='current input bytes; not a collection-time integrity proof',
            mappings=_json_value(memory.mappings), captured_ranges=_json_value(memory.captured_ranges),
            threads=[dict(tid=t.tid, registers=dict(t.registers), fp_bytes=len(t.fp_registers or b''),
                          xstate_bytes=len(t.xstate or b'')) for t in memory.threads],
            file_mappings=[dict(start=m.start, end=m.end, file_offset=m.file_offset,
                                path=m.path, raw_path_hex=m.path_bytes.hex()) for m in memory.file_mappings],
            auxv=dict(memory.auxv), notes=[dict(owner_hex=n.owner.hex(), kind=n.kind, size=len(n.data))
                                         for n in memory.notes])
        images = _json_value(self.images)
        for image in images['images']:
            image['raw_path_hex'] = image.pop('raw_path')
        issues = [*memory.warnings, *self.images.issues, *self.rustinfo.issues]
        if memory.capture.input_changed:
            issues.append('input_changed')
        return dict(schema_version=1, analysis_executed=False, capture=capture, images=images,
                    rustinfo=_json_value(self.rustinfo), routing=_json_value(self.routing),
                    usage=_json_value(self.rustinfo.usage), issues=issues)
