"""Immutable input facts. Every address interval is [start, end)."""
from dataclasses import dataclass, field, fields
from typing import Mapping


@dataclass(frozen=True)
class CapturedRange:
    start: int
    end: int
    file_offset: int
    flags: int


@dataclass(frozen=True)
class MemoryMapping:
    start: int
    end: int
    flags: int
    path: str
    selected: bool
    is_shared: bool
    is_file_backed: bool
    reason: str

    @property
    def readable(self):
        return bool(self.flags & 4)

    @property
    def writable(self):
        return bool(self.flags & 2)

    @property
    def executable(self):
        return bool(self.flags & 1)


@dataclass(frozen=True)
class MemoryGap:
    start: int
    end: int
    reason: str
    errno: int | None = None


@dataclass(frozen=True)
class MemoryFragment:
    address: int
    data: bytes
    file_offset: int


@dataclass(frozen=True)
class ReadResult:
    address: int
    size: int
    fragments: tuple[MemoryFragment, ...]
    gaps: tuple[MemoryGap, ...]

    @property
    def complete(self):
        return not self.gaps

    @property
    def status(self):
        return 'complete' if self.complete else ('partial' if self.fragments else 'unavailable')

    def to_dict(self):
        return {
            'address': self.address, 'size': self.size, 'status': self.status,
            'fragments': [dict(address=f.address, file_offset=f.file_offset,
                               size=len(f.data), hex=f.data.hex()) for f in self.fragments],
            'gaps': [dict(start=g.start, end=g.end, reason=g.reason, errno=g.errno)
                     for g in self.gaps],
        }


@dataclass(frozen=True)
class Note:
    owner: bytes
    kind: int
    data: bytes


@dataclass(frozen=True)
class ThreadContext:
    tid: int
    registers: Mapping[str, int]
    fp_registers: bytes | None
    xstate: bytes | None


@dataclass(frozen=True)
class FileMapping:
    start: int
    end: int
    file_offset: int
    path_bytes: bytes

    @property
    def path(self):
        # Manifest uses lossy UTF-8; keep path_bytes for exact forensic identity.
        return self.path_bytes.decode('utf-8', errors='replace')


@dataclass(frozen=True)
class InputLimits:
    max_read_bytes: int = 16 << 20
    scan_chunk_bytes: int = 1 << 20
    max_scan_bytes: int = 512 << 20
    max_candidates: int = 256
    max_blob_bytes: int = 1 << 20
    max_decode_bytes: int = 16 << 20
    max_version_bytes: int = 128
    max_images: int = 256
    max_image_program_headers: int = 1024
    max_elf_metadata_bytes: int = 64 << 20
    max_note_bytes: int = 64 << 20
    max_manifest_bytes: int = 64 << 20

    def __post_init__(self):
        bounded_bytes = {'max_read_bytes', 'scan_chunk_bytes', 'max_blob_bytes',
                         'max_elf_metadata_bytes', 'max_note_bytes', 'max_manifest_bytes'}
        counts = {'max_candidates', 'max_images', 'max_image_program_headers'}
        for item in fields(self):
            value = getattr(self, item.name)
            maximum = (256 << 20) if item.name in bounded_bytes else (1 << 64) - 1
            if item.name in counts:
                maximum = 1 << 20
            if type(value) is not int or not 0 < value <= maximum:
                raise ValueError(f'{item.name} must be an integer in 1..{maximum}')


@dataclass(frozen=True)
class CaptureInfo:
    identity: Mapping
    architecture: str
    executable: str | None
    timebase: object
    interval: Mapping
    clock_correlation: object
    collection: Mapping
    manifest_sha256: str
    capture_complete: bool
    process_status: str
    core_hash_status: str = 'not_computed'
    core_sha256: str | None = None
    input_changed: bool = False


@dataclass(frozen=True)
class ImageLoad:
    start: int
    end: int
    file_offset: int
    flags: int


@dataclass(frozen=True)
class ImageRecord:
    image_id: str
    header_va: int
    load_bias: int
    path: str
    raw_path: bytes
    load_ranges: tuple[ImageLoad, ...]
    phdr_va: int
    phnum: int
    phent: int
    entry: int
    main_basis: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanRange:
    start: int
    end: int
    image_id: str | None
    purpose: str


@dataclass(frozen=True)
class ImageReport:
    images: tuple[ImageRecord, ...] = ()
    main_image_id: str | None = None
    main_status: str = 'unbound'
    main_search_ranges: tuple[ScanRange, ...] = ()
    search_coverage: tuple[MemoryGap, ...] = ()
    issues: tuple[str, ...] = ()
    inventory_complete: bool = True
    unresolved_headers: tuple[int, ...] = ()


@dataclass(frozen=True)
class EvidenceRange:
    address: int
    size: int
    file_offset: int
    role: str


@dataclass(frozen=True)
class BuildInfoCandidate:
    address: int
    image_id: str | None = None
    raw_version: str | None = None
    release: str | None = None
    experiment_suffix: str | None = None
    experiment_consistency: str = 'not_comparable'
    version_status: str = 'unavailable'
    settings_status: str = 'unavailable'
    settings: tuple[tuple[str, str], ...] = ()
    evidence: tuple[EvidenceRange, ...] = ()
    issues: tuple[str, ...] = ()
    version_end: int | None = None
    settings_text: str | None = None
    settings_image_id: str | None = None


@dataclass(frozen=True)
class ScanUsage:
    scan_bytes: int = 0
    decode_bytes: int = 0
    candidates: int = 0


@dataclass(frozen=True)
class BuildInfoReport:
    candidates: tuple[BuildInfoCandidate, ...] = ()
    scan_complete: bool = False
    main_scan_complete: bool = False
    main_search_coverage_complete: bool = False
    usage: ScanUsage = field(default_factory=ScanUsage)
    unscanned_ranges: tuple[ScanRange, ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class RoutingDecision:
    status: str
    backend_key: str | None = None
    layout_key: str | None = None
    image_id: str | None = None
    version: str | None = None
    candidate_addresses: tuple[int, ...] = ()
    reasons: tuple[str, ...] = ()
    metadata_validation: str = 'not_run'
    runtime_validation: str = 'not_run'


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
    buildinfo: BuildInfoReport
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
        issues = [*memory.warnings, *self.images.issues, *self.buildinfo.issues]
        if memory.capture.input_changed:
            issues.append('input_changed')
        return dict(schema_version=1, analysis_executed=False, capture=capture, images=images,
                    buildinfo=_json_value(self.buildinfo), routing=_json_value(self.routing),
                    usage=_json_value(self.buildinfo.usage), issues=issues)
