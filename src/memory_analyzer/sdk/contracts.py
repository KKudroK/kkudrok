"""Public, presentation-independent request and response contracts."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .engine_contracts import Capability, ResultBatch

RunStatus = Literal["running", "complete", "partial", "failed", "unconnected", "unsupported", "not_requested"]
AddressSpace = Literal["process_virtual", "physical", "kernel_virtual", "user_virtual_via_kernel"]


@dataclass(frozen=True)
class AnalysisRequest:
    kernel_dump_dir: Path
    isf_path: Path
    poddump_manifests: tuple[Path, ...]
    poddump_core_dirs: tuple[Path, ...]
    output_dir: Path
    engines: tuple[str, ...] = ("runtime", "kernel")
    kernel_submodes: tuple[str, ...] = ("relations", "network", "files", "terminal", "printk", "forensics")
    verify_hashes: bool = False
    clock_ticks: int = 100
    timeout_seconds: float | None = None
    allow_empty_pods: bool = False
    extra_kernel_dumps: tuple[tuple[Path, Path | None], ...] = ()


@dataclass(frozen=True)
class InputRecord:
    input_id: str
    input_kind: str
    file_path: Path
    sha256: str
    size_bytes: int
    capture_status: str
    captured_started_at: str | None = None
    captured_ended_at: str | None = None


@dataclass(frozen=True)
class ProcessTarget:
    target_id: str
    host_pid: int
    starttime_ticks: int
    pod_name: str | None
    pod_namespace: str | None
    pod_uid: str | None
    container_id: str | None
    container_name: str | None
    core_input_id: str
    core_path: Path
    core_sha256: str
    captured_runs: int
    manifest_path: Path
    capture_status: str


@dataclass(frozen=True)
class TargetContext:
    run_id: str
    boot_id: str
    node_name: str
    kernel_input_id: str
    kernel_dump_dir: Path
    lime_path: Path
    lime_sha256: str
    ranges_path: Path
    ranges_sha256: str
    isf_path: Path
    isf_sha256: str
    kernel_capture_started_at: str | None
    kernel_capture_ended_at: str | None
    kernel_scope: str
    processes: dict[str, ProcessTarget]
    inputs: tuple[InputRecord, ...]
    warnings: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class ReadRequest:
    input_id: str
    address_space: AddressSpace
    address: int
    length: int
    mm_pgd_physical: int | None = None


@dataclass(frozen=True)
class DataExtent:
    address: int
    length: int
    data: bytes
    source_input_id: str
    source_file_offset: int
    physical_address: int | None = None
    permissions: str | None = None
    translation_method: str | None = None


@dataclass(frozen=True)
class MissingExtent:
    address: int
    length: int
    reason: str
    detail: str | None = None


@dataclass(frozen=True)
class ReadResponse:
    request: ReadRequest
    status: Literal["complete", "partial", "missing"]
    extents: tuple[DataExtent, ...]
    missing: tuple[MissingExtent, ...]
    source: str


@dataclass(frozen=True)
class KernelTranslationConfig:
    init_physical: int
    phys_base: int
    direct_base: int
    direct_end: int
    image_end: int
    kaslr_slide: int
    root_pgt_physical: int | None
    pgtable_levels: int = 4


@dataclass(frozen=True)
class EngineResult:
    engine_name: str
    status: RunStatus
    started_at: str
    ended_at: str
    summary_records: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    detail_files: dict[str, Path] = field(default_factory=dict)
    errors: tuple[dict[str, Any], ...] = ()
    warnings: tuple[dict[str, Any], ...] = ()
    batches: Iterable[ResultBatch] = ()
    capabilities: tuple[Capability, ...] = ()


@dataclass(frozen=True)
class QueryFilter:
    output_dir: Path
    category: str = "summary"
    target_id: str | None = None
    host_pid: int | None = None
    pod_uid: str | None = None
    container_id: str | None = None
    fd_number: int | None = None
    address: int | None = None
    size: int = 64
    goroutine_status: str | None = None
    goid: int | None = None
    json_pointer: str | None = None
    detail_file: str | None = None
    include_raw_detail: bool = False
    include_contents: bool = False
    include_related_resources: bool = False
    path_contains: str | None = None
    inode_address: str | None = None
    protocol: str | None = None
    ip: str | None = None
    port: int | None = None
    thread_id: int | None = None
    limit: int = 100
    offset: int = 0
    input_id: str | None = None
    address_space: AddressSpace | None = None
    mm_pgd_physical: int | None = None
    engine: str | None = None
    selector: str | None = None
    section: str | None = None
    search_text: str | None = None
    show_all: bool = False


@dataclass(frozen=True)
class QueryResult:
    category: str
    run_status: RunStatus
    records: tuple[dict[str, Any], ...] = ()
    total: int = 0
    offset: int = 0
    limit: int = 100
    detail_payload: Any = None
    diagnostics: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class AnalysisResult:
    run_id: str
    status: RunStatus
    output_dir: Path
    engines: tuple[dict[str, Any], ...]
    post_analysis_hash_verified: bool
