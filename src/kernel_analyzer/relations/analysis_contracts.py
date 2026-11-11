"""Explicit input ports and stage outputs; no analyzer implementation imports.

Addresses are integers inside readers, hex strings only in evidence records.
Input maps are borrowed read-only views for one dump, not cross-dump identities.
Only each service's own caches may be mutated. Process updates are returned by
stage APIs and merged by the pipeline. See module_contracts.md for record fields."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Protocol, TypedDict
from kernel_analyzer.relations.syscall_catalog import syscall_table


# Resource decoders are narrower than the complete Linux number/name catalogue.
DETAILED_SYSCALLS = {
    0: ('read', 'fd'), 1: ('write', 'fd'), 19: ('readv', 'fd'), 20: ('writev', 'fd'),
    17: ('pread64', 'fd'), 18: ('pwrite64', 'fd'),
    34: ('pause', 'signal'), 35: ('nanosleep', 'timer'), 42: ('connect', 'fd'), 43: ('accept', 'fd'),
    44: ('sendto', 'fd'), 45: ('recvfrom', 'fd'), 46: ('sendmsg', 'fd'),
    47: ('recvmsg', 'fd'), 61: ('wait4', 'child'), 202: ('futex', 'futex'),
    230: ('clock_nanosleep', 'timer'), 232: ('epoll_wait', 'epoll'),
    128: ('rt_sigtimedwait', 'signal'), 130: ('rt_sigsuspend', 'signal'),
    247: ('waitid', 'child'), 281: ('epoll_pwait', 'epoll'),
    288: ('accept4', 'fd'), 441: ('epoll_pwait2', 'epoll'),
    2: ('open', 'pathname'), 85: ('creat', 'pathname'),
    257: ('openat', 'pathname'), 437: ('openat2', 'pathname'),
    87: ('unlink', 'pathname'), 263: ('unlinkat', 'pathname'),
    10: ('mprotect', 'memory'), 329: ('pkey_mprotect', 'memory'),
    11: ('munmap', 'memory'),
    101: ('ptrace', 'process'),
    310: ('process_vm_readv', 'process'), 311: ('process_vm_writev', 'process'),
}

SYSCALLS = {number: (row['name'], DETAILED_SYSCALLS.get(number, (None, 'generic'))[1])
            for number, row in syscall_table().items()}

# ---- analysis_contracts ----

# Linux x86-64 syscall ABI roles, independent of userspace language/runtime.
# These describe requests, never transferred byte counts or recovered contents.
IO_REQUESTS = {
    0: ('resource_to_user', 'direct'), 17: ('resource_to_user', 'direct'),
    45: ('resource_to_user', 'direct'),
    1: ('user_to_resource', 'direct'), 18: ('user_to_resource', 'direct'),
    44: ('user_to_resource', 'direct'),
    19: ('resource_to_user', 'iovec'), 20: ('user_to_resource', 'iovec'),
    46: ('user_to_resource', 'msghdr'), 47: ('resource_to_user', 'msghdr'),
}

Record = dict[str, Any]
ThreadWalk = Callable[[int, int], Iterable[tuple[int, int]]]
OwnerLookup = Callable[..., list[Record]]
PathLookup = Callable[[int], Record]


class MemoryReader(Protocol):
    """Shared bounded virtual/physical reader, owned and closed by the session."""
    base: Any
    memory: Any
    layout: Any
    levels: int
    def read(self, address: int, size: int) -> bytes: ...
    def uint(self, address: int, size: int = 8) -> int: ...
    def value(self, address: int, typ: str, field: str) -> int: ...
    def physical(self, address: int) -> int: ...


@dataclass(frozen=True)
class ActivityInputs:
    r: MemoryReader
    tasks: Mapping[int, int]
    threads: ThreadWalk
    tables: Mapping[int, Record]
    files: Mapping[int, Record]
    decode_file: Callable[[int], Record] | None = None


@dataclass(frozen=True)
class MemoryInputs:
    r: MemoryReader
    tasks: Mapping[int, int]
    threads: ThreadWalk
    path: PathLookup


@dataclass(frozen=True)
class FileInputs:
    r: MemoryReader
    files: Mapping[int, Record]
    inode_files: Mapping[str, set[int]]
    decode_file: Callable[[int], Record]
    path: PathLookup
    owners: OwnerLookup
    owner_index_complete: bool


@dataclass(frozen=True)
class ExecutionInputs(FileInputs):
    tasks: Mapping[int, int]
    threads: ThreadWalk


@dataclass(frozen=True)
class PendingInputs:
    r: MemoryReader
    tasks: Mapping[int, int]
    threads: ThreadWalk
    files: Mapping[int, Record]
    sockets: Mapping[int, Record]
    decode_file: Callable[[int], Record]
    path: PathLookup
    owners: OwnerLookup
    socket_owners: Callable[[int, int], list[Record]]
    owner_index_complete: bool


class StageArtifacts(TypedDict, total=False):
    files: dict[str, Record]


class StageResult(StageArtifacts):
    """Stage-local process patches plus coverage; pipeline applies the patches."""
    processes: dict[str, Record]
    scope: Record


@dataclass(frozen=True)
class MappingSnapshot:
    """Read-only VMA observations, not the live memory analyzer."""
    mms: Mapping[int, Record]
    mm_users: Mapping[int, Mapping[int, list[int]]]
    paths: bool
    errors: tuple[Record, ...]


def collect_stage(processes: Mapping[str, Record], field: str,
                  populate: Callable[[dict[str, Record]], Record]) -> StageResult:
    """Isolate top-level stage writes; populate only assigns its declared field."""
    workspace = {pid: dict(record) for pid, record in processes.items()}
    scope = populate(workspace)
    return {'processes': {pid: {field: record[field]} for pid, record in workspace.items() if field in record},
            'scope': scope}


def apply_stage(processes: dict[str, Record], result: StageResult) -> None:
    """Merge only returned top-level fields; never widen the selected PID scope."""
    unknown = result['processes'].keys() - processes.keys()
    if unknown:
        raise ValueError(f'Stage returned unselected PIDs: {sorted(unknown)}')
    for pid, patch in result['processes'].items():
        processes[pid].update(patch)
