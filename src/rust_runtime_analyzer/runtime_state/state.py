"""10. 런타임 상태 조립  (formerly rust_state/__init__.py)

Recover runtime state from one prepared Rust process image.

Version-independent layers (threads, heap census, dyn objects, tokio tasks,
reference graph) always run. Layers that need std layouts (Vec/String,
hashbrown, Child) run only with the routed profile; otherwise they are
reported as not run, never guessed.
"""
import copy
import json
from dataclasses import dataclass, field
from go_runtime_analyzer.memory_input.elf import CoreFile
from native_runtime_analyzer.runtime_state.reader import StateReader
from native_runtime_analyzer.runtime_metadata.functions import FunctionIndex
from native_runtime_analyzer.runtime_state.threads import recover_threads
from native_runtime_analyzer.runtime_state.heap_glibc import recover_heap
from rust_runtime_analyzer.code_reconstruction.observations import format_family
from rust_runtime_analyzer.runtime_state.objects import build_graph, collect_regions, infer_objects
from rust_runtime_analyzer.runtime_state.tasks import recover_tasks
from rust_runtime_analyzer.runtime_metadata.profile_data import _embedded_profiles


def load_profile(routing):
    """Return an independent profile without reading an external file."""
    if routing.status != 'selected' or not routing.layout_key:
        return None
    return copy.deepcopy(_embedded_profiles().get(routing.layout_key))


@dataclass
class RuntimeStateReport:
    status: str
    profile: str | None
    threads: list
    heap: object
    objects: list
    vtables: dict
    tasks: list
    task_vtables: dict
    graph: dict
    regions: list
    functions: object
    issues: list = field(default_factory=list)
    layers: dict = field(default_factory=dict)
    relatives: list = field(default_factory=list)


def related_processes(prepared):
    """Other processes captured with this one, with their command lines.

    Capture-time children (``details.children``) are used when present. A plain
    PodDump manifest lists every process of the Pod instead; each sibling's
    executable comes from the manifest and its command line (first 80 bytes,
    as the kernel keeps it) from NT_PRPSINFO in its own core next to the
    manifest. Nothing outside the collection directory is read.
    """
    details = prepared.memory.capture.collection.get('details', {})
    if details.get('children'):
        return [dict(c, source='capture children') for c in details['children']]
    path = prepared.memory._manifest_path
    try:
        root = json.loads(path.read_bytes()[:prepared.memory.limits.max_manifest_bytes])
    except (OSError, ValueError):
        return []
    own = prepared.memory.pid
    related = []
    for process in root.get('processes') or []:
        identity = process.get('identity') or {}
        pid = identity.get('pid')
        if not isinstance(pid, int) or pid == own:
            continue
        item = dict(pid=pid, executable=(process.get('details') or {}).get('executable'),
                    container_id=identity.get('container_id'), core=process.get('file'),
                    source='pod manifest')
        core = path.parent / str(process.get('file') or '')
        if process.get('file') and core.is_file():
            try:
                sibling = CoreFile(core, prepared.memory.limits)
                try:
                    info = next((n.data for n in sibling.notes if n.owner == b'CORE' and n.kind == 3), None)
                finally:
                    sibling.close()
                if info and len(info) >= 136:
                    args = info[56:136].split(b'\0', 1)[0].decode('utf-8', 'replace').strip()
                    item['argv'] = args.split() if args else None
                    item['argv_truncated'] = len(args) >= 79
            except (OSError, ValueError):
                pass
        related.append(item)
    return related


def recover_runtime_state(prepared, profile=None):
    reader = StateReader(prepared)
    details = prepared.memory.capture.collection.get('details', {})
    relatives = related_processes(prepared)
    comms = {t['tid']: t['comm'] for t in details.get('threads', ()) if 'tid' in t}
    issues, layers = [], {}
    functions = FunctionIndex(reader, profile)
    functions.format_family = format_family(profile)
    issues += functions.issues
    threads = recover_threads(reader, functions, comms)
    ends = ('outermost frame',)
    layers['threads'] = 'complete' if all(t.stop_reason in ends for t in threads) else 'partial'
    scanned = sum(1 for t in threads for f in t.frames if f.method == 'stack_scan')
    if scanned:
        layers['threads'] = f'partial ({scanned} frames by stack scan)'
    heap = recover_heap(reader)
    issues += [f'heap: {i}' for i in heap.issues]
    layers['heap'] = heap.status
    main = prepared.images.main_image_id
    allocators = sorted({m.marker.split('_')[1] for m in prepared.rustinfo.markers
                         if m.marker.startswith('alloc_') and m.image_id == main})
    if allocators:
        # The program's global allocator is not glibc: only blocks some code still
        # allocates through glibc are walked; its own arenas are searched as raw memory.
        heap.main_allocator = allocators[0]
        layers['heap'] = f'partial: main allocator {allocators[0]} (glibc blocks only)'
        issues.append(f'heap: global allocator is {allocators[0]}; its arenas are searched as raw memory, '
                      'not walked as blocks')
    region_issues = []
    regions = collect_regions(reader, heap, threads, region_issues)
    issues += region_issues
    objects, vtables, object_issues = infer_objects(reader, heap, regions, profile, functions, relatives)
    issues += object_issues
    layers['typed_std'] = 'heuristic' if profile else 'not_run: no profile for this toolchain'
    layers['dyn_objects'] = 'heuristic'
    tasks, task_vtables = recover_tasks(reader, heap, functions, objects)
    layers['tokio_tasks'] = 'heuristic' if task_vtables else 'none found'
    graph = build_graph(heap, regions, objects, prepared.memory.threads,
                        complete=not region_issues and heap.status == 'complete'
                        and prepared.memory.capture_complete and not allocators)
    layers['graph'] = 'conservative' if graph['complete'] else 'partial'
    status = 'complete' if profile and not issues and all(v.split(' (')[0] in ('complete', 'none found', 'heuristic', 'conservative')
                                                          for v in layers.values()) else 'partial'
    return RuntimeStateReport(status, profile and f"rust-{profile['release']}-{profile['target']}", threads, heap,
                              objects, vtables, tasks, task_vtables, graph, regions, functions, issues, layers,
                              relatives)
