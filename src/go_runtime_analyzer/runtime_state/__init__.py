"""Recover runtime observations from one prepared, selected Go process image."""
from itertools import chain

from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.memory_input.models import PreparedInput
from go_runtime_analyzer.runtime_metadata import recover_metadata
from go_runtime_analyzer.runtime_metadata.models import MetadataReport

from .goroutines import recover_goroutines
from .graph import build_graph
from .heap import recover_heap
from .models import (GoroutineReport, HeapReport, ObjectGraph, PCMetadata,
                     ReferenceEdge, RootReport, RuntimeBudget, RuntimeLimits,
                     RuntimeStateReport, TypeCatalog)
from .modules import extend_modules
from .pcdata import recover_pc_metadata
from .profiles import select_runtime_profile
from .reader import StateReader
from .roots import object_seeds, recover_roots
from .types import recover_types


def _incomplete(record):
    """Check observation control fields, never arbitrary recovered user members."""
    get = record.get if isinstance(record, dict) else lambda key, default=None: getattr(record, key, default)
    return (get('completion') is False or bool(get('issues')) or
            get('status') in ('partial', 'failed', 'invalid', 'unsupported', 'unavailable',
                              'not_run', 'not_found', 'ambiguous') or
            get('membership_status') not in (None, 'confirmed'))


def recover_runtime_state(prepared: PreparedInput, *, limits: RuntimeLimits | None = None,
                          metadata_ready=None) -> RuntimeStateReport:
    """Use separate metadata limits, then one cumulative runtime budget.

    Ordinary partial observations remain available. Unexpected worker exceptions
    fail the report while independent stages continue. InputChangedError always
    escapes: none of that session's observations may authorize an analysis.
    """
    memory = prepared.memory
    memory.verify_unchanged()
    issues, failures = [], []

    def run(name, worker, fallback, *args, **kwargs):
        try:
            result = worker(*args, **kwargs)
        except InputChangedError:
            raise
        except Exception as exc:
            reason = f'{name}: {type(exc).__name__}: {exc}'
            failures.append(reason); issues.append(reason)
            result = fallback
        memory.verify_unchanged()
        return result

    metadata = run('recover_metadata', recover_metadata,
                   MetadataReport(prepared.routing.version, 'failed'), prepared)
    if metadata_ready is not None:
        metadata_ready(metadata)
    decision = run('select_runtime_profile', select_runtime_profile, None, prepared)
    version = decision.go_version if decision is not None else prepared.routing.version
    if decision is None or decision.status != 'selected' or decision.profile is None:
        if decision is not None:
            issues.extend(decision.reasons)
        issues.extend(metadata.issues)
        status = ('failed' if failures or metadata.status == 'failed' else
                  'partial' if decision.status == 'conflict' else decision.status)
        return RuntimeStateReport(version, status, threads=memory.threads,
            issues=tuple(dict.fromkeys(issues)), metadata=metadata, profile_decision=decision,
            source_memory=memory)

    profile = decision.profile
    budget = RuntimeBudget(limits or RuntimeLimits())
    reader = StateReader(memory, budget)
    image = next((image for image in prepared.images.images
                  if image.image_id == decision.image_id), None)
    modules = run('extend_modules', extend_modules, (), reader, metadata, profile, image=image)
    types = run('recover_types', recover_types, TypeCatalog(status='failed'), reader, modules, profile)
    pc = run('recover_pc_metadata', recover_pc_metadata, PCMetadata(), reader, modules, metadata, profile)
    goroutines = run('recover_goroutines', recover_goroutines, GoroutineReport(status='failed'),
                    reader, modules, metadata, pc, profile)
    heap = run('recover_heap', recover_heap, HeapReport(status='failed'), reader, modules, types, profile)
    roots = run('recover_roots', recover_roots, RootReport(status='failed'), reader, modules, goroutines, pc, profile)
    seeds = run('object_seeds', object_seeds, (), types, heap, roots)
    graph = run('build_graph', build_graph, ObjectGraph(), reader, seeds, types, heap, roots, profile)

    # Unassociated pointer locations remain useful even without a typed graph.
    edges = list(graph.edges)
    linked = {edge.source_address for edge in edges if edge.relation == 'root'}
    for root in roots.records:
        slot, target = root.get('slot_address'), root.get('value')
        if slot is None or not target or slot in linked:
            continue
        if not budget.consume('edges', 1):
            break
        edges.append(ReferenceEdge('root:'+hex(slot), None, slot, target, 'root',
            'candidate', (root,), ('unresolved typed target; root observation retained',)))
        linked.add(slot)

    stages = (('metadata', metadata), ('types', types), ('PC metadata', pc),
              ('goroutines', goroutines), ('heap', heap), ('roots', roots), ('graph', graph))
    incomplete = not modules or not types.enumeration_complete or bool(types.invalid or types.unresolved)
    for name, result in stages:
        issues.extend(f'{name}: {issue}' for issue in result.issues)
        if _incomplete(result):
            incomplete = True
            issues.append(f'{name}: {getattr(result, "status", "incomplete")} recovery incomplete')
    children = chain(modules, types.records.values(), goroutines.records,
        goroutines.candidates, (frame for g in goroutines.records for frame in g.frames),
        heap.spans, heap.allocations, heap.candidates, roots.records, roots.candidates,
        roots.regions, graph.views)
    for child in children:
        if _incomplete(child):
            incomplete = True
            issues.append('runtime child observation incomplete or membership unconfirmed')
            local = child.get('issues', ()) if isinstance(child, dict) else child.issues
            issues.extend(f'runtime child: {issue}' for issue in local)
    for module in modules:
        if any(check in ('partial', 'invalid', 'unsupported') for check in module.checks.values()):
            incomplete = True
            issues.append('module validation checks incomplete')
    if metadata.status != 'complete' or not pc.completion or not graph.completion:
        incomplete = True
    issues.extend(budget.issues)
    status = 'failed' if failures or any(getattr(result, 'status', None) == 'failed' for _, result in stages) else (
        'partial' if incomplete or budget.exhausted else 'complete')
    if (status == 'partial' and metadata.status == 'not_found' and not modules
            and not goroutines.records and not heap.spans and not roots.records and not graph.views
            and not budget.exhausted):
        status = 'not_found'
    memory.verify_unchanged()
    return RuntimeStateReport(version, status, memory.threads, goroutines, heap,
        graph.views, tuple(edges), tuple(dict.fromkeys(issues)), metadata, decision,
        modules, types, pc, roots, budget, memory)
