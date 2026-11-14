"""13. 분석 세션과 보고서  (was rust_runtime/__init__.py)

One Rust analysis session with explicit, exclusive report output.

Layers, each run once on the same prepared input:
input      capture validation, images, rustc/crate evidence, routing
runtime    threads + frames, glibc heap census, typed objects, tokio tasks, graph
code       call/literal observations for interesting functions
artifacts  processes, sockets, files, URLs, HTTP, endpoints, credentials (+ code links)
"""
import dataclasses
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from rust_runtime_analyzer.memory_input.models import _json_value
from rust_runtime_analyzer.memory_input.session import prepare_input
from rust_runtime_analyzer.runtime_state.state import load_profile, recover_runtime_state
from rust_runtime_analyzer.code_reconstruction.observations import link_artifacts, recover_behaviors, recover_code, render_behaviors, render_rust_views
from rust_runtime_analyzer.artifact_extraction.extract import extract_artifacts


@dataclass(frozen=True)
class AnalysisReport:
    rust_version: str | None
    status: str
    routing: dict
    counts: dict
    layers: dict
    issues: tuple[str, ...]
    display: dict | None = None

    def to_dict(self):
        return dict(schema_version=2, rust_version=self.rust_version, status=self.status, routing=self.routing,
                    counts=self.counts, layers=self.layers, issues=list(self.issues), execution_history=False)


def _plain(value):
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {(hex(k) if isinstance(k, int) else str(k)): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_plain(v) for v in value]
        return sorted(items, key=repr) if isinstance(value, (set, frozenset)) else items
    if isinstance(value, bytes):
        return value.hex()
    return value


PRETTY_LIMIT = 50_000   # top-level items; larger reports are written compact (C encoder)


def _size_hint(value):
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict):
        return sum(_size_hint(v) if isinstance(v, (list, dict)) else 1 for v in value.values())
    return 1


def _write(path, value):
    """Indented JSON for reports a person reads; large ones are streamed compactly.

    Streaming encodes one list item at a time with the C encoder, so a report
    with millions of entries never exists as one string in memory.
    """
    with path.open('x', encoding='utf-8') as stream:
        if _size_hint(value) <= PRETTY_LIMIT:
            stream.write(json.dumps(value, ensure_ascii=False, indent=1, allow_nan=False))
        else:
            _stream(value, stream)
        stream.write('\n')


def _stream(value, out):
    encode = lambda v: json.dumps(v, ensure_ascii=False, allow_nan=False)
    if isinstance(value, dict) and _size_hint(value) > 1000:
        out.write('{')
        for i, (key, item) in enumerate(value.items()):
            out.write((', ' if i else '') + encode(str(key)) + ': ')
            _stream(item, out)
        out.write('}')
    elif isinstance(value, list) and len(value) > 1000:
        out.write('[')
        for i, item in enumerate(value):
            if i:
                out.write(',\n')
            out.write(encode(item))
        out.write(']')
    else:
        out.write(encode(value))


def _frame(frame):
    fn = frame.function
    return dict(index=frame.index, pc=hex(frame.pc), sp=hex(frame.sp) if frame.sp else None,
                function=hex(fn.start) if fn.end > fn.start else None, name=fn.name, label=fn.label,
                name_source=fn.name_source,
                near=fn.near, image=fn.image_path, offset=frame.offset, method=frame.method)


def runtime_document(state):
    heap = state.heap
    unreachable = set(state.graph['unreachable'])
    return dict(
        status=state.status, profile=state.profile, layers=state.layers, issues=state.issues,
        type_scope=dict(
            format_family=getattr(state.functions, 'format_family', None),
            fmt_arguments='layout candidates; erased values and rendered output unresolved',
            mutex='profiled Mutex<String> payload candidates; lock and poison state unknown',
            arc_rc='reference-count candidates; Arc versus Rc not established',
            hashmap='RawTable candidates in recognized allocations; arbitrary allocators not established',
            child='pid correlation and raw profiled descriptor fields; FD identity not established'),
        threads=[dict(tid=t.tid, name=t.name, leader=t.leader, syscall=t.syscall,
                      syscall_args=[hex(a) for a in t.syscall_args],
                      stack=dict(start=hex(t.stack[0]), end=hex(t.stack[1]), path=t.stack[2]) if t.stack else None,
                      stop_reason=t.stop_reason, frames=[_frame(f) for f in t.frames]) for t in state.threads],
        heap=dict(status=heap.status, arenas=_plain(heap.arenas), issues=heap.issues,
                  live_blocks=len(heap.allocations), live_bytes=sum(a.size for a in heap.allocations),
                  free_blocks=len(heap.free),
                  unknown_blocks=[_plain(a) for a in heap.unknown],
                  allocations=[dict(address=hex(a.address), size=a.size, arena=a.arena,
                                    reachable=(a.address not in unreachable if state.graph.get('complete', True)
                                               or a.address not in unreachable else None),
                                    types=sorted({state.objects[i].type_name for i in
                                                  state.graph['typed_targets'].get(a.address, [])}))
                               for a in heap.allocations]),
        objects=[dict(id=o.object_id, kind=o.kind, type=o.type_name, location=hex(o.location), holder=o.holder,
                      target=hex(o.target) if o.target is not None else None, size=o.size, rule=o.rule,
                      confidence=o.confidence, alternatives=list(o.alternatives),
                      fields=_plain(o.fields)) for o in state.objects],
        vtables={hex(k): dict(size=v['size'], align=v['align'], methods=len(v['methods']),
                              referenced=any(o.fields.get('vtable') == k for o in state.objects))
                 for k, v in state.vtables.items()},
        tasks=[_plain(t) for t in state.tasks],
        graph=dict(complete=state.graph.get('complete', True), semantics='conservative_pointer_scan',
                   edges=sum(len(v) for v in state.graph['edges'].values()), roots=len(state.graph['roots']),
                   reachable=state.graph['reachable'],
                   unreachable=[dict(address=hex(a), size=_size(state.heap, a), preview=_preview(state, a),
                                     status='not_observed' if state.graph.get('complete', True) else 'unknown')
                                for a in state.graph['unreachable']]))


def _size(heap, address):
    block = heap.find(address)
    return block.size if block else None


def _preview(state, address, limit=96):
    data = state.functions.reader.read(address, min(limit, _size(state.heap, address) or 0)) or b''
    text = data.split(b'\0', 1)[0]
    return text.decode('latin-1') if len(text) >= 4 and all(32 <= c < 127 for c in text) else data[:32].hex()


def analyze(core, manifest, output, *, limits=None, hash_core=False, progress=None, pseudocode='auto',
            code_scope='observed', pseudocode_functions=128) -> AnalysisReport:
    """Output must be a new directory; a failed run removes what this call wrote."""
    output = Path(output)
    output.mkdir()
    emit = progress or (lambda *a, **k: None)
    try:
        with prepare_input(Path(core), Path(manifest), limits=limits, hash_core=hash_core) as prepared:
            prepared.memory.verify_unchanged()
            emit('input', prepared.routing.status)
            _write(output / 'input.json', prepared.to_dict())
            profile = load_profile(prepared.routing)
            state = recover_runtime_state(prepared, profile)
            emit('runtime', state.status)
            interesting = {}
            for t in state.threads:
                for f in t.frames:
                    if f.function.end > f.function.start:
                        interesting.setdefault(f.function.start, set()).add(f'stack:{t.tid}')
            for o in state.objects:
                for method in o.fields.get('methods') or []:
                    if method:
                        interesting.setdefault(method['address'], set()).add(f'vtable method of {o.type_name}')
            for task in state.tasks:
                interesting.setdefault(task.poll['address'], set()).add('tokio task poll')
            code, code_issues = recover_code(state.functions.reader, state.functions, interesting)
            emit('code', 'partial' if code_issues else 'complete')
            details = prepared.memory.capture.collection.get('details', {})
            artifact_issues = []
            artifacts = extract_artifacts(state.functions.reader, state.heap, state.regions, state.objects,
                                          state.graph, state.threads, details, state.relatives, artifact_issues)
            link_artifacts(artifacts, code)
            emit('artifacts', 'partial' if artifact_issues else 'complete')
            _write(output / 'runtime.json', runtime_document(state))
            relevant = {k: v for k, v in code.items() if v.reasons}
            if code_scope == 'main':
                for address, function in code.items():
                    if state.functions.reader.image_of(address) == prepared.images.main_image_id:
                        function.reasons.add('main image scope')
                        relevant[address] = function
            behavior = recover_behaviors(state.functions.reader, state.functions, relevant, mode=pseudocode,
                                         max_functions=pseudocode_functions)
            emit('pseudocode', behavior['status'])
            _write(output / 'behavior.json', behavior)
            (output / 'pseudocode.txt').write_text(render_behaviors(behavior), encoding='utf-8')
            (output / 'reconstructed.rs').write_text(render_rust_views(behavior), encoding='utf-8')
            _write(output / 'code.json', dict(issues=code_issues, scanned=len(code), functions=[
                dict(start=hex(f.start), end=hex(f.end), name=f.name, name_source=f.name_source, image=f.image,
                     label=f.label, reasons=sorted(f.reasons), calls=_plain(f.calls), literals=_plain(f.literals))
                for f in relevant.values()]))
            _write(output / 'artifacts.json', [_plain(a) for a in artifacts])
            kinds = {}
            for a in artifacts:
                kinds[a.kind] = kinds.get(a.kind, 0) + 1
            counts = dict(threads=len(state.threads), frames=sum(len(t.frames) for t in state.threads),
                          named_frames=sum(1 for t in state.threads for f in t.frames if f.function.name),
                          live_blocks=len(state.heap.allocations), objects=len(state.objects),
                          tasks=len(state.tasks), unreachable_blocks=len(state.graph['unreachable']),
                          functions_scanned=len(code), artifacts=kinds,
                          functions_pseudocode=len(behavior['functions']))
            routing = prepared.routing
            layers = dict(input=routing.status, **state.layers, code='partial' if code_issues else 'complete',
                          artifacts='partial' if artifact_issues else 'complete', pseudocode=behavior['status'],
                          rust_view=behavior.get('rust_status', behavior['status']))
            issues = tuple(prepared.to_dict()['issues']) + tuple(state.issues) + tuple(code_issues) + tuple(artifact_issues)
            status = 'complete' if routing.status == 'selected' and state.status == 'complete' and not issues \
                else 'partial'
            report = AnalysisReport(routing.version, status, _json_value(routing), counts, layers, issues,
                                    display=dict(threads=state.threads, artifacts=artifacts, state=state))
        _write(output / 'analysis.json', report.to_dict())
        return report
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise
