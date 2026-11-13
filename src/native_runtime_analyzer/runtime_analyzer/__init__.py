"""One native (C/C++) analysis session and explicit, exclusive report output.

"Native" means a Linux x86-64 ELF process that is neither Go nor Rust. The
session does not claim the source language: metadata reports the C++ evidence
it found (defined symbols, runtime imports, RTTI) or that none was found.
"""
from dataclasses import dataclass
import json
from pathlib import Path

from go_runtime_analyzer.memory_input import BuildInfoReport, InputLimits, ProcessMemory, RoutingDecision
from go_runtime_analyzer.memory_input.images import discover_images
from go_runtime_analyzer.memory_input.models import PreparedInput
from native_runtime_analyzer.artifact_extraction import recover_artifacts
from native_runtime_analyzer.code_reconstruction import CodeLimits, recover_code
from native_runtime_analyzer.runtime_metadata import recover_metadata
from native_runtime_analyzer.runtime_state import recover_native_state

BACKEND = 'native-linux-amd64'
VERSION = '0.2.0'


@dataclass(frozen=True)
class AnalysisReport:
    backend: str
    language_hint: str
    status: str
    counts: dict
    layers: dict
    issues: tuple

    def to_dict(self):
        return dict(backend=self.backend, language_hint=self.language_hint, status=self.status,
                    counts=self.counts, layers=self.layers, issues=list(self.issues), execution_history=False)


def _save(path, data, *, compact=False):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=None if compact else 2, allow_nan=False)
        stream.write('\n')


def function_document(function):
    """JSON form of one recovered function."""
    pseudo = function.pseudocode
    return dict(
        id=f'fn_{function.start:x}', name=function.name, display_name=function.display_name,
        name_source=function.name_source, module=function.module, module_path=function.module_path,
        entry=hex(function.start), end=hex(function.end), boundary=function.boundary,
        reasons=list(function.reasons), bytes_decoded=function.decoded_bytes,
        code_status='observed' if function.instructions else 'not_captured',
        instructions=[i.to_dict() for i in function.instructions],
        blocks=[b.to_dict() for b in function.blocks], edges=[e.to_dict() for e in function.edges],
        calls=[c.to_dict() for c in function.calls], literals=function.literals, gaps=function.gaps,
        pseudocode=None if pseudo is None else dict(mode=pseudo.mode, text=pseudo.text, line_map=pseudo.line_map,
                                                    issues=pseudo.issues, original_source=False,
                                                    generated_names=True),
        issues=function.issues, source_line=None)


def save_code_report(code, path):
    """Stream one function at a time; a large program never becomes one giant string."""
    with path.open('x', encoding='utf-8') as stream:
        head = dict(status=code.status, indexed_functions=code.indexed_functions,
                    restored_functions=sum(bool(f.instructions) for f in code.functions),
                    issues=code.issues, limitations=list(code.limitations), execution_history=False)
        stream.write(json.dumps(head, ensure_ascii=False)[:-1] + ', "functions": [\n')
        for position, function in enumerate(code.functions):
            stream.write((',\n' if position else '') + json.dumps(function_document(function), ensure_ascii=False,
                                                                 allow_nan=False))
        stream.write('\n]}\n')


def interesting_functions(state):
    """Functions a thread is inside right now, with the reason."""
    interesting = {}
    for thread in state['threads']:
        for frame in thread['frames']:
            if frame['function_address']:
                interesting.setdefault(int(frame['function_address'], 16), set()).add(f'stack:{thread["tid"]}')
    return interesting


def analyze(core, manifest, output, *, code_limits=None, hash_core=False, progress=None, reports_ready=None):
    """Analyze one PodDump Core. Never executes it and never reads its ELF file from disk.

    Output must be a new directory; a failed run removes the files this call wrote.
    Optional progress(stage, status, details) observes stage boundaries. Optional
    reports_ready(prepared, metadata, state, code, artifacts) receives the live
    results once, after saving and before the final input check.
    """
    output = Path(output)
    output.mkdir(parents=True)
    saved = []

    def emit(stage, status, **details):
        if progress is not None:
            progress(stage, status, details)

    try:
        emit('memory_input', 'running')
        limits = InputLimits()
        with ProcessMemory.open(Path(core), Path(manifest), limits=limits) as memory:
            images = discover_images(memory, limits)
            if hash_core:
                memory.compute_core_hash()
            memory.verify_unchanged()
            routing = RoutingDecision('native_selected', backend_key=BACKEND, image_id=images.main_image_id,
                                      reasons=('native ELF backend; source language is not presumed',))
            prepared = PreparedInput(memory, images, BuildInfoReport(), routing)
            input_report = prepared.to_dict()
            input_report.update(backend=BACKEND, go_buildinfo_scan='not_run')
            emit('memory_input', 'complete', images=len(images.images))

            emit('metadata', 'running')
            metadata = recover_metadata(memory, images)
            emit('metadata', metadata['status'], functions=len(metadata['functions']))

            emit('runtime_state', 'running')
            state, reader, functions, _heap = recover_native_state(prepared, metadata)
            emit('runtime_state', state['status'], threads=len(state['threads']))

            emit('code_reconstruction', 'running')
            imports = {int(item['got'], 16): item['name'] for module in metadata['modules']
                       for item in module['imports'] if item.get('symbol_kind') != 'data'}
            code = recover_code(reader, functions, imports=imports, interesting=interesting_functions(state),
                                limits=code_limits or CodeLimits())
            emit('code_reconstruction', code.status,
                 functions=sum(bool(f.instructions) for f in code.functions))

            emit('artifacts', 'running')
            code_view = dict(functions=[dict(entry=hex(f.start), module=f.module) for f in code.functions],
                             calls=[c.to_dict() for c in code.calls])
            artifacts = recover_artifacts(memory, metadata, state, code_view)
            emit('artifacts', artifacts['status'], artifacts=len(artifacts['artifacts']))
            memory.verify_unchanged()

            emit('saving', 'running')
            for name, report in (('memory-input.json', input_report), ('metadata.json', metadata),
                                 ('runtime-state.json', state), ('artifacts.json', artifacts)):
                saved.append(output / name)
                _save(output / name, report)
            saved.append(output / 'code-reconstruction.json')
            save_code_report(code, output / 'code-reconstruction.json')
            if reports_ready is not None:
                reports_ready(prepared, metadata, state, code, artifacts)
            memory.verify_unchanged()
            statuses = dict(memory_input='complete', metadata=metadata['status'], runtime_state=state['status'],
                            code_reconstruction=code.status, artifacts=artifacts['status'])
            status = 'complete' if set(statuses.values()) == {'complete'} else 'partial'
            issues = tuple(dict.fromkeys([
                *(f'metadata: {i}' for i in metadata['issues']), *(f'runtime_state: {i}' for i in state['issues']),
                *(f'code_reconstruction: {i}' for i in code.issues),
                *(f'artifacts: {i}' for i in artifacts['issues'])]))
            counts = dict(modules=len(metadata['modules']), indexed_functions=code.indexed_functions,
                          restored_functions=sum(bool(f.instructions) for f in code.functions),
                          pseudocode_functions=sum(1 for f in code.functions
                                                   if f.pseudocode and f.pseudocode.mode != 'machine_listing'),
                          threads=len(state['threads']), frames=sum(len(t['frames']) for t in state['threads']),
                          heap_blocks=state['heap']['live_blocks'],
                          described_heap_blocks=len(state['heap_blocks']), cpp_objects=len(state['cpp_objects']),
                          artifacts=len(artifacts['artifacts']), relations=len(artifacts['relations']))
            emit('saving', 'complete', files=len(saved))
            return AnalysisReport(BACKEND, metadata['language_hint'], status, counts,
                                  {name: dict(status=value) for name, value in statuses.items()}, issues)
    except BaseException:
        for path in reversed(saved):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            output.rmdir()
        except OSError:
            pass
        raise


__all__ = ['AnalysisReport', 'BACKEND', 'VERSION', 'analyze', 'function_document', 'save_code_report']
