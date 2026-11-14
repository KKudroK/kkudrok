"""One Rust analysis session for kkudrok, with explicit, exclusive report output.

The layers are the Rust analyzer's own (input and toolchain evidence, threads,
heap, typed objects, tokio tasks, artifacts). Code recovery adds the machine
code layer shared with the C/C++ analyzer, so each function also has
disassembly, a control-flow graph and pseudocode. The original stand-alone
command line stays available: python -m rust_runtime_analyzer.runtime_analyzer.
"""
from dataclasses import dataclass
import json
from pathlib import Path

from native_runtime_analyzer.code_reconstruction import CodeLimits
from native_runtime_analyzer.runtime_analyzer import save_code_report
from native_runtime_analyzer.runtime_metadata import recover_metadata
from rust_runtime_analyzer.artifact_extraction import extract_artifacts
from rust_runtime_analyzer.code_reconstruction import (interesting_functions, link_artifacts, observe_code,
                                                       recover_code)
from rust_runtime_analyzer.memory_input import prepare_input
from rust_runtime_analyzer.memory_input.models import _json_value
from rust_runtime_analyzer.runtime_analyzer.session import _plain, runtime_document
from rust_runtime_analyzer.runtime_state import load_profile, recover_runtime_state

BACKEND = 'rust-linux-amd64'
VERSION = 'be033ee+kkudrok.1'


@dataclass(frozen=True)
class AnalysisReport:
    rust_version: str | None
    status: str
    routing: dict
    counts: dict
    layers: dict
    issues: tuple

    def to_dict(self):
        return dict(backend=BACKEND, rust_version=self.rust_version, status=self.status, routing=self.routing,
                    counts=self.counts, layers=self.layers, issues=list(self.issues), execution_history=False)


def _save(path, data):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, allow_nan=False)
        stream.write('\n')


def metadata_document(prepared, state, profile, elf_metadata):
    """Toolchain evidence, the selected std profile and the ELF modules of this process."""
    functions = state.functions
    named = {'dynsym': 0, 'signature': 0}
    total = 0
    main = prepared.images.main_image_id
    for image_id in functions.frames:
        for start, _ in functions.all_functions(image_id):
            total += 1
            if image_id == main:
                source = functions.describe(start).name_source
                if source in named:
                    named[source] += 1
    return dict(
        status='complete' if prepared.routing.status == 'selected' else 'partial', backend=BACKEND,
        rust_version=prepared.routing.version, routing=_json_value(prepared.routing),
        profile=state.profile, profile_release=(profile or {}).get('release'),
        toolchains=_json_value(prepared.rustinfo.toolchains), crates=_json_value(prepared.rustinfo.crates),
        markers=_json_value(prepared.rustinfo.markers), libc=_json_value(prepared.rustinfo.libc),
        main_image=main, modules=elf_metadata['modules'],
        functions=dict(with_unwind_info=total, main_named_by_symbol=named['dynsym'],
                       main_named_by_std_signature=named['signature']),
        issues=list(prepared.rustinfo.issues) + list(elf_metadata['issues']),
        semantics=dict(function_names='dynamic symbols, or std functions matched by code signature; '
                                      'application functions without symbols keep an address name'))


def analyze(core, manifest, output, *, limits=None, code_limits=None, hash_core=False, progress=None,
            reports_ready=None):
    """Analyze one PodDump Core of a Rust process.

    Output must be a new directory; a failed run removes the files this call wrote.
    Optional progress(stage, status, details) observes stage boundaries. Optional
    reports_ready(prepared, metadata, runtime_report, code, artifact_report) receives
    the same results that were saved, once, before the final input check.
    """
    output = Path(output)
    output.mkdir(parents=True)
    saved = []

    def emit(stage, status, **details):
        if progress is not None:
            progress(stage, status, details)

    try:
        emit('memory_input', 'running')
        with prepare_input(Path(core), Path(manifest), limits=limits, hash_core=hash_core) as prepared:
            prepared.memory.verify_unchanged()
            routing = prepared.routing
            emit('memory_input', 'complete' if routing.status == 'selected' else routing.status,
                 rust_version=routing.version)

            emit('metadata', 'running')
            profile = load_profile(routing)
            elf_metadata = recover_metadata(prepared.memory, prepared.images)
            emit('metadata', 'complete' if profile else 'partial', profile=bool(profile))

            emit('runtime_state', 'running')
            state = recover_runtime_state(prepared, profile)
            emit('runtime_state', state.status, threads=len(state.threads), objects=len(state.objects),
                 tasks=len(state.tasks))

            emit('code_reconstruction', 'running')
            interesting = interesting_functions(state)
            imports = {int(item['got'], 16): item['name'] for module in elf_metadata['modules']
                       for item in module['imports'] if item.get('symbol_kind') != 'data'}
            code = recover_code(state, interesting, imports=imports, limits=code_limits or CodeLimits())
            observations, observation_issues = observe_code(state.functions.reader, state.functions, interesting)
            emit('code_reconstruction', code.status,
                 functions=sum(bool(f.instructions) for f in code.functions))

            emit('artifacts', 'running')
            details = prepared.memory.capture.collection.get('details', {})
            artifact_issues = []
            artifacts = extract_artifacts(state.functions.reader, state.heap, state.regions, state.objects,
                                          state.graph, state.threads, details, state.relatives, artifact_issues)
            link_artifacts(artifacts, observations)
            emit('artifacts', 'partial' if artifact_issues else 'complete', artifacts=len(artifacts))
            prepared.memory.verify_unchanged()

            emit('saving', 'running')
            metadata = metadata_document(prepared, state, profile, elf_metadata)
            input_report = prepared.to_dict()
            runtime_report = runtime_document(state)
            artifact_report = dict(
                status='partial' if artifact_issues else 'complete', issues=artifact_issues,
                artifacts=[_plain(a) for a in artifacts],
                code_observations=dict(issues=observation_issues, scanned=len(observations), functions=[
                    dict(start=hex(f.start), end=hex(f.end), name=f.name, label=f.label,
                         reasons=sorted(f.reasons), calls=_plain(f.calls), literals=_plain(f.literals))
                    for f in observations.values() if f.reasons]),
                execution_history=False)
            for name, report in (('memory-input.json', input_report), ('metadata.json', metadata),
                                 ('runtime-state.json', runtime_report), ('artifacts.json', artifact_report)):
                saved.append(output / name)
                _save(output / name, report)
            saved.append(output / 'code-reconstruction.json')
            save_code_report(code, output / 'code-reconstruction.json')
            if reports_ready is not None:
                reports_ready(prepared, metadata, runtime_report, code, artifact_report)
            prepared.memory.verify_unchanged()

            kinds = {}
            for artifact in artifacts:
                kinds[artifact.kind] = kinds.get(artifact.kind, 0) + 1
            counts = dict(threads=len(state.threads), frames=sum(len(t.frames) for t in state.threads),
                          named_frames=sum(1 for t in state.threads for f in t.frames if f.function.name),
                          live_blocks=len(state.heap.allocations), objects=len(state.objects),
                          tasks=len(state.tasks), unreachable_blocks=len(state.graph['unreachable']),
                          indexed_functions=code.indexed_functions,
                          restored_functions=sum(bool(f.instructions) for f in code.functions),
                          pseudocode_functions=sum(1 for f in code.functions
                                                   if f.pseudocode and f.pseudocode.mode != 'machine_listing'),
                          artifacts=kinds)
            layers = dict(memory_input=routing.status, metadata=metadata['status'], **state.layers,
                          runtime_state=state.status, code_reconstruction=code.status,
                          artifacts=artifact_report['status'])
            issues = tuple(dict.fromkeys([*input_report['issues'], *state.issues,
                                          *(f'code_reconstruction: {i}' for i in code.issues),
                                          *observation_issues, *artifact_issues]))
            status = 'complete' if routing.status == 'selected' and state.status == 'complete' and not issues \
                else 'partial'
            emit('saving', 'complete', files=len(saved))
            return AnalysisReport(routing.version, status, _json_value(routing), counts, layers, issues)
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


__all__ = ['AnalysisReport', 'BACKEND', 'VERSION', 'analyze', 'metadata_document']
