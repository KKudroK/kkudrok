"""One native analysis session and explicit, exclusive report output."""
from dataclasses import dataclass
import json
from pathlib import Path

from go_runtime_analyzer.memory_input import prepare_input
from go_runtime_analyzer.runtime_state import recover_runtime_state, RuntimeLimits
from go_runtime_analyzer.code_reconstruction import recover_code, save_code_report
from go_runtime_analyzer.artifact_extraction import extract_artifacts, save_artifact_report


@dataclass(frozen=True)
class AnalysisReport:
    go_version: str | None
    status: str
    counts: dict
    layers: dict
    issues: tuple[str, ...]
    display: dict | None = None

    def to_dict(self):
        return dict(go_version=self.go_version, status=self.status, counts=self.counts,
                    layers=self.layers, issues=list(self.issues), execution_history=False)


def _save_report(report, path):
    # json.dump streams the public projection; no giant encoded string or reread.
    with path.open('x', encoding='utf-8') as stream:
        json.dump(report.to_dict(), stream, ensure_ascii=True, indent=2, allow_nan=False)
        stream.write('\n')


def analyze(core, manifest, output, *, input_limits=None, runtime_limits=None,
            code_limits=None, artifact_limits=None, hash_core=False, progress=None,
            reports_ready=None) -> AnalysisReport:
    """Run each analysis once; return a small summary without printing.

    Output must be a new directory. A failed input, input mutation or failed
    serialization removes this call's files instead of leaving a valid-looking
    result bundle. Per-layer partial results remain valid reports when analysis
    itself returns normally. Native reports never pass through JSON between layers.
    Optional progress(stage, status, details) observes real stage boundaries;
    observer exceptions propagate and trigger the same output cleanup.
    Optional reports_ready(prepared, runtime, code, artifacts) consumes the same
    live models once, after saving and before the final input check and close.
    """
    output = Path(output)
    # Standard-library wrappers can put socket endpoints beyond eight graph hops.
    # Reuse the same bounded traversal; never recover objects again in layer five.
    runtime_limits = runtime_limits or RuntimeLimits(max_depth=24)
    output.mkdir()  # Reserve exclusively before opening or analyzing the input.
    saved = []
    def emit(stage, status, **details):
        if progress is not None:
            progress(stage, status, details)

    def metadata_ready(metadata):
        emit('metadata', metadata.status, modules=len(metadata.modules),
             functions=sum(len(m.functions) for m in metadata.modules))
        emit('runtime_state', 'running')

    try:
        emit('memory_input', 'running')
        with prepare_input(core, manifest, limits=input_limits, hash_core=hash_core) as prepared:
            input_status = 'complete' if prepared.routing.status == 'selected' else prepared.routing.status
            emit('memory_input', input_status, go_version=prepared.routing.version)
            emit('metadata', 'running')
            runtime_options = dict(limits=runtime_limits)
            if progress is not None:
                runtime_options['metadata_ready'] = metadata_ready
            runtime = recover_runtime_state(prepared, **runtime_options)
            emit('runtime_state', runtime.status, goroutines=len(runtime.goroutines.records),
                 objects=len(runtime.objects))
            emit('code_reconstruction', 'running')
            code = recover_code(prepared, runtime, limits=code_limits)
            emit('code_reconstruction', code.status,
                 restored_functions=sum(f.anchor_status == 'accepted' and bool(f.instructions)
                                        for f in code.functions))
            emit('artifacts', 'running')
            artifacts = extract_artifacts(prepared, runtime, code, limits=artifact_limits)
            emit('artifacts', artifacts.status, artifacts=len(artifacts.artifacts))
            prepared.memory.verify_unchanged()
            if runtime.metadata is None:
                raise ValueError('runtime report did not retain its metadata report')
            reports = (
                ('memory_input', 'memory-input.json', prepared, _save_report),
                ('metadata', 'metadata.json', runtime.metadata, _save_report),
                ('runtime_state', 'runtime-state.json', runtime, _save_report),
                ('code_reconstruction', 'code-reconstruction.json', code, save_code_report),
                ('artifacts', 'artifacts.json', artifacts, save_artifact_report),
            )
            layers = {}
            issues = []
            emit('saving', 'running')
            input_issues = (*prepared.memory.warnings, *prepared.images.issues,
                            *prepared.buildinfo.issues, *prepared.routing.reasons)
            for name, filename, report, save in reports:
                path = output / filename
                try:
                    save(report, path)
                except FileExistsError:
                    # A file not created by this call must never be removed.
                    raise
                except BaseException:
                    saved.append(path)  # A failed writer may have left a prefix.
                    raise
                saved.append(path)
                status = ('complete' if prepared.routing.status == 'selected' else prepared.routing.status
                          ) if report is prepared else report.status
                layers[name] = dict(status=status, output=str(path.resolve()))
                issues.extend(f'{name}: {issue}' for issue in
                              (input_issues if report is prepared else report.issues))
                if report is code:
                    for failure in code.failures:
                        issues.append(f'code_reconstruction: {failure["stage"]}: {failure["reason"]}')
                    for function in code.functions:
                        for failure in function.failures:
                            issues.append(f'code_reconstruction {function.key}: {failure["stage"]}: {failure["reason"]}')
            if reports_ready is not None:
                reports_ready(prepared, runtime, code, artifacts)
            prepared.memory.verify_unchanged()
            statuses = {layer['status'] for layer in layers.values()}
            status = 'failed' if 'failed' in statuses else 'complete' if statuses == {'complete'} else 'partial'
            counts = dict(metadata_modules=len(runtime.metadata.modules),
                          identified_functions=sum(len(m.functions) for m in runtime.metadata.modules),
                          goroutines=len(runtime.goroutines.records), objects=len(runtime.objects),
                          code_functions=len(code.functions), artifacts=len(artifacts.artifacts),
                          relations=len(artifacts.relations), artifact_evidence=len(artifacts.evidence))
            unique_issues = tuple(dict.fromkeys(issues))
            counts.update(issues=len(unique_issues), omitted_summary_issues=max(0, len(unique_issues) - 32))
            from .summary import build_display_summary
            display = build_display_summary(code, artifacts)
            emit('saving', 'complete', files=len(saved))
            return AnalysisReport(prepared.routing.version, status, counts, layers,
                                  unique_issues[:32], display)
    except BaseException:
        # Delete only filenames created by this call, never unrelated directory contents.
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


__all__ = ['AnalysisReport', 'analyze']
