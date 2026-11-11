"""Artifact extraction API. No CLI, memory scans or upstream re-execution."""
from .models import ArtifactLimits, ArtifactReport, save_artifact_report, _plain
from types import SimpleNamespace
from go_runtime_analyzer.memory_input.errors import InputChangedError


def extract_artifacts(prepared, runtime_report, code_report, *, limits=None):
    prepared.memory.verify_unchanged()
    if runtime_report.source_memory is not prepared.memory:
        raise ValueError('runtime report belongs to another memory input')
    if code_report.source_runtime is not runtime_report:
        raise ValueError('code report belongs to another runtime report')
    if code_report.go_version != runtime_report.go_version:
        raise ValueError('code and runtime versions disagree')
    report = ArtifactReport(runtime_report.go_version, limits=limits or ArtifactLimits())
    report.input_status = dict(runtime=runtime_report.status, code=code_report.status)
    capture = prepared.memory.capture
    report.capture = dict(identity=_plain(capture.identity), interval=_plain(capture.interval),
                          manifest_sha256=capture.manifest_sha256, core_sha256=capture.core_sha256,
                          capture_complete=capture.capture_complete)
    decision = runtime_report.profile_decision
    selected = (decision is not None and decision.status == 'selected'
                and runtime_report.go_version in ('go1.26.10', 'go1.27.3')
                and getattr(decision.profile, 'release', None) == runtime_report.go_version)
    report.rules = dict(profile=runtime_report.go_version,
                        status='selected' if selected else 'unsupported')
    index = SimpleNamespace(views={}, incoming={}, outgoing={}, edges={})
    failures = []
    if report.rules['status'] == 'selected':
        from .rules import extract_objects
        try:
            index = extract_objects(runtime_report, report)
        except InputChangedError:
            raise
        except Exception as exc:
            failures.append('object artifacts: ' + type(exc).__name__ + ': ' + str(exc))
    else:
        report.issue('artifact object rules require a selected exact runtime profile')
    from .links import link_artifacts
    try:
        _mappings(prepared, report)
        link_artifacts(runtime_report, code_report, report, index)
    except InputChangedError:
        raise
    except Exception as exc:
        failures.append('artifact links: ' + type(exc).__name__ + ': ' + str(exc))
    if runtime_report.status != 'complete':
        report.issue('runtime recovery incomplete; artifact census is incomplete')
    if code_report.status != 'complete':
        report.issue('code recovery incomplete; code associations may be missing')
    for failure in failures:
        report.issue(failure)
    report.status = 'failed' if failures else 'partial' if report.issues or any(
        a['status'] != 'observed' for a in report.artifacts) else 'complete'
    prepared.memory.verify_unchanged()
    return report


def _mappings(prepared, report):
    for mapping in prepared.memory.mappings:
        if not report.take():
            break
        if not mapping.is_shared:
            continue
        path = report.retain_bytes(mapping.path.encode('utf-8')).decode('utf-8', errors='replace')
        if report.add_artifact('shared_mapping', dict(start=hex(mapping.start),
                end=hex(mapping.end), path=path, selected=mapping.selected,
                file_backed=mapping.is_file_backed), status='candidate',
                basis='explicit_manifest_mapping', issues=['peer process and access history unknown']) is None:
            break


__all__ = ['ArtifactLimits', 'ArtifactReport', 'extract_artifacts', 'save_artifact_report']
