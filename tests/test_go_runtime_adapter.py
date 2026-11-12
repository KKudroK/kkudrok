"""Exercise the actual bundled worker through kkudrok's default runtime slot."""

import json
import sqlite3
from dataclasses import replace

import pytest

from memory_analyzer.sdk import analyze, get_run_status
from memory_analyzer.sdk.runner.registry import default_registry
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime.test_runtime_contract import SETTINGS


@pytest.fixture
def go_inputs(inputs, tmp_path):
    folder = tmp_path / 'Go 입력'
    folder.mkdir()
    core, manifest = make_capture(folder, *resident_image(blob=build_blob('go1.26.10', SETTINGS)))
    value = json.loads(manifest.read_text())
    value.update(node='test-node', boot_id='test-boot')
    for process in value['processes']:
        if process['status'] == 'partial':
            process['details'].update(durable_ns=300, partial_retained_ns=400)
    manifest.write_text(json.dumps(value), encoding='utf-8')
    return replace(inputs, poddump_manifests=(manifest,), poddump_core_dirs=(core.parent,), engines=('runtime',))


def test_default_runtime_runs_bundled_go(go_inputs):
    result = analyze(go_inputs)
    with sqlite3.connect(result.output_dir / 'analysis.db') as db:
        assert db.execute("SELECT status FROM engine_runs WHERE engine_name='runtime'").fetchone()[0] == 'partial'
        assert db.execute("SELECT count(*) FROM record_refs WHERE engine='runtime'").fetchone()[0] > 0
        assert db.execute("SELECT count(*) FROM capabilities WHERE engine='runtime' AND target_id='42:100'").fetchone()[0] >= 5
    folder = result.output_dir / 'details/runtime/p42_s100'
    assert {p.name for p in folder.glob('*.json')} >= {
        'memory-input.json', 'metadata.json', 'runtime-state.json', 'code-reconstruction.json', 'artifacts.json',
    }
    assert not (folder / '_delivery').exists()
    assert 'Go 입력' in json.loads((folder / 'memory-input.json').read_text())['capture']['core']


def test_installed_plugin_does_not_replace_default_runtime(monkeypatch):
    def unexpected(**kwargs):
        pytest.fail('Default runtime must not discover external plugins')
    monkeypatch.setattr('importlib.metadata.entry_points', unexpected)
    adapter = default_registry().get('runtime')
    assert adapter.factory == 'memory_analyzer.sdk.integrations.go_runtime.adapter:GoAdapter'


def test_summary_preserves_unknown_go_target_without_claiming_analysis(go_inputs):
    core = next(go_inputs.poddump_core_dirs[0].glob('*.core'))
    core.write_bytes(core.read_bytes().replace(b'\xff Go buildinf:', b'x' * 14))
    result = analyze(go_inputs)
    summary = get_run_status(result.output_dir).detail_payload['runtime']
    assert summary['analyzed_processes'] == 0 and summary['input_processes'] == 1
    assert summary['versions'] == {}
    assert summary['not_analyzed'] == [{'host_pid': 42, 'reason': 'Go version not identified'}]


def test_unsupported_release_keeps_native_reports(go_inputs):
    core = next(go_inputs.poddump_core_dirs[0].glob('*.core'))
    core.write_bytes(core.read_bytes().replace(b'go1.26.10', b'go1.25.10'))
    manifest = go_inputs.poddump_manifests[0]
    value = json.loads(manifest.read_text())
    import hashlib
    value['processes'][0]['details']['core_sha256'] = hashlib.sha256(core.read_bytes()).hexdigest()
    manifest.write_text(json.dumps(value), encoding='utf-8')
    result = analyze(go_inputs)
    with sqlite3.connect(result.output_dir / 'analysis.db') as db:
        assert db.execute("SELECT status FROM engine_runs WHERE engine_name='runtime'").fetchone()[0] == 'unsupported'
        assert db.execute("SELECT status FROM capabilities WHERE feature='goroutines'").fetchone()[0] == 'unsupported'
    assert (result.output_dir / 'details/runtime/p42_s100/memory-input.json').is_file()
    summary = get_run_status(result.output_dir).detail_payload['runtime']
    assert summary['input_processes'] == 1 and summary['analyzed_processes'] == 0
    assert summary['versions'] == {}
    assert summary['not_analyzed'] == [{'host_pid': 42, 'reason': 'Unsupported Go version or architecture'}]


def test_one_failed_target_does_not_discard_another(go_inputs):
    from memory_analyzer.sdk.ingest.context import build_target_context
    from memory_analyzer.sdk.integrations.go_runtime.adapter import GoAdapter

    context, case, _ = build_target_context(go_inputs)
    case.close()
    target = next(iter(context.processes.values()))
    wrong = replace(target, target_id='43:100', host_pid=43)
    context = replace(context, processes={wrong.target_id: wrong, target.target_id: target})
    output = go_inputs.output_dir / 'details/runtime'
    output.mkdir(parents=True)
    result = GoAdapter().run(context, None, replace(go_inputs, output_dir=output))
    assert result.status == 'partial'
    assert result.errors[0]['code'] == 'wrong_target_input'
    assert result.errors[0]['target_id'] == '43:100'
    assert not (output / 'p43_s100').exists()
    assert list(result.batches)
    assert (output / 'p42_s100/runtime-state.json').is_file()
    assert not (output / 'p42_s100/_delivery').exists()


def test_changed_input_removes_native_and_delivery_output(go_inputs, monkeypatch):
    from memory_analyzer.sdk.ingest.context import build_target_context
    from memory_analyzer.sdk.integrations.go_runtime import adapter

    context, case, _ = build_target_context(go_inputs)
    case.close()
    core = next(iter(context.processes.values())).core_path
    original = adapter.iter_target_batches

    def changed(*args, **kwargs):
        yield from original(*args, **kwargs)
        with core.open('ab') as stream:
            stream.write(b'changed while exporting')

    monkeypatch.setattr(adapter, 'iter_target_batches', changed)
    output = go_inputs.output_dir / 'details/runtime'
    output.mkdir(parents=True)
    result = adapter.GoAdapter().run(context, None, replace(go_inputs, output_dir=output))
    assert result.status == 'failed' and result.errors[0]['code'] == 'input_changed'
    assert not result.detail_files and not list(result.batches)
    assert list(output.iterdir()) == []
