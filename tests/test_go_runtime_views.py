"""Existing show commands consume saved Go observations without input memory."""

import json
from dataclasses import replace

import pytest

from memory_analyzer.cli import main
from memory_analyzer.sdk import analyze, get_run_status, query
from memory_analyzer.sdk.contracts import EngineResult, QueryFilter
from memory_analyzer.sdk.engine_contracts import Capability
from memory_analyzer.sdk.integrations.go_runtime.projection import iter_target_batches
from memory_analyzer.sdk.query.reader import ResultReader
from memory_analyzer.sdk.runner.registry import AnalyzerRegistry
from memory_analyzer.sdk.util import now
from tests.test_go_result_contract import native_reports  # noqa: F401 -- shared native model fixture


@pytest.mark.parametrize('legacy', [False, True])
def test_runtime_summary_counts_real_content_without_loading_native_reports(inputs, native_reports, monkeypatch, legacy):  # noqa: F811
    import sys
    from functools import partial

    from memory_analyzer.sdk.integrations.go_runtime import projection

    prepared, runtime, code, artifacts = native_reports
    # One partial but nonempty disassembly, one unprocessed function. Both
    # still have disassembly representation rows, including split components.
    code.functions[0].processing_complete = code.functions[0].structured_complete = False
    code.functions[1].instructions = []
    code.functions[1].processing_complete = code.functions[1].structured_complete = False
    code.functions[1].pseudocode = None
    runtime.types.records.clear()
    runtime.types.records.update({(1, 1): {'name': 'A'}, (1, 2): {'name': 'B'}})
    g = runtime.goroutines.records[0]
    runtime = replace(runtime,
        objects=(replace(runtime.objects[0], status='candidate'),),
        goroutines=replace(runtime.goroutines, records=(replace(g, frames=g.frames * 3),)))
    monkeypatch.setattr(projection, 'components', partial(projection.components, limit=140))
    original = iter_target_batches
    if legacy:
        def old_records(*args, **kwargs):
            for batch in original(*args, **kwargs):
                for record in batch.records:
                    if record.kind == 'go_function':
                        record.payload.pop('instruction_count', None)
                yield batch
        monkeypatch.setattr(sys.modules[__name__], 'iter_target_batches', old_records)
    result = saved_go.__wrapped__(inputs, (prepared, runtime, code, artifacts))
    # Summary may read bounded indexed records, never native reports or cores.
    for path in result.output_dir.glob('details/runtime/*/*.json'):
        path.unlink()
    summary = get_run_status(result.output_dir).detail_payload['runtime']
    assert summary['input_processes'] == summary['analyzed_processes'] == 1
    assert summary['versions'] == {'go1.26.4': 1}
    assert (summary['goroutines'], summary['frames']) == (1, 3)
    assert (summary['objects'], summary['object_candidates'], summary['types']) == (1, 1, 2)
    assert (summary['functions'], summary['disassembled'], summary['pseudocode']) == (2, 1, 1)
    assert summary['not_analyzed'] == []


def test_summary_without_go_records_and_legacy_schema_stays_readable(bundle):
    import sqlite3
    assert 'runtime' not in get_run_status(bundle.output_dir).detail_payload
    with sqlite3.connect(bundle.output_dir / 'analysis.db') as db:
        db.execute('PRAGMA user_version=1')
    assert 'runtime' not in get_run_status(bundle.output_dir).detail_payload


@pytest.mark.parametrize('status,profile_status,reason', [
    ('partial', 'conflict', 'Conflicting Go runtime profile'),
    ('unsupported', 'unsupported', 'Unsupported Go runtime profile'),
    ('not_run', 'not_run', 'Go runtime profile not selected'),
    ('not_found', 'selected', 'Runtime structures not found'),
    ('failed', 'selected', 'Runtime analysis failed'),
])
def test_summary_keeps_recovery_decisions_and_retained_code(inputs, native_reports, status, profile_status, reason):  # noqa: F811
    from go_runtime_analyzer.runtime_state.models import RuntimeProfileDecision
    from memory_analyzer.presentation.renderers import render

    prepared, runtime, code, artifacts = native_reports
    runtime = replace(runtime, status=status, profile_decision=RuntimeProfileDecision(profile_status))
    result = saved_go.__wrapped__(inputs, (prepared, runtime, code, artifacts))
    summary = get_run_status(result.output_dir)
    observed = summary.detail_payload['runtime']
    assert observed['analyzed_processes'] == 0
    assert observed['versions'] == {}
    assert observed['not_analyzed'] == [{'host_pid': 42, 'reason': reason}]
    assert observed['functions'] == observed['disassembled'] == 2
    text = render(result, summary=summary)
    assert '2 functions identified' in text and '2 disassembled' in text
    assert 'Not analyzed: PID 42' in text and reason in text


def test_runtime_only_completion_has_no_kernel_counts(saved_go):
    from memory_analyzer.presentation.renderers import render

    text = render(saved_go, summary=get_run_status(saved_go.output_dir))
    assert 'Go Runtime' in text and 'functions identified' in text
    assert 'Kernel' not in text and 'FDs' not in text and 'kernel messages' not in text


def test_saved_code_keeps_function_budget_usage_and_source_revision(saved_go):
    units = query(QueryFilter(saved_go.output_dir, 'code', engine='runtime'))
    used = []
    for unit in units.records:
        view = query(QueryFilter(saved_go.output_dir, 'code', selector=unit['unit_id'], section='control_flow'))
        row = view.detail_payload['observations'][0]
        assert row['representation']['producer_version'] == 'f0e1263'
        assert row['data']['budget']['scope'] == 'function'
        used.append(row['data']['budget']['used']['instructions'])
    assert used == [2, 1]


def test_saved_code_keeps_global_stop_scope_and_usage(inputs, native_reports):  # noqa: F811
    from go_runtime_analyzer.code_reconstruction import CodeLimits, recover_code

    prepared, runtime, _, artifacts = native_reports
    code = recover_code(prepared, runtime, limits=CodeLimits(max_total_work=1))
    result = saved_go.__wrapped__(inputs, (prepared, runtime, code, artifacts))
    unit = query(QueryFilter(result.output_dir, 'code', engine='runtime')).records[0]['unit_id']
    view = query(QueryFilter(result.output_dir, 'code', selector=unit, section='control_flow'))
    data = view.detail_payload['observations'][0]['data']
    assert data['budget']['used']['instructions'] == 1
    event = data['budget_events'][0]
    assert (event['reason'], event['scope'], event['used'], event['limit']) == (
        'total_work budget exhausted', 'global', 1, 1)


@pytest.fixture
def saved_go(inputs, native_reports):  # noqa: F811 -- imported pytest fixture
    prepared = native_reports[0]
    manifest = prepared.memory._manifest_path
    value = json.loads(manifest.read_text())
    value.update(node='test-node', boot_id='test-boot')
    for process in value['processes']:
        if process['status'] == 'partial':
            process['details'].update(durable_ns=300, partial_retained_ns=400)
    manifest.write_text(json.dumps(value), encoding='utf-8')

    class ProjectionFixture:
        name = 'runtime'

        def run(self, context, memory, request):
            target = next(iter(context.processes.values()))
            folder = request.output_dir / 'details/runtime/p42_s100'
            folder.mkdir(parents=True)
            batches = tuple(iter_target_batches(target, *native_reports, detail_dir=folder))
            return EngineResult(self.name, 'partial', now(), now(),
                detail_files={p.name: p for p in folder.glob('*.json')}, batches=batches,
                capabilities=tuple(Capability(feature, 'available', target.target_id)
                                   for feature in ('code', 'objects', 'goroutines', 'frames')))

    registry = AnalyzerRegistry()
    registry.register(ProjectionFixture())
    result = analyze(replace(inputs, engines=('runtime',), poddump_manifests=(manifest,),
                             poddump_core_dirs=(prepared.memory._core.path.parent,)), registry=registry)
    assert result.engines[0]['status'] == 'partial', result.engines
    return result


def test_existing_go_views_keep_state_bytes_and_evidence(saved_go, monkeypatch):
    out = saved_go.output_dir
    monkeypatch.setattr('go_runtime_analyzer.runtime_analyzer.analyze', lambda *a, **k: pytest.fail('reanalysis'))
    units = query(QueryFilter(out, 'code', engine='runtime'))
    assert units.total == 2
    unit = units.records[0]['unit_id']
    data = query(QueryFilter(out, 'code', selector=unit, section='bytes')).detail_payload
    assert data['observations'][0]['data']['saved_blobs'][0]['data'] == 'b801000000c3'
    pseudo = query(QueryFilter(out, 'code', selector=unit, section='pseudo')).detail_payload['observations'][0]
    assert pseudo['data']['original_source'] is False and pseudo['data']['execution_history'] is False
    assert pseudo['evidence']['source_pointer'] == '/functions/0'
    goroutines = query(QueryFilter(out, 'goroutines', target_id='42:100', goid=7,
                                   goroutine_status='_Gwaiting', include_raw_detail=True))
    assert goroutines.total == 1 and goroutines.records[0]['status_label'] == '_Gwaiting'
    assert goroutines.records[0]['detail_payload']['status'] == 'partial'
    assert goroutines.records[0]['detail_payload']['frames'][0]['raw_pc'] == '0x4000'
    objects = query(QueryFilter(out, 'objects', engine='runtime'))
    obj = query(QueryFilter(out, 'objects', selector=objects.records[0]['object_id']))
    assert obj.records[0]['detail_payload']['fields']['value'] == 0
    assert query(QueryFilter(out, 'find', search_text='main.a')).total >= 1
    process = query(QueryFilter(out, 'process', selector='42', section='goroutines'))
    assert process.total == 1


def test_saved_go_cli_outputs_existing_commands(saved_go, capsys):
    assert main(['show', 'code', '--engine', 'runtime', '--out', str(saved_go.output_dir), '--json']) == 2
    assert len(json.loads(capsys.readouterr().out)['records']) == 2
    assert main(['show', 'goroutines', '--goid', '7', '--out', str(saved_go.output_dir), '--json']) == 2
    assert json.loads(capsys.readouterr().out)['records'][0]['goid'] == '7'


def test_code_view_respects_existing_pagination_before_loading_records(saved_go, monkeypatch):
    reads = []
    original = ResultReader.record

    def checked(reader, record_id):
        reads.append(record_id)
        return original(reader, record_id)

    unit = query(QueryFilter(saved_go.output_dir, 'code', engine='runtime')).records[0]['unit_id']
    monkeypatch.setattr(ResultReader, 'record', checked)
    result = query(QueryFilter(saved_go.output_dir, 'code', selector=unit, limit=1, offset=1))
    assert result.total == 5
    assert len(result.detail_payload['observations']) == 1
    assert len(reads) == 1


def test_process_frames_are_saved_observations(saved_go):
    result = query(QueryFilter(saved_go.output_dir, 'process', selector='42', section='frames', engine='runtime'))
    assert result.detail_payload['observations'][0]['data']['frames'][0]['raw_pc'] == '0x4000'


def test_code_with_only_missing_bytes_explains_the_gap(inputs, native_reports):  # noqa: F811
    from go_runtime_analyzer.memory_input.models import MemoryGap

    function = native_reports[2].functions[0]
    function.fragments = []
    function.gaps = [MemoryGap(0x4000, 0x4006, 'not_captured')]
    result = saved_go.__wrapped__(inputs, native_reports)
    unit = query(QueryFilter(result.output_dir, 'code', engine='runtime')).records[0]['unit_id']
    view = query(QueryFilter(result.output_dir, 'code', selector=unit, section='bytes'))
    data = view.detail_payload['observations'][0]['data']
    assert data['saved_blobs'] == []
    assert data['gaps'][0]['start'] == '0x4000' and data['gaps'][0]['reason'] == 'not_captured'


def test_bytes_view_exposes_split_missing_range_components(inputs, native_reports, monkeypatch):  # noqa: F811
    from functools import partial

    from go_runtime_analyzer.memory_input.models import MemoryGap
    from memory_analyzer.sdk.integrations.go_runtime import projection

    monkeypatch.setattr(projection, 'components', partial(projection.components, limit=160))
    function = native_reports[2].functions[0]
    function.fragments = []
    function.gaps = [MemoryGap(0x4000 + i, 0x4001 + i, 'not_captured') for i in range(20)]
    result = saved_go.__wrapped__(inputs, native_reports)
    unit = query(QueryFilter(result.output_dir, 'code', engine='runtime')).records[0]['unit_id']
    view = query(QueryFilter(result.output_dir, 'code', selector=unit, section='bytes'))
    pieces = [o['data'] for o in view.detail_payload['observations'] if o['data'].get('component') == '/gaps']
    assert sum(len(piece['value']) for piece in pieces) == 20
