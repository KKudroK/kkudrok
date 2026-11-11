"""Existing show commands consume saved Go observations without input memory."""

import json
from dataclasses import replace

import pytest

from memory_analyzer.cli import main
from memory_analyzer.sdk import analyze, query
from memory_analyzer.sdk.contracts import EngineResult, QueryFilter
from memory_analyzer.sdk.engine_contracts import Capability
from memory_analyzer.sdk.integrations.go_runtime.projection import iter_target_batches
from memory_analyzer.sdk.query.reader import ResultReader
from memory_analyzer.sdk.runner.registry import AnalyzerRegistry
from memory_analyzer.sdk.util import now
from tests.test_go_result_contract import native_reports  # noqa: F401 -- shared native model fixture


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
