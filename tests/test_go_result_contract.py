"""Native observations cross the SDK boundary without another analysis or JSON input."""

import hashlib
import json
from dataclasses import replace

import pytest

from go_runtime_analyzer import runtime_analyzer
from go_runtime_analyzer.artifact_extraction import extract_artifacts
from go_runtime_analyzer.code_reconstruction import recover_code
from go_runtime_analyzer.memory_input import InputChangedError
from go_runtime_analyzer.runtime_metadata.models import FieldObservation
from go_runtime_analyzer.runtime_state.models import GoroutineRecord, GoroutineReport, ObjectView
from memory_analyzer.sdk.contracts import ProcessTarget
from tests.go_runtime import test_code_pipeline as native_fixture
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime.test_runtime_contract import SETTINGS


def capture(path):
    return make_capture(path, *resident_image(blob=build_blob('go1.26.10', SETTINGS)))


def test_reports_ready_receives_same_live_models_once(tmp_path):
    core, manifest = capture(tmp_path)
    seen = []

    def ready(prepared, runtime, code, artifacts):
        assert runtime.source_memory is prepared.memory
        assert code.source_runtime is runtime
        prepared.memory.verify_unchanged()
        assert len(list((tmp_path / 'with_callback').glob('*.json'))) == 5
        seen.append(prepared.memory)

    runtime_analyzer.analyze(core, manifest, tmp_path / 'with_callback', reports_ready=ready)
    runtime_analyzer.analyze(core, manifest, tmp_path / 'without_callback')
    assert len(seen) == 1
    with pytest.raises(ValueError):
        seen[0].verify_unchanged()
    for path in (tmp_path / 'with_callback').glob('*.json'):
        assert path.read_bytes() == (tmp_path / 'without_callback' / path.name).read_bytes()


@pytest.mark.parametrize('mutate', [False, True])
def test_failed_export_or_changed_input_never_leaves_valid_reports(tmp_path, mutate):
    core, manifest = capture(tmp_path)

    def ready(*reports):
        if mutate:
            with core.open('ab') as stream:
                stream.write(b'changed')
        else:
            raise OSError('delivery failed')

    with pytest.raises(InputChangedError if mutate else OSError):
        runtime_analyzer.analyze(core, manifest, tmp_path / 'result', reports_ready=ready)
    assert not (tmp_path / 'result').exists()


@pytest.fixture
def native_reports():
    fixture = native_fixture.PipelineTests()
    fixture.setUp()
    try:
        prepared, runtime = fixture.setup_input()
        goroutine = GoroutineRecord(
            address=0x4800, goid=7, status='partial',
            fields={'atomicstatus': 4, 'state_name': '_Gwaiting', 'waitreason_name': 'waitReasonIOWait'},
            frames=({'raw_pc': 0x4000, 'function': (0x2100, 0), 'function_name': 'main.a'},),
            native_fields={'stack.lo': FieldObservation(value=0x5000),
                           'stack.hi': FieldObservation(value=0x6000)},
            issues=('frame tail not captured',),
        )
        view = ObjectView(0x4900, (0x2100, 0x2200), 8, 'allocated', 'partial',
                          {'value': 0}, ('member missing',), type_name='main.Counter')
        runtime = replace(runtime, goroutines=GoroutineReport((goroutine,), status='partial'), objects=(view,))
        code = recover_code(prepared, runtime)
        artifacts = extract_artifacts(prepared, runtime, code)
        yield prepared, runtime, code, artifacts
    finally:
        fixture.doCleanups()


def process_target(prepared, target_id='42:100'):
    core = prepared.memory._core.path
    return ProcessTarget(
        target_id, 42, 100, None, None, None, None, None, 'core:' + target_id,
        core, hashlib.sha256(core.read_bytes()).hexdigest(), len(prepared.memory.captured_ranges),
        prepared.memory._manifest_path, prepared.memory.process_status,
    )


def test_projection_keeps_identity_bytes_ranges_and_goroutine_state(native_reports, tmp_path):
    from memory_analyzer.sdk.integrations.go_runtime.projection import iter_target_batches

    prepared, runtime, code, artifacts = native_reports
    target = process_target(prepared)
    detail = tmp_path / 'details/runtime/p42_s100'
    detail.mkdir(parents=True)
    batches = list(iter_target_batches(target, prepared, runtime, code, artifacts, detail_dir=detail))
    tables = {}
    records, blobs = {}, []
    for batch in batches:
        records.update({r.record_id: r for r in batch.records})
        blobs.extend(batch.blobs)
        for name, rows in batch.tables.items():
            tables.setdefault(name, []).extend(rows)
    assert len(tables['code_units']) == 2
    assert tables['code_units'][0]['target_id'] == '42:100'
    assert records[tables['code_units'][0]['record_id']].payload['instruction_count'] == 2
    assert tables['code_ranges'][0]['start_addr'] == 0x4000
    assert tables['code_ranges'][0]['end_addr'] == code.functions[0].function['code_ranges'][0][1] - 1
    assert blobs[0].data == bytes.fromhex('b801000000c3')
    assert blobs[0].source_file_offset == code.functions[0].fragments[0].file_offset
    assert blobs[0].input_id == 'core:42:100'
    row = tables['goroutines'][0]
    assert row['status_label'] == '_Gwaiting' and row['atomicstatus'] == 4
    assert row['goid'] == '7' and row['stack_lo'] == '0x5000'
    saved = json.loads((tmp_path / row['detail_file']).read_text())
    assert saved['records'][0]['status'] == 'partial'
    assert saved['records'][0]['frames'][0]['raw_pc'] == '0x4000'
    obj = tables['runtime_objects'][0]
    assert obj['address'] == 0x4900 and obj['status'] == 'partial'
    assert records[obj['record_id']].payload['fields']['value'] == 0
    assert {'disassembly', 'pseudocode', 'control_flow', 'machine_code'} <= {
        r['kind'] for r in tables['code_representations']
    }
    other = process_target(prepared, '43:100')
    other_dir = tmp_path / 'details/runtime/p43_s100'
    other_dir.mkdir()
    other_ids = {r.record_id for b in iter_target_batches(
        other, prepared, runtime, code, artifacts, detail_dir=other_dir,
    ) for r in b.records}
    assert not records.keys() & other_ids


def test_goroutine_batches_use_registered_runtime_details(bundle):
    from memory_analyzer.sdk.contracts import EngineResult
    from memory_analyzer.sdk.engine_contracts import ResultBatch
    from memory_analyzer.sdk.storage.writer import StorageWriter
    from memory_analyzer.sdk.util import now

    file = bundle.output_dir / 'details/runtime/goroutines.json'
    file.parent.mkdir(exist_ok=True)
    file.write_text('{"records":[{"goid":7}]}', encoding='utf-8')
    batch = ResultBatch(tables={'goroutines': [{
        'target_id': '42:7', 'goid': '7', 'detail_file': 'details/runtime/goroutines.json',
        'json_pointer': '/records/0',
    }]})
    with StorageWriter(bundle.output_dir) as writer:
        writer.conn.execute("UPDATE analysis_runs SET overall_status='running'")
        writer.write_engine_result(EngineResult('runtime', 'partial', now(), now(),
                                               detail_files={'goroutines': file}, batches=(batch,)))
        assert writer.conn.execute('SELECT goid FROM goroutines').fetchone()[0] == '7'


def test_large_representation_chunks_preserve_escaped_text_and_order():
    from memory_analyzer.sdk.integrations.go_runtime.delivery import components, encoded_size

    value = {'text': '한글\\\"\n' * 1000, 'line/map': list(range(500))}
    parts = list(components(value, limit=512))
    assert all(encoded_size(part) <= 512 for _, _, part in parts)
    assert ''.join(part for key, _, part in parts if key == '/text') == value['text']
    assert [item for key, _, part in parts if key == '/line~1map' for item in part] == value['line/map']


@pytest.mark.parametrize('engine,target,path,code', [
    ('kernel', '42:7', 'details/runtime/g.json', 'wrong_evidence_owner'),
    ('runtime', '43:7', 'details/runtime/g.json', 'unknown_target'),
    ('runtime', '42:7', 'details/kernel/g.json', 'wrong_artifact_owner'),
    ('runtime', '42:7', 'details/runtime/absent.json', 'wrong_artifact_owner'),
])
def test_goroutine_batch_rejects_foreign_details(bundle, engine, target, path, code):
    from memory_analyzer.sdk.contracts import EngineResult
    from memory_analyzer.sdk.engine_contracts import ResultBatch
    from memory_analyzer.sdk.storage.writer import StorageWriter
    from memory_analyzer.sdk.util import SDKError, now

    file = bundle.output_dir / 'details/runtime/g.json'
    file.parent.mkdir(exist_ok=True)
    file.write_text('{"records":[]}', encoding='utf-8')
    batch = ResultBatch(tables={'goroutines': [{'target_id': target, 'goid': '7',
        'detail_file': path, 'json_pointer': '/records/0'}]})
    with StorageWriter(bundle.output_dir) as writer:
        writer.conn.execute("UPDATE analysis_runs SET overall_status='running'")
        writer.conn.commit()
        with pytest.raises(SDKError) as caught:
            writer.write_engine_result(EngineResult(engine, 'partial', now(), now(),
                detail_files={'g': file}, batches=(batch,)))
        assert caught.value.code == code
        assert writer.conn.execute('SELECT count(*) FROM goroutines').fetchone()[0] == 0


def test_many_goroutines_keep_worker_batches_bounded():
    from memory_analyzer.sdk.engine_contracts import ResultBatch
    from memory_analyzer.sdk.integrations.go_runtime.delivery import pack_batches

    batches = list(pack_batches(ResultBatch(tables={'goroutines': [{'goid': str(i)}]})
                                for i in range(20001)))
    assert [len(b.tables['goroutines']) for b in batches] == [10000, 10000, 1]


def test_missing_native_addresses_remain_unknown(native_reports, tmp_path):
    from memory_analyzer.sdk.integrations.go_runtime.projection import iter_target_batches

    prepared, runtime, code, artifacts = native_reports
    runtime = replace(runtime, objects=(replace(runtime.objects[0], address=None),),
                      goroutines=GoroutineReport((GoroutineRecord(),), status='partial'))
    code.functions[0].module_address = None
    folder = tmp_path / 'details/runtime/p42_s100'
    folder.mkdir(parents=True)
    batches = list(iter_target_batches(process_target(prepared), prepared, runtime, code, artifacts,
                                       detail_dir=folder))
    assert not [row for b in batches for row in b.tables.get('runtime_objects', ())]
    objects = [r.payload for b in batches for r in b.records if r.kind == 'go_object']
    assert objects[0]['address'] is None
    goroutines = [row for b in batches for row in b.tables.get('goroutines', ())]
    assert goroutines[0]['g_address'] is None and goroutines[0]['goid'] == ''


def test_single_large_representation_element_is_split_with_its_pointer():
    from memory_analyzer.sdk.integrations.go_runtime.delivery import components

    parts = list(components({'line_map': [{'origins': ['한글' * 500]}]}, limit=128))
    assert {pointer for pointer, _, _ in parts} == {'/line_map/0/origins/0'}
    assert ''.join(value for _, _, value in parts) == '한글' * 500


def test_retained_types_do_not_cite_unrelated_metadata_json(native_reports, tmp_path):
    from go_runtime_analyzer.runtime_state.models import TypeCatalog, TypeRecord
    from memory_analyzer.sdk.integrations.go_runtime.projection import iter_target_batches

    prepared, runtime, code, artifacts = native_reports
    value = TypeRecord(module_address=0x2100, address=0x2200, name='main.Counter')
    runtime = replace(runtime, types=TypeCatalog(records={value.id: value}))
    folder = tmp_path / 'details/runtime/p42_s100'
    folder.mkdir(parents=True)
    records = [record for batch in iter_target_batches(process_target(prepared), prepared, runtime, code,
               artifacts, detail_dir=folder) for record in batch.records if record.kind == 'types']
    assert records[0].payload['name'] == 'main.Counter'
    assert records[0].payload['address'] == '0x2200'
    assert records[0].input_id == 'core:42:100'
    assert records[0].source_file is None and records[0].source_pointer is None
