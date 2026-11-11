import hashlib
import json
import shutil
import sqlite3

import pytest

from kernel_analyzer.common.capture import DumpCase
from memory_analyzer import cli, sdk
from memory_analyzer.sdk.contracts import QueryFilter
from memory_analyzer.sdk.storage.writer import StorageWriter
from memory_analyzer.sdk.util import SDKError, sha256


@pytest.fixture
def file_bundle(bundle, inputs):
    out = bundle.output_dir
    root = out / 'details/kernel/files'
    root.mkdir(parents=True)
    payload = bytes(range(16, 20))
    digest = hashlib.sha256(payload).hexdigest()
    with DumpCase(inputs.kernel_dump_dir) as case:
        (root / 'report.json').write_text(json.dumps({'input': case.provenance()}))
    detail = {'payload_provenance': [{'file_offset': 4, 'bytes': 4, 'physical_address': '0x10', 'sha256': digest}]}
    (root / 'piece.json').write_text(json.dumps(detail))
    rows = [
        {'id': 'empty', 'paths': ['/empty'], 'size': 10, 'status': 'no_content_recovered',
         'save_plan': [], 'route': 'page_cache'},
        {'id': 'source-record', 'paths': ['/demo.txt'], 'size': 10, 'status': 'partial_content',
         'route': 'page_cache', 'report': 'piece.json', 'missing_file_ranges': [[0, 4], [8, 10]],
         'file_identity': {'example': 'synthetic'},
         'save_plan': [{'file_offset': 4, 'bytes': 4, 'sha256': digest, 'output': 'fragment.bin'}]},
    ]
    raw_rows = [(json.dumps(row) + '\n').encode() for row in rows]
    (root / 'files.jsonl').write_bytes(b''.join(raw_rows))
    with StorageWriter(out) as writer, writer.conn:
        writer.conn.execute(
            "INSERT INTO engine_runs(engine_name,run_id,status,started_at,ended_at) "
            "VALUES('kernel',?,'complete','2026-11-11','2026-11-11')", (bundle.run_id,)
        )
        for p in root.iterdir():
            writer.register_artifact(p, 'kernel')
        offset = 0
        for number, (row, raw) in enumerate(zip(rows, raw_rows), 1):
            writer.insert_records({'kernel_files_dcache': [{
                'file_id': str(number), 'path': row['paths'][0], 'size_bytes': 10,
                'status': row['status'], 'detail_file': 'details/kernel/files/files.jsonl',
                'line_number': number, 'byte_offset': offset, 'byte_length': len(raw),
            }]})
            offset += len(raw)
    return out, inputs, payload


@pytest.mark.parametrize('version', [1, 2])
def test_save_uses_display_id_keeps_gaps_and_database(file_bundle, tmp_path, version):
    out, _inputs, payload = file_bundle
    with sqlite3.connect(out / 'analysis.db') as connection:
        connection.execute(f'PRAGMA user_version={version}')
    before = sha256(out / 'analysis.db')
    selected = sdk.query(QueryFilter(out, 'files', selector='2'))
    assert selected.total == 1 and selected.records[0]['path'] == '/demo.txt'
    destination = tmp_path / 'saved'
    receipt = sdk.save_file(out, '2', destination, include_contents=True)
    saved = receipt['files'][0]
    assert saved['id'] == '2' and saved['record_id'] == 'source-record'
    assert saved['missing_file_ranges'] == [[0, 4], [8, 10]]
    part = saved['exports'][0]
    assert part['file_offset'] == 4 and bytes.fromhex(part['data_hex']) == payload
    assert (destination / part['output']).read_bytes() == payload
    assert sha256(out / 'analysis.db') == before
    assert json.loads((destination / 'save-report.json').read_text())['status'] == 'saved'


@pytest.mark.parametrize('file_id,code', [('1', 'no_file_content'), ('999', 'unknown_file_id')])
def test_invalid_selection_does_not_open_input(file_bundle, tmp_path, monkeypatch, file_id, code):
    out, _, _ = file_bundle
    monkeypatch.setattr(DumpCase, '__init__', lambda *args: pytest.fail('Input opened for invalid selection'))
    destination = tmp_path / 'saved'
    with pytest.raises(SDKError, match='.') as error:
        sdk.save_file(out, file_id, destination)
    assert error.value.code == code and not destination.exists()


def test_query_does_not_open_input_and_save_can_relocate(file_bundle, tmp_path, monkeypatch):
    out, inputs, _ = file_bundle
    moved = tmp_path / 'moved'
    shutil.copytree(inputs.kernel_dump_dir, moved)
    # Rename the original synthetic input. The saved query must keep working.
    inputs.kernel_dump_dir.rename(tmp_path / 'old_input')
    assert sdk.query(QueryFilter(out, 'files', selector='2', include_contents=True)).total == 1
    receipt = sdk.save_file(out, '2', tmp_path / 'saved', kernel_dump_dir=moved)
    assert receipt['status'] == 'saved'


def test_tampered_catalog_rejected_before_destination(file_bundle, tmp_path):
    out, _, _ = file_bundle
    with (out / 'details/kernel/files/files.jsonl').open('ab') as stream:
        stream.write(b'{}\n')
    with pytest.raises(SDKError) as error:
        sdk.save_file(out, '2', tmp_path / 'saved')
    assert error.value.code == 'detail_integrity_error' and not (tmp_path / 'saved').exists()


def test_changed_original_fails_and_marks_incomplete(file_bundle, tmp_path, monkeypatch):
    from memory_analyzer.sdk import recovery

    out, inputs, _ = file_bundle
    original_hash = recovery.sha256
    monkeypatch.setattr(recovery, 'sha256', lambda path: '0'*64 if path == inputs.kernel_dump_dir/'memory.lime' else original_hash(path))
    destination = tmp_path / 'saved'
    with pytest.raises(SDKError) as error:
        sdk.save_file(out, '2', destination)
    assert error.value.code == 'input_changed'
    assert json.loads((destination / 'save-report.json').read_text())['status'] == 'incomplete'


def test_cli_save_is_one_command_and_reports_errors(file_bundle, tmp_path, capsys):
    out, _, _ = file_bundle
    destination = tmp_path / 'saved'
    assert cli.main(['show', 'files', '2', '--out', str(out), '--save-to', str(destination), '--contents']) == 0
    captured = capsys.readouterr()
    assert 'SAVED' in captured.out and '00000004' in captured.out and not captured.err
    assert 'CAPTURED FRAGMENTS' in captured.out and 'partial_content' not in captured.out
    assert cli.main(['show', 'files', '2', '--out', str(out), '--save-to', str(destination)]) == 1
    assert 'ERROR' in capsys.readouterr().err
    assert cli.main(['show', 'files', '--out', str(out), '--save-to', str(tmp_path/'other')]) == 1


@pytest.mark.parametrize('where', ['analysis', 'input'])
def test_output_stays_outside_evidence(file_bundle, where):
    out, inputs, _ = file_bundle
    destination = (out if where == 'analysis' else inputs.kernel_dump_dir) / 'saved'
    with pytest.raises(SDKError):
        sdk.save_file(out, '2', destination)
    assert not destination.exists()
