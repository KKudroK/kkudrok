"""Five-layer semantic digests captured from upstream c188341 before porting."""

import hashlib
import json
from pathlib import Path

import pytest

from go_runtime_analyzer.runtime_analyzer import analyze
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime.test_runtime_contract import SETTINGS


def make_input(directory, version, partial):
    mappings, chunks = resident_image(blob=build_blob(version, SETTINGS))
    if partial:
        chunks[-1] = (chunks[-1][0], chunks[-1][1][:-512])
    return make_capture(directory, mappings, chunks)


def report_digests(output):
    result = {}
    for file in sorted(output.glob('*.json')):
        value = json.loads(file.read_text(encoding='utf-8'))
        if file.name == 'memory-input.json':
            # Only host paths vary. All addresses, statuses and reasons remain.
            value['capture']['core'] = '<CORE>'
            value['capture']['manifest'] = '<MANIFEST>'
        raw = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode()
        result[file.name] = hashlib.sha256(raw).hexdigest()
    return result


@pytest.mark.parametrize('version', ['go1.26.10', 'go1.27.3'])
@pytest.mark.parametrize('partial', [False, True])
def test_five_reports_match_upstream_complete_and_partial_capture(tmp_path, version, partial):
    core, manifest = make_input(tmp_path, version, partial)
    output = tmp_path / 'result'
    analyze(core, manifest, output, hash_core=True)
    oracle = json.loads((Path(__file__).parent / 'go_runtime/oracles/integration/digests.json').read_text())
    assert oracle['source_revision'] == 'c188341'
    assert report_digests(output) == oracle['cases'][f'{version}:{partial}']
