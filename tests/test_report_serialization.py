import json

import pytest

from kernel_analyzer.recovery.mapped_file_recovery import save_json


def test_report_keeps_evidence_values_order_and_exclusive_creation(tmp_path):
    path = tmp_path / "report.json"
    value = {"주소": 2**64-1, "extents": [{"raw_hex": "00ff", "offset": 0},
                                           {"missing": True, "reason": None}],
             "path": "a\\b\nc", "fraction": 0.125}
    save_json(path, value)
    assert json.loads(path.read_bytes()) == value
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        save_json(path, {"replace": True})
    assert path.read_bytes() == before
