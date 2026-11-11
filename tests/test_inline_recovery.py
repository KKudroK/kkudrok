import json

from kernel_analyzer.recovery.recover_files import RecoveryProbe, build_catalog


def test_scan_only_inline_record_retains_gaps_and_catalog(tmp_path, monkeypatch):
    record = {
        "inode": "0x1000",
        "inode_number": 7,
        "superblock": "0x2000",
        "path_hint": {"path": "/demo", "basis": "observed"},
        "size": 16,
        "status": "no_content_recovered",
        "recovered_bytes": 0,
        "missing_file_ranges": [[0, 16]],
        "nlink": 1,
        "extents": [],
        "issues": [],
        "folios": [],
        "mapping": "0x3000",
        "file_identity": {"source": "test"},
    }
    from kernel_analyzer.recovery.page_cache import Probe

    monkeypatch.setattr(Probe, "recover", lambda self, row: {"report": None, "_record": record})
    probe = object.__new__(RecoveryProbe)
    probe.tree_proofs = {}
    brief = probe.recover({"inode": "0x1000"})
    assert brief["record"] == record
    for name in ("page-cache", "mapped", "candidates"):
        (tmp_path / name).mkdir()
    (tmp_path / "page-cache/files.jsonl").write_text(json.dumps(brief) + "\n")
    (tmp_path / "page-cache/inodes.jsonl").write_text("")
    (tmp_path / "mapped/files.jsonl").write_text("")
    assert build_catalog(tmp_path, scan_only=True)["views"] == 1
    row = json.loads((tmp_path / "files.jsonl").read_text())
    assert row["missing_file_ranges"] == [[0, 16]]
    assert row["report"] == "page-cache/files.jsonl" and row["report_line"] == 1
    assert row["available_bytes"] == 0 and row["save_plan"] == []
