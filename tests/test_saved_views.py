import base64
import hashlib
import json
import sqlite3

import pytest

from memory_analyzer.presentation.recovery import saved_contents, socket_rows
from memory_analyzer.presentation.terminal_buffers import buffer_panel, byte_lines, cell_width, render_terminals
from memory_analyzer.sdk.query.reader import ResultReader
from memory_analyzer.sdk.query.recovery import file_contents, network_contents, saved_piece, socket_context
from memory_analyzer.sdk.util import SDKError


def segment(raw, offset=0):
    return {"offset": offset, "length": len(raw), "base64": base64.b64encode(raw).decode()}


def test_terminal_uses_retained_bytes_and_groups_only_verified_peers():
    terms = [
        {"name": "master", "address": "a", "link_address": "b", "reciprocal_link_valid": True,
         "direction": "output_to_client", "n_tty": {"read_buf": {
             "counter_range_valid": True, "segments": [segment(b"output\n")],
             "extents": [segment(b"unrelated allocation garbage")],
         }}},
        {"name": "slave", "address": "b", "link_address": "a", "reciprocal_link_valid": True,
         "direction": "input_to_program", "references": [{"pid": 42, "process": "sh", "fd": 0}],
         "n_tty": {"read_buf": {"counter_range_valid": True, "segments": [segment(b"input\n")]}}},
    ]
    rendered = "\n".join(render_terminals({"terminals": terms}))
    assert rendered.count("Session  ") == 1 and "garbage" not in rendered
    assert rendered.count("┌") == 1 and "Additional input" in rendered
    assert "HOST PID" in rendered and "│ output" in rendered and "│ input" in rendered
    terms[1]["reciprocal_link_valid"] = False
    assert "\n".join(render_terminals({"terminals": terms})).count("Session  ") == 2


def test_terminal_joins_contiguous_utf8_and_preserves_values_and_gaps():
    raw = "안녕\nPASSWORD=supersecret".encode()
    lines = "\n".join(byte_lines([segment(raw[:2]), segment(raw[2:], 2)], width=12))
    flattened = "".join(line.split(" | ", 1)[-1] for line in lines.splitlines())
    assert "안녕" in lines and "PASSWORD=supersecret" in flattened
    lines = "\n".join(byte_lines([segment(b"a"), segment(b"b", 4)]))
    assert "GAP" in lines and "ab" not in lines


def test_terminal_strips_style_and_queries_without_executing_cursor_controls():
    raw = b"\x1b[31mred\x1b[0m\x1b[6n\n\x1b[2Jdanger"
    text = "\n".join(byte_lines([segment(raw)]))
    assert "\x1b" not in text and "[31m" not in text and "[6n" not in text
    assert "\\x1b[2J" in text and "danger" in text


def test_terminal_panel_keeps_wide_text_aligned_and_host_controls_inert():
    import re

    raw = "안녕 é\nTOKEN=secret-value\n".encode() + b"\x1b]52;c;clipboard\x07\x1b[2J/ # id"
    plain = buffer_panel("pts0 / Input", [segment(raw)], width=24)
    colored = buffer_panel("pts0 / Input", [segment(raw)], width=24, color=True)
    assert [re.sub(r"\x1b\[[0-9;]*m", "", s) for s in colored] == plain
    assert all(cell_width(line) == 28 for line in plain)
    text = "\n".join(plain)
    assert "TOKEN=secret-value" in text and "clipboard" not in text and "\x1b" not in text
    assert "/ # id" in text and "\\x1b[2J" in text


def test_payload_preview_checks_registration_hash_and_size_without_opening_inputs(bundle):
    out = bundle.output_dir
    path = out / "details/network/queue.bin"
    path.parent.mkdir(exist_ok=True)
    raw = bytes(range(256)) * 2
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    relative = path.relative_to(out).as_posix()
    with sqlite3.connect(out / "analysis.db") as db:
        db.execute("INSERT INTO artifacts VALUES(?,?,?,?)", (relative, "payload", digest, len(raw)))
    item = {"file": "queue.bin", "bytes": len(raw), "sha256": digest}
    with ResultReader(out) as reader:
        preview = saved_piece(reader, "details/network/evidence.json", item)
        assert bytes.fromhex(preview["data_hex"]) == raw[:256] and preview["truncated"]
        with pytest.raises(SDKError, match="length/hash"):
            saved_piece(reader, "details/network/evidence.json", {**item, "bytes": 1})
        with pytest.raises(SDKError):
            saved_piece(reader, "details/network/evidence.json", {**item, "file": "../../../outside"})
        row = {"detail_file": "details/network/evidence.json", "json_pointer": "/sockets/0",
               "detail_payload": {"payload_views": [{"queue": "rx", "ranges": [item]}]}}
        assert network_contents(reader, row)["pieces"][0]["queue"] == "rx"
        assert file_contents(reader, "details/files/files.jsonl", {"available_bytes": 20, "save_plan": [item]})["state"] == "NOT SAVED"
    path.write_bytes(b"X" + raw[1:])
    with ResultReader(out) as reader, pytest.raises(SDKError, match="바뀌었습니다"):
        saved_piece(reader, "details/network/evidence.json", item)


def test_socket_holder_is_local_host_pid_and_observations_remain_separate(bundle):
    row = {"id": 1, "owner_pids_json": json.dumps([42]), "sock_address": "0x5000",
           "json_pointer": "/processes/42/network/0", "protocol": "TCP", "state": "10",
           "src_ip": "::", "src_port": 80, "dst_ip": "::", "dst_port": 0}
    with ResultReader(bundle.output_dir) as reader:
        a = {**row, "socket_context": socket_context(reader, row)}
        other = {**row, "id": 2, "state": "LISTEN", "json_pointer": "/sockets/0"}
        b = {**other, "socket_context": socket_context(reader, other)}
        displayed = socket_rows([a, b])
        assert len(displayed) == 2 and [r["source"] for r in displayed] == ["relations", "network"]
        assert all(r["state"] == "LISTEN" and r["local"] == "[::]:80" for r in displayed)
        assert "42 /" in displayed[0]["holders"] and a["state"] == "10"
        assert a["socket_context"]["pid_namespace"] == "host"


def test_hex_preview_preserves_saved_bytes_even_when_text_looks_like_secret():
    raw = b"TOKEN=abcdefgh"
    view = {"state": "SAVED", "pieces": [{"path": "a.bin", "bytes": len(raw), "data_hex": raw.hex()}]}
    text = "\n".join(saved_contents(view))
    assert "MASKED" not in text and "TOKEN=abcdefgh" in text and "61 62 63 64" in text
