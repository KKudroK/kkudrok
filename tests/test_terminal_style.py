"""Captured style is reconstructed, while unknown terminal controls stay inert."""
import base64
import copy
import json

import pytest

from memory_analyzer.cli import main
from memory_analyzer.presentation.browse import render_browse
from memory_analyzer.presentation.terminal_buffers import (
    buffer_panel,
    byte_lines,
    cell_width,
    render_terminals,
    transcript_lines,
)
from memory_analyzer.presentation.terminal_style import SGR, apply_style
from memory_analyzer.sdk import QueryFilter, query
from memory_analyzer.sdk.contracts import QueryResult


def segment(raw, offset=0):
    return {"offset": offset, "length": len(raw), "base64": base64.b64encode(raw).decode()}


@pytest.mark.parametrize("code,expected", [
    ("1;34", {"bold": (1,), "foreground": (34,)}),
    ("91;104", {"foreground": (91,), "background": (104,)}),
    ("38;5;201", {"foreground": (38, 5, 201)}),
    ("48;2;1;20;255", {"background": (48, 2, 1, 20, 255)}),
    ("38:2::1:20:255", {"foreground": (38, 2, 1, 20, 255)}),
    ("0;0", {}), ("8;5", {}), ("38;2;999;0;0", {}),
])
def test_only_supported_valid_styles_are_reconstructed(code, expected):
    assert apply_style({}, code) == expected


def test_colors_survive_wraps_utf8_and_fragmented_control_sequences():
    raw = "\x1b[1;34mhan@root: 안녕\nnext\x1b[0m plain".encode()
    pieces = [segment(raw[:3]), segment(raw[3:18], 3), segment(raw[18:], 18)]
    lines = byte_lines(pieces, color=True, width=12, numbered=False)
    plain = byte_lines(pieces, color=False, width=12, numbered=False)
    assert [SGR.sub("", line) for line in lines] == plain
    assert all(cell_width(SGR.sub("", line)) <= 12 for line in lines)
    assert all(";1;34m" in line for line in lines[:2])
    assert "han@root:" in plain[0]  # The prompt must come from saved bytes.
    assert "\x1b" not in "".join(plain)


def test_style_reset_and_gap_do_not_color_unrelated_bytes():
    state = apply_style({}, "1;4;7;31;44")
    assert apply_style(state, "22;24;27;39;49") == {}
    lines = byte_lines([segment(b"\x1b[31mred"), segment(b"normal", 100)], color=True, numbered=False)
    assert "GAP" in lines[1] and ";31m" not in lines[2]


def test_unsafe_controls_do_not_escape_panel_and_styles_preserve_padding():
    raw = b"\x1b[31mred\x1b[0m\x1b[8mvisible\x1b[2J\x1b]52;c;change\x07\x1b[?25l"
    panel = buffer_panel("output", [segment(raw)], width=24, color=True)
    safe = "\n".join(SGR.sub("", line) for line in panel)
    assert "\x1b" not in safe and "visible" in safe and "change" not in safe
    content = "".join(SGR.sub("", line)[2:-2].rstrip() for line in panel[3:-1])
    assert "\\x1b[2J" in content and "\\x1b[?25l" in content
    assert all(cell_width(SGR.sub("", line)) == 28 for line in panel)


def terminal_report():
    return {"terminals": [
        {"name": "master", "address": "a", "link_address": "b", "reciprocal_link_valid": True,
         "direction": "output_to_client", "n_tty": {"read_buf": {
             "counter_range_valid": True, "segments": [segment(b"/ # id\nuid=0\n")],
         }}},
        {"name": "slave", "address": "b", "link_address": "a", "reciprocal_link_valid": True,
         "direction": "input_to_program", "n_tty": {"read_buf": {
             "counter_range_valid": True, "segments": [segment(b"id\nunechoed\n")],
         }}},
    ]}


def test_single_session_keeps_unmatched_input_without_repeating_aligned_commands():
    report = terminal_report()
    original = copy.deepcopy(report)
    text = "\n".join(render_terminals(report))
    assert text.count("┌") == 1 and "/ # id" in text and "unechoed" in text
    assert "Additional input · order unknown" in text
    assert sum(line.strip() == "id" for line in transcript_lines(report['terminals'], width=100, color=False)) == 0
    assert report == original
    report['terminals'][0]['n_tty']['read_buf']['segments'] = []
    assert "unechoed" in "\n".join(render_terminals(report))


def test_cli_terminal_always_displays_one_combined_session(monkeypatch, tmp_path, capsys):
    report = terminal_report()
    result = QueryResult("process", "partial", detail_payload={
        "view": "browse", "title": "Terminal", "state": "AVAILABLE",
        "observations": [{"engine": "kernel", "data": report}],
    })
    monkeypatch.setattr("memory_analyzer.cli.sdk.query", lambda request: result)
    command = ["show", "process", "42", "terminal"]
    assert main(command + ["--out", str(tmp_path), "--color", "never"]) == 2
    text = capsys.readouterr().out
    assert "unechoed" in text and "/ # id" in text and text.count("┌") == 1
    assert main(command + ["wrong", "--out", str(tmp_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "unexpected_selection"


@pytest.mark.parametrize("output,input_text,remaining", [
    (b"uid=0\n", b"id\n", ["id"]),
    (b"/ # id\nuid=0\n", b"id\nid\n", ["id"]),
    (b"han@root:~$ long command\r\nwithwrap\n", b"long commandwithwrap\n", []),
    (b"/ # echo 'a  b'\n", b"echo 'a b'\n", ["echo 'a b'"]),
    (b"message containing id\n", b"id\n", ["id"]),
])
def test_input_alignment_is_conservative_and_preserves_multiplicity(output, input_text, remaining):
    terms = terminal_report()['terminals']
    terms[0]['n_tty']['read_buf']['segments'] = [segment(output)]
    terms[1]['n_tty']['read_buf']['segments'] = [segment(input_text)]
    lines = transcript_lines(terms, width=100, color=False)
    index = lines.index("Additional input · order unknown") if remaining else len(lines) - 1
    assert lines[index + 1:] == remaining


def test_input_is_not_folded_across_missing_or_unordered_output():
    terms = terminal_report()['terminals']
    terms[0]['n_tty']['read_buf']['segments'] = [segment(b"/ # i"), segment(b"d\n", 100)]
    lines = transcript_lines(terms, width=100, color=False)
    assert lines[-2:] == ['id', 'unechoed'] and any('GAP' in line for line in lines)
    terms[0]['n_tty']['read_buf'] = {'extents': [segment(b'/ # id\n')]}
    assert 'Additional input · order unknown' in transcript_lines(terms, width=100, color=False)


def test_distinct_invalid_utf8_bytes_are_not_folded_as_the_same_replacement_character():
    terms = terminal_report()['terminals']
    terms[0]['n_tty']['read_buf']['segments'] = [segment(b'/ # \xff\n')]
    terms[1]['n_tty']['read_buf']['segments'] = [segment(b'\xfe\n')]
    assert 'Additional input · order unknown' in transcript_lines(terms, width=100, color=False)


def test_overview_keeps_capture_data_but_hides_time_table_and_falls_back_to_pod_uid(bundle):
    result = query(QueryFilter(bundle.output_dir, "overview"))
    from memory_analyzer.sdk.util import jsonable
    data = jsonable(result)
    assert "inputs" in data['detail_payload'] and "pod_uid" in data['records'][0]
    data['records'][0].update(pod_name=None, pod_uid="known-pod-uid")
    original = copy.deepcopy(data)
    text = render_browse(data)
    assert "Capture offsets" not in text and "DURATION" not in text and "known-pod-uid" in text
    assert data == original
    data['records'][0]['pod_name'] = "recorded-name"
    assert "recorded-name" in render_browse(data) and "uid:known" not in render_browse(data)
