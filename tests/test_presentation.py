import io
import json
import re

import pytest

from memory_analyzer.cli import main, parser
from memory_analyzer.presentation.renderers import render, render_json, table
from memory_analyzer.presentation.terminal import ProgressDisplay, supports_color
from memory_analyzer.sdk.contracts import AnalysisResult, DataExtent, MissingExtent, ReadRequest, ReadResponse


def test_color_policy_respects_tty_and_environment(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    assert supports_color(Terminal()) and not supports_color(io.StringIO())
    monkeypatch.setenv("NO_COLOR", "")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert not supports_color(Terminal())
    assert supports_color(io.StringIO(), "always")
    assert not supports_color(Terminal(), "never")


@pytest.mark.parametrize("position", ["before", "after"])
def test_color_option_before_or_after_subcommand(position):
    args = ["show", "summary", "--out", "case"]
    args = ["--color", "always", *args] if position == "before" else [*args, "--color", "always"]
    assert parser().parse_args(args).color == "always"


def test_json_output_never_contains_color_or_banner(bundle, capsys):
    code = main(["show", "summary", "--out", str(bundle.output_dir), "--color", "always", "--json"])
    output = capsys.readouterr().out
    assert code == 2 and "\x1b" not in output and "KKUDROK" not in output
    assert json.loads(output)["category"] == "summary"


def test_missing_runtime_query_is_english_and_renders_empty_table(bundle, capsys):
    code = main(["show", "goroutines", "--out", str(bundle.output_dir), "--color", "never"])
    output = capsys.readouterr().out
    assert code == 2 and "NOT CONNECTED" in output and "Showing 0 of 0" in output
    assert "Register" not in output and "module to enable" not in output
    assert not re.search("[가-힣]", output) and "\x1b" not in output


def test_color_output_can_be_disabled_and_table_handles_hostile_evidence(bundle, capsys):
    args = ["show", "processes", "--out", str(bundle.output_dir)]
    main([*args, "--color", "always"])
    assert "\x1b[" in capsys.readouterr().out
    main([*args, "--color", "never"])
    assert "\x1b[" not in capsys.readouterr().out
    rendered = table([{"path": "보관\x1b[31m\nnext"}], [("path", "PATH")], color=True)
    assert "보관" in rendered and "\x1b[31m" not in rendered


def test_runtime_progress_reports_missing_module_without_fake_results():
    stream = io.StringIO()
    progress = ProgressDisplay(stream, color="never")
    progress({"stage": "engine_started", "engine": "runtime"})
    progress({"stage": "engine_finished", "engine": "runtime", "status": "unconnected"})
    output = stream.getvalue()
    assert "Runtime analysis" in output and "NOT CONNECTED" in output
    assert "Register" not in output and len(output.strip().splitlines()) == 2
    assert "COMPLETE" not in output and "recovered" not in output.lower()


def test_cli_error_is_english_and_keeps_nonzero_exit(bundle, capsys):
    code = main(["show", "processes", "--out", str(bundle.output_dir), "--limit", "0", "--color", "never"])
    output = capsys.readouterr().err
    assert code == 1 and "ERROR [invalid_pagination]" in output
    assert "Limit must be between" in output and not re.search("[가-힣]", output)


def test_read_preview_is_bounded_but_json_preserves_all_bytes():
    raw = bytes(range(256)) * 3
    response = ReadResponse(
        ReadRequest("core:42:7", "process_virtual", 4096, len(raw)),
        "complete",
        (DataExtent(4096, len(raw), raw, "core:42:7", 8192),),
        (),
        "poddump_core",
    )
    text = render(response)
    assert "Recovered 768 bytes" in text and "Preview limited to 256 bytes" in text
    assert len([line for line in text.splitlines() if line.startswith("  00000000")]) == 16
    assert bytes.fromhex(json.loads(render_json(response))["extents"][0]["data"]) == raw


def test_english_tree_keeps_original_evidence_text():
    from kernel_analyzer.relations.process_output import render_tree

    data = {
        "schema_version": 7,
        "analysis_feature": "identity",
        "processes": {
            "42": {
                "process_name": "원래프로그램",
                "files": [],
                "network": [],
                "ipc": [],
            }
        },
        "process_index": {},
        "coverage": {},
    }
    text = render_tree(data)
    assert "원래프로그램" in text and "unknown / not provided" in text
    assert not re.search("[가-힣]", text.replace("원래프로그램", ""))


def test_capture_gaps_do_not_mark_finished_analysis_as_partial(tmp_path):
    data = AnalysisResult("run", "partial", tmp_path, ({"engine_name": "kernel", "status": "partial"},), True)
    text = render(data)
    assert "ANALYSIS  FINISHED" in text and "PARTIAL" not in text
    progress = ProgressDisplay(io.StringIO(), color="never")
    progress({"stage": "engine_finished", "engine": "kernel", "status": "partial", "error_count": 0})
    assert "FINISHED" in progress.stream.getvalue() and "PARTIAL" not in progress.stream.getvalue()


def test_actual_failures_remain_visible(tmp_path):
    data = AnalysisResult(
        "run",
        "partial",
        tmp_path,
        (
            {"engine_name": "kernel", "status": "failed"},
            {"engine_name": "fixture", "status": "complete"},
        ),
        True,
    )
    text = render(data)
    assert "FINISHED WITH ERRORS" in text and "FAILED" in text


def test_completion_summary_includes_runtime_counts_without_partial_badges(tmp_path):
    data = AnalysisResult('run', 'partial', tmp_path,
        ({'engine_name': 'kernel', 'status': 'partial'}, {'engine_name': 'runtime', 'status': 'partial'}), True)
    runtime = {"input_processes": 2, "analyzed_processes": 1, "versions": {'go1.26.10': 1},
        "goroutines": 7, "frames": 27, "objects": 30853, "object_candidates": 30853, "types": 1998,
        "functions": 4085, "disassembled": 4085, "pseudocode": 258,
        "not_analyzed": [{'host_pid': 2870, 'reason': 'Go version not identified'}]}
    summary = {'detail_payload': {'runtime': runtime, 'counts': {
        'processes': 2, 'fds': 9, 'sockets': 0, 'files': 10864, 'printk': 598}}}
    text = render(data, summary=summary)
    assert text.index('Kernel') < text.index('Go Runtime')
    assert '2 processes' in text and '10,864 files' in text
    assert '1 analyzed / 2 input processes' in text and 'Go 1.26.10' in text
    assert '7 goroutines' in text and '27 stack frames' in text
    assert '30,853 object candidates' in text and '1,998 type records' in text
    assert '4,085 functions identified' in text and '4,085 disassembled' in text
    assert '258 functions with pseudocode' in text
    assert 'Not analyzed: PID 2870 — Go version not identified' in text
    assert 'PARTIAL' not in text and 'ANALYSIS  FINISHED' in text
    assert 'Results' in text


def test_runtime_summary_versions_zero_counts_and_evidence_text_are_preserved(tmp_path):
    data = AnalysisResult('run', 'partial', tmp_path, ({'engine_name': 'runtime', 'status': 'partial'},), True)
    runtime = {"input_processes": 3, "analyzed_processes": 2,
        "versions": {'go1.26.10': 1, 'go1.27.3': 1}, "goroutines": 0, "frames": 0, "objects": 3,
        "object_candidates": 1, "types": 0, "functions": 0, "disassembled": 0, "pseudocode": 0,
        "not_analyzed": [{'host_pid': 99, 'reason': 'Unavailable\x1b[31m\nnext'}]}
    text = render(data, summary={'detail_payload': {'runtime': runtime}})
    assert '2 analyzed / 3 input processes' in text
    assert 'Go 1.26.10 (1)' in text and 'Go 1.27.3 (1)' in text
    assert '0 goroutines' in text and '0 stack frames' in text
    assert '2 object records' in text and '1 object candidates' in text
    assert '\x1b' not in text and '\nnext' not in text
    runtime.update(analyzed_processes=0, versions={}, objects=0, object_candidates=0)
    text = render(data, summary={'detail_payload': {'runtime': runtime}})
    assert '0 analyzed / 3 input processes' in text and 'Not analyzed: PID 99' in text
    assert 'goroutines' not in text


@pytest.mark.parametrize(
    "reason,label",
    [
        ("excluded_by_poddump_coverage", "NOT CAPTURED"),
        ("page_not_present", "NOT MAPPED"),
        ("invalid_virtual_address", "READ ERROR"),
    ],
)
def test_missing_bytes_are_classified_without_inventing_analyzer_failure(reason, label):
    data = ReadResponse(
        ReadRequest("core:42:7", "process_virtual", 4096, 4),
        "missing",
        (),
        (MissingExtent(4096, 4, reason),),
        "poddump_core",
    )
    text = render(data)
    assert label in text and "PARTIAL" not in text


def test_cli_analyze_selects_all_analysis_without_feature_options(bundle, monkeypatch, capsys):
    from memory_analyzer import sdk

    requests = []

    def analyze(request, *, progress):
        requests.append(request)
        progress({"stage": "engine_started", "engine": "runtime"})
        progress({"stage": "engine_finished", "engine": "runtime", "status": "unconnected"})
        return bundle

    monkeypatch.setattr(sdk, "analyze", analyze)
    code = main(
        [
            "analyze",
            "--kernel-dump",
            "kernel",
            "--pod-manifest",
            "pod/manifest.json",
            "--isf",
            "isf.json",
            "--out",
            "result",
            "--color",
            "always",
            "--json",
        ]
    )
    streams = capsys.readouterr()
    assert code == 2 and json.loads(streams.out)["run_id"] == bundle.run_id
    assert "\x1b" not in streams.out and "KKUDROK" not in streams.out
    assert requests[0].engines == ("runtime", "kernel")
    assert set(requests[0].kernel_submodes) == {"relations", "network", "files", "terminal", "printk", "forensics"}


@pytest.mark.parametrize("option,value", [("--engines", "kernel"), ("--kernel-modes", "network")])
def test_removed_feature_options_are_rejected(option, value):
    with pytest.raises(SystemExit) as exc:
        parser().parse_args(
            [
                "analyze",
                "--kernel-dump",
                "kernel",
                "--isf",
                "isf.json",
                "--pod-manifest",
                "manifest.json",
                "--out",
                "new",
                option,
                value,
            ]
        )
    assert exc.value.code == 2


def test_live_progress_stops_cleanly_on_interruption(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    stream = Terminal()
    progress = ProgressDisplay(stream)
    progress({"stage": "engine_started", "engine": "kernel"})
    assert progress._thread.is_alive()
    progress.close()
    assert not progress._thread.is_alive()
    assert stream.getvalue().endswith("\r\x1b[2K")
    assert "FINISHED" not in stream.getvalue()


def test_redirected_progress_and_quiet_have_no_cursor_controls():
    for quiet in (False, True):
        stream = io.StringIO()
        progress = ProgressDisplay(stream, quiet=quiet, color="never")
        progress.start(("runtime", "kernel"))
        progress({"stage": "validating_inputs"})
        progress({"stage": "failed"})
        progress.close()
        assert "\x1b" not in stream.getvalue() and progress._thread is None
        assert (stream.getvalue() == "") if quiet else "FAILED" in stream.getvalue()
