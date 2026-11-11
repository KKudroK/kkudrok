"""Untrusted captured bytes must not become terminal commands or conclusions."""
import base64

from memory_analyzer.presentation.browse import render_browse
from memory_analyzer.sdk import query
from memory_analyzer.sdk.contracts import QueryFilter
from memory_analyzer.sdk.query.reader import ResultReader
from memory_analyzer.sdk.storage.writer import StorageWriter


def view(title, value, engine="kernel"):
    return render_browse({
        "records": [], "total": 0,
        "detail_payload": {
            "title": title, "state": "AVAILABLE",
            "observations": [{"engine": engine, "data": value}],
        },
    })


def test_terminal_preview_preserves_values_escapes_controls_and_reports_bad_bytes():
    raw = b'PASSWORD="four secret words"\nTOKEN=prefixabcdefghsuffix\n\x1b[2Jhello'
    result = view("Terminal", {"terminals": [{
        "name": "tty\x1b[31m", "n_tty": {"read_buf": {"extents": [
            {"base64": base64.b64encode(raw).decode()}, {"base64": "not-base64!"},
        ]}},
    }]})
    assert "Captured terminal session" in result and "History" not in result
    assert "\x1b" not in result and "hello" in result
    assert 'PASSWORD="four secret words"' in result and "TOKEN=prefixabcdefghsuffix" in result
    assert "PARSE ERROR" in result


def test_namespace_difference_and_unknown_do_not_claim_isolation():
    result = view("Isolation", {"namespace_comparisons": {
        "mount": {"matches_host": None}, "net": {"matches_host": False}, "pid": {"matches_host": True},
    }})
    assert "UNKNOWN" in result and "NO" in result and "YES" in result
    assert "isolated" not in result


def test_core_note_names_and_read_failures_are_not_overstated():
    result = view("Execution", {"notes": {"prpsinfo": {
        "psargs": "short args TOKEN=keepthissecret", "fname": "truncated-name",
    }}}, "core")
    assert "Captured args" in result and "Process name" in result
    assert "keepthissecret" in result and "Command line" not in result
    result = view("Execution", {"status": "AVAILABLE", "errors": [{"error": "bytes not collected"}]})
    assert "Read issue" in result and "Anomaly" not in result


def test_quoted_and_url_values_are_preserved_in_execution_view():
    args = "SECRET='abcd efgh' DB=postgres://u:secret@host/db"
    result = view("Execution", {"notes": {"prpsinfo": {"psargs": args}}}, "core")
    assert args in result


def test_execution_displays_registers_from_the_actual_kernel_contract():
    result = view("Execution", {"thread_peeks": [{
        "tid": 42, "register_source": "kernel_stack_pt_regs",
        "ip_peek": {"saved_user_ip": "0x1234"}, "stack_peek": {"saved_user_sp": "0x5678"},
    }]})
    assert "0x1234" in result and "0x5678" in result and "kernel_stack_pt_regs" in result


def test_shared_terminal_report_keeps_its_scope_visible():
    result = view("Terminal", {"scope": "shared_capture_terminal_report", "report": {"terminals": []}})
    assert "Scope  All captured targets" in result


def test_find_uses_consistent_unicode_case_matching(bundle):
    with StorageWriter(bundle.output_dir) as writer, writer.conn:
        writer.conn.execute("UPDATE processes SET comm=?", ("Straße-ÉTAT",))
    for text in ("STRASSE", "état"):
        result = query(QueryFilter(bundle.output_dir, "find", search_text=text))
        assert any(r["kind"] == "process" for r in result.records)


def test_find_pages_across_categories_without_fetching_all_matches(bundle):
    with StorageWriter(bundle.output_dir) as writer, writer.conn:
        writer.conn.execute("UPDATE processes SET comm='match'")
        writer.conn.executemany(
            "INSERT INTO kernel_files_dcache(file_id,path,detail_file,line_number,byte_offset,byte_length) "
            "VALUES(?,'/match','fixture.jsonl',1,0,2)", [(str(i),) for i in range(4)],
        )
    whole = query(QueryFilter(bundle.output_dir, "find", search_text="match", limit=100))
    assert whole.total >= 2
    queries = []
    with ResultReader(bundle.output_dir) as reader:
        reader.conn.set_trace_callback(queries.append)
        pages = [reader.query(QueryFilter(bundle.output_dir, "find", search_text="match", limit=1, offset=i))
                 for i in range(whole.total + 1)]
    assert [row for page in pages for row in page.records] == list(whole.records)
    assert all(page.total == whole.total for page in pages)
    reads = [q for q in queries if q.startswith("SELECT file_id,path")]
    assert reads and all("LIMIT 1" in q for q in reads)
