import io
import json
import os
import sqlite3
import threading
import time
from dataclasses import replace

import pytest

from memory_analyzer.presentation.terminal import ProgressDisplay
from memory_analyzer.sdk import analyze
from memory_analyzer.sdk.contracts import EngineResult, KernelTranslationConfig
from memory_analyzer.sdk.memory.read_api import MemoryRouter
from memory_analyzer.sdk.runner.registry import AnalyzerRegistry
from memory_analyzer.sdk.util import now


def registered(runtime, peer="CorePeer"):
    registry = AnalyzerRegistry()
    registry.register_process("runtime", "tests.worker_fixtures:" + runtime)
    if peer:
        registry.register_process("peer", "tests.worker_fixtures:" + peer)
    return registry


def rows(bundle, query):
    with sqlite3.connect(bundle.output_dir / "analysis.db") as db:
        return db.execute(query).fetchall()


def test_separate_workers_overlap_and_preserve_every_record(inputs):
    result = analyze(replace(inputs, engines=("runtime", "peer")), registry=registered("BarrierRuntime", "BarrierPeer"))
    assert result.status == "complete" and result.post_analysis_hash_verified
    pids = [int((result.output_dir / "details" / name / "ready").read_text()) for name in ("runtime", "peer")]
    assert len({os.getpid(), *pids}) == 3
    assert rows(result, "SELECT engine,count(*) FROM record_refs WHERE kind='fixture' GROUP BY engine") == [
        ("peer", 1), ("runtime", 1),
    ]
    from memory_analyzer.sdk.query.reader import ResultReader

    with ResultReader(result.output_dir) as reader:
        for engine in ("peer", "runtime"):
            assert reader.blob(engine + ":bytes")["data"] == bytes(range(256)).hex()
            payload = reader.record(engine + ":core")
            assert payload["large_address"] == 0xFFFFFFFFFFFFFFFE
            assert payload["label"] == "복구한 값"
    progress = json.loads((result.output_dir / "progress.json").read_text())
    assert set(progress["engines"]) == {"runtime", "peer"}
    assert not (result.output_dir / ".run.lock").exists()


@pytest.mark.parametrize("factory,code", [
    ("ExceptionRuntime", "engine_failed"), ("CrashRuntime", "engine_worker_failed"),
    ("BrokenBatches", "engine_failed"), ("SlowRuntime", "engine_timeout"),
])
def test_failed_worker_never_drops_other_engine_or_commits_incomplete_batches(inputs, factory, code):
    result = analyze(replace(inputs, engines=("runtime", "peer"), timeout_seconds=2), registry=registered(factory))
    assert result.status == "partial" and result.post_analysis_hash_verified
    assert rows(result, "SELECT engine,count(*) FROM record_refs WHERE kind='fixture' GROUP BY engine") == [("peer", 1)]
    assert rows(result, "SELECT code FROM diagnostics WHERE engine_name='runtime'") == [(code,)]
    assert rows(result, "SELECT status FROM engine_runs WHERE engine_name='peer'") == [("complete",)]
    assert not (result.output_dir / ".run.lock").exists()


def test_core_work_does_not_wait_for_kernel_preparation_and_prepares_only_once(inputs, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    calls = []

    def prepare(self, *args):
        calls.append(1)
        entered.set()
        assert release.wait(5)
        return KernelTranslationConfig(0, 0, 0xFFFF888000000000, 0xFFFFC88000000000,
                                       0xFFFFFFFFC0000000, 0, 0, 4)

    class Kernel:
        name = "kernel"

        def run(self, *args):
            return EngineResult(self.name, "complete", now(), now())

    def progress(event):
        if event["stage"] == "engine_finished" and event["engine"] == "runtime":
            assert entered.is_set()
            release.set()

    monkeypatch.setattr(MemoryRouter, "prepare_kernel", prepare)
    reg = registered("CoreRuntime", None)
    reg.register(Kernel())
    result = analyze(replace(inputs, engines=("runtime", "kernel")), registry=reg, progress=progress)
    assert result.status == "complete" and calls == [1]


def test_runtime_lime_dependency_gets_same_preparation(inputs, monkeypatch):
    calls = []

    def prepare(self, *args):
        calls.append(1)
        return KernelTranslationConfig(0, 0, 0xFFFF888000000000, 0xFFFFC88000000000,
                                       0xFFFFFFFFC0000000, 0, 0, 4)

    monkeypatch.setattr(MemoryRouter, "prepare_kernel", prepare)
    result = analyze(replace(inputs, engines=("runtime",)), registry=registered("TranslationRuntime", None))
    assert result.status == "complete" and calls == [1]


def test_kernel_preparation_failure_does_not_stop_core_analysis(inputs, monkeypatch):
    def broken(*args):
        raise ValueError("invalid kernel translation")

    class Kernel:
        name = "kernel"

        def run(self, *args):
            raise AssertionError("must not run after failed preparation")

    monkeypatch.setattr(MemoryRouter, "prepare_kernel", broken)
    reg = registered("CoreRuntime", None)
    reg.register(Kernel())
    result = analyze(replace(inputs, engines=("runtime", "kernel")), registry=reg)
    assert result.status == "partial"
    assert rows(result, "SELECT count(*) FROM record_refs WHERE engine='runtime'") == [(1,)]
    assert rows(result, "SELECT status FROM engine_runs WHERE engine_name='kernel'") == [("failed",)]


@pytest.mark.parametrize("factory,expected", [("LinkRuntime", "complete"), ("BrokenLinkRuntime", "partial")])
def test_links_wait_for_both_results_and_fail_without_discarding_analysis(inputs, factory, expected):
    result = analyze(replace(inputs, engines=("runtime", "peer")), registry=registered(factory))
    assert result.status == expected
    assert rows(result, "SELECT count(*) FROM record_refs WHERE kind='fixture'") == [(2,)]
    assert rows(result, "SELECT count(*) FROM record_refs WHERE record_id='runtime:rolled_back'") == [(0,)]
    assert rows(result, "SELECT count(*) FROM record_refs WHERE record_id='runtime:linked'") == [
        (1 if expected == "complete" else 0,),
    ]


def test_progress_finishes_the_named_engine_without_hiding_other_work():
    stream = io.StringIO()
    progress = ProgressDisplay(stream, color="never")
    progress({"stage": "engine_started", "engine": "runtime"})
    progress({"stage": "engine_started", "engine": "kernel"})
    progress({"stage": "engine_finished", "engine": "runtime", "status": "unconnected"})
    assert progress._active == "Kernel RUNNING"
    progress({"stage": "engine_finished", "engine": "kernel", "status": "partial", "error_count": 0})
    assert "Runtime analysis  NOT CONNECTED" in stream.getvalue()
    assert "Kernel analysis  FINISHED" in stream.getvalue()
    assert progress._active is None


def alive(pid):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        api.OpenProcess.restype = wintypes.HANDLE
        api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = api.OpenProcess(0x100000, False, pid)
        if not handle:
            return False
        try:
            return api.WaitForSingleObject(handle, 0) == 258
        finally:
            api.CloseHandle(handle)
    from pathlib import Path

    state = Path(f"/proc/{pid}/stat")
    return state.exists() and state.read_text().split(") ", 1)[1][0] != "Z"


@pytest.mark.parametrize("cancel", [False, True])
def test_timeout_or_user_cancel_stops_worker_and_descendants(inputs, cancel):
    interrupter = None
    if cancel:
        import _thread

        def interrupt():
            deadline = time.monotonic() + 10
            while not (inputs.output_dir / "details/runtime/ready").exists():
                if time.monotonic() > deadline:
                    return
                time.sleep(0.02)
            _thread.interrupt_main()

        interrupter = threading.Thread(target=interrupt)
        interrupter.start()
    try:
        result = analyze(replace(inputs, engines=("runtime",), timeout_seconds=3),
                         registry=registered("ChildRuntime", None))
    finally:
        if interrupter:
            interrupter.join()
    assert result.status == "failed"
    assert rows(result, "SELECT code FROM diagnostics WHERE engine_name='runtime'") == [
        ("cancelled" if cancel else "engine_timeout",),
    ]
    for filename in ("ready", "child_pid"):
        pid = int((result.output_dir / "details/runtime" / filename).read_text())
        deadline = time.monotonic() + 1
        while alive(pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not alive(pid)
    assert not (result.output_dir / ".run.lock").exists()
    assert rows(result, "SELECT count(*) FROM engine_runs WHERE status='running'") == [(0,)]


def test_progress_callback_failure_cleans_already_started_jobs(inputs):
    def progress(event):
        if event["stage"] == "engine_started" and event["engine"] == "peer":
            raise RuntimeError("broken progress consumer")

    with pytest.raises(RuntimeError, match="broken progress consumer"):
        analyze(replace(inputs, engines=("runtime", "peer")), registry=registered("SlowRuntime"), progress=progress)
    assert not (inputs.output_dir / ".run.lock").exists()
    with sqlite3.connect(inputs.output_dir / "analysis.db") as db:
        assert db.execute("SELECT count(*) FROM engine_runs WHERE status='running'").fetchone()[0] == 0


def test_installed_runtime_entry_point_uses_isolated_worker(monkeypatch):
    from types import SimpleNamespace

    from memory_analyzer.sdk.runner.process_adapter import ProcessAdapter
    from memory_analyzer.sdk.runner.registry import default_registry

    monkeypatch.setattr("importlib.metadata.entry_points", lambda **kwargs: [
        SimpleNamespace(value="tests.worker_fixtures:CoreRuntime"),
    ])
    assert isinstance(default_registry().get("runtime"), ProcessAdapter)


def test_duplicate_installed_runtime_is_rejected(monkeypatch):
    from types import SimpleNamespace

    from memory_analyzer.sdk.runner.registry import default_registry
    from memory_analyzer.sdk.util import SDKError

    monkeypatch.setattr("importlib.metadata.entry_points", lambda **kwargs: [
        SimpleNamespace(value="tests.worker_fixtures:CoreRuntime"), SimpleNamespace(value="other:Runtime"),
    ])
    with pytest.raises(SDKError, match="Multiple installed"):
        default_registry()
