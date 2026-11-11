"""Concurrent analyzer controllers; only the caller writes the database."""

import copy
import queue
import threading
import traceback
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait

from ..contracts import EngineResult
from ..memory.read_api import MemoryRouter
from ..util import SDKError, atomic_json, now
from .worker_protocol import SpoolBatches, spool_batches


class KernelPreparation:
    def __init__(self, context, case, entries, output_dir, events):
        self.context, self.case, self.entries = context, case, entries
        self.output_dir, self.events = output_dir, events
        self.future = Future()
        self.lock = threading.Lock()
        self.started = False
        self.thread = None

    def request(self):
        with self.lock:
            if not self.started:
                self.started = True
                self.thread = threading.Thread(target=self._prepare, name="kernel_preparation")
                self.thread.start()
        return self.future

    def _prepare(self):
        self.events.put({"stage": "kernel_preparing", "engine": "kernel"})
        try:
            with MemoryRouter(self.context, self.case, copy.deepcopy(self.entries)) as memory:
                config = memory.prepare_kernel(self.output_dir / "cache")
            atomic_json(self.output_dir / "details/translation.json", config)
            self.future.set_result(config)
            self.events.put({"stage": "kernel_prepared", "engine": "kernel"})
        except BaseException as exc:  # noqa: BLE001 -- propagate preparation failure to all dependents
            self.future.set_exception(exc)

    def get(self):
        self.request()
        return self.future.result()

    def close(self):
        if self.thread is not None:
            self.thread.join()


def failure(name, started, exc, output_dir):
    (output_dir / "logs").mkdir(exist_ok=True)
    with (output_dir / "logs" / f"{name}_failure.log").open("w", encoding="utf-8") as log:
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=log)
    return EngineResult(name, "failed", started, now(), errors=({
        "code": "cancelled" if isinstance(exc, KeyboardInterrupt) else getattr(exc, "code", "engine_failed"),
        "message": str(exc) or "Analysis cancelled", "error_type": type(exc).__name__,
    },))


class EngineScheduler:
    def __init__(self, context, case, entries, request, registry, emit):
        self.context, self.case, self.entries = context, case, entries
        self.request, self.registry, self.emit = request, registry, emit
        self.events = queue.Queue()
        self.cancel_event = threading.Event()
        self.preparation = KernelPreparation(context, case, entries, request.output_dir, self.events)
        self.interrupted = False

    def _run(self, name):
        started = now()
        try:
            with MemoryRouter(self.context, self.case, copy.deepcopy(self.entries)) as memory:
                memory.cancel_event = self.cancel_event
                memory.kernel_loader = self.preparation.get
                memory.kernel_future = self.preparation.request
                memory.report_progress = lambda **event: self.events.put({**event, "engine": name})
                if name == "kernel":
                    memory.ensure_kernel_translation()
                if self.cancel_event.is_set():
                    raise SDKError("cancelled", "Analysis cancelled")
                result = self.registry.get(name).run(copy.deepcopy(self.context), memory, self.request)
                if result.engine_name != name or result.status not in (
                    "complete", "partial", "failed", "unconnected", "unsupported",
                ):
                    raise SDKError("invalid_engine_result", "Invalid analyzer name or result status")
                if not isinstance(result.batches, (tuple, list, SpoolBatches)):
                    from dataclasses import replace

                    result = replace(result, batches=spool_batches(
                        self.request.output_dir / "cache/jobs" / name / "delivery", result.batches,
                    ))
                return result
        except BaseException as exc:  # noqa: BLE001 -- analyzer boundary; failure and traceback remain visible
            if isinstance(exc, KeyboardInterrupt):
                self.interrupted = True
                self.cancel_event.set()
            return failure(name, started, exc, self.request.output_dir)

    def run(self):
        # Threads supervise isolated workers; they do not parallelize kernel/Go
        # interpretation inside one Python interpreter.
        pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="analyzer_controller")
        try:
            pending = {}
            for name in self.request.engines:
                self.emit("engine_started", engine=name)
                pending[pool.submit(self._run, name)] = name
            while pending:
                try:
                    done, _ = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                    while not self.events.empty():
                        event = self.events.get_nowait()
                        self.emit(**event)
                    for future in done:
                        name = pending.pop(future)
                        yield name, future.result()
                except KeyboardInterrupt:
                    self.interrupted = True
                    self.cancel_event.set()

        finally:
            self.cancel()
            pool.shutdown(wait=True, cancel_futures=True)

    def cancel(self):
        self.cancel_event.set()

    def close(self):
        self.cancel()
        self.preparation.close()
