"""Synthetic process adapters for lifecycle tests; not Go interpretation."""

import os
import subprocess
import sys
import time

from memory_analyzer.sdk.contracts import EngineResult, ReadRequest
from memory_analyzer.sdk.engine_contracts import CapturedBlob, EvidenceRecord, ResultBatch
from memory_analyzer.sdk.util import now


class CoreRuntime:
    name = "runtime"

    def run(self, context, memory, request):
        extent = memory.read(ReadRequest("core:42:7", "process_virtual", 4096, 4)).extents[0]
        raw = extent.data
        physical = memory.read(ReadRequest("lime:primary", "physical", 0, 256)).extents[0]
        return EngineResult(self.name, "complete", now(), now(), batches=(ResultBatch(records=(EvidenceRecord(
            self.name + ":core", "fixture", {"data": raw.hex(), "pid": os.getpid(),
                                           "large_address": 0xFFFFFFFFFFFFFFFE, "label": "복구한 값"},
            target_id="42:7", input_id="core:42:7",
        ),), blobs=(CapturedBlob(self.name + ":bytes", "lime:primary", "physical",
                                0, physical.source_file_offset, physical.data),)),))


class BarrierRuntime(CoreRuntime):
    peer = "peer"

    def run(self, context, memory, request):
        (request.output_dir / "ready").write_text(str(os.getpid()))
        deadline = time.monotonic() + 8
        while not (request.output_dir.parent / self.peer / "ready").exists():
            if time.monotonic() > deadline:
                raise RuntimeError("Peer never started concurrently")
            time.sleep(0.02)
        return super().run(context, memory, request)


class BarrierPeer(BarrierRuntime):
    name = "peer"
    peer = "runtime"


class CrashRuntime:
    name = "runtime"

    def run(self, *args):
        os._exit(23)


class ExceptionRuntime:
    name = "runtime"

    def run(self, *args):
        raise RuntimeError("intentional worker failure")


class SlowRuntime:
    name = "runtime"

    def run(self, context, memory, request):
        (request.output_dir / "ready").write_text(str(os.getpid()))
        time.sleep(30)


class BrokenBatches(CoreRuntime):
    def run(self, context, memory, request):
        def batches():
            yield next(iter(super(BrokenBatches, self).run(context, memory, request).batches))
            raise RuntimeError("batch stream interrupted")
        return EngineResult(self.name, "complete", now(), now(), batches=batches())


class TranslationRuntime(CoreRuntime):
    def run(self, context, memory, request):
        core = super().run(context, memory, request)
        memory.ensure_kernel_translation()
        return core


class LinkRuntime(CoreRuntime):
    def link_results(self, context, reader, request):
        assert reader.conn.execute("SELECT count(*) FROM record_refs WHERE engine='peer'").fetchone()[0] == 1
        yield ResultBatch(records=(EvidenceRecord("runtime:linked", "link_test", {"both_saved": True}),))


class BrokenLinkRuntime(CoreRuntime):
    def link_results(self, *args):
        yield ResultBatch(records=(EvidenceRecord("runtime:rolled_back", "link_test", {}),))
        raise RuntimeError("link phase failed")


class CorePeer(CoreRuntime):
    name = "peer"


class ChildRuntime:
    name = "runtime"

    def run(self, context, memory, request):
        # Ignore TERM to exercise descendants whose parent has already exited.
        marker = request.output_dir / "child_ready"
        child = subprocess.Popen([sys.executable, "-c",
                                  ("import signal,time,pathlib,sys; "
                                  "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                                   "pathlib.Path(sys.argv[1]).touch(); time.sleep(30)"), str(marker)])
        while not marker.exists():
            time.sleep(0.01)
        (request.output_dir / "child_pid").write_text(str(child.pid))
        (request.output_dir / "ready").write_text(str(os.getpid()))
        time.sleep(30)
