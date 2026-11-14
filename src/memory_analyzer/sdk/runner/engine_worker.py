"""Process entry point for built-in and explicitly registered adapters."""

import importlib
import sys
import time
import traceback
from pathlib import Path

from kernel_analyzer.common.capture import DumpCase

from ..contracts import EngineResult, KernelTranslationConfig
from ..memory.read_api import MemoryRouter
from ..query.reader import ResultReader
from ..util import SDKError, atomic_json, load_json, now
from .process_control import await_owner
from .worker_protocol import decode_inputs, write_result


def main(config_path):
    directory = Path(config_path).parent
    await_owner(directory / "owner_ready.json")
    value = load_json(config_path)
    context, entries, request = decode_inputs(value)
    try:
        module, factory = value["factory"].split(":")
        adapter = getattr(importlib.import_module(module), factory)()
        if adapter.name != value["engine"]:
            raise SDKError("invalid_engine_result", "Registered and loaded analyzer names differ")
        if value["phase"] == "link":
            hook = getattr(adapter, "link_results", None)
            with ResultReader(Path(value["bundle_dir"])) as reader:
                batches = hook(context, reader, request) if hook else ()
                result = EngineResult(adapter.name, "complete", value["started_at"], now(), batches=batches)
                write_result(directory, result)
        else:
            with DumpCase(context.kernel_dump_dir, verify_hashes=False) as case, MemoryRouter(context, case, entries) as memory:
                progress_dir = directory / "progress_targets"
                progress_dir.mkdir(parents=True, exist_ok=True)
                memory.progress_dir = progress_dir

                def _report_progress(**event):
                    tid = event.get("target_id") or "engine"
                    safe_tid = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(tid))
                    atomic_json(progress_dir / f"{safe_tid}.json", {**event, "updated_at": now()})

                memory.report_progress = _report_progress

                def translation():
                    atomic_json(directory / "translation_needed.json", {})
                    while not (directory / "translation.json").exists():
                        time.sleep(0.05)
                    reply = load_json(directory / "translation.json")
                    if "error" in reply:
                        raise SDKError(reply["error"]["code"], reply["error"]["message"])
                    if reply["config"] is None:
                        raise SDKError("translator_not_configured", "No kernel translation configuration")
                    return KernelTranslationConfig(**reply["config"])

                memory.kernel_loader = translation
                result = adapter.run(context, memory, request)
                if result.engine_name != adapter.name:
                    raise SDKError("invalid_engine_result", "Analyzer returned another engine's result")
                write_result(directory, result)
        return 0
    except BaseException as exc:  # noqa: BLE001 -- analyzer boundary; failure and traceback remain visible
        traceback.print_exc()
        result = EngineResult(value["engine"], "failed", value["started_at"], now(), errors=({
            "code": getattr(exc, "code", "engine_failed"), "message": str(exc), "error_type": type(exc).__name__,
        },))
        write_result(directory, result)
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
