"""Blocking public API with concurrent, isolated analyzer workers."""

import copy
from dataclasses import replace
from pathlib import Path

from ..contracts import AnalysisResult
from ..ingest.context import build_target_context
from ..ingest.validate import validate_request
from ..memory.read_api import MemoryRouter
from ..query.reader import ResultReader
from ..storage.catalog import build_catalog
from ..storage.indexer import index_cores
from ..storage.pod_inventory import populate_node_derived_tables
from ..storage.writer import StorageWriter
from ..util import SDKError, atomic_json, now, sha256
from .process_adapter import ProcessAdapter
from .registry import default_registry
from .scheduler import EngineScheduler, failure


def analyze(request, *, registry=None, progress=None):
    registry = registry or default_registry()
    for name in request.engines:
        registry.get(name)
    validate_request(request)
    out = Path(request.output_dir).resolve()
    out.mkdir(parents=True)  # O_EXCL-like directory reservation; never replace a run.
    request = replace(request, output_dir=out)
    case = memory = writer = scheduler = None
    lock = out / ".run.lock"
    lock.write_text(str(__import__("os").getpid()), encoding="ascii")

    engine_states = {}

    def emit(stage, **data):
        name = data.get("engine")
        if name:
            engine_states[name] = {**engine_states.get(name, {}), **data, "stage": stage}
        value = {"stage": stage, "updated_at": now(), **data, "engines": copy.deepcopy(engine_states)}
        atomic_json(out / "progress.json", value)
        if progress:
            progress(value)

    try:
        emit("validating_inputs", kernel_dump=Path(request.kernel_dump_dir).name)
        context, case, entries = build_target_context(request)
        writer = StorageWriter(out, context)
        memory = MemoryRouter(context, case, entries)
        atomic_json(
            out / "details/request.json",
            replace(
                request,
                kernel_dump_dir=context.kernel_dump_dir,
                isf_path=context.isf_path,
                poddump_manifests=tuple(Path(p).resolve() for p in request.poddump_manifests),
                poddump_core_dirs=tuple(Path(p).resolve() for p in request.poddump_core_dirs),
            ),
        )
        atomic_json(out / "details/context.json", context)
        core_details = {
            "processes": {
                key: {
                    "target": target,
                    "segments": memory.query_ranges(target.core_input_id),
                    "notes": entries[key].open_core().read_notes(),
                    "provenance": entries[key].provenance(
                        case.manifest.get("start_ns"), case.manifest.get("end_ns"), include_sha256=request.verify_hashes
                    ),
                }
                for key, target in context.processes.items()
            }
        }
        atomic_json(out / "details/core_metadata.json", core_details)
        with writer.conn:
            for name in ("request", "context", "core_metadata"):
                writer.register_artifact(out / f"details/{name}.json", name)
        source = case.manifest.get("source") or {}
        kernel_banner = source.get("kernel_banner") or ""
        banner_parts = str(kernel_banner).split()
        kernel_release = (
            banner_parts[2]
            if len(banner_parts) >= 3 and banner_parts[0].lower() == "linux" and banner_parts[1].lower() == "version"
            else str(kernel_banner)[:48]
        )
        pod_targets = []
        for key, target in context.processes.items():
            prps = core_details["processes"][key]["notes"].get("prpsinfo") or {}
            comm = str(prps.get("fname") or "").rstrip("\x00").strip() or "-"
            pod_targets.append(
                {
                    "target_id": target.target_id,
                    "host_pid": target.host_pid,
                    "comm": comm,
                    "pod_namespace": target.pod_namespace,
                    "pod_name": target.pod_name,
                    "pod_uid": target.pod_uid,
                    "container_name": target.container_name,
                    "container_id": target.container_id,
                }
            )
        emit(
            "inputs_validated",
            target_count=len(context.processes),
            input_count=len(context.inputs),
            pids=[target.host_pid for target in context.processes.values()],
            kernel_bytes=next(r.size_bytes for r in context.inputs if r.input_kind == "kernel_lime"),
            kernel_banner=kernel_banner,
            display_node=source.get("node") or "node",
            boot_id=source.get("boot_id") or "",
            kernel_release=kernel_release,
            isf_name=Path(context.isf_path).name,
            pod_targets=pod_targets,
        )
        results_by_name = {}
        for name in request.engines:
            writer.start_engine(name, context.run_id)
        scheduler = EngineScheduler(context, case, entries, request, registry, emit)
        execution = scheduler.run()
        try:
            for name, result in execution:
                try:
                    if (out / "details/translation.json").is_file():
                        with writer.conn:
                            writer.register_artifact(out / "details/translation.json", "translation")
                    writer.write_engine_result(result)
                except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 -- analyzer boundary; failure and traceback remain visible
                    if isinstance(exc, KeyboardInterrupt):
                        scheduler.interrupted = True
                        scheduler.cancel()
                    result = failure(name, result.started_at, exc, out)
                    writer.write_engine_result(result)
                results_by_name[name] = result
                emit("engine_finished", engine=name, status=result.status, error_count=len(result.errors))
        finally:
            scheduler.cancel()
            execution.close()
        # Cancellation here stops workers, not later source verification.
        interrupted = scheduler.interrupted
        emit("indexing_results")
        with writer.conn:
            if (out / "details/translation.json").is_file():
                writer.register_artifact(out / "details/translation.json", "translation")
            index_cores(writer, context, core_details)
            build_catalog(writer)
            writer.records.flush()
        # Optional links run only after both observations and kernel resource IDs
        # are committed. Link errors preserve all already committed observations.
        if not interrupted:
            emit("linking_results")
            scheduler.cancel_event.clear()
            for name in request.engines:
                adapter, original = registry.get(name), results_by_name[name]
                if original.status not in ("complete", "partial") or not hasattr(adapter, "link_results"):
                    continue
                try:
                    emit("engine_progress", engine=name, detail={"stage": "linking_results"})
                    if isinstance(adapter, ProcessAdapter):
                        with MemoryRouter(context, case, copy.deepcopy(entries)) as link_memory:
                            link_memory.cancel_event = scheduler.cancel_event
                            linked = adapter.link_results(context, link_memory, request)
                        if linked.status == "failed":
                            raise SDKError("link_worker_failed", str(linked.errors))
                        batches = linked.batches
                        writer.write_links(batches, name)
                    else:
                        with ResultReader(out) as reader:
                            writer.write_links(adapter.link_results(context, reader, request), name)
                except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 -- analyzer boundary; failure and traceback remain visible
                    interrupted = isinstance(exc, KeyboardInterrupt)
                    failure(name + "_links", now(), exc, out)
                    error = {"code": "cancelled" if interrupted else "evidence_link_failed", "message": str(exc)}
                    updated = replace(original, status="partial", errors=(*original.errors, error))
                    results_by_name[name] = updated
                    with writer.conn:
                        writer.diagnostic(name, "error", error)
                        writer.conn.execute("UPDATE engine_runs SET status=?,error_count=? WHERE engine_name=?",
                                            (updated.status, len(updated.errors), name))
                    emit("engine_finished", engine=name, status=updated.status, error_count=len(updated.errors))
                    if interrupted:
                        break
        results = [results_by_name[name] for name in request.engines]
        emit("verifying_inputs")
        integrity_errors = []
        verified = request.verify_hashes
        if request.verify_hashes:
            for record in context.inputs:
                try:
                    if sha256(record.file_path) != record.sha256:
                        raise SDKError("input_changed", f"분석 중 입력이 바뀌었습니다: {record.input_id}")
                except (OSError, SDKError) as exc:
                    verified = False
                    integrity_errors.append({"code": "input_changed", "message": str(exc), "input_id": record.input_id})
        else:
            with writer.conn:
                writer.diagnostic(
                    "pipeline",
                    "limitation",
                    {"code": "post_hash_skipped", "message": "실행 후 입력 해시 검증을 생략했습니다."},
                )
        emit("deriving_pod_inventory")
        with writer.conn:
            for error in integrity_errors:
                writer.diagnostic("pipeline", "error", error)
            populate_node_derived_tables(writer, context, core_details)
        usable = any(r.status in ("complete", "partial") for r in results)
        status = (
            "failed"
            if interrupted or integrity_errors or not usable
            else "partial"
            if (request.verify_hashes and not verified) or context.warnings or any(r.status != "complete" for r in results)
            else "complete"
        )
        result = AnalysisResult(
            context.run_id,
            status,
            out,
            tuple({"engine_name": r.engine_name, "status": r.status} for r in results),
            verified,
        )
        atomic_json(out / "details/result.json", result)
        with writer.conn:
            writer.register_artifact(out / "details/result.json", "summary")
        writer.finalize_run(status, verified)
        emit(
            "finished",
            status=status,
            error_count=sum(len(r.errors) for r in results),
            post_analysis_hash_verified=verified,
        )
        return result
    except BaseException as exc:
        if writer:
            with writer.conn:
                writer.diagnostic(
                    "pipeline", "error", {"code": getattr(exc, "code", "pipeline_failed"), "message": str(exc)}
                )
                writer.conn.execute(
                    "UPDATE engine_runs SET status='failed',ended_at=? WHERE status='running'", (now(),)
                )
            writer.finalize_run("failed", False)
        atomic_json(
            out / "failure.json",
            {"status": "failed", "code": getattr(exc, "code", "pipeline_failed"), "message": str(exc)},
        )
        emit("failed", code=getattr(exc, "code", "pipeline_failed"))
        raise
    finally:
        if scheduler:
            scheduler.close()
        if memory:
            memory.close()
        if case:
            case.close()
        if writer:
            writer.close()
        lock.unlink(missing_ok=True)
