"""The runtime engine: identify each PodDump target and run the analyzer for its runtime.

One Pod often holds different programs (a Go service, a Rust sidecar, a C
helper, a Python worker). Each target is identified on its own and analyzed by
one backend. A failure in one target is recorded for that target and the
others continue.
"""

import os
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

from ..contracts import EngineResult
from ..engine_contracts import EvidenceRecord, ResultBatch
from ..util import SDKError, atomic_json, now
from .go_runtime.adapter import GoBackend
from .identify import identify_runtime
from .native_runtime.adapter import NativeBackend
from .rust_runtime.adapter import RustBackend
from .target_backend import failed_outcome, join_outcomes
from .unsupported_runtime import UnsupportedManagedBackend

_BUILTIN_BACKEND_TYPES = (GoBackend, RustBackend, NativeBackend, UnsupportedManagedBackend)


def _build_backends():
    return {
        backend.runtime: backend
        for backend in (
            GoBackend(),
            RustBackend(),
            NativeBackend(),
            UnsupportedManagedBackend("python"),
            UnsupportedManagedBackend("jvm"),
            UnsupportedManagedBackend("nodejs"),
            UnsupportedManagedBackend("dotnet"),
            UnsupportedManagedBackend("pypy"),
        )
    }


def _write_target_progress(progress_dir, **event):
    if not progress_dir:
        return
    pdir = Path(progress_dir)
    tid = event.get("target_id") or "engine"
    safe_tid = "".join(c if c.isalnum() or c in "-_." else "_" for c in str(tid))
    atomic_json(pdir / f"{safe_tid}.json", {**event, "updated_at": now()})


def _analyze_target_worker(target, folder, progress_dir=None):
    folder = Path(folder)
    if folder.exists():
        raise SDKError("output_exists", f"Runtime target output already exists: {folder}")
    _write_target_progress(
        progress_dir,
        stage="runtime_target_started",
        target_id=target.target_id,
        host_pid=target.host_pid,
        pod_uid=target.pod_uid,
        pod_name=target.pod_name,
        pod_namespace=target.pod_namespace,
        container_id=target.container_id,
        container_name=target.container_name,
    )
    try:
        identity = identify_runtime(target)
    except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
        outcome = failed_outcome(target, exc, None, "runtime_identification")
        _write_target_progress(
            progress_dir,
            stage="runtime_target_finished",
            target_id=target.target_id,
            host_pid=target.host_pid,
            pod_uid=target.pod_uid,
            pod_name=target.pod_name,
            pod_namespace=target.pod_namespace,
            container_id=target.container_id,
            container_name=target.container_name,
            status=outcome.status,
        )
        return outcome
    kind = identity["kind"]
    version = identity.get("version")
    _write_target_progress(
        progress_dir,
        stage="runtime_identified",
        target_id=target.target_id,
        host_pid=target.host_pid,
        pod_uid=target.pod_uid,
        pod_name=target.pod_name,
        pod_namespace=target.pod_namespace,
        container_id=target.container_id,
        container_name=target.container_name,
        runtime=kind,
        version=version,
    )
    backends = _build_backends()
    backend = backends.get(kind) or UnsupportedManagedBackend(kind)
    outcome = backend.analyze_target(target, folder, identity)
    outcome.errors = [{**error, "runtime": kind} for error in outcome.errors]
    _write_target_progress(
        progress_dir,
        stage="runtime_target_finished",
        target_id=target.target_id,
        host_pid=target.host_pid,
        pod_uid=target.pod_uid,
        pod_name=target.pod_name,
        pod_namespace=target.pod_namespace,
        container_id=target.container_id,
        container_name=target.container_name,
        runtime=kind,
        version=version,
        status=outcome.status,
        error_count=len(outcome.errors),
    )
    return outcome


class RuntimeDispatchAdapter:
    name = "runtime"

    def __init__(self):
        self.backends = _build_backends()

    def _run_one(self, target, folder, memory):
        if folder.exists():
            raise SDKError("output_exists", f"Runtime target output already exists: {folder}")
        memory.report_progress(
            stage="runtime_target_started",
            target_id=target.target_id,
            host_pid=target.host_pid,
            pod_uid=target.pod_uid,
            pod_name=target.pod_name,
            pod_namespace=target.pod_namespace,
            container_id=target.container_id,
            container_name=target.container_name,
        )
        try:
            identity = identify_runtime(target)
        except Exception as exc:  # noqa: BLE001 -- isolate target failures; preserve traceback and peers
            outcome = failed_outcome(target, exc, None, "runtime_identification")
            memory.report_progress(
                stage="runtime_target_finished",
                target_id=target.target_id,
                host_pid=target.host_pid,
                pod_uid=target.pod_uid,
                pod_name=target.pod_name,
                pod_namespace=target.pod_namespace,
                container_id=target.container_id,
                container_name=target.container_name,
                status=outcome.status,
            )
            return outcome
        kind = identity["kind"]
        version = identity.get("version")
        memory.report_progress(
            stage="runtime_identified",
            target_id=target.target_id,
            host_pid=target.host_pid,
            pod_uid=target.pod_uid,
            pod_name=target.pod_name,
            pod_namespace=target.pod_namespace,
            container_id=target.container_id,
            container_name=target.container_name,
            runtime=kind,
            version=version,
        )
        backend = self.backends.get(kind) or UnsupportedManagedBackend(kind)
        outcome = backend.analyze_target(target, folder, identity)
        outcome.errors = [{**error, "runtime": kind} for error in outcome.errors]
        memory.report_progress(
            stage="runtime_target_finished",
            target_id=target.target_id,
            host_pid=target.host_pid,
            pod_uid=target.pod_uid,
            pod_name=target.pod_name,
            pod_namespace=target.pod_namespace,
            container_id=target.container_id,
            container_name=target.container_name,
            runtime=kind,
            version=version,
            status=outcome.status,
            error_count=len(outcome.errors),
        )
        return outcome

    def run(self, context, memory, request):
        started = now()
        targets = list(context.processes.values())
        if not targets:
            return EngineResult(
                self.name,
                "complete",
                started,
                now(),
                warnings=({"code": "no_poddump_targets", "message": "PodDump 대상이 없어 런타임 분석을 건너뛰었습니다."},),
            )
        for target in targets:
            folder = request.output_dir / f"p{target.host_pid}_s{target.starttime_ticks}"
            if folder.exists():
                raise SDKError("output_exists", f"Runtime target output already exists: {folder}")
        if len(targets) == 1:
            t = targets[0]
            outcomes = [self._run_one(t, request.output_dir / f"p{t.host_pid}_s{t.starttime_ticks}", memory)]
        else:
            progress_dir = getattr(memory, "progress_dir", None)
            use_processes = (
                type(self) is RuntimeDispatchAdapter
                and all(isinstance(b, _BUILTIN_BACKEND_TYPES) for b in self.backends.values())
            )
            if use_processes:
                workers = min(len(targets), max(2, min(4, os.cpu_count() or 4)))
                try:
                    with ProcessPoolExecutor(max_workers=workers) as pool:
                        futures = [
                            pool.submit(
                                _analyze_target_worker,
                                target,
                                request.output_dir / f"p{target.host_pid}_s{target.starttime_ticks}",
                                progress_dir,
                            )
                            for target in targets
                        ]
                        outcomes = [fut.result() for fut in futures]
                except (OSError, PermissionError):
                    use_processes = False
            if not use_processes:
                with ThreadPoolExecutor(max_workers=min(4, len(targets)), thread_name_prefix="rt_target") as pool:
                    futures = [
                        pool.submit(
                            self._run_one,
                            target,
                            request.output_dir / f"p{target.host_pid}_s{target.starttime_ticks}",
                            memory,
                        )
                        for target in targets
                    ]
                    outcomes = [fut.result() for fut in futures]
        return join_outcomes(self.name, started, outcomes)

    def link_results(self, context, reader, request):
        conn = reader.conn
        if reader.version < 3 or not context.processes:
            return ()
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"runtime_objects", "kernel_fds", "processes"} <= tables:
            return ()

        proc_by_target = {
            r["target_id"]: r["process_key"]
            for r in conn.execute("SELECT target_id, process_key FROM processes WHERE target_id IS NOT NULL")
        }
        fds_by_proc_fd = {}
        for r in conn.execute("SELECT process_key, fd, file_address, sk_address, path FROM kernel_fds"):
            fds_by_proc_fd.setdefault((r["process_key"], r["fd"]), []).append(dict(r))

        links = []
        seen = set()
        record_id = "runtime:vertical_fd_links"
        obs_rows = conn.execute(
            "SELECT target_id, object_id, object_kind, record_id FROM runtime_objects WHERE engine='runtime'"
        ).fetchall()
        for row in obs_rows:
            pkey = proc_by_target.get(row["target_id"])
            if not pkey:
                continue
            try:
                payload = reader.record(row["record_id"])
            except (SDKError, OSError, ValueError):
                payload = None
            if not isinstance(payload, dict):
                continue
            fd = payload.get("fd", payload.get("fileno"))
            if not isinstance(fd, int) or fd < 0:
                continue
            matched_fds = fds_by_proc_fd.get((pkey, fd), [])
            if not matched_fds:
                continue
            fd_target = f"fd:{pkey}:{fd}"
            sig = (row["object_id"], fd_target)
            if sig not in seen:
                seen.add(sig)
                links.append(
                    {
                        "link_id": f"rlink:{len(links) + 1}",
                        "source_id": row["object_id"],
                        "target_id": fd_target,
                        "relationship": "runtime_object_kernel_fd",
                        "status": "confirmed" if payload.get("path") or payload.get("laddr") else "candidate",
                        "record_id": record_id,
                    }
                )
            for kfd in matched_fds:
                if kfd.get("sk_address"):
                    sk_target = f"socket:{kfd['sk_address']}"
                    sk_sig = (row["object_id"], sk_target)
                    if sk_sig not in seen:
                        seen.add(sk_sig)
                        links.append(
                            {
                                "link_id": f"rlink:{len(links) + 1}",
                                "source_id": row["object_id"],
                                "target_id": sk_target,
                                "relationship": "runtime_object_kernel_socket",
                                "status": "candidate",
                                "record_id": record_id,
                            }
                        )
        if not links:
            return ()
        rec = EvidenceRecord(record_id, "runtime_vertical_links", {"link_count": len(links)})
        return (ResultBatch(records=(rec,), tables={"evidence_links": links}),)
