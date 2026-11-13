"""Identify the runtime of each PodDump Core without running an analysis.

This answers "which analyzer would read this process" from the Core and its
manifest only. A KernelDump is not needed here; `analyze` still requires it.
"""

import json
from pathlib import Path
from types import SimpleNamespace

from .util import SDKError


def _targets(manifest_path, core_dirs):
    manifest_path = Path(manifest_path).resolve()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SDKError("invalid_manifest", f"Cannot read PodDump manifest: {manifest_path}: {exc}") from exc
    for process in manifest.get("processes") or []:
        name = process.get("file")
        identity = process.get("identity") or {}
        if not name:
            continue
        places = [manifest_path.parent, *(Path(d).resolve() for d in core_dirs)]
        core = next((place / name for place in places if (place / name).is_file()), None)
        yield SimpleNamespace(
            host_pid=identity.get("pid"), starttime_ticks=identity.get("starttime"),
            executable=(process.get("details") or {}).get("executable"),
            container_id=identity.get("container_id"), core_name=name, core_path=core,
            manifest_path=manifest_path, pod_uid=manifest.get("pod_uid"))


def inspect_runtimes(manifests, core_dirs=()):
    """Return one row per Core: runtime kind, version, the evidence, and whether it is supported."""
    from .integrations.identify import identify_runtime

    rows = []
    for manifest in manifests:
        for target in _targets(manifest, core_dirs):
            row = {"host_pid": target.host_pid, "executable": target.executable, "core": target.core_name,
                   "pod_uid": target.pod_uid, "container_id": target.container_id}
            if target.core_path is None:
                rows.append({**row, "runtime": None, "status": "core_not_found",
                             "basis": ["Core file named in the manifest was not found"]})
                continue
            try:
                identity = identify_runtime(target)
            except Exception as exc:  # noqa: BLE001 -- one unreadable Core must not hide the others
                rows.append({**row, "runtime": None, "status": "failed",
                             "basis": [f"{type(exc).__name__}: {exc}"]})
                continue
            routing = identity.get("routing_status")
            kind = identity["kind"]
            supported = {
                "go": routing == "selected",
                "rust": True,
                "native": True,
                "cpython": routing == "selected",
            }.get(kind, False)
            note = None
            if kind == "go" and not supported:
                note = "identified as Go, but this version has no analysis profile"
            elif kind == "cpython" and not supported:
                note = "identified as CPython, but this version or _PyRuntime symbol is unsupported"
            elif kind == "rust" and routing != "selected":
                note = "identified as Rust; no std profile for this toolchain, so typed std objects are not read"
            elif kind not in ("go", "rust", "native", "cpython"):
                note = f"identified as {kind}; runtime-specific memory analysis is unsupported in this release"
            rows.append({**row, "runtime": identity["kind"], "version": identity.get("version"),
                         "status": "identified", "analysis_supported": supported,
                         "routing_status": routing, "note": note, "basis": identity["basis"]})
    if not rows:
        raise SDKError("no_targets", "The manifests list no process Core")
    failed = [r for r in rows if r["status"] != "identified"]
    status = "complete" if not failed else "failed" if len(failed) == len(rows) else "partial"
    return {"status": status, "processes": rows}
