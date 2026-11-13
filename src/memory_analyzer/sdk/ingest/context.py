from uuid import uuid4

from ..contracts import ProcessTarget, TargetContext
from .validate import validate_inputs


def build_target_context(request):
    case, isf, entries, meta, inputs, warnings = validate_inputs(request)
    by_id = {r.input_id: r for r in inputs}
    m, source = case.manifest, case.manifest["source"]
    processes = {}
    for key, e in entries.items():
        raw = meta[key]
        processes[key] = ProcessTarget(
            key,
            e.pid,
            e.starttime_ticks,
            raw.get("pod_name"),
            raw.get("pod_namespace", raw.get("namespace")),
            e.pod_uid,
            e.container_id,
            None,
            f"core:{key}",
            e.core_path,
            by_id[f"core:{key}"].sha256,
            len(e.captured_runs),
            e.manifest_path,
            e.capture_status,
        )
    context = TargetContext(
        str(uuid4()),
        source["boot_id"],
        source["node"],
        "lime:primary",
        case.directory,
        case.image,
        m["lime_sha256"],
        case.ledger,
        m["ranges_sha256"],
        isf,
        by_id["kernel:isf"].sha256,
        by_id["lime:primary"].captured_started_at,
        by_id["lime:primary"].captured_ended_at,
        m["scope"],
        processes,
        inputs,
        warnings,
    )
    return context, case, entries
