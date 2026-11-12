"""Read-only inventory of Pods represented by saved process evidence."""

import json
from collections import defaultdict

from ..contracts import QueryResult
from ..pods import merge_metadata, saved_pods
from ..util import SDKError


def query_pods(reader, f, run_status):
    if f.include_raw_detail:
        raise SDKError("unsupported_filter", "Pod inventory does not have a single raw detail record.")
    processes = [dict(r) for r in reader.conn.execute("SELECT * FROM processes ORDER BY process_key")]
    pods, _ = saved_pods(processes)
    state = {"version": 1, "available": False, "partial": False, "scope": "saved_network_evidence"}
    if reader.version == 2:
        marker = reader.conn.execute("SELECT value FROM storage_state WHERE key='cri_index'").fetchone()
        if marker:
            state = json.loads(marker[0])
            if state.get("version") != 1:
                state = {**state, "available": False}
    notes = ["Pods and container IDs come from saved process evidence; sandbox IDs may be included."]
    counts, metadata = {}, defaultdict(list)
    if state["available"]:
        counts = dict(
            reader.conn.execute(
                "SELECT pod_uid,count(DISTINCT observation_id) FROM cri_pod_links WHERE status='matched' GROUP BY pod_uid"
            )
        )
        for row in processes:
            metadata[row["pod_uid"]].append(row)
        for row in reader.conn.execute("SELECT pod_uid,pod_name,pod_namespace FROM cri_pod_metadata"):
            metadata[row["pod_uid"]].append(dict(row))
        notes.append(
            "CRI counts observed messages within saved network scope; requests and responses count separately."
        )
        if state["partial"]:
            notes.append("Some network evidence could not be decoded; CRI counts may be incomplete.")
        if state.get("conflicting_observations"):
            notes.append("Conflicting CRI identity associations are excluded from matched counts.")
        notes.append("CRI observations do not prove execution or delivery.")
    else:
        notes.append("CRI not indexed for this bundle (-); zero is shown only when an index is available.")
    for uid, pod in pods.items():
        pod["cri_count"] = counts.get(uid, 0) if state["available"] else None
        if metadata[uid]:
            merge_metadata(pod, metadata[uid])
    if any(p["identity_conflicts"] or p["metadata_conflicts"] for p in pods.values()):
        notes.append(
            "Conflicting process identities are excluded from counts; conflicting names are shown as - (details: --json)."
        )
    rows = [pods[uid] for uid in sorted(pods) if f.pod_uid is None or uid == f.pod_uid]
    return QueryResult(
        "pods",
        run_status,
        tuple(rows[f.offset : f.offset + f.limit]),
        len(rows),
        offset=f.offset,
        limit=f.limit,
        detail_payload={
            "view": "browse",
            "title": "Pods",
            "state": "AVAILABLE",
            "fields": ["pod_namespace", "pod_name", "pod_uid", "container_count", "process_count", "cri_count"],
            "notes": notes,
            "cri_index": state,
        },
    )
