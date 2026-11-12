"""Pod membership from saved process identities, independent of memory readers."""

from collections import defaultdict


def container_id(value):
    if not isinstance(value, str):
        return None
    for prefix in ("containerd://", "docker://", "cri-o://", "crio://"):
        if value.startswith(prefix):
            value = value[len(prefix) :]
            break
    return value or None


def merge_metadata(pod, rows):
    conflicts = []
    for field in ("pod_name", "pod_namespace"):
        values = sorted({r[field] for r in rows if r.get(field)})
        pod[field] = values[0] if len(values) == 1 else None
        if len(values) > 1:
            conflicts.append(field)
    pod["metadata_conflicts"] = conflicts


def saved_pods(rows):
    """Count PID generations once; conflicting ownership never seeds CRI mapping."""
    pods, metadata, identities, memberships = {}, defaultdict(list), defaultdict(list), defaultdict(set)
    for row in rows:
        uid = row["pod_uid"]
        if uid:
            pods.setdefault(uid, {"pod_uid": uid, "process_count": 0, "identity_conflicts": 0})
            metadata[uid].append(row)
        key = (row["host_pid"], row["starttime_ticks"]) if row["starttime_ticks"] is not None else row["process_key"]
        identities[key].append(row)
    containers = defaultdict(set)
    for group in identities.values():
        uids = {r["pod_uid"] for r in group if r["pod_uid"]}
        ids = {container_id(r["container_id"]) for r in group} - {None}
        if len(uids) > 1 or len(ids) > 1 or any(r["match_status"] == "ambiguous" for r in group):
            for uid in uids:
                pods[uid]["identity_conflicts"] += 1
            continue
        for uid in uids:
            pods[uid]["process_count"] += 1
            containers[uid].update(ids)
            for ident in ids:
                memberships[ident].add(uid)
    for uid, pod in pods.items():
        pod["container_count"] = len(containers[uid])
        merge_metadata(pod, metadata[uid])
    return pods, memberships
