"""Map typed, wire-present CRI identifiers without interpreting arbitrary strings."""

from collections import defaultdict

from ..pods import container_id

ENTITIES = {
    "Container": "container",
    "ContainerStatus": "container",
    "PodSandbox": "sandbox",
    "PodSandboxStatus": "sandbox",
    "ContainerAttributes": "container",
    "PodSandboxAttributes": "sandbox",
}
ENTITY_BOUNDARIES = frozenset(
    (
        "Container",
        "ContainerStatus",
        "PodSandbox",
        "PodSandboxStatus",
        "ContainerStats",
        "WindowsContainerStats",
        "PodSandboxStats",
    )
)
SINGLE_TARGET = frozenset(
    (
        "RunPodSandbox",
        "StopPodSandbox",
        "RemovePodSandbox",
        "PodSandboxStatus",
        "PodSandboxStats",
        "CreateContainer",
        "StartContainer",
        "StopContainer",
        "RemoveContainer",
        "ContainerStatus",
        "ContainerStats",
        "UpdateContainerResources",
        "ReopenContainerLog",
        "ExecSync",
        "Exec",
        "Attach",
        "PortForward",
        "CheckpointContainer",
        "UpdatePodSandboxResources",
    )
)
CORRELATION = "same_socket_opposite_direction_or_reciprocal_unix_peer"


def identifiers(fields, message_type):
    """Keep list entities separate, with protobuf pointers for every association."""
    groups, metadata, associations = [[]], [], []

    def walk(rows, typ, group, pointer="/protobuf", sandbox_group=None):
        if typ == "PodSandboxStats":
            sandbox_group = group
        observed = [r for r in rows if r.get("wire_present") is True]
        if typ == "PodSandboxMetadata":
            values = {r["name"]: r["value"] for r in observed if r.get("type") == "string"}
            if values.get("uid"):
                metadata.append(
                    {"pod_uid": values["uid"], "pod_name": values.get("name"), "pod_namespace": values.get("namespace")}
                )
        for i, row in enumerate(rows):
            if row.get("wire_present") is not True:
                continue
            name, field_type, value = row.get("name"), row.get("type"), row.get("value")
            ptr = pointer + f"/{i}/value"
            kind = None
            if field_type == "string" and isinstance(value, str) and value:
                if typ == "PodSandboxMetadata" and name == "uid":
                    kind = "pod"
                elif name == "container_id":
                    kind = "container"
                elif name == "pod_sandbox_id":
                    kind = "sandbox"
                elif name == "id":
                    kind = ENTITIES.get(typ)
            if kind:
                ident = container_id(value) if kind != "pod" else value
                if ident:
                    groups[group].append({"kind": kind, "value": ident, "pointer": ptr})
            elif isinstance(value, list) and field_type and not field_type.startswith("map<") and not row.get("packed"):
                child = group
                if field_type in ENTITY_BOUNDARIES:
                    child = len(groups)
                    groups.append([])
                    if sandbox_group is not None and field_type in ("ContainerStats", "WindowsContainerStats"):
                        associations.append({"parent": sandbox_group, "child": child, "pointer": ptr})
                walk(value, field_type, child, ptr, sandbox_group)

    walk(fields, message_type, 0)
    return groups, metadata, associations


def map_observations(observations, memberships):
    """Resolve connected identifier evidence; multiple Pod UIDs mean conflict."""
    graph, labels = defaultdict(set), defaultdict(set)

    def connect(a, b):
        graph[a].add(b)
        graph[b].add(a)

    for ident, uids in memberships.items():
        labels[("container", ident)].update(uids)
    requests = defaultdict(dict)
    for obs in observations:
        for i, group in enumerate(obs["identifiers"]):
            node = (obs["observation_id"], i)
            graph[node]  # Empty responses can inherit a verified request target.
            if i in obs["identity_conflicts"]:
                continue  # Repeated singular IDs are not associations between entities.
            for ident in group:
                if ident["kind"] == "pod":
                    labels[node].add(ident["value"])
                else:
                    connect(node, (ident["kind"], ident["value"]))
        for association in obs["associations"]:
            parent, child = association["parent"], association["child"]
            if parent not in obs["identity_conflicts"] and child not in obs["identity_conflicts"]:
                connect((obs["observation_id"], parent), (obs["observation_id"], child))
        if (
            obs["message_type"].endswith("Request")
            and obs["decode_status"] == "decoded"
            and not obs["identity_conflicts"]
        ):
            for ref in obs["representations"]:
                key = (ref["detail_file"], ref["evidence_id"], ref["stream_id"], obs["method"])
                requests[key][obs["observation_id"]] = obs
    for obs in observations:
        if (
            not obs["message_type"].endswith("Response")
            or obs["method"] not in SINGLE_TARGET
            or obs["decode_status"] != "decoded"
            or obs["identity_conflicts"]
        ):
            continue
        candidates = {}
        for ref in obs["representations"]:
            if ref["correlation"] != CORRELATION or type(ref["stream_id"]) is not int or ref["stream_id"] <= 0:
                continue
            for ident in set(ref["request_evidence_ids"]):
                candidates.update(requests.get((ref["detail_file"], ident, ref["stream_id"], obs["method"]), {}))
        if len(candidates) != 1:
            continue
        request = next(iter(candidates.values()))
        obs["request_observation_id"] = request["observation_id"]
        anchor = (request["observation_id"], 0)
        for linked in (request, obs):
            for i in range(len(linked["identifiers"])):
                connect(anchor, (linked["observation_id"], i))

    resolved = {}
    for node in graph:
        if node in resolved:
            continue
        pending, component, uids = [node], set(), set()
        while pending:
            current = pending.pop()
            if current in component:
                continue
            component.add(current)
            uids.update(labels[current])
            pending.extend(graph[current] - component)
        for member in component:
            resolved[member] = uids
    for obs in observations:
        links = {}
        for i in range(len(obs["identifiers"])):
            uids = resolved[(obs["observation_id"], i)]
            status = "matched" if len(uids) == 1 else "conflict"
            for uid in uids:
                if links.get(uid) != "conflict":
                    links[uid] = status
        obs["pod_links"] = links
        obs["mapping_status"] = (
            "conflict"
            if obs["identity_conflicts"] or "conflict" in links.values()
            else "matched"
            if links
            else "unmapped"
        )
