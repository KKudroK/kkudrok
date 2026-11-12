"""Read Pod-targeted CRI observations from the saved index and hashed detail files."""

from collections import defaultdict
from os.path import commonprefix

from ..contracts import QueryResult
from ..pods import container_id, saved_pods
from ..util import SDKError
from .cri_summary import fields_at, summarize_cri
from .pods import load_pod_inventory, resolve_pod

_MATCHED = """FROM cri_observations o JOIN cri_pod_links l USING(observation_id)
              WHERE l.pod_uid=? AND l.status='matched'"""


def _display_ids(ids):
    hashes = sorted((ident.split(":", 1)[-1], ident) for ident in ids)
    result = {}
    for i, (digest, ident) in enumerate(hashes):
        length = 12
        for neighbor in hashes[max(0, i - 1) : i] + hashes[i + 1 : i + 2]:
            length = max(length, len(commonprefix((digest, neighbor[0]))) + 1)
        result[ident] = digest[:length]
    return result


def _process_names(reader, pod_uid):
    processes = [dict(r) for r in reader.conn.execute("SELECT * FROM processes")]
    _, memberships = saved_pods(processes)
    names, identities = defaultdict(set), defaultdict(list)
    for row in processes:
        key = (row["host_pid"], row["starttime_ticks"]) if row["starttime_ticks"] is not None else row["process_key"]
        identities[key].append(row)
    for group in identities.values():
        _, group_memberships = saved_pods(group)
        for row in group:
            ident = container_id(row["container_id"])
            if (
                row["pod_uid"] == pod_uid
                and memberships.get(ident) == {pod_uid}
                and group_memberships.get(ident) == {pod_uid}
                and row.get("container_name")
            ):
                names[ident].add(row["container_name"])
    return {ident: next(iter(values)) for ident, values in names.items() if len(values) == 1}


def _unique_string(rows, *, normalize=False):
    values = {r["value"] for r in rows if isinstance(r.get("value"), str) and r["value"]}
    if normalize:
        values = {container_id(value) for value in values}
    return next(iter(values)) if len(values) == 1 else None


def _container(obs, message, names):
    """Only a single evidenced target; list entries are message-wide, not Pod-wide."""
    if obs["method"].startswith("List") or obs.get("identity_conflicts") or obs["decode_status"] != "decoded":
        return None, None, None
    fields = message.get("protobuf", [])
    identifiers = fields_at(fields, ("container_id", "string"))
    entities = []
    if obs["method"] == "ContainerStatus":
        entities = fields_at(fields, ("status", "ContainerStatus"))
    elif obs["method"] == "ContainerStats":
        entities = fields_at(fields, ("stats", "ContainerStats"), ("attributes", "ContainerAttributes"))
    for row in entities:
        identifiers.extend(fields_at(row["value"], ("id", "string")))
    ident = _unique_string(identifiers, normalize=True)
    if identifiers and ident is None:
        return None, None, None
    if ident:
        name_rows = [
            name
            for row in entities
            if _unique_string(fields_at(row["value"], ("id", "string")), normalize=True) == ident
            for name in fields_at(row["value"], ("metadata", "ContainerMetadata"), ("name", "string"))
        ]
        name = _unique_string(name_rows) if name_rows else names.get(ident)
        return ident, name, "message"
    if obs["message_type"] == "CreateContainerRequest":
        name = _unique_string(
            fields_at(fields, ("config", "ContainerConfig"), ("metadata", "ContainerMetadata"), ("name", "string"))
        )
        if name:
            return None, name, "creation_request"
    return None, None, None


def query_pod_cri(reader, f, run_status):
    if f.section != "cri":
        raise SDKError("unknown_section", "Pod 조회에는 cri section이 필요합니다.")
    if f.include_raw_detail or f.include_contents or f.include_related_resources:
        raise SDKError("unsupported_filter", "Pod CRI 조회에는 추가 상세 필터를 사용할 수 없습니다.")
    pods, state = load_pod_inventory(reader)
    pod = resolve_pod(pods, f.selector, f.pod_uid)
    uid = pod["pod_uid"]
    available = state["available"]
    notes = [
        "Target Pod links only; saved messages may include other Pods. List counts are message-wide.",
        "Only wire-present fields are summarized; schema defaults remain in JSON and are not observations.",
        "Order is for display, not execution time. CRI observations do not prove execution or delivery.",
    ]
    payload = {
        "view": "browse",
        "title": "Pod CRI messages",
        "pod": pod,
        "state": "AVAILABLE" if available else "NOT SAVED",
        "cri_index": state,
        "observation_count": None,
        "notes": notes,
    }
    if not available:
        notes.append("CRI not indexed for this bundle; observation count is unavailable.")
        return QueryResult("pod", run_status, offset=f.offset, limit=f.limit, detail_payload=payload)
    if not state.get("observation_identity"):
        notes.append("Legacy CRI index: observations and counts retain their saved, pre-consolidation meaning.")
    if state.get("partial"):
        notes.append("Some saved network evidence could not be decoded; observations may be incomplete.")
    total = reader.conn.execute("SELECT count(*) " + _MATCHED, (uid,)).fetchone()[0]
    if total != pod["cri_count"]:
        raise SDKError("missing_record", "Matched CRI links reference missing saved observations.")
    payload["observation_count"] = total
    payload["fields"] = ["display_id", "method", "message_type", "container", "details"]
    ids = _display_ids(r[0] for r in reader.conn.execute("SELECT o.observation_id " + _MATCHED, (uid,)))
    page = reader.conn.execute(
        "SELECT o.* " + _MATCHED + " ORDER BY o.method, CASE WHEN o.message_type LIKE '%Request' THEN 0 "
        "WHEN o.message_type LIKE '%Response' THEN 1 ELSE 2 END, o.observation_id LIMIT ? OFFSET ?",
        (uid, f.limit, f.offset),
    ).fetchall()
    names = _process_names(reader, uid) if page else {}
    records, saved = [], {}

    def load(row):
        record_id = row["record_id"]
        if record_id not in saved:
            obs = reader.record(record_id)
            saved[record_id] = (obs, reader.detail(obs["detail_file"], obs["json_pointer"]))
        return saved[record_id]

    for row in page:
        obs, message = load(row)
        ident, name, basis = _container(obs, message, names)
        request_id = obs.get("request_observation_id")
        if basis is None and request_id and obs["message_type"].endswith("Response"):
            request = reader.conn.execute(
                "SELECT * FROM cri_observations WHERE observation_id=?", (request_id,)
            ).fetchone()
            if request is None:
                raise SDKError("missing_record", request_id)
            request_obs, request_message = load(request)
            linked = reader.conn.execute(
                "SELECT 1 FROM cri_pod_links WHERE observation_id=? AND pod_uid=? AND status='matched'",
                (request_id, uid),
            ).fetchone()
            if (
                linked
                and request_obs["method"] == obs["method"]
                and request_obs["message_type"] == obs["method"] + "Request"
                and not obs.get("identity_conflicts")
                and not obs["method"].startswith("List")
            ):
                ident, name, request_basis = _container(request_obs, request_message, names)
                basis = "request_observation" if request_basis else None
        representations = obs.get("representations")
        if representations is None:
            representations = [{key: obs.get(key) for key in ("detail_file", "json_pointer", "evidence_id")}]
        records.append(
            {
                "observation_id": row["observation_id"],
                "display_id": ids[row["observation_id"]],
                "method": row["method"],
                "message_type": row["message_type"],
                "decode_status": row["decode_status"],
                "mapping_status": row["mapping_status"],
                "container_id": ident,
                "container_name": name,
                "container_basis": basis,
                "details": summarize_cri(row["method"], row["message_type"], message),
                "request_observation_id": request_id,
                "representations": representations,
                "message": message,
            }
        )
    return QueryResult("pod", run_status, tuple(records), total, offset=f.offset, limit=f.limit, detail_payload=payload)
