"""Index existing decoded network evidence once, during bundle finalization."""

import json
import re

from ..engine_contracts import EvidenceRecord
from ..pods import saved_pods
from .cri_mapping import identifiers, map_observations


def _covered_parts(rows, start, size, offset_key):
    """Project a complete range through non-overlapping saved byte spans."""
    if type(start) is not int or start < 0 or type(size) is not int or size <= 0:
        return []
    if any(
        type(r.get(offset_key)) is not int or r[offset_key] < 0 or type(r.get("bytes")) is not int or r["bytes"] < 0
        for r in rows
    ):
        return []
    cursor, end, parts = start, start + size, []
    for row in sorted(rows, key=lambda r: r[offset_key]):
        lo, hi = max(start, row[offset_key]), min(end, row[offset_key] + row["bytes"])
        if lo >= hi:
            continue
        if lo != cursor:
            return []  # A gap or overlapping claims cannot establish byte identity.
        parts.append((row, lo - row[offset_key], hi - lo))
        cursor = hi
    return parts if cursor == end else []


def _message_ranges(item, stream, message):
    """Locate the gRPC envelope and body in captured socket/queue/skb ranges.

    Only direct plaintext with explicit skb provenance is supported. Decrypted
    bytes inherit ciphertext sources, whose offsets cannot locate plaintext.
    Unsupported or incomplete provenance cannot merge distinct evidence IDs.
    """
    if (
        item.get("kind") != "plaintext"
        or message.get("status") != "decoded"
        or not isinstance(message.get("protobuf"), list)
        or not re.fullmatch(r"[0-9a-f]{64}", message.get("sha256") or "")
        or type(message.get("bytes")) is not int
        or message["bytes"] < 0
        or type(item.get("bytes")) is not int
        or item["bytes"] <= 0
    ):
        return ()
    sources = []
    for source in item.get("sources", []):
        kind = source.get("kind")
        if kind == "unix_receive_range":
            offset, size, queue = source.get("stream_offset"), source.get("bytes"), "sk_receive_queue"
        elif kind == "queue_payload_range" and len(item["sources"]) == 1:
            offset, size, queue = 0, item["bytes"], source.get("queue")
        else:
            return ()
        if (
            not source.get("socket")
            or source["socket"] != item.get("socket")
            or not source.get("skb")
            or not queue
            or type(source.get("skb_offset")) is not int
            or source["skb_offset"] < 0
            or type(offset) is not int
            or offset < 0
            or type(size) is not int
            or size < 0
            or offset + size > item["bytes"]
        ):
            return ()
        sources.append({**source, "input_offset": offset, "bytes": size, "queue": queue})
    data = _covered_parts(stream.get("data_spans", []), message.get("offset"), message["bytes"] + 5, "stream_offset")
    ranges = []
    for span, delta, size in data:
        if type(span.get("input_offset")) is not int or span["input_offset"] < 0:
            return ()
        parts = _covered_parts(sources, span["input_offset"] + delta, size, "input_offset")
        if not parts:
            return ()
        for source, displacement, length in parts:
            location = (source["socket"], source["queue"], source["skb"])
            offset = source["skb_offset"] + displacement
            if ranges and ranges[-1][:3] == location and ranges[-1][3] + ranges[-1][4] == offset:
                previous = ranges.pop()
                ranges.append((*location, previous[3], previous[4] + length))
            else:
                ranges.append((*location, offset, length))
    return tuple(ranges)


def build_cri_catalog(writer):
    from .catalog import record_id, saved_json

    conn = writer.conn
    if conn.execute("SELECT 1 FROM storage_state WHERE key='cri_index'").fetchone():
        return
    paths = [
        r[0]
        for r in conn.execute("SELECT path FROM artifacts ORDER BY path")
        if r[0].endswith("/network/evidence.json")
    ]
    state = {
        "version": 1,
        "available": bool(paths),
        "partial": False,
        "sources": paths,
        "scope": "saved_network_evidence",
        "observation_identity": "captured_message_ranges_v1",
    }
    observations, seen = [], {}
    for path in paths:
        report = saved_json(writer, path)
        if (
            report.get("status") != "complete_within_scope"
            or report.get("application_status", "complete_within_supported_scope") != "complete_within_supported_scope"
        ):
            state["partial"] = True
        for i, item in enumerate(report.get("items", [])):
            for a, application in enumerate(item.get("applications", [])):
                for s, stream in enumerate(application.get("streams", [])):
                    grpc = stream.get("grpc", {})
                    method, typ = grpc.get("cri_method"), grpc.get("cri_message_type")
                    if not method or not typ:
                        continue
                    if grpc.get("status") != "decoded":
                        state["partial"] = True
                    for m, message in enumerate(grpc.get("messages", [])):
                        ptr = f"/items/{i}/applications/{a}/streams/{s}/grpc/messages/{m}"
                        ranges = _message_ranges(item, stream, message)
                        key = (
                            path,
                            ("memory", ranges)
                            if ranges
                            else ("representation", item.get("id", i), message.get("offset")),
                            stream.get("stream_id"),
                            method,
                            typ,
                            message.get("compressed"),
                            message.get("sha256"),
                        )
                        representation = {
                            "detail_file": path,
                            "json_pointer": ptr,
                            "evidence_id": item.get("id"),
                            "stream_id": stream.get("stream_id"),
                            "correlation": grpc.get("correlation"),
                            "request_evidence_ids": grpc.get("request_evidence_ids", []),
                        }
                        if key in seen:
                            seen[key]["representations"].append(representation)
                            continue
                        decoded = message.get("status") == "decoded" and isinstance(message.get("protobuf"), list)
                        groups, metadata, associations = (
                            identifiers(message["protobuf"], typ) if decoded else ([[]], [], [])
                        )
                        conflicts = [
                            n
                            for n, group in enumerate(groups)
                            if any(
                                len({r["value"] for r in group if r["kind"] == kind}) > 1
                                for kind in ("pod", "container", "sandbox")
                            )
                        ]
                        if not decoded:
                            state["partial"] = True
                        observations.append(
                            {
                                "observation_id": "cri:" + record_id(path, ptr).split(":", 1)[1],
                                "method": method,
                                "message_type": typ,
                                "decode_status": "decoded" if decoded else "unavailable",
                                "detail_file": path,
                                "json_pointer": ptr,
                                "evidence_id": item.get("id"),
                                "stream_id": stream.get("stream_id"),
                                "identifiers": groups,
                                "associations": associations,
                                "metadata": metadata,
                                "identity_conflicts": conflicts,
                                "correlation": grpc.get("correlation"),
                                "request_evidence_ids": grpc.get("request_evidence_ids", []),
                                "representations": [representation],
                                "memory_ranges": [
                                    dict(zip(("socket", "queue", "skb", "offset", "bytes"), r)) for r in ranges
                                ],
                            }
                        )
                        seen[key] = observations[-1]
    _, memberships = saved_pods([dict(r) for r in conn.execute("SELECT * FROM processes")])
    map_observations(observations, memberships)
    state["conflicting_observations"] = sum(obs["mapping_status"] == "conflict" for obs in observations)
    state["observation_count"] = len(observations)
    state["representation_count"] = sum(len(obs["representations"]) for obs in observations)
    for obs in observations:
        ident = obs["observation_id"]
        writer.records.record(
            EvidenceRecord(ident, "cri", obs, None, None, obs["detail_file"], obs["json_pointer"]), "kernel"
        )
        conn.execute(
            "INSERT INTO cri_observations VALUES(?,?,?,?,?,?,?,?)",
            (
                ident,
                obs["method"],
                obs["message_type"],
                obs["decode_status"],
                obs["mapping_status"],
                ident,
                obs["detail_file"],
                obs["json_pointer"],
            ),
        )
        conn.executemany(
            "INSERT INTO cri_pod_links VALUES(?,?,?)",
            ((ident, uid, status) for uid, status in obs["pod_links"].items()),
        )
        for row in obs["metadata"]:
            if obs["pod_links"].get(row["pod_uid"]) == "matched":
                conn.execute(
                    "INSERT INTO cri_pod_metadata VALUES(?,?,?,?)",
                    (ident, row["pod_uid"], row["pod_name"], row["pod_namespace"]),
                )
    conn.execute("INSERT INTO storage_state VALUES('cri_index',?)", (json.dumps(state),))
