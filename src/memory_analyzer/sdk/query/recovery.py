"""Saved socket ownership and payload previews; no original dump access."""

import json
from pathlib import PurePosixPath

from ..util import SDKError


def socket_context(reader, row):
    owners = []
    for pid in json.loads(row["owner_pids_json"]):
        matches = reader.conn.execute(
            "SELECT process_key,comm,target_id FROM processes WHERE host_pid=?", (pid,),
        ).fetchall()
        owner = {"host_pid": pid, "comm": None, "fds": [], "identity": "unresolved"}
        if len(matches) == 1:
            owner.update(dict(matches[0]), identity="indexed_process")
            owner["fds"] = [r[0] for r in reader.conn.execute(
                "SELECT DISTINCT fd FROM kernel_fds WHERE process_key=? AND sk_address=? ORDER BY fd",
                (matches[0]["process_key"], row["sock_address"]),
            )]
        elif matches:
            owner["identity"] = "ambiguous_pid"
        owners.append(owner)
    source = ("relations" if row["json_pointer"].startswith("/processes/") else
              "network" if row["json_pointer"].startswith("/sockets/") else "saved")
    return {"source": source, "holders": owners, "pid_namespace": "host", "socket_address": row["sock_address"]}


def saved_piece(reader, source, item):
    name = item.get("file") or item.get("output")
    if not isinstance(name, str):
        raise SDKError("invalid_saved_payload", "Saved payload has no file reference")
    relative = (PurePosixPath(source).parent / name).as_posix()
    path = reader.artifact(relative)
    registered = reader.conn.execute("SELECT size_bytes,sha256 FROM artifacts WHERE path=?", (relative,)).fetchone()
    if (item.get("bytes") != registered["size_bytes"] or item.get("sha256") != registered["sha256"]):
        raise SDKError("payload_reference_mismatch", "Payload length/hash differs from its saved reference")
    with path.open("rb") as stream:
        raw = stream.read(256)
    return {"path": relative, "bytes": registered["size_bytes"], "preview_bytes": len(raw),
            "data_hex": raw.hex(), "sha256": registered["sha256"], "truncated": len(raw) < registered["size_bytes"],
            "offset": item.get("file_offset", item.get("payload_offset")), "state": "SAVED"}


def network_contents(reader, row):
    data = row["detail_payload"]
    # Relations keeps inline content under its own resource references. Do not
    # substitute a queue from another observation just because addresses match.
    if not row["json_pointer"].startswith("/sockets/"):
        return {"state": "INLINE DETAIL", "pieces": []}
    pieces = []
    for view in data.get("payload_views", []):
        for part in view.get("ranges", []):
            if len(pieces) >= 16:
                return {"state": "SAVED", "pieces": pieces, "preview_limited": True}
            pieces.append({**saved_piece(reader, row["detail_file"], part),
                           "queue": view.get("queue"), "skb": view.get("skb"), "capture_status": view.get("status")})
    return {"state": "SAVED" if pieces else "NO SAVED PAYLOAD", "pieces": pieces,
            "streams": {k: {n: data[k].get(n) for n in ("status", "recovered_bytes", "payload_scope")}
                        for k in ("receive_stream", "send_stream") if isinstance(data.get(k), dict)}}


def file_contents(reader, source, data):
    exports = data.get("exports") or []
    return {"state": "SAVED" if exports else "NOT SAVED", "available_bytes": data.get("available_bytes", data.get("recovered_bytes")),
            "saved_bytes": data.get("output_bytes"), "missing_ranges": data.get("missing_file_ranges", []),
            "pieces": [saved_piece(reader, source, item) for item in exports[:16]], "preview_limited": len(exports) > 16}
