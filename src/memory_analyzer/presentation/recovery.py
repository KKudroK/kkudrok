"""Compact socket observations and already saved file/queue contents."""

from .terminal import paint, safe_text

# Linux TCP states, also used by kernel_analyzer.network.socket_queues.
TCP_STATES = {1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2",
              6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN",
              11: "CLOSING", 12: "NEW_SYN_RECV"}
SOCKET_FIELDS = [("id", "ID"), ("source", "SOURCE"), ("protocol", "PROTOCOL"), ("state", "STATE"),
                 ("local", "LOCAL"), ("remote", "REMOTE"), ("holders", "HOLDER (HOST PID / NAME / FD)")]


def socket_rows(rows):
    def endpoint(ip, port):
        if ip is None:
            return "-"
        return (f"[{ip}]" if ":" in ip else ip) + (f":{port}" if port is not None else "")

    result = []
    for row in rows:
        ctx = row.get("socket_context", {})
        protocol = row.get("protocol") or ("UNIX" if row.get("family") in ("1", "AF_UNIX") else None)
        state = row.get("state")
        if protocol == "TCP" and str(state).isdecimal():
            state = TCP_STATES.get(int(state), f"raw:{state}")
        elif str(state).isdecimal():
            state = f"raw:{state}"
        owners = []
        for holder in ctx.get("holders", []):
            label = f"{holder['host_pid']} / {holder.get('comm') or holder['identity']}"
            if holder.get("fds"):
                label += " / " + ",".join(map(str, holder["fds"]))
            owners.append(label)
        result.append({"id": row.get("id"), "source": ctx.get("source", "saved"), "protocol": protocol,
                       "state": state, "local": row.get("unix_path") if protocol == "UNIX" else endpoint(row.get("src_ip"), row.get("src_port")),
                       "remote": "-" if protocol == "UNIX" else endpoint(row.get("dst_ip"), row.get("dst_port")),
                       "holders": "; ".join(owners) or row.get("owner_pids_json", "-")})
    return result


def saved_contents(content, color=False):
    lines = ["Content  " + paint(safe_text(content["state"]), "bright_cyan", color)]
    for name, stream in content.get("streams", {}).items():
        lines.append(f"{name.replace('_', ' ').title()}  {safe_text(stream.get('status'))}  |  {safe_text(stream.get('recovered_bytes'))} bytes")
    for part in content.get("pieces", []):
        lines += [f"{safe_text(part.get('queue') or 'Saved extent')}  {part['bytes']} bytes  |  Offset {safe_text(part.get('offset'))}",
                  "File  " + safe_text(part["path"])]
        if part.get("capture_status"):
            lines.append("Capture  " + safe_text(part["capture_status"]))
        raw = bytes.fromhex(part["data_hex"])
        for offset in range(0, len(raw), 16):
            chunk = raw[offset:offset + 16]
            ascii_text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"  {offset:04x}  {chunk.hex(' '):47}  {ascii_text}")
        if part.get("truncated"):
            lines.append(f"  … Preview {len(raw)} / {part['bytes']} bytes")
    if content.get("preview_limited"):
        lines.append("… More saved extents: --json")
    return lines


def file_detail(data, content, color=False, *, selector=None):
    lines = [paint("File  " + safe_text(selector or data.get("id", data.get("record_id"))), "bright_cyan", color)]
    for path in data.get("paths", []):
        lines.append("Path  " + safe_text(path))
    lines.append(f"Size {safe_text(data.get('size'))}  |  Available {safe_text(content.get('available_bytes'))}  |  Saved {safe_text(content.get('saved_bytes'))} bytes")
    missing = content.get("missing_ranges", [])
    if missing:
        lines.append(f"Missing ranges  {len(missing)}")
    return lines + saved_contents(content, color)


def render_file_save(receipt, color=False):
    lines = [paint("KKUDROK · FILES", "bright_cyan", color) + "  " + paint("SAVED", "green", color), ""]
    for saved in receipt["files"]:
        lines.append("File  " + safe_text(saved["id"]))
        for path in saved.get("paths", []):
            lines.append("Path  " + safe_text(path))
        lines.append("Observed size  " + safe_text(saved.get("size")) + " bytes")
        coverage = {"partial_content": "CAPTURED FRAGMENTS", "full_observed_size": "FULL OBSERVED SIZE",
                    "unverified_fragments": "UNVERIFIED FRAGMENTS", "size_unknown": "SIZE UNKNOWN"}
        classification = saved.get("content_classification")
        lines.append("Coverage  " + safe_text(coverage.get(classification, classification)))
        for part in saved["exports"]:
            lines += [f"Saved  {part['bytes']} bytes at file offset {hex(part['file_offset'])}",
                      "Output  " + safe_text(part["output"])]
            if "data_hex" in part:
                raw = bytes.fromhex(part["data_hex"])
                lines.append("")
                for offset in range(0, len(raw), 16):
                    chunk = raw[offset:offset + 16]
                    ascii_text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                    lines.append(f"  {part['file_offset']+offset:08x}  {chunk.hex(' '):47}  {ascii_text}")
                if len(raw) < part["bytes"]:
                    lines.append(f"  … Preview {len(raw)} / {part['bytes']} bytes")
    lines += ["", "Destination  " + safe_text(receipt["destination"])]
    return "\n".join(lines)
