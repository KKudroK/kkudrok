"""Summarize saved typed CRI fields without decoding or applying schema defaults."""

import json


def fields_at(fields, *path):
    """Select a typed path while preserving repeated fields and their order."""
    if not path or not isinstance(fields, list):
        return []
    name, typ = path[0]
    selected = [r for r in fields if r.get("wire_present") is True and r.get("name") == name and r.get("type") == typ]
    if len(path) == 1:
        return selected
    return [r for parent in selected for r in fields_at(parent.get("value"), *path[1:])]


def summarize_cri(method, message_type, message):
    if message.get("status") != "decoded" or not isinstance(message.get("protobuf"), list):
        return "unavailable"
    fields = message["protobuf"]
    observed = [r for r in fields if r.get("wire_present") is True and r.get("name") and r.get("type")]
    if not observed:
        return "no wire-present fields"
    response = message_type.endswith("Response")
    parts = []

    def add(*path, repeated=False):
        rows = fields_at(fields, *path)
        if not rows:
            return
        label = ".".join(name for name, _ in path)
        if repeated:
            value = json.dumps([r["value"] for r in rows], ensure_ascii=False)
        else:
            values = []
            for row in rows:
                if row["type"] == "bytes":
                    size = row["value"].get("bytes")
                    values.append(f"{size} bytes" if size is not None else "unavailable")
                elif row.get("enum_names"):
                    values.append("|".join(row["enum_names"]))
                else:
                    values.append(json.dumps(row["value"], ensure_ascii=False))
            value = values[0] if len(values) == 1 else "[" + ", ".join(values) + "]"
        parts.append(label + "=" + value)

    if method == "ExecSync":
        if response:
            for name, typ in (("stdout", "bytes"), ("stderr", "bytes"), ("exit_code", "int32")):
                add((name, typ))
        else:
            add(("cmd", "string"), repeated=True)
            add(("timeout", "int64"))
    elif method in ("Exec", "Attach"):
        if response:
            add(("url", "string"))
        else:
            if method == "Exec":
                add(("cmd", "string"), repeated=True)
            for name in ("stdin", "stdout", "stderr", "tty"):
                add((name, "bool"))
    elif method in ("ContainerStatus", "PodSandboxStatus"):
        if response:
            status = ("status", method)
            add(status, ("state", "ContainerState" if method == "ContainerStatus" else "PodSandboxState"))
            if method == "ContainerStatus":
                add(status, ("image", "ImageSpec"), ("image", "string"))
            else:
                add(status, ("network", "PodSandboxNetworkStatus"), ("ip", "string"))
        else:
            add(("container_id" if method == "ContainerStatus" else "pod_sandbox_id", "string"))
    elif method == "CreateContainer":
        if response:
            add(("container_id", "string"))
        else:
            add(("config", "ContainerConfig"), ("metadata", "ContainerMetadata"), ("name", "string"))
            add(("config", "ContainerConfig"), ("image", "ImageSpec"), ("image", "string"))
            add(("pod_sandbox_id", "string"))
    elif method == "RunPodSandbox":
        if response:
            add(("pod_sandbox_id", "string"))
        else:
            for name in ("namespace", "name"):
                add(("config", "PodSandboxConfig"), ("metadata", "PodSandboxMetadata"), (name, "string"))
    elif method.startswith("List") and response:
        entities = [
            r
            for r in observed
            if isinstance(r.get("value"), list) and not r.get("packed") and not r["type"].startswith("map<")
        ]
        return f"{len(entities)} observed entities (message-wide)"
    return "; ".join(parts) if parts else f"decoded; {len(observed)} wire-present fields"
