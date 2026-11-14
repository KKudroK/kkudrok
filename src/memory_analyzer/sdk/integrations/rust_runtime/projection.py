"""Project Rust results into kkudrok's saved-view contracts."""

from native_runtime_analyzer.runtime_metadata import demangle

from ...engine_contracts import ResultBatch
from ..go_runtime.delivery import pack_batches
from ..native_runtime.projection import ElfProjector


def _frames(thread):
    """Frames in the common form: a readable function name first, raw fields kept."""
    frames = []
    for frame in thread["frames"]:
        frames.append({
            "index": frame["index"], "pc": frame["pc"], "sp": frame["sp"],
            "function": demangle(frame["name"]) if frame["name"] else frame["label"],
            "symbol": frame["name"], "function_address": frame["function"], "offset": frame["offset"],
            "name_source": frame["name_source"], "near": frame["near"], "image": frame["image"],
            "method": frame["method"], "frame_status": "observed" if frame["index"] == 0 else "unwound",
        })
    return frames


def iter_target_batches(target, prepared, metadata, runtime, code, artifacts, *, detail_dir, identity, version):
    """Use the reports of this session; never reopen the saved JSON."""
    projector = ElfProjector(target, detail_dir, "rust_runtime_analyzer", version)
    prefix = projector.prefix

    def emit():
        yield projector.observation(prefix + ":identity", "identity", {
            "runtime": "rust", "identification": identity, "rust_version": metadata["rust_version"],
            "backend": metadata["backend"], "status": runtime["status"],
            "capture_status": target.capture_status, "routing": metadata["routing"],
            "profile": metadata["profile"], "layers": runtime["layers"],
            "toolchains": metadata["toolchains"], "crates": metadata["crates"][:200],
            "libc": metadata["libc"], "function_names": metadata["functions"],
            "type_scope": runtime.get("type_scope"),
            "issues": list(dict.fromkeys([*metadata["issues"], *runtime["issues"], *code.issues])),
            "execution_history": False,
        }, "metadata.json", "")
        yield from projector.functions(code, "rust_function")
        threads = [{**thread, "frames": _frames(thread), "unwind_status":
                    "complete" if thread["stop_reason"] == "outermost frame" else "partial"}
                   for thread in runtime["threads"]]
        yield from projector.thread_frames(threads, code)

        heap = {k: v for k, v in runtime["heap"].items() if k not in ("allocations", "unknown_blocks")}
        heap["unknown_blocks"] = len(runtime["heap"]["unknown_blocks"])
        graph = {k: v for k, v in runtime["graph"].items() if k != "unreachable"}
        graph["unreachable_blocks"] = len(runtime["graph"]["unreachable"])
        yield projector.observation(prefix + ":heap", "memory", {"heap": heap, "reference_graph": graph},
                                    "runtime-state.json", "/heap")

        types = {}
        for index, item in enumerate(runtime["objects"]):
            address = int(item["location"], 16)
            yield projector.runtime_object(
                f"{prefix}:object:{item['id']}", address, item["type"], "rust_" + item["kind"], "candidate",
                item, f"/objects/{index}")
            entry = types.setdefault(item["type"], {
                "type_name": item["type"], "language": "rust", "kind": item["kind"], "rule": item["rule"],
                "instances": 0, "basis": "std layout from the embedded profile, or a dyn vtable shape",
            })
            entry["instances"] += 1
        for index, task in enumerate(runtime["tasks"]):
            identity_text = f"{prefix}:task:{task['address']:x}"
            payload = {**task, "address": hex(task["address"]), "vtable": hex(task["vtable"]),
                       "kind": "tokio_task", "execution_history": False}
            yield projector.runtime_object(identity_text, task["address"], "tokio::runtime::task",
                                           "rust_tokio_task", "candidate", payload, f"/tasks/{index}")
            yield ResultBatch(tables={"target_observations": [{
                "target_id": target.target_id, "section": "tasks", "record_id": identity_text,
                "status": "available",
            }]})
        for address, table in runtime["vtables"].items():
            types.setdefault("dyn vtable " + address, {
                "type_name": "dyn vtable " + address, "language": "rust", "kind": "dyn_vtable",
                "vtable": address, "size": table["size"], "align": table["align"],
                "methods": table["methods"], "referenced": table["referenced"],
                "basis": "drop/size/align header followed by code pointers; the trait name is not in memory",
            })
        for index, value in enumerate(types.values()):
            yield projector.observation(f"{prefix}:type:{index}", "types", value, None, None)

        for index, value in enumerate(artifacts["artifacts"]):
            yield projector.observation(f"{prefix}:artifacts:{index}", "memory", {"artifact": value},
                                        "artifacts.json", f"/artifacts/{index}")
        observed = artifacts["code_observations"]["functions"]
        for index, value in enumerate(observed):
            yield ResultBatch(records=(projector.record(
                f"{prefix}:code_observation:{index}", "rust_code_observation", value, "artifacts.json",
                f"/code_observations/functions/{index}"),))

    yield from pack_batches(emit())
