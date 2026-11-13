"""Project native (C/C++) results into kkudrok's saved-view contracts.

The machine-code part (functions, disassembly, control flow, pseudocode, code
bytes) is the same for Rust, so RustProjector reuses ElfProjector.
"""

from ...engine_contracts import CapturedBlob, EvidenceRecord, ResultBatch
from ..go_runtime.delivery import components, pack_batches

BLOB_BYTES = 1024 * 1024


class ElfProjector:
    """Records and search rows for one target; every row keeps its source file and pointer."""

    def __init__(self, target, detail_dir, producer, version):
        self.target, self.producer, self.version = target, producer, version
        self.prefix = f"runtime:{target.core_input_id}"
        self.relative = f"details/runtime/{detail_dir.name}"

    def record(self, identity, kind, payload, filename, pointer):
        target = self.target
        return EvidenceRecord(identity, kind, payload, target.target_id, target.core_input_id,
                              f"{self.relative}/{filename}" if filename is not None else None, pointer)

    def observation(self, identity, section, payload, filename, pointer, status="available"):
        item = self.record(identity, section, payload, filename, pointer)
        return ResultBatch(records=(item,), tables={"target_observations": [{
            "target_id": self.target.target_id, "section": section, "record_id": identity, "status": status,
        }]})

    # -- machine code -----------------------------------------------------
    def functions(self, code, record_kind):
        target = self.target
        for index, function in enumerate(code.functions):
            unit = f"{self.prefix}:function:{function.start:x}"
            source = f"/functions/{index}"
            pseudo = function.pseudocode
            rendered = pseudo is not None and pseudo.mode != "machine_listing"
            status = "complete" if function.complete and rendered else "partial"
            payload = {
                "function": {
                    "name": function.name, "display_name": function.display_name,
                    "name_source": function.name_source, "entry_pc": hex(function.start),
                    "end": hex(function.end), "module": function.module, "module_path": function.module_path,
                    "boundary": function.boundary, "reasons": list(function.reasons),
                },
                "instruction_count": len(function.instructions),
                "processing_complete": bool(function.instructions) and not function.gaps,
                "structured_complete": rendered and not pseudo.issues,
                "cfg_closed": all(edge.status != "unresolved" for edge in function.edges),
                "call_count": len(function.calls), "issues": list(function.issues), "gaps": function.gaps,
                "execution_history": False, "original_source": False,
            }
            yield ResultBatch(
                records=(self.record(unit, record_kind, payload, "code-reconstruction.json", source),),
                tables={"code_units": [{
                    "unit_id": unit, "target_id": target.target_id, "input_id": target.core_input_id,
                    "module_id": function.module or "?", "name": function.display_name, "kind": "function",
                    "record_id": unit,
                }]})
            if function.end > function.start:
                yield ResultBatch(tables={"code_ranges": [{
                    "unit_id": unit, "ordinal": 0, "address_space": "process_virtual",
                    "start_addr": function.start, "end_addr": function.end - 1,
                }]})
            if function.instructions:
                yield from self.representation(unit, source, status, "disassembly", {
                    "text": "\n".join(_listing_line(i) for i in function.instructions),
                    "instructions": [i.to_dict() for i in function.instructions],
                    "execution_history": False,
                })
                yield from self.representation(unit, source, status, "control_flow", {
                    "blocks": [b.to_dict() for b in function.blocks],
                    "edges": [e.to_dict() for e in function.edges],
                    "calls": [c.to_dict() for c in function.calls],
                    "cfg_closed": payload["cfg_closed"], "execution_history": False,
                })
            if pseudo is not None:
                yield from self.representation(unit, source, status, "pseudocode", {
                    "text": pseudo.text, "line_map": pseudo.line_map, "mode": pseudo.mode,
                    "status": {"complete": pseudo.complete, "issues": list(pseudo.issues)},
                    "literals": function.literals, "original_source": False, "generated_names": True,
                    "executable_source": False, "execution_history": False,
                })
            for number, (address, file_offset, data) in enumerate(function.fragments):
                for offset in range(0, len(data), BLOB_BYTES):
                    identity = f"{unit}:bytes:{number}:{offset}"
                    blob = CapturedBlob(identity, target.core_input_id, "process_virtual", address + offset,
                                        file_offset + offset, data[offset:offset + BLOB_BYTES])
                    item = self.record(identity, "machine_code", {"blob_ids": [identity]},
                                       "code-reconstruction.json", source)
                    yield ResultBatch(records=(item,), blobs=(blob,), tables={"code_representations": [{
                        "representation_id": identity, "unit_id": unit, "kind": "machine_code",
                        "producer": self.producer, "producer_version": self.version,
                        "status": "captured", "record_id": identity,
                    }]})
            if function.gaps:
                yield from self.representation(unit, source, status, "machine_code",
                                               {"blob_ids": [], "gaps": function.gaps, "unprocessed": []})

    def representation(self, unit, source, status, kind, value):
        for part, (pointer, offset, data) in enumerate(components(value)):
            identity = f"{unit}:{kind}:{part:08d}"
            body = data if not pointer and not offset else {
                "component": pointer, "offset": offset, "value": data,
                "original_source": False, "execution_history": False,
            }
            yield ResultBatch(
                records=(self.record(identity, kind, body, "code-reconstruction.json", source),),
                tables={"code_representations": [{
                    "representation_id": identity, "unit_id": unit, "kind": kind,
                    "producer": self.producer, "producer_version": self.version,
                    "status": status, "record_id": identity,
                }]})

    # -- threads ----------------------------------------------------------
    def thread_frames(self, threads, code):
        """threads: dicts with tid, name, syscall, frames[{function, pc, sp, method, ...}]."""
        decoded = {hex(f.start) for f in code.functions}
        for index, thread in enumerate(threads):
            if not thread["frames"]:
                continue
            for frame in thread["frames"]:
                # The same function can be opened with: show code <code_unit> pseudo
                address = frame.get("function_address")
                frame["code_unit"] = (f"{self.prefix}:function:{int(address, 16):x}"
                                      if address in decoded else None)
            yield self.observation(f"{self.prefix}:frames:{index}", "frames", {
                "tid": thread["tid"], "thread_name": thread.get("name"), "syscall": thread.get("syscall"),
                "syscall_args": thread.get("syscall_args", []), "status": thread.get("unwind_status"),
                "stop_reason": thread.get("stop_reason"), "frames": thread["frames"],
                "method": "unwind tables (CFI); stack_scan frames are guesses from a return address",
                "execution_history": False,
            }, "runtime-state.json", f"/threads/{index}")

    def runtime_object(self, identity, address, type_name, kind, status, payload, pointer):
        target = self.target
        item = self.record(identity, "runtime_object", payload, "runtime-state.json", pointer)
        return ResultBatch(records=(item,), tables={"runtime_objects": [{
            "object_id": identity, "target_id": target.target_id, "input_id": target.core_input_id,
            "address": address, "type_name": type_name, "object_kind": kind, "status": status,
            "record_id": identity,
        }]})


def _listing_line(insn):
    mnemonic = (insn.prefix + " " if insn.prefix else "") + insn.mnemonic
    text = f"{insn.pc:#x}:  {insn.raw.hex():<22} {mnemonic} {insn.op_str}".rstrip()
    return text + (f"    ; {insn.target_name}" if insn.target_name else "")


def iter_target_batches(target, prepared, metadata, state, code, artifacts, *, detail_dir, identity, version):
    """Read the live native results once; never reopen the saved JSON."""
    projector = ElfProjector(target, detail_dir, "native_runtime_analyzer", version)
    prefix = projector.prefix

    def emit():
        yield projector.observation(prefix + ":identity", "identity", {
            "runtime": "native", "identification": identity, "language_hint": metadata["language_hint"],
            "language_evidence": metadata["language_evidence"], "backend": metadata["backend"],
            "status": state["status"], "capture_status": target.capture_status,
            "main_image": metadata["main_image"], "modules": len(metadata["modules"]),
            "issues": list(dict.fromkeys([*metadata["issues"], *state["issues"], *code.issues])),
            "execution_history": False,
        }, "metadata.json", "")
        yield from projector.functions(code, "native_function")
        yield from projector.thread_frames(state["threads"], code)
        heap = {k: v for k, v in state["heap"].items() if k != "allocations"}
        yield projector.observation(prefix + ":heap", "memory", {"heap": heap}, "runtime-state.json", "/heap")
        cpp_blocks = {item["allocation"]["address"] for item in state["cpp_objects"]
                      if item.get("allocation") and item["allocation"]["object_at_block_start"]}
        for index, block in enumerate(state.get("heap_blocks", ())):
            if block["address"] in cpp_blocks:
                continue                         # shown as the C++ object that lives in this block
            address = int(block["address"], 16)
            preview = block["text"][0]["text"][:40] if block["text"] else None
            name = f"heap block {block['size']} bytes" + (f' "{preview}"' if preview else "")
            yield projector.runtime_object(
                f"{prefix}:object:heap:{address:x}", address, name, "heap_block", "observed",
                {**block, "basis": "block bounds from glibc allocator headers; contents read by offset",
                 "fields": "names and types are not in memory"}, f"/heap_blocks/{index}")
        types = {}
        for index, item in enumerate(state["cpp_objects"]):
            slot = int(item["slot_va"], 16)
            name = item.get("type_name") or item.get("vtable") or item.get("vtable_symbol") or "(unnamed class)"
            storage = "heap" if item.get("allocation") else "static_or_stack"
            yield projector.runtime_object(
                f"{prefix}:object:cpp:{slot:x}", slot, name, "cpp_object_candidate", "candidate",
                {**item, "storage": storage}, f"/cpp_objects/{index}")
            entry = types.setdefault(name, {
                "type_name": name, "language": "c++", "mangled": item.get("type_name_mangled"),
                "vtable_address_point": item.get("vtable_address_point"), "typeinfo": item.get("typeinfo_va"),
                "origin": item.get("vtable_origin"), "module": item.get("module"), "instances": 0,
                "fields": "not recoverable from a Core without debug information",
            })
            entry["instances"] += 1
        for index, value in enumerate(types.values()):
            yield projector.observation(f"{prefix}:type:{index}", "types", value, None, None)
        for name, values in (("artifacts", artifacts["artifacts"]), ("relations", artifacts["relations"])):
            for index, value in enumerate(values):
                yield projector.observation(f"{prefix}:{name}:{index}", "memory", {name[:-1]: value},
                                            "artifacts.json", f"/{name}/{index}")
        for key, value in artifacts["evidence"].items():
            yield ResultBatch(records=(projector.record(
                f"{prefix}:evidence:{key}", "native_artifact_evidence", value, "artifacts.json",
                f"/evidence/{key}"),))

    yield from pack_batches(emit())
