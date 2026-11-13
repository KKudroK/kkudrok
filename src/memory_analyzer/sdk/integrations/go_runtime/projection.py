"""Project the live Go models into kkudrok's existing saved-view contracts."""

from go_runtime_analyzer.code_reconstruction.output import _plain
from go_runtime_analyzer.runtime_state.models import _frame_summary, _summary

from ...engine_contracts import CapturedBlob, EvidenceRecord, ResultBatch
from ...util import atomic_json
from .delivery import components, pack_batches


def iter_target_batches(target, prepared, runtime, code, artifacts, *, detail_dir, identification=None):
    """Read models only: never reopen native JSON or rerun a recovery stage."""
    prefix = f"runtime:{target.core_input_id}"
    relative = f"details/runtime/{detail_dir.name}"

    def record(identity, kind, payload, filename, pointer):
        return EvidenceRecord(identity, kind, payload, target.target_id, target.core_input_id,
                              f"{relative}/{filename}" if filename is not None else None, pointer)

    def observation(identity, section, payload, filename, pointer, status="available"):
        item = record(identity, section, payload, filename, pointer)
        return ResultBatch(records=(item,), tables={"target_observations": [{
            "target_id": target.target_id, "section": section,
            "record_id": identity, "status": status,
        }]})

    def emit():
        yield observation(prefix + ":identity", "identity", {
            "runtime": "go", "identification": identification,
            "go_version": runtime.go_version, "status": runtime.status,
            "capture_status": target.capture_status,
            "routing": _summary(prepared.routing),
            "profile": _summary(runtime.profile_decision),
            "issues": list(runtime.issues), "execution_history": False,
        }, "memory-input.json", "")
        for index, function in enumerate(code.functions):
            module = "?" if function.module_address is None else hex(function.module_address)
            unit = f"{prefix}:function:{module}:{function.key[1]}"
            source = f"/functions/{index}"
            status = "complete" if function.structured_complete else "partial"
            payload = _plain({"function": function.function, "anchor_status": function.anchor_status,
                              "instruction_count": len(function.instructions),
                              "processing_complete": function.processing_complete,
                              "structured_complete": function.structured_complete,
                              "cfg_closed": function.cfg_closed, "issues": function.issues,
                              "gaps": [vars(gap) for gap in function.gaps],
                              "failures": function.failures, "execution_history": False,
                              "original_source": False})
            yield ResultBatch(records=(record(unit, "go_function", payload, "code-reconstruction.json", source),),
                              tables={"code_units": [{
                                  "unit_id": unit, "target_id": target.target_id, "input_id": target.core_input_id,
                                  "module_id": module, "name": function.function.get("name") or "(unknown)",
                                  "kind": "function", "record_id": unit,
                              }]})
            for ordinal, (start, end) in enumerate(function.function.get("code_ranges", ())):
                if end > start:
                    yield ResultBatch(tables={"code_ranges": [{
                        "unit_id": unit, "ordinal": ordinal, "address_space": "process_virtual",
                        "start_addr": start, "end_addr": end - 1,
                    }]})

            def representation(kind, value, *, unit=unit, source=source, status=status):
                for part, (pointer, offset, data) in enumerate(components(value)):
                    identity = f"{unit}:{kind}:{part:08d}"
                    body = data if not pointer and not offset else {
                        "component": pointer, "offset": offset, "value": data,
                        "original_source": False, "execution_history": False,
                    }
                    yield ResultBatch(records=(record(identity, kind, body, "code-reconstruction.json", source),),
                                      tables={"code_representations": [{
                                          "representation_id": identity, "unit_id": unit, "kind": kind,
                                          "producer": "go_runtime_analyzer", "producer_version": "f0e1263",
                                          "status": status, "record_id": identity,
                                      }]})

            yield from representation("disassembly", _plain({
                "instructions": [instruction.to_dict() for instruction in function.instructions],
                "code_evidence": function.code_evidence, "execution_history": False,
            }))
            yield from representation("control_flow", _plain({
                "blocks": [block.to_dict() for block in function.blocks],
                "edges": [edge.to_dict() for edge in function.edges],
                "calls": [call.to_dict() for call in function.calls],
                "budget": code.budget.function_report(function.key),
                "budget_events": function.budget_events,
                "cfg_closed": function.cfg_closed, "execution_history": False,
            }))
            pseudo = function.pseudocode
            if pseudo is not None:
                # Full IR/DAG remains in the native report. The existing pseudo
                # view needs text and its origins, not another whole-report copy.
                yield from representation("pseudocode", _plain({
                    "text": pseudo.text, "line_map": pseudo.line_map, "source_map": pseudo.source_map,
                    "mode": pseudo.mode, "status": pseudo.status.to_dict(),
                    "original_source": False, "generated_names": True,
                    "executable_source": False, "execution_history": False,
                }))
            for number, fragment in enumerate(function.fragments):
                # Hex encoding doubles bytes in worker JSON; keep each item small.
                for offset in range(0, len(fragment.data), 1024 * 1024):
                    identity = f"{unit}:bytes:{number}:{offset}"
                    blob = CapturedBlob(identity, target.core_input_id, "process_virtual",
                                        fragment.address + offset, fragment.file_offset + offset,
                                        fragment.data[offset:offset + 1024 * 1024])
                    item = record(identity, "machine_code", {"blob_ids": [identity]},
                                  "code-reconstruction.json", source + f"/fragments/{number}")
                    yield ResultBatch(records=(item,), blobs=(blob,), tables={"code_representations": [{
                        "representation_id": identity, "unit_id": unit, "kind": "machine_code",
                        "producer": "go_runtime_analyzer", "producer_version": "f0e1263",
                        "status": "captured", "record_id": identity,
                    }]})
            if function.gaps or function.unexplored_instructions or function.unexplored_targets:
                yield from representation("machine_code", _plain({
                    "blob_ids": [], "gaps": [vars(gap) for gap in function.gaps],
                    "unprocessed": {"instructions": function.unexplored_instructions,
                                    "targets": function.unexplored_targets},
                }))

        goroutine_details = []
        for index, goroutine in enumerate(runtime.goroutines.records):
            payload = {"address": None if goroutine.address is None else hex(goroutine.address), "goid": goroutine.goid,
                       "status": goroutine.status, "context_source": goroutine.context_source,
                       "frames": [_frame_summary(frame) for frame in goroutine.frames],
                       "fields": _summary(goroutine.fields), "completion": goroutine.completion,
                       "issues": list(goroutine.issues)}
            filename = f"goroutines-{index // 100:08d}.json"
            goroutine_details.append(payload)
            if len(goroutine_details) == 100 or index + 1 == len(runtime.goroutines.records):
                atomic_json(detail_dir / filename, {"records": goroutine_details})
                goroutine_details = []
            fields = goroutine.fields
            top = goroutine.frames[0] if goroutine.frames else {}

            def stack(name, native_fields=goroutine.native_fields):
                field = native_fields.get("stack." + name)
                return hex(field.value) if field is not None and type(field.value) is int else None

            yield ResultBatch(tables={"goroutines": [{
                "target_id": target.target_id, "goid": "" if goroutine.goid is None else str(goroutine.goid),
                "g_address": payload["address"],
                "atomicstatus": fields.get("atomicstatus"), "status_label": fields.get("state_name"),
                "waitreason": fields.get("waitreason_name"), "top_func_name": top.get("name", top.get("function_name")),
                "top_pc": hex(top["raw_pc"]) if type(top.get("raw_pc")) is int else None,
                "stack_lo": stack("lo"), "stack_hi": stack("hi"), "frame_count": len(goroutine.frames),
                "detail_file": f"{relative}/{filename}", "json_pointer": f"/records/{index % 100}",
            }]})
            if goroutine.frames:
                yield observation(f"{prefix}:frames:{index}", "frames", {
                    "goid": goroutine.goid, "g_address": payload["address"],
                    "status": goroutine.status, "frames": payload["frames"],
                    "issues": list(goroutine.issues), "execution_history": False,
                }, "runtime-state.json", f"/goroutines/{index}")

        for index, view in enumerate(runtime.objects):
            identity = f"{prefix}:object:{view.id}"
            payload = {"id": view.id, "address": None if view.address is None else hex(view.address),
                       "type_name": view.type_name,
                       "status": view.status, "allocation_status": view.allocation_status,
                       "fields": _summary(view.fields), "issues": list(view.issues)}
            item = record(identity, "go_object", payload, "runtime-state.json", f"/objects/{index}")
            if view.address is None:
                yield ResultBatch(records=(item,), tables={"target_observations": [{
                    "target_id": target.target_id, "section": "memory", "record_id": identity,
                    "status": "available",
                }]})
                continue
            yield ResultBatch(records=(item,), tables={"runtime_objects": [{
                "object_id": identity, "target_id": target.target_id, "input_id": target.core_input_id,
                "address": view.address, "type_name": view.type_name, "object_kind": "go_value",
                "status": view.status, "record_id": identity,
            }]})
        for index, value in enumerate(runtime.types.records.values()):
            # TypeCatalog is retained in memory, not serialized in metadata.json.
            yield observation(f"{prefix}:type:{index}", "types", _summary(value, addresses=True),
                              None, None)
        for name, values in (("artifacts", artifacts.artifacts), ("relations", artifacts.relations)):
            for index, value in enumerate(values):
                identity = f"{prefix}:{name}:{index}"
                yield observation(identity, "memory", {name[:-1]: value}, "artifacts.json", f"/{name}/{index}")
        for key, value in artifacts.evidence.items():
            escaped = key.replace("~", "~0").replace("/", "~1")
            yield ResultBatch(records=(record(f"{prefix}:evidence:{key}", "go_artifact_evidence", value,
                                              "artifacts.json", f"/evidence/{escaped}"),))

    yield from pack_batches(emit())
