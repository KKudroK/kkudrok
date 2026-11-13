"""Project CPython analysis results into kkudrok storage batches."""

from __future__ import annotations

from ...engine_contracts import EvidenceRecord, ResultBatch
from ..go_runtime.delivery import pack_batches


def _record(target, detail_dir_name, identity, kind, payload, filename, pointer):
    rel = f"details/runtime/{detail_dir_name}/{filename}" if filename else None
    return EvidenceRecord(identity, kind, payload, target.target_id, target.core_input_id, rel, pointer)


def iter_target_batches(target, ident_doc, state_doc, code_doc, artifacts_doc, *, detail_dir, identity, version):
    """Stream CPython runtime entities into storage batches."""
    prefix = f"runtime:{target.core_input_id}"
    dname = detail_dir.name

    def emit():
        id_rec = _record(
            target,
            dname,
            prefix + ":identity",
            "identity",
            {
                "runtime": "cpython",
                "python_version": ident_doc.get("python_version"),
                "identification": identity,
                "backend": ident_doc.get("backend"),
                "status": ident_doc.get("status"),
                "routing": ident_doc.get("routing"),
                "capture_status": target.capture_status,
                "issues": list(ident_doc.get("issues", ())),
                "execution_history": False,
            },
            "runtime-identification.json",
            "",
        )
        yield ResultBatch(
            records=(id_rec,),
            tables={
                "target_observations": [
                    {
                        "target_id": target.target_id,
                        "section": "identity",
                        "record_id": id_rec.record_id,
                        "status": "available",
                    }
                ]
            },
        )

        decoded_codes = set()
        for index, fn in enumerate(code_doc.get("functions", ())):
            addr_hex = fn.get("code_address") or f"idx_{index}"
            addr_val = int(addr_hex, 16) if str(addr_hex).startswith("0x") else index
            unit = f"{prefix}:pycode:{addr_hex}"
            decoded_codes.add(addr_hex)
            payload = {
                "function": {
                    "name": fn.get("name"),
                    "display_name": fn.get("name"),
                    "name_source": "PyCodeObject.co_name",
                    "entry_pc": addr_hex,
                    "filename": fn.get("filename"),
                },
                "instruction_count": fn.get("instruction_count", 0),
                "processing_complete": bool(fn.get("disassembly")),
                "execution_history": False,
                "original_source": False,
            }
            yield ResultBatch(
                records=(_record(target, dname, unit, "cpython_function", payload, "code-reconstruction.json", f"/functions/{index}"),),
                tables={
                    "code_units": [
                        {
                            "unit_id": unit,
                            "target_id": target.target_id,
                            "input_id": target.core_input_id,
                            "module_id": fn.get("filename") or "__main__",
                            "name": fn.get("name") or "<unknown>",
                            "kind": "function",
                            "record_id": unit,
                        }
                    ],
                    "code_ranges": [
                        {
                            "unit_id": unit,
                            "ordinal": 0,
                            "address_space": "process_virtual",
                            "start_addr": addr_val,
                            "end_addr": addr_val + max(1, fn.get("instruction_count", 1)),
                        }
                    ],
                },
            )
            dis_lines = [
                f"{ins['offset']:04d}  {ins['opname']} {ins['arg']}"
                for ins in fn.get("disassembly", ())
            ]
            rep_id = f"{unit}:disassembly"
            yield ResultBatch(
                records=(
                    _record(
                        target,
                        dname,
                        rep_id,
                        "code_representation",
                        {
                            "unit_id": unit,
                            "kind": "disassembly",
                            "text": "\n".join(dis_lines),
                            "instructions": fn.get("disassembly", ()),
                            "bytecode_hex": fn.get("bytecode_hex"),
                        },
                        "code-reconstruction.json",
                        f"/functions/{index}",
                    ),
                ),
                tables={
                    "code_representations": [
                        {
                            "unit_id": unit,
                            "kind": "disassembly",
                            "format": "python_bytecode",
                            "status": "complete" if dis_lines else "partial",
                            "record_id": rep_id,
                        }
                    ]
                },
            )

        for idx, thread in enumerate(state_doc.get("threads", ())):
            for fr in thread.get("frames", ()):
                caddr = fr.get("code_address")
                fr["code_unit"] = f"{prefix}:pycode:{caddr}" if caddr in decoded_codes else None
            obs_id = f"{prefix}:frames:{idx}"
            rec = _record(target, dname, obs_id, "frames", thread, "runtime-state.json", f"/threads/{idx}")
            yield ResultBatch(
                records=(rec,),
                tables={
                    "target_observations": [
                        {
                            "target_id": target.target_id,
                            "section": "frames",
                            "record_id": obs_id,
                            "status": "available",
                        }
                    ]
                },
            )

        type_counts = {}
        for idx, obj in enumerate(state_doc.get("objects", ())):
            addr = int(obj["address"], 16)
            tp = obj.get("type", "PyObject")
            type_counts[tp] = type_counts.get(tp, 0) + 1
            oid = f"{prefix}:object:{addr:x}"
            rec = _record(target, dname, oid, "runtime_object", obj, "runtime-state.json", f"/objects/{idx}")
            yield ResultBatch(
                records=(rec,),
                tables={
                    "runtime_objects": [
                        {
                            "object_id": oid,
                            "target_id": target.target_id,
                            "input_id": target.core_input_id,
                            "address": addr,
                            "type_name": tp,
                            "object_kind": "pyobject",
                            "status": "observed",
                            "record_id": oid,
                        }
                    ]
                },
            )

        for idx, (tp_name, count) in enumerate(sorted(type_counts.items())):
            tid = f"{prefix}:type:{idx}"
            rec = _record(
                target,
                dname,
                tid,
                "types",
                {"type_name": tp_name, "language": "python", "instances": count},
                None,
                None,
            )
            yield ResultBatch(
                records=(rec,),
                tables={
                    "target_observations": [
                        {"target_id": target.target_id, "section": "types", "record_id": tid, "status": "available"}
                    ]
                },
            )

    yield from pack_batches(emit())
