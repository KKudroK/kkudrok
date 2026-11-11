from kernel_analyzer.common.provenance import cache_directory
from kernel_analyzer.common.provenance import source_hashes
"""Attach requested FD/VMA references after verifying them in the same saved dump.

This validates only supplied process references using existing decoders. It does
not run a new global process-analysis collector or infer historical file use.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path

from kernel_analyzer.common.capture import DumpCase, require, sha256_file
from kernel_analyzer.common.file_identity import inspect_identity, normalized_address, same_file_object
from kernel_analyzer.recovery.file_selection import load_catalog
from kernel_analyzer.recovery.mapped_file_recovery import save_json
from kernel_analyzer.common.fd_records import FdBackend, list_process_fds
from kernel_analyzer.common.vma_records import list_process_maps


def validate_reference(backend, requested, cache):
    pid, kind = requested["host_pid"], requested["kind"]
    require(type(pid) is int and pid > 0 and kind in ("fd", "vma"), "Invalid process reference selector")
    tid = requested.get('tid', pid)
    require(type(tid) is int and tid > 0, 'Invalid thread selector')
    require(kind == 'fd' or tid == pid, 'Thread-specific selector currently supports FD references')
    require(requested.get("task_address"), "Task address is required in addition to PID")
    key = (pid, kind) if tid == pid else (pid, kind, tid)
    if key not in cache:
        backend.issues = []
        if kind == 'fd' and tid != pid:
            leader = backend.find_process(pid, 200000)
            require(leader is not None, 'Process leader not reachable')
            matches = [thread for thread in backend.iter_threads(leader, 4096) if int(thread.pid) == tid]
            require(len(matches) == 1, 'Requested thread is not uniquely reachable in the process')
            cache[key] = list_process_fds(backend, pid, task=matches[0])
        else:
            cache[key] = list_process_fds(backend, pid) if kind == "fd" else list_process_maps(backend, pid)
    report = cache[key]
    process = report.get("process")
    require(process and normalized_address(process["task_address"]) == normalized_address(requested["task_address"]),
            "PID/task identity mismatch or process is not reachable")
    task = backend.obj("task_struct", int(process["task_address"], 16))
    task_proof = {name: backend.evidence(task.member(name)) for name in
                  ("pid", "tgid", "files" if kind == "fd" else "mm")}
    if kind == "fd":
        require(type(requested.get("fd")) is int and requested["fd"] >= 0, "Invalid FD")
        matches = [r for r in report["fds"] if r["fd"] == requested["fd"]]
        require(len(matches) == 1, "Requested FD was not found")
        row = matches[0]
        require(row["slot_state"] == "installed" and row["open_bit"] is True and row.get("file"),
                "FD installation or allocation evidence is unresolved")
        location = {"fd": row["fd"]}
        chain = "task.files -> files.fdt -> fdtable.fd[fd] -> file.f_inode"
    else:
        matches = [r for r in report["maps"] if normalized_address(r["vma_address"]) == normalized_address(requested.get("vma_address"))]
        require(len(matches) == 1 and not matches[0]["errors"], "VMA index/owner/range evidence is unresolved")
        row = matches[0]
        location = {"vma_address": normalized_address(row["vma_address"]), "start": row["start"], "end": row["end"]}
        chain = "task.mm -> indexed VMA -> vm_file -> file_user_path.dentry.d_inode"
    inode_address = row["file"].get("inode_address")
    require(inode_address, "No verified inode identity in the requested reference")
    identity = inspect_identity(backend, inode_address)
    require(identity["inode_number"] is not None and identity["superblock_address"] is not None,
            "Inode identity metadata is unavailable")
    return {"file_identity": identity, "task_address": normalized_address(process["task_address"]),
            "host_pid": pid, "host_tgid": pid, "tid": tid, "comm": process.get("comm"), "kind": kind, **location,
            "file_address": normalized_address(row["file"].get("file_address")), "link_confidence": "same_dump_reference_verified",
            "reference_chain": chain, "evidence": {"process": process, "reference": row,
                "task_fields": task_proof,
                "table": report.get("table"), "decoder_issues": report.get("issues", [])},
            "meaning": "Captured reference to this file object, not proof of creation, reading, execution, or access to another process view's bytes."}


def associate(backend, catalog, request):
    image = backend.case.manifest["lime_sha256"]
    require(request.get("image_sha256") == image, "Process references belong to a different dump")
    require(all(r.get("file_identity", {}).get("image_sha256") == image for r in catalog),
            "File catalog belongs to a different dump")
    result = {"schema": 1, "image_sha256": image, "input": backend.case.provenance(),
              "files": [deepcopy(row) for row in catalog], "unmatched": [], "rejected": [],
              "source_sha256": source_hashes()}
    cache = {}
    for requested in request.get("references", []):
        try:
            link = validate_reference(backend, requested, cache)
            matches = [r for r in result["files"] if same_file_object(r["file_identity"], link["file_identity"])]
            if not matches:
                result["unmatched"].append(link)
            for row in matches:
                links = row.setdefault("process_links", [])
                if link not in links:
                    links.append(link)
        except (KeyError, TypeError, *backend.errors) as exc:
            result["rejected"].append({"requested": requested, "error": str(exc)})
    for row in result["files"]:
        row["process_link_status"] = "linked" if row.get("process_links") else "not_linked_by_supplied_references"
    result["limitations"] = ["Pathnames are never used for identity matching.",
        "Unlinked results are retained; missing links do not establish absence or non-use.",
        "Only supplied references were assessed; this is not a complete process-link inventory.",
        "File-content confidence and process-reference confidence remain independent.",
        "Inode layers are not equated without explicit object evidence. Capture is non-atomic."]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("case", "symbols", "scan", "references", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for protected in (args.case.resolve(), args.symbols.resolve()):
        require(not args.output.resolve().is_relative_to(protected), "Cannot write inside evidence or symbols")
    require(not args.output.exists(), "Output already exists")
    backend = FdBackend(DumpCase(args.case), args.symbols, cache_directory())
    try:
        request = json.loads(args.references.read_text(encoding="utf-8"))
        result = associate(backend, load_catalog(args.scan), request)
        save_json(args.output, result)
        print(json.dumps({"linked_views": sum(bool(r["process_links"]) for r in result["files"]),
                          "rejected_references": len(result["rejected"])}))
    finally:
        backend.close()


if __name__ == "__main__":
    main()
