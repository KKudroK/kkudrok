"""Recover file-backed mappings from all reachable process leaders, without a PID input."""
from __future__ import annotations
from kernel_analyzer.common.provenance import cache_directory
from kernel_analyzer.common.provenance import source_hashes

import argparse
from contextlib import nullcontext
from collections import Counter, OrderedDict
import hashlib
import json
import logging
from pathlib import Path
import re
import struct
import sys
import time

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require, sha256_file
from kernel_analyzer.common.linux import LinuxBackend
from kernel_analyzer.common.vma_records import decode_vma, positive
from kernel_analyzer.common.file_identity import inspect_identity

PAGE = 4096
LIMITATIONS = [
    "Only process leaders reachable from init_task.tasks and their reachable VMAs are examined.",
    "Exited/hidden processes, unmapped page cache and stale buffers are outside this route.",
    "Four-level x86-64 paging only; only present PTEs with selected dump bytes are read. Swap is not reconstructed.",
    "Output represents mapped memory. Private COW changes and shared modifications may differ from the disk file.",
    "Different processes are kept separate. Conflicting overlaps are exported as variants, never silently overwritten.",
    "Collection is non-atomic; complete mapped coverage does not prove a single consistent historical disk version.",
    "Missing bytes are not zero-filled. EOF comes from the observed inode size, not the VMA's rounded length.",
    "PID, process name, target path, original file and expected content are not discovery inputs.",
]


def save_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        # These machine-readable reports contain large repeated evidence lists.
        # A compact C-encoder pass avoids millions of Python write callbacks;
        # all keys, values and array order remain unchanged.
        stream.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")))
        stream.write("\n")


def safe_name(paths):
    name = next((p.rsplit("/", 1)[-1] for p in paths if p), "file.bin")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(". ")[:120]
    return "recovered." + (name or "file.bin")


def missing_ranges(size, intervals):
    cursor, result = 0, []
    for start, end in sorted(intervals):
        require(0 <= start < end <= size and cursor <= start, "Overlapping/out-of-file accepted extents")
        if cursor < start:
            result.append([cursor, start])
        cursor = end
    if cursor < size:
        result.append([cursor, size])
    return result


class _NonPresentUpperPTE(EvidenceError):
    def __init__(self, message, shift):
        super().__init__(message)
        self.shift = shift


class PageWalker:
    """Present four-level PTE walker over verified physical bytes, with raw evidence."""
    def __init__(self, case, evidence_stream):
        self.case, self.stream, self.entries = case, evidence_stream, {}
        self.table_pages = OrderedDict()
        self.max_table_pages = 4096  # At most 16 MiB, separate from evidence IDs.
        self.data_pages = OrderedDict()
        self.max_data_pages = 4096  # At most 16 MiB LRU for repeated shared physical pages.

    def read_page(self, physical, length):
        if length > PAGE:
            spans = self.case.spans(physical, length)
            data = self.case.read_physical(physical, length)
            return spans, data, hashlib.sha256(data).hexdigest()
        key = (physical, length)
        cached = self.data_pages.get(key)
        if cached is not None:
            self.data_pages.move_to_end(key)
            spans, data, digest = cached
            return [dict(s) for s in spans], data, digest
        spans = self.case.spans(physical, length)
        data = self.case.read_physical(physical, length)
        digest = hashlib.sha256(data).hexdigest()
        self.data_pages[key] = (tuple(spans), data, digest)
        if len(self.data_pages) > self.max_data_pages:
            self.data_pages.popitem(last=False)
        return [dict(s) for s in spans], data, digest

    def entry_bytes(self, address):
        base = address & ~(PAGE - 1)
        displacement = address - base
        if displacement + 8 > PAGE:
            return self.case.read_physical(address, 8)
        if base not in self.table_pages:
            try:
                data = self.case.read_physical(base, PAGE)
                require(len(data) == PAGE, "Truncated page table")
            except (EvidenceError, OSError):
                # A partial capture may retain this entry without the whole table.
                return self.case.read_physical(address, 8)
            self.table_pages[base] = data
            if len(self.table_pages) > self.max_table_pages:
                self.table_pages.popitem(last=False)
        self.table_pages.move_to_end(base)
        return self.table_pages[base][displacement:displacement + 8]

    def entry(self, address):
        if address not in self.entries:
            raw = self.entry_bytes(address)
            value = struct.unpack("<Q", raw)[0]
            identifier = len(self.entries)
            if self.stream is not None:
                record = {"id": identifier, "physical_address": hex(address), "bytes": 8,
                          "raw_hex": raw.hex(), "physical_spans": self.case.spans(address, 8)}
                self.stream.write(json.dumps(record) + "\n")
            self.entries[address] = (value, identifier)
        return self.entries[address]

    def walk(self, root, virtual):
        require(type(root) is int and 0 < root < 1 << 52 and root % PAGE == 0
                and type(virtual) is int and 0 <= virtual < (1 << 47),
                "Invalid user address or page-table root")
        table, proof = root, []
        for shift in (39, 30, 21, 12):
            entry, identifier = self.entry(table + ((virtual >> shift) & 511) * 8)
            proof.append(identifier)
            if not (entry & 1):
                msg = f"Non-present PTE at level shift {shift}; evidence {identifier}"
                if shift > 12 and self.stream is None:
                    raise _NonPresentUpperPTE(msg, shift)
                raise EvidenceError(msg)
            require(entry & 4, f"Supervisor-only entry in user mapping; evidence {identifier}")
            require(shift != 39 or not entry & 128, "Reserved PML4 large-page bit")
            table = entry & 0x000FFFFFFFFFF000
            if shift == 12 or (shift in (30, 21) and entry & 128):
                if shift > 12:
                    require(table & (((1 << shift) - 1) & ~0x1FFF) == 0,
                            "Reserved physical address bits in a large-page PTE")
                physical = (table & ~((1 << shift) - 1)) | (virtual & ((1 << shift) - 1))
                return physical, proof
        raise EvidenceError("Incomplete page-table walk")


def discover_tasks(backend, limit):
    tasks, issues, seen = [], [], set()
    issue_start = len(getattr(backend, "issues", []))
    backend.recovery_mm_owners = {}
    try:
        for leader in backend.iter_tasks(limit):
            seen.add(backend.norm(leader.vol.offset))
            spaces = {}
            try:
                pid, tgid = int(leader.pid), int(leader.tgid)
                require(pid == tgid and pid > 0, "Non-leader or invalid PID in task list")
                for task in backend.iter_threads(leader, limit):
                    mm = int(task.mm)
                    owner = {"host_tid": int(task.pid), "task_address": hex(task.vol.offset)}
                    if mm not in spaces:
                        spaces[mm] = task
                        tasks.append(task)
                        backend.recovery_mm_owners[backend.norm(task.vol.offset)] = []
                    representative = spaces[mm]
                    backend.recovery_mm_owners[backend.norm(representative.vol.offset)].append(owner)
            except backend.errors as exc:
                issues.append({"task_address": hex(leader.vol.offset), "error": str(exc)})
    except backend.errors as exc:
        issues.append({"stage": "task_list", "error": str(exc)})
    # iter_tasks records damaged links and traversal limits instead of raising,
    # so that a reverse walk can retain other reachable tasks. Preserve those
    # diagnostics before inventory resets backend.issues for each address space.
    issues.extend(dict(issue) for issue in getattr(backend, "issues", [])[issue_start:])
    return tasks, issues, len(seen)


def inventory(backend, output, max_tasks, max_vmas):
    tasks, issues, task_count = discover_tasks(backend, max_tasks)
    processes, files, vma_total = [], [], 0
    for index, task in enumerate(tasks):
        backend.issues = []
        process = {"task_address": hex(task.vol.offset), "host_pid": int(task.tgid), "host_tid": int(task.pid),
                   "address_space_owners": backend.recovery_mm_owners.get(backend.norm(task.vol.offset), []),
                   "status": "partial", "evidence": {}, "maps": [], "issues": backend.issues}
        groups = {}
        try:
            for name in ("pid", "tgid", "comm", "mm"):
                process["evidence"][name] = backend.evidence(task.member(name))
            process["comm"] = backend.bytes_at(task.comm.vol.offset, task.comm.vol.size).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
            mm_pointer = int(task.mm)
            process["mm_address"] = hex(mm_pointer)
            if not mm_pointer:
                process["status"] = "no_user_mm"
            else:
                mm = backend.obj("mm_struct", mm_pointer)
                process["map_count"] = int(mm.map_count)
                process["evidence"]["map_count"] = backend.evidence(mm.map_count)
                process["evidence"]["pgd"] = backend.evidence(mm.pgd)
                pgd = int(mm.pgd)
                translations = list(backend.layer.mapping(pgd, 1))
                require(len(translations) == 1 and translations[0][1] == 1, "Missing PGD translation")
                process["page_table_root_physical"] = translations[0][2]
                process["pgd_physical_spans"] = backend.case.spans(translations[0][2], PAGE)
                require(translations[0][2] % PAGE == 0, "Unaligned PGD")
                task_size = int(mm.task_size)
                for vma in backend.iter_vmas(mm, max_vmas):
                    require(vma_total < max_vmas, "Global VMA traversal limit reached")
                    vma_total += 1
                    row = decode_vma(backend, task, mm, vma, task_size)
                    process["maps"].append(row)
                    file = row["file"]
                    if file["status"] == "no_backing_file":
                        continue
                    try:
                        require(not row["errors"], "Unusable VMA metadata")
                        require(file.get("inode_address") is not None and file.get("inode") is not None
                                and file.get("device") is not None, "Unresolved file identity")
                        require(row["file_offset_bytes"] is not None and row["file_offset_bytes"] >= 0,
                                "Unresolved file offset")
                        inode = backend.obj("inode", int(file["inode_address"], 16))
                        mode, size = int(inode.i_mode), int(inode.i_size)
                        require(0 <= size < (1 << 63), "Invalid inode size")
                        row["inode_metadata"] = {"size": size, "mode": mode,
                            "evidence": {name: backend.evidence(inode.member(name))
                                         for name in ("i_size", "i_mode", "i_ino", "i_sb", "i_nlink")}}
                        if mode & 0o170000 != 0o100000:
                            row["recovery_status"] = "not_a_regular_file"
                            continue
                        key = backend.norm(inode.vol.offset)
                        if key not in groups:
                            groups[key] = {"host_pid": process["host_pid"], "task_address": process["task_address"],
                                "mm_address": hex(mm_pointer), "comm": process["comm"],
                                "address_space_owners": process["address_space_owners"],
                                "inode_address": hex(key), "inode": file["inode"], "device": file["device"],
                                "unlinked_inode": file.get("unlinked_inode"), "size": size, "paths": [],
                                "page_table_root_physical": process["page_table_root_physical"], "mappings": []}
                            groups[key]["file_identity"] = inspect_identity(backend, key)
                        group = groups[key]
                        require(group["size"] == size and group["inode"] == file["inode"], "Conflicting inode identity/size")
                        if file.get("path") not in group["paths"] and file.get("path"):
                            group["paths"].append(file["path"])
                        group["mappings"].append(row)
                        row["recovery_status"] = "candidate"
                    except backend.errors as exc:
                        row["recovery_status"] = "metadata_unresolved"
                        row["recovery_error"] = str(exc)
                if len(process["maps"]) != process["map_count"]:
                    backend.issue("vma_count", f"Expected {process['map_count']}, found {len(process['maps'])}")
                process["status"] = "partial" if backend.issues or any(
                    r["status"] != "ok" or r.get("recovery_status") == "metadata_unresolved"
                    for r in process["maps"]) else "ok"
        except backend.errors as exc:
            backend.issue("process", exc, task.vol.offset)
        relative = Path("processes") / f"task-{backend.norm(task.vol.offset):x}.json"
        save_json(output / relative, process)
        processes.append({"host_pid": process["host_pid"], "host_tid": process["host_tid"], "comm": process.get("comm"),
            "status": process["status"], "map_count": process.get("map_count"),
            "maps_observed": len(process["maps"]), "report": relative.as_posix()})
        for group in groups.values():
            group["process_report"] = relative.as_posix()
            files.append(group)
        if index % 25 == 0:
            print(f"Inventory: {index + 1}/{len(tasks)} distinct process address spaces, {vma_total} VMAs", flush=True)
    return processes, files, {"task_nodes": task_count, "vmas_observed": vma_total,
                             "task_walk_issues": issues, "task_walk_completed": not issues}


def export_group(group, blocks, conflicts, output, directory, remaining, *, scan_only=False):
    """Keep uncertain overlaps separate and never produce a sparse file with invented holes."""
    accepted = [(offset, data) for offset, data in sorted(blocks.items()) if offset not in conflicts]
    missing = missing_ranges(group["size"], [(offset, offset + len(data)) for offset, data in accepted])
    required = sum(len(data) for _, data in accepted) + sum(len(data) for variants in conflicts.values() for data in variants)
    group.update(missing_file_ranges=missing, conflict_ranges=[[o, o + len(blocks[o])] for o in sorted(conflicts)],
                 exports=[], recovered_bytes=0, output_bytes=0, complete_file=None)
    if required > remaining:
        group["available_but_not_exported_ranges"] = [[offset, offset + len(data)] for offset, data in accepted]
        group["missing_file_ranges"] = [[0, group["size"]]] if group["size"] else []
        group["status"] = "output_limit"
        return
    runs = []
    for offset, data in accepted:
        if not runs or runs[-1][-1][0] + len(runs[-1][-1][1]) != offset:
            runs.append([])
        runs[-1].append((offset, data))
    complete = group["size"] > 0 and not missing and not conflicts and not group.get("issues")
    for run in runs:
        offset, length = run[0][0], sum(len(data) for _, data in run)
        name = safe_name(group["paths"]) if complete else f"offset-{offset:016x}-length-{length:x}.bin"
        relative = directory / name
        digest = hashlib.sha256()
        with (nullcontext(None) if scan_only else (output / relative).open("xb")) as stream:
            for _, data in run:
                if stream is not None:
                    stream.write(data)
                digest.update(data)
        group["exports"].append({"file_offset": offset, "bytes": length, "sha256": digest.hexdigest(),
                                 "output": relative.as_posix(), "kind": "accepted_extent"})
        group["recovered_bytes"] += length
        if complete:
            group["complete_file"] = relative.as_posix()
    for offset, variants in sorted(conflicts.items()):
        for index, data in enumerate(variants):
            relative = directory / f"conflict-offset-{offset:016x}-variant-{index}.bin"
            if not scan_only:
                (output / relative).write_bytes(data)
            group["exports"].append({"file_offset": offset, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                     "output": relative.as_posix(), "kind": "conflicting_variant"})
    group["output_bytes"] = required
    group["status"] = ("conflicting_mapped_content" if conflicts else "complete_mapped_content" if complete
                       else "partial_mapped_content" if accepted else "empty_observed_inode" if group["size"] == 0
                       else "no_content_recovered")
    group["content_saved"] = not scan_only


def recover_group(group, walker, output, directory, budget, max_file_bytes, *, scan_only=False):
    group.update(pages=[], issues=[])
    blocks, conflicts = {}, {}
    # Bound attempted bytes per group, not the inode's entire observed size.
    # A large file can still have small, useful resident mapped ranges.
    remaining = max_file_bytes
    limited = False
    has_unrecovered = False
    for mapping in group["mappings"]:
        start, end = int(mapping["start"], 16), int(mapping["end"], 16)
        base = mapping["file_offset_bytes"]
        limit_disp = max(0, min(end - start, group["size"] - base))
        displacement = 0
        while displacement < limit_disp:
            offset, virtual = base + displacement, start + displacement
            length = min(PAGE, group["size"] - offset)
            if length > remaining:
                group["issues"].append({"stage": "payload", "error": "Per-file examined-byte limit reached"})
                limited = True
                break
            if length > budget["read_remaining"]:
                group["issues"].append({"stage": "payload", "error": "Global examined-byte limit reached"})
                break
            remaining -= length
            budget["read_remaining"] -= length
            page = {"file_offset": offset, "virtual_address": hex(virtual), "bytes": length,
                    "vma_address": mapping["vma_address"], "status": "unavailable"}
            physical = None
            try:
                physical, trace = walker.walk(group["page_table_root_physical"], virtual)
                page.update(physical_address=hex(physical), pte_evidence=trace)
                spans, data, digest = walker.read_page(physical, length)
                page.update(physical_spans=spans, status="recovered", sha256=digest)
                if offset not in blocks:
                    blocks[offset] = data
                elif blocks[offset] != data:
                    variants = conflicts.setdefault(offset, [blocks[offset]])
                    if data not in variants:
                        variants.append(data)
            except _NonPresentUpperPTE as exc:
                has_unrecovered = True
                if scan_only:
                    next_va = ((virtual >> exc.shift) + 1) << exc.shift
                    max_skip_disp = min(limit_disp, displacement + (next_va - virtual))
                    if max_skip_disp < limit_disp:
                        max_skip_disp = displacement + ((max_skip_disp - displacement) // PAGE) * PAGE
                    extra_start = displacement + PAGE
                    if extra_start < max_skip_disp:
                        extra_bytes = max_skip_disp - extra_start
                        if extra_bytes <= remaining and extra_bytes <= budget["read_remaining"]:
                            remaining -= extra_bytes
                            budget["read_remaining"] -= extra_bytes
                            displacement = max_skip_disp
                            continue
                page["error"] = str(exc)
            except (EvidenceError, OSError) as exc:
                has_unrecovered = True
                if physical is not None and "physical_spans" not in page:
                    try:
                        page["physical_spans"] = walker.case.spans(physical, length)
                    except (EvidenceError, OSError):
                        pass
                page["error"] = str(exc)
            if not scan_only or page["status"] == "recovered":
                group["pages"].append(page)
            displacement += PAGE
        if limited:
            break
    group["_has_unrecovered"] = has_unrecovered
    group["per_file_read_limit_reached"] = limited
    group["examined_bytes"] = max_file_bytes - remaining
    export_group(group, blocks, conflicts, output, directory, budget["output_remaining"], scan_only=scan_only)
    budget["output_remaining"] -= group["output_bytes"]


def recover_all(backend, output, *, max_tasks=200000, max_vmas=1000000,
                max_file_bytes=256 * 1024**2, max_read_bytes=2 * 1024**3, max_output_bytes=1024**3,
                scan_only=False):
    require(backend.layer.address_mask == (1 << 48) - 1, "Only four-level x86-64 addressing is supported")
    output.mkdir(parents=True, exist_ok=False)
    (output / "processes").mkdir()
    (output / "files").mkdir()
    started = time.monotonic()
    processes, groups, traversal = inventory(backend, output, max_tasks, max_vmas)
    budget = {"read_remaining": max_read_bytes, "output_remaining": max_output_bytes}
    counts, summaries = Counter(), []
    # Generic small-file-first ordering keeps small files reachable under a bounded export budget.
    groups.sort(key=lambda g: (g["size"], g["host_pid"], g["inode_address"]))
    any_group_partial = False
    with (nullcontext(None) if scan_only else (output / "pte-evidence.jsonl").open("x", encoding="utf-8", buffering=1024 * 1024)) as evidence:
        walker = PageWalker(backend.case, evidence)
        for index, group in enumerate(groups):
            directory = Path("files") / f"file-{index:06d}"
            if not scan_only:
                (output / directory).mkdir()
            recover_group(group, walker, output, directory, budget, max_file_bytes, scan_only=scan_only)
            has_unrecovered = bool(group.pop("_has_unrecovered", False))
            if (
                group["status"] in ("output_limit", "file_size_limit", "conflicting_mapped_content")
                or group["issues"]
                or has_unrecovered
                or any(p["status"] != "recovered" for p in group["pages"])
            ):
                any_group_partial = True
            write_detail = (not scan_only) or bool(group["exports"])
            if write_detail:
                (output / directory).mkdir(exist_ok=True)
                relative = directory / "report.json"
                save_json(output / relative, group)
                report_ref = relative.as_posix()
            else:
                report_ref = "files.jsonl"
            summary = {key: group[key] for key in ("host_pid", "comm", "inode_address", "inode", "device", "paths",
                "unlinked_inode", "size", "status", "recovered_bytes", "output_bytes", "complete_file",
                "examined_bytes", "per_file_read_limit_reached", "missing_file_ranges", "exports")}
            summary["report"] = report_ref
            summary["file_identity"] = group.get("file_identity")
            summaries.append(summary)
            counts[group["status"]] += 1
            counts["recovered_bytes"] += group["recovered_bytes"]
            if index % 100 == 0:
                print(f"Scan: {index + 1}/{len(groups)} process/file instances; {counts['recovered_bytes']} bytes {'available' if scan_only else 'exported'}", flush=True)
        pte_count = len(walker.entries)
    partial = bool(backend.case.manifest["status"] != "complete_for_policy"
                   or traversal["task_walk_issues"] or any(p["status"] == "partial" for p in processes)
                   or any_group_partial)
    report = {"schema": 1, "tool": "mapped_file_recovery", "status": "partial_scan" if partial else "scan_completed",
        "input": backend.case.provenance(), "decoder": backend.provenance(), "pid_input": None,
        "mode": "scan_only" if scan_only else "export", "content_saved": not scan_only,
        "target_path_input": None, "original_file_input": None, "traversal": traversal,
        "limits": {"max_tasks": max_tasks, "max_vmas": max_vmas, "max_file_bytes": max_file_bytes,
                   "max_file_bytes_semantics": "attempted_mapped_bytes_per_file_instance",
                   "max_read_bytes": max_read_bytes, "max_output_bytes": max_output_bytes},
        "processes": processes, "process_count": len(processes), "file_instances": len(groups),
        "counts": dict(counts), "examined_bytes": max_read_bytes - budget["read_remaining"],
        "output_bytes": max_output_bytes - budget["output_remaining"], "pte_evidence_records": pte_count,
        "elapsed_seconds": time.monotonic() - started, "limitations": LIMITATIONS,
        "source_sha256": source_hashes()}
    with (output / "files.jsonl").open("x", encoding="utf-8") as stream:
        for row in summaries:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
    save_json(output / "report.json", report)
    lines = [f"Status: {report['status']}", f"Process leaders: {len(processes)}", f"VMAs observed: {traversal['vmas_observed']}",
             f"Process/file instances: {len(groups)}", f"Complete mapped files: {counts['complete_mapped_content']}",
             f"Partial mapped files: {counts['partial_mapped_content']}", "", "Status | bytes / size | PID found | path | output"]
    for row in summaries:
        if row["recovered_bytes"] or row["status"] == "conflicting_mapped_content":
            paths = json.dumps(row["paths"], ensure_ascii=False)
            lines.append(f"{row['status']} | {row['recovered_bytes']} / {row['size']} | {row['host_pid']} | {paths} | {row['complete_file'] or row['report']}")
    lines.extend(["", "Limits and interpretation:"] + LIMITATIONS)
    (output / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path, required=True)
    parser.add_argument("--symbols", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New output directory")
    parser.add_argument("--cache-dir", type=Path, default=cache_directory())
    for name, default in (("max-tasks", 200000), ("max-vmas", 1000000), ("max-file-bytes", 256 * 1024**2),
                          ("max-read-bytes", 2 * 1024**3), ("max-output-bytes", 1024**3)):
        parser.add_argument("--" + name, type=positive, default=default)
    args = parser.parse_args(argv)
    backend = None
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        case_dir, symbols_dir = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
        for path in (args.output, args.cache_dir):
            require(not path.resolve().is_relative_to(case_dir) and not path.resolve().is_relative_to(symbols_dir),
                    "Output/cache must be outside evidence and symbol directories")
        require(not args.output.exists(), "Output already exists")
        case = DumpCase(case_dir)
        backend = LinuxBackend(case, symbols_dir, args.cache_dir.resolve())
        report = recover_all(backend, args.output.resolve(), **{name: getattr(args, name) for name in
            ("max_tasks", "max_vmas", "max_file_bytes", "max_read_bytes", "max_output_bytes")})
        print(json.dumps({key: report[key] for key in ("status", "process_count", "file_instances", "counts")}, indent=2))
        return 0 if report["status"] == "scan_completed" else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        logging.error("%s", exc)
        return 1
    finally:
        if backend is not None:
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
