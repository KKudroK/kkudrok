"""Recover a host process leader's VMAs from a KernelDump collection.

Main route: task_struct -> mm_struct -> mmap/mm_mt -> vm_area_struct -> file.
No process payload is extracted and no live /proc information is consulted.
"""

from __future__ import annotations
from kernel_analyzer.common.provenance import cache_directory

import argparse
import json
import logging
import sys
import unicodedata
from pathlib import Path

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require
from kernel_analyzer.common.linux import LinuxBackend


def read_number(backend, obj, name: str, errors: list, evidence: dict | None = None):
    try:
        field = obj.member(name)
        value = int(field)
        if evidence is not None:
            evidence[name] = backend.evidence(field)
        return value
    except backend.errors as exc:
        errors.append({"field": name, "detail": str(exc)})
        return None


def resolve_mapped_file(backend, task, pointer: int | None) -> dict:
    if pointer is None:
        return {"status": "unreadable_pointer", "path": None, "errors": []}
    if pointer == 0:
        return {"status": "no_backing_file", "path": None, "errors": []}
    result = {"status": "partial", "file_address": hex(pointer), "path": None,
              "inode": None, "device": None, "unlinked_inode": None, "errors": []}
    try:
        file = backend.obj("file", pointer)
    except backend.errors as exc:
        result['errors'].append({'field': 'file', 'detail': str(exc)})
        return result
    try:
        result["f_mode"] = hex(int(file.f_mode))
        result["f_mode_evidence"] = backend.evidence(file.f_mode)
    except backend.errors as exc:
        result['errors'].append({'field': 'f_mode', 'detail': str(exc)})
    mapped_path, path_source = None, None
    try:
        mapped_path, path_source = backend.mapped_path(file)
        result["path_source"] = path_source
        path_result = backend.resolve_path(task, mapped_path)
        result["path_resolution"] = path_result
        result["path"] = path_result["path"]
        if path_result["status"] != "resolved":
            result["errors"].append({"field": "path", "detail": path_result.get("error", path_result["status"])})
    except backend.errors as exc:
        result['errors'].append({'field': 'path', 'detail': str(exc)})
    try:
        needs_dentry = path_source == "backing_file.user_path" or not file.has_member("f_inode")
        dentry = backend.obj("dentry", int(mapped_path.dentry)) if mapped_path is not None and needs_dentry else None
        inode_pointer = (int(dentry.d_inode) if path_source == "backing_file.user_path"
                         else int(file.f_inode) if file.has_member("f_inode")
                         else int(dentry.d_inode) if dentry is not None else 0)
        result['inode_identity_source'] = ('logical_user_path' if path_source == 'backing_file.user_path'
                                           else 'backing_file_inode' if path_source is None else 'file_inode')
        require(inode_pointer != 0, "NULL inode on a file-backed VMA")
        inode = backend.obj("inode", inode_pointer)
        result["inode_address"] = hex(inode_pointer)
        result["inode"] = read_number(backend, inode, "i_ino", result["errors"])
        nlink = read_number(backend, inode, "i_nlink", result["errors"])
        result["unlinked_inode"] = nlink == 0 if nlink is not None else None
        sb = backend.obj("super_block", int(inode.i_sb))
        dev = int(sb.s_dev)
        result["device"] = {"raw": hex(dev), "major": dev >> 20, "minor": dev & ((1 << 20) - 1)}
        if not result["errors"]:
            result["status"] = "resolved"
    except backend.errors as exc:
        result["errors"].append({"field": "file_metadata", "detail": str(exc)})
    return result


def decode_vma(backend, task, mm, vma, task_size: int | None) -> dict:
    errors, evidence = [], {}
    values = {name: read_number(backend, vma, name, errors, evidence)
              for name in ("vm_start", "vm_end", "vm_flags", "vm_file", "vm_pgoff", "vm_mm")}
    start, end, flags = values["vm_start"], values["vm_end"], values["vm_flags"]
    row = {"vma_address": hex(vma.vol.offset), "start": hex(start) if start is not None else None,
           "end": hex(end) if end is not None else None, "end_exclusive": True,
           "size_bytes": end - start if start is not None and end is not None and end >= start else None,
           "permissions": None, "sharing": None, "vm_flags": hex(flags) if flags is not None else None,
           "file_offset_bytes": None, "user_content": "not_examined",
           "evidence": evidence, "errors": errors}
    if flags is not None:
        row["permissions"] = "".join(letter if flags & mask else "-"
                                     for mask, letter in ((1, "r"), (2, "w"), (4, "x")))
        # /proc maps uses VM_MAYSHARE for its fourth character; keep raw flags too.
        row["sharing"] = "shared" if flags & 0x80 else "private"
    if values["vm_file"] and values["vm_pgoff"] is not None:
        row["file_offset_bytes"] = values["vm_pgoff"] * backend.layer.page_size
    if start is not None and end is not None:
        if not (start < end and start % 4096 == end % 4096 == 0
                and (task_size is None or end <= task_size)):
            errors.append({"field": "address_range", "detail": "inconsistent_or_unaligned_range"})
    if values["vm_mm"] is not None and backend.norm(values["vm_mm"]) != backend.norm(mm.vol.offset):
        errors.append({"field": "vm_mm", "detail": "does_not_point_to_selected_mm"})
    row["file"] = resolve_mapped_file(backend, task, values["vm_file"])
    row["status"] = "partial" if errors or row["file"]["status"] not in ("resolved", "no_backing_file") else "ok"
    return row


def list_process_maps(backend, host_pid: int, max_tasks: int = 200000, max_vmas: int = 1000000) -> dict:
    """Return rows and explicit completeness information, including partial walks."""
    report = {"schema": 1, "tool": "process_maps", "requested_host_pid": host_pid,
              "pid_scope": "initial_PID_namespace_process_leader_TGID", "status": "partial",
              "process": None, "maps": [], "issues": backend.issues,
              "scope": "VMAs reachable from the selected mm index; architecture gate VMA excluded",
              "limitations": ["Live collection is non-atomic.",
                  "A completed walk does not prove that all historical or hidden mappings were recovered.",
                  "Permissions describe the VMA, not effective per-page hardware permissions.",
                  "User memory contents and page presence are not examined.",
                  "Pod attribution and container PID translation are not implemented."]}
    try:
        task = backend.find_process(host_pid, max_tasks)
    except backend.errors as exc:
        backend.issue("find_process", exc)
        report["status"] = "process_search_incomplete"
        return report
    if task is None:
        report["status"] = "process_search_incomplete" if backend.issues else "not_found_in_task_list"
        return report
    process = {"host_pid": host_pid, "task_address": hex(task.vol.offset), "comm": None, "errors": []}
    report["process"] = process
    try:
        raw = backend.bytes_at(task.comm.vol.offset, task.comm.vol.size)
        process["comm"] = raw.split(b"\0", 1)[0].decode("utf-8", errors="backslashreplace")
        process["comm_raw_hex"] = raw.hex()
    except backend.errors as exc:
        process["errors"].append({"field": "comm", "detail": str(exc)})
    try:
        mm_pointer = int(task.mm)
        process["mm_address"] = hex(mm_pointer)
        if mm_pointer == 0:
            report["status"] = "no_user_mm" if not process["errors"] and not backend.issues else "partial"
            return report
        mm = backend.obj("mm_struct", mm_pointer)
        expected_count = read_number(backend, mm, "map_count", process["errors"])
        task_size = read_number(backend, mm, "task_size", process["errors"])
        process["map_count"] = expected_count
        process["vma_index"] = "mmap" if mm.has_member("mmap") else "mm_mt"
        try:
            for vma in backend.iter_vmas(mm, max_vmas):
                report["maps"].append(decode_vma(backend, task, mm, vma, task_size))
        except backend.errors as exc:
            backend.issue("vma_walk", exc, mm_pointer)
        if expected_count is not None and expected_count != len(report["maps"]):
            backend.issue("vma_count", f"mm.map_count={expected_count}, recovered={len(report['maps'])}")
        readable = sorted((row for row in report["maps"] if row["start"] is not None and row["end"] is not None),
                          key=lambda row: int(row["start"], 16))
        for left, right in zip(readable, readable[1:]):
            if int(left["end"], 16) > int(right["start"], 16):
                backend.issue("vma_overlap", f"{left['vma_address']} overlaps {right['vma_address']}")
        report["maps"].sort(key=lambda row: (row["start"] is None, int(row["start"] or "0", 16)))
    except backend.errors as exc:
        backend.issue("mm_read", exc, task.vol.offset)
    if not backend.issues and not process["errors"] and all(row["status"] == "ok" for row in report["maps"]):
        report["status"] = "ok"
    return report


def render_table(report: dict) -> str:
    # Escape evidence-derived strings so control characters cannot alter a terminal.
    def safe(value):
        if value is None:
            return "?"
        return json.dumps(str(value), ensure_ascii=False)[1:-1]

    def width(text):
        return sum(2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
                   for char in text)

    def size_text(size):
        if size is None:
            return "?"
        return f"{size // 1024:,} KiB" if size % 1024 == 0 else f"{size:,} B"

    def issue_text(issue):
        name = issue.get("field", issue.get("stage", "metadata"))
        detail = safe(issue.get("detail", "No details available"))
        extra = ", ".join(f"{safe(key)}={safe(value)}" for key, value in issue.items()
                          if key not in ("field", "stage", "detail"))
        return f"{safe(name)}: {detail}" + (f" ({extra})" if extra else "")

    process = report.get("process") or {}
    maps = report["maps"]
    decoded = sum(row["status"] == "ok" for row in maps)
    incomplete = len(maps) - decoded
    pid = report["requested_host_pid"]
    identity = f"{safe(process.get('comm') or 'unknown name')} / Host PID {pid}"
    expected = process.get("map_count")
    status = report["status"]
    if not process:
        message = ("Not found in the traversed process list."
                   if status == "not_found_in_task_list" else "Process search could not be completed.")
        lines = [f"Process [Host PID {pid}]: {message}"]
    elif process.get("mm_address") == "0x0":
        lines = [f"Process [{identity}] has no user memory regions (mm = NULL)."]
    elif expected is None or expected < 0:
        lines = [f"Process [{identity}]: total region count unknown; [{decoded:,}] memory regions decoded without errors"]
    elif len(maps) > expected:
        # A corrupt or changing index must not produce an impossible N out of M headline.
        lines = [f"Process [{identity}]: region count mismatch; "
                 f"kernel count [{expected:,}], found [{len(maps):,}], [{decoded:,}] decoded without errors"]
    else:
        lines = [f"Process [{identity}]: [{decoded:,}] of [{expected:,}] memory regions decoded without errors"]

    if process and process.get("mm_address") != "0x0":
        resolved = sum(row["file"]["status"] == "resolved" for row in maps)
        no_file = sum(row["file"]["status"] == "no_backing_file" for row in maps)
        lines.append(f"Found {len(maps):,} | File paths resolved {resolved:,} | No backing file {no_file:,}")
    if status not in ("ok", "no_user_mm"):
        lines.append(f"Analysis incomplete ({safe(status)}).")
    if incomplete:
        lines.append(f"Incomplete metadata in {incomplete:,} regions: affected row numbers are marked with !")

    headers = ["#", "START", "END(EXCL.)", "SIZE", "PERMS", "SHARING", "FILE OFFSET(B)", "MAPPED FILE"]
    rows, notes = [], []
    for number, row in enumerate(maps, 1):
        file = row["file"]
        if file["status"] == "no_backing_file":
            path, offset = "(no backing file)", "-"
        else:
            path = file.get("path") or "(path unavailable)"
            if file.get("path") and file.get("path_resolution", {}).get("status") != "resolved":
                path = "(partial path) " + path
            offset = "?" if row["file_offset_bytes"] is None else f"{row['file_offset_bytes']:,}"
        label = str(number) + ("!" if row["status"] != "ok" else "")
        rows.append([safe(value) for value in (
            label, row["start"], row["end"], size_text(row["size_bytes"]),
            row["permissions"], row["sharing"], offset, path)])
        if row["status"] != "ok":
            errors = row.get("errors", []) + file.get("errors", [])
            detail = "; ".join(issue_text(error) for error in errors)
            notes.append(f"Row {number}: {detail or safe(file['status'])}")

    if rows:
        # Account for wide Unicode characters and keep paths intact in the last column.
        widths = [max(width(header), *(width(row[index]) for row in rows))
                  for index, header in enumerate(headers[:-1])]

        def aligned(cells, numeric=False):
            parts = []
            for index, (cell, length) in enumerate(zip(cells[:-1], widths)):
                padding = " " * (length - width(cell))
                parts.append(padding + cell if numeric and index in (0, 3, 6) else cell + padding)
            return "  ".join(parts + [cells[-1]])

        lines.extend(["", aligned(headers), "  ".join("-" * length for length in widths + [width(headers[-1])])])
        lines.extend(aligned(row, numeric=True) for row in rows)
        lines.extend(["", "END is exclusive. SIZE is the virtual address range size (1 KiB = 1,024 bytes).",
                      "FILE OFFSET is a byte position in the backing file (decimal). - = no backing file; ? = unknown.",
                      "PERMS: r read / w write / x execute. SHARING: private changes / shared changes."])
        if any(row["file"].get("path_resolution", {}).get("basis") == "simple_dname" for row in maps):
            lines.append("Synthetic labels include '(deleted)' by naming convention; this alone does not establish a file deletion.")

    notes.extend("Process: " + issue_text(error) for error in process.get("errors", []))
    notes.extend("Traversal/check: " + issue_text(issue) for issue in report["issues"])
    if notes:
        lines.extend(["", "Issues:"])
        lines.extend("- " + note for note in notes)
    lines.append("Scope: memory mappings only; region contents not examined. Use --format json for detailed evidence.")
    return "\n".join(lines) + "\n"


def positive(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, type=Path, help="KernelDump collection directory")
    parser.add_argument("--symbols", required=True, type=Path, help="Directory containing Linux ISF files, searched recursively")
    parser.add_argument("--pid", required=True, type=positive, help="Host process leader PID/TGID, not a container PID/TID")
    parser.add_argument("--output", type=Path, help="New output file; existing files are never overwritten")
    parser.add_argument("--format", choices=("json", "table"), default="json")
    parser.add_argument("--cache-dir", type=Path, default=cache_directory())
    parser.add_argument("--max-tasks", type=positive, default=200000)
    parser.add_argument("--max-vmas", type=positive, default=1000000)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, stream=sys.stderr)
    backend = None
    try:
        case_dir, symbols_dir = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
        for writable in (args.cache_dir, args.output):
            if writable is not None:
                resolved = writable.resolve()
                require(not resolved.is_relative_to(case_dir) and not resolved.is_relative_to(symbols_dir),
                        "Cache/output must be outside the evidence and symbol directories")
        if args.output:
            require(not args.output.exists(), "Output already exists")
        case = DumpCase(case_dir)
        backend = LinuxBackend(case, symbols_dir, args.cache_dir.resolve())
        report = list_process_maps(backend, args.pid, args.max_tasks, args.max_vmas)
        report["input"] = case.provenance()
        report["decoder"] = backend.provenance()
        if case.manifest["status"] != "complete_for_policy":
            backend.issue("collection", f"Capture status: {case.manifest['status']}")
            if report["status"] in ("ok", "no_user_mm"):
                report["status"] = "partial"
        output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_table(report)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        else:
            # PowerShell consumes UTF-8 native output; the Windows locale may default to cp949.
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            sys.stdout.write(output)
        return 0 if report["status"] in ("ok", "no_user_mm") else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        logging.error("%s", exc, exc_info=args.verbose)
        return 1
    finally:
        if backend is not None:
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
