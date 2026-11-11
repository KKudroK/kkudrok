"""Recover a process's observed thread FD tables from a KernelDump case.

Route: task_struct.files -> files_struct.fdt -> fdtable.fd[fd] -> struct file.
The command covers observed thread FD tables. Objects held outside FD tables
are handled by separate relationship/pending-resource analysis.
"""

from __future__ import annotations
from kernel_analyzer.common.provenance import cache_directory

import argparse
from collections import defaultdict
import json
import logging
from pathlib import Path
import sys
import unicodedata

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require
from kernel_analyzer.common.linux import LinuxBackend
from kernel_analyzer.common.vma_records import positive


# Reviewed Linux x86-64 flags, independent of the analysis host's os constants.
# include/uapi/asm-generic/fcntl.h; FMODE_READ/WRITE in include/linux/fs.h.
O_PATH = 0o10000000
STATUS_FLAGS = ((0o2000, "APPEND"), (0o4000, "NONBLOCK"), (0o10000, "DSYNC"),
                (0o20000, "ASYNC"), (0o40000, "DIRECT"), (0o100000, "LARGEFILE"),
                (0o200000, "DIRECTORY"), (0o400000, "NOFOLLOW"),
                (0o1000000, "NOATIME"), (0o4000000, "SYNC_INTERNAL"),
                (O_PATH, "PATH"), (0o20000000, "TMPFILE_INTERNAL"))
INODE_TYPES = {0o100000: "REG", 0o040000: "DIR", 0o020000: "CHAR",
               0o060000: "BLOCK", 0o010000: "FIFO", 0o140000: "SOCKET", 0o120000: "SYMLINK"}
OBJECT_OPERATIONS = {"eventfd_fops": "EVENTFD", "eventpoll_fops": "EPOLL",
                     "signalfd_fops": "SIGNALFD", "timerfd_fops": "TIMERFD",
                     "inotify_fops": "INOTIFY", "io_uring_fops": "IO_URING",
                     "pidfs_file_operations": "PIDFD", "pidfd_fops": "PIDFD"}


def number(backend, obj, name, record):
    """Read each field separately so one missing field does not discard the FD."""
    try:
        field = obj.member(name)
        record["evidence"][name] = backend.evidence(field)
        return int(field)
    except backend.errors as exc:
        record["errors"].append({"field": name, "detail": str(exc)})
        return None


def pointer_ok(backend, pointer):
    # This backend supports 48-bit x86-64 kernel addresses only.
    if pointer is None:
        return False
    normalized = backend.norm(pointer)
    return (normalized >= 1 << 47 and pointer % 8 == 0
            and pointer in (normalized, normalized | 0xFFFF000000000000))


class FdBackend(LinuxBackend):
    """FD-specific naming; the existing maps decoder remains unchanged."""

    def symbol_at(self, pointer, names):
        for name in names:
            try:
                expected = self.kernel.get_symbol(name).address + self.kernel.offset
                if self.norm(pointer) == self.norm(expected):
                    return name
            except self.errors:
                continue
        return None

    def resolve_special_path(self, file_path):
        result = super().resolve_special_path(file_path)
        if result is None or result["status"] == "resolved" or not result.get("callback_address"):
            return result
        callback = int(result["callback_address"], 16)
        name = self.symbol_at(callback, ("sockfs_dname", "pipefs_dname", "anon_inodefs_dname"))
        if name is None:
            return result
        result.pop("error", None)
        result.update(basis=name, callback_symbol=name,
                      expected_callback_address=hex(self.norm(callback)))
        try:
            dentry = self.obj("dentry", int(file_path.dentry))
            evidence = result.setdefault("evidence", {})
            if name in ("sockfs_dname", "pipefs_dname"):
                evidence["d_inode"] = self.evidence(dentry.d_inode)
                inode_pointer = int(dentry.d_inode)
                require(pointer_ok(self, inode_pointer), "Invalid synthetic-name inode pointer")
                inode = self.obj("inode", inode_pointer)
                evidence["i_ino"] = self.evidence(inode.i_ino)
                prefix = "socket" if name == "sockfs_dname" else "pipe"
                result["path"] = f"{prefix}:[{int(inode.i_ino)}]"
            else:
                evidence["name_length"] = self.evidence(dentry.d_name.len)
                evidence["name_pointer"] = self.evidence(dentry.d_name.name)
                length = int(dentry.d_name.len)
                require(0 < length <= 4096, "Invalid anonymous-inode name length")
                name_bytes = self.evidence_at(int(dentry.d_name.name), length)
                evidence["name_bytes"] = name_bytes
                require("error" not in name_bytes, "Anonymous-inode name bytes unavailable")
                raw = bytes.fromhex(name_bytes["raw_hex"])
                require(b"\0" not in raw, "Embedded NUL in anonymous-inode name")
                result["name_raw_hex"] = raw.hex()
                result["path"] = "anon_inode:" + raw.decode("utf-8", errors="backslashreplace")
            result["status"] = "resolved"
        except self.errors as exc:
            result["error"] = str(exc)
        return result

    def provenance(self):
        result = super().provenance()
        result["synthetic_path_renderers"] += ["sockfs_dname", "pipefs_dname", "anon_inodefs_dname"]
        result["fd_flag_profile"] = "Linux x86-64; asm-generic/fcntl.h and FMODE_READ/WRITE"
        return result


def decode_file(backend, task, pointer):
    record = {"file_address": hex(backend.norm(pointer)), "type": None, "type_basis": None,
              "access": None, "flags": None, "flags_raw": None, "unknown_flag_bits": None,
              "path": None, "inode": None, "inode_address": None, "device": None,
              "nlink": None, "file_position": None, "size_bytes": None,
              "evidence": {}, "errors": [], "content": "not_examined"}
    if not pointer_ok(backend, pointer):
        record["errors"].append({"field": "file_pointer", "detail": "Invalid/alignment-mismatched kernel pointer"})
        record["status"] = "partial"
        return record
    file = backend.obj("file", pointer)
    fields = {name: number(backend, file, name, record) for name in
              ("f_mode", "f_flags", "f_op", "f_inode", "f_pos", "private_data")}
    record["f_mode"] = fields["f_mode"]
    record["file_position"] = fields["f_pos"]
    record["file_position_semantics"] = "Object-specific; not bytes transferred or an execution history"
    record["private_data_address"] = hex(fields["private_data"]) if fields["private_data"] is not None else None
    mode, flags = fields["f_mode"], fields["f_flags"]
    if mode is not None:
        record["access"] = {0: "NONE", 1: "R", 2: "W", 3: "RW"}[mode & 3]
    if flags is not None:
        record["flags_raw"] = hex(flags)
        record["flags"] = [label for mask, label in STATUS_FLAGS if flags & mask]
        known = 3
        for mask, _ in STATUS_FLAGS:
            known |= mask
        record["unknown_flag_bits"] = hex(flags & ~known)
        if flags & ~known:
            record["flags"].append(f"UNKNOWN({hex(flags & ~known)})")
        if flags & O_PATH:
            record["access"] = "PATH"
        if flags & 0o4010000 == 0o4010000:
            record["flags"] = [f for f in record["flags"] if f not in ("DSYNC", "SYNC_INTERNAL")] + ["SYNC"]
    try:
        # /proc/PID/fd uses the FD's f_path, not a VMA backing_file.user_path.
        record["path_source"] = "file.f_path"
        record["evidence"]["f_path"] = backend.evidence(file.f_path)
        path = backend.resolve_path(task, file.f_path)
        record["path_resolution"] = path
        record["path"] = path["path"]
        if path["status"] != "resolved":
            record["errors"].append({"field": "path", "detail": path.get("error", path["status"])})
    except backend.errors as exc:
        record["errors"].append({"field": "path", "detail": str(exc)})
    inode_pointer, inode = fields["f_inode"], None
    try:
        require(pointer_ok(backend, inode_pointer), "Invalid/unreadable file inode pointer")
        record["inode_address"] = hex(backend.norm(inode_pointer))
        inode = backend.obj("inode", inode_pointer)
        info = {name: number(backend, inode, name, record) for name in ("i_mode", "i_ino", "i_nlink", "i_sb")}
        record["inode"], record["nlink"] = info["i_ino"], info["i_nlink"]
        if info["i_mode"] is not None:
            record["inode_mode_raw"] = hex(info["i_mode"])
            record["type"] = INODE_TYPES.get(info["i_mode"] & 0o170000)
            record["type_basis"] = "inode.i_mode"
        require(pointer_ok(backend, info["i_sb"]), "Invalid/unreadable superblock pointer")
        sb = backend.obj("super_block", info["i_sb"])
        dev = number(backend, sb, "s_dev", record)
        if dev is not None:
            record["device"] = {"raw": hex(dev), "major": dev >> 20, "minor": dev & ((1 << 20) - 1)}
    except backend.errors as exc:
        record["errors"].append({"field": "inode_metadata", "detail": str(exc)})
    naming = record.get("path_resolution", {}).get("basis")
    if naming == "anon_inodefs_dname":
        record.update(type="ANON", type_basis="verified anon_inodefs_dname callback")
    elif naming == "pipefs_dname" and record["type"] == "FIFO":
        record.update(type="PIPE", type_basis="inode.i_mode + verified pipefs_dname callback")
    if fields["f_op"]:
        record["f_op_address"] = hex(backend.norm(fields["f_op"]))
        operations = backend.symbol_at(fields["f_op"], OBJECT_OPERATIONS)
        if operations:
            record.update(type=OBJECT_OPERATIONS[operations], type_basis="exact relocated file.f_op symbol match",
                          f_op_symbol=operations)
    if record["type"] is None:
        record["errors"].append({"field": "type", "detail": "Object type could not be established"})
    if record["type"] == "REG" and inode is not None:
        record["size_bytes"] = number(backend, inode, "i_size", record)
    record["status"] = "partial" if record["errors"] else "ok"
    return record


def read_word(backend, address):
    evidence = backend.evidence_at(address, 8)
    value = int.from_bytes(bytes.fromhex(evidence["raw_hex"]), "little") if "error" not in evidence else None
    return value, evidence


def list_process_fds(backend, host_pid, max_tasks=200000, max_fds=1048576, *, task=None):
    """Audit both the installed pointers and allocation bitmap, with bounded reads.

    open_fds includes reserved slots whose file has not been installed yet. It is
    therefore not an authoritative count of readable struct file objects.
    """
    report = {"schema": 1, "tool": "process_fds", "requested_host_pid": host_pid,
              "pid_scope": "selected_thread_of_initial_PID_namespace_process_leader" if task is not None
                           else "initial_PID_namespace_process_leader_TGID", "status": "partial",
              "process": None, "table": {}, "fds": [], "same_file_object_groups": [],
              "issues": backend.issues,
              "scope": "FD table of the selected task; objects referenced outside this table excluded",
              "limitations": ["Live collection is non-atomic; bitmap/pointer conflicts are not proof of tampering.",
                  "FD references do not establish historical reads, writes, network traffic or object creation.",
                  "Same inode or same name does not establish the same open file object.",
                  "Socket endpoints, object-specific private payloads and Pod attribution are not decoded."]}
    try:
        if task is None:
            task = backend.find_process(host_pid, max_tasks)
        else:
            require(int(task.tgid) == host_pid and int(task.pid) > 0,
                    "Selected thread does not belong to requested process")
    except backend.errors as exc:
        backend.issue("find_process", exc)
        report["status"] = "process_search_incomplete"
        return report
    if task is None:
        report["status"] = "process_search_incomplete" if backend.issues else "not_found_in_task_list"
        return report
    process = {"host_pid": host_pid, "tid": int(task.pid), "task_address": hex(task.vol.offset),
               "comm": None, "evidence": {}, "errors": []}
    report["process"] = process
    try:
        process["evidence"]["comm"] = backend.evidence(task.comm)
        process["comm"] = backend.bytes_at(task.comm.vol.offset, task.comm.vol.size).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
    except backend.errors as exc:
        process["errors"].append({"field": "comm", "detail": str(exc)})
    files_pointer = number(backend, task, "files", process)
    process["files_address"] = hex(files_pointer) if files_pointer is not None else None
    if files_pointer == 0:
        report["status"] = "no_files_struct" if not process["errors"] and not backend.issues else "partial"
        return report
    table = {"evidence": {}, "errors": [], "capacity": None, "scanned_slots": 0,
             "pointer_slots_read": 0, "bitmap_slots_read": 0, "marked_open_observed": 0,
             "bitmap_count_complete": False, "file_pointers_observed": 0,
             "decoded_without_errors": 0, "bitmap_words": [], "unreadable_slot_ranges": []}
    report["table"] = table
    try:
        require(pointer_ok(backend, files_pointer), "Invalid/unreadable task.files pointer")
        files = backend.obj("files_struct", files_pointer)
        fdt_pointer = number(backend, files, "fdt", table)
        require(pointer_ok(backend, fdt_pointer), "Invalid/unreadable files.fdt pointer")
        table["address"] = hex(backend.norm(fdt_pointer))
        fdt = backend.obj("fdtable", fdt_pointer)
        capacity = number(backend, fdt, "max_fds", table)
        require(capacity is not None and capacity > 0, "Invalid/unreadable fdtable capacity")
        table["capacity"] = capacity
        if capacity % 64:
            table["errors"].append({"field": "max_fds", "detail": "Capacity is not aligned to 64-bit bitmap words"})
        limit = min(capacity, max_fds)
        if limit < capacity:
            table["errors"].append({"field": "max_fds", "detail": f"Traversal capped at {limit} of {capacity} slots"})
        arrays = {name: number(backend, fdt, name, table) for name in ("fd", "open_fds", "close_on_exec")}
        for name, pointer in arrays.items():
            if not pointer_ok(backend, pointer):
                table["errors"].append({"field": name, "detail": "Invalid/unreadable table array pointer"})
                arrays[name] = None
        cache, groups = {}, defaultdict(list)
        for start in range(0, limit, 64):
            count = min(64, limit - start)
            words = {}
            for name in ("open_fds", "close_on_exec"):
                if arrays[name] is not None:
                    words[name] = read_word(backend, arrays[name] + (start // 64) * 8)
                else:
                    words[name] = (None, {"error": "Array pointer unavailable"})
            opened, open_evidence = words["open_fds"]
            closed, close_evidence = words["close_on_exec"]
            table["bitmap_words"].append({"first_fd": start, "open_fds": open_evidence, "close_on_exec": close_evidence})
            if opened is not None:
                table["bitmap_slots_read"] += count
                table["marked_open_observed"] += (opened & ((1 << count) - 1)).bit_count()
            else:
                table["errors"].append({"field": "open_fds", "detail": f"Bitmap unreadable for FD slots {start}..{start + count - 1}"})
            block = None
            if arrays["fd"] is not None:
                try:
                    block = backend.bytes_at(arrays["fd"] + start * 8, count * 8)
                except backend.errors:
                    pass  # Individual reads preserve the readable side of a page boundary.
            for offset in range(count):
                fd = start + offset
                slot_address = arrays["fd"] + fd * 8 if arrays["fd"] is not None else None
                slot_evidence = None
                if block is not None:
                    pointer = int.from_bytes(block[offset * 8:(offset + 1) * 8], "little")
                elif slot_address is not None:
                    pointer, slot_evidence = read_word(backend, slot_address)
                else:
                    pointer = None
                table["scanned_slots"] += 1
                if pointer is not None:
                    table["pointer_slots_read"] += 1
                else:
                    gaps = table["unreadable_slot_ranges"]
                    if gaps and gaps[-1]["last_fd"] == fd - 1:
                        gaps[-1]["last_fd"] = fd
                    else:
                        gaps.append({"first_fd": fd, "last_fd": fd})
                open_bit = bool(opened & (1 << offset)) if opened is not None else None
                close_bit = bool(closed & (1 << offset)) if closed is not None else None
                # Empty slots are not open FDs. Preserve allocations lacking an installed file.
                if not pointer and open_bit is not True:
                    continue
                if pointer:
                    table["file_pointers_observed"] += 1
                row = {"fd": fd, "open_bit": open_bit, "close_on_exec": close_bit,
                       "file_address": hex(backend.norm(pointer)) if pointer else None,
                       "slot_state": "installed", "file": None, "errors": [],
                       "evidence": {"slot": slot_evidence or (backend.evidence_at(slot_address, 8)
                                    if slot_address is not None else {"error": "FD array unavailable"}),
                                    "bitmap_word_index": start // 64, "bitmap_bit": offset}}
                if not pointer:
                    row["slot_state"] = "reserved_or_transition" if pointer == 0 else "unreadable_pointer"
                    row["errors"].append({"field": "fd_slot", "detail": "Allocation bit set; no readable installed file pointer"})
                else:
                    if open_bit is not True:
                        row["slot_state"] = "bitmap_mismatch" if open_bit is False else "bitmap_unreadable"
                        row["errors"].append({"field": "open_fds", "detail": "File pointer present; allocation bit clear or unavailable"})
                    key = backend.norm(pointer)
                    if key not in cache:
                        try:
                            cache[key] = decode_file(backend, task, pointer)
                        except backend.errors as exc:
                            cache[key] = {"file_address": hex(key), "status": "partial", "errors": [{"field": "file", "detail": str(exc)}]}
                    row["file"] = cache[key]
                    groups[key].append(fd)
                if close_bit is None:
                    row["errors"].append({"field": "close_on_exec", "detail": "Descriptor flag unavailable"})
                row["status"] = "ok" if not row["errors"] and row["file"] and row["file"]["status"] == "ok" else "partial"
                report["fds"].append(row)
        table["bitmap_count_complete"] = table["bitmap_slots_read"] == capacity
        table["decoded_without_errors"] = sum(row["status"] == "ok" for row in report["fds"])
        report["same_file_object_groups"] = [{"file_address": hex(pointer), "fds": fds,
                                               "basis": "identical observed file pointer in this capture"}
                                              for pointer, fds in groups.items() if len(fds) > 1]
        if table["unreadable_slot_ranges"]:
            table["errors"].append({"field": "fd", "detail": "Some FD array slots are unreadable; total installed FD count unknown"})
    except backend.errors as exc:
        backend.issue("fd_table", exc, files_pointer)
    if (not backend.issues and not process["errors"] and not table["errors"]
            and table["scanned_slots"] == table["capacity"]
            and all(row["status"] == "ok" for row in report["fds"])):
        report["status"] = "ok"
    return report


def list_process_thread_fds(backend, host_pid, max_tasks=200000, max_fds=1048576, max_threads=4096):
    """Keep distinct thread tables/path contexts; decode shared contexts once.

    The slot budget applies to the whole request. A table's representative
    thread supplies its path context, and all observed member TIDs are recorded.
    """
    first = list_process_fds(backend, host_pid, max_tasks, max_fds)
    if not first['process']:
        return first
    process = first['process']
    output = {**first, 'schema': 2, 'pid_scope': 'all_observed_thread_fd_tables',
              'scope': 'Observed thread FD tables; shared files/fs contexts decoded once',
              'threads': [], 'thread_tables': [], 'fds': [], 'same_file_object_groups': [],
              'analysis_limits': {'max_threads': max_threads, 'max_fd_slots_total': max_fds}}
    cached, remaining = {}, max_fds
    try:
        leader = backend.obj('task_struct', int(process['task_address'], 16))
        for thread in backend.iter_threads(leader, max_threads):
            tid, address = int(thread.pid), int(thread.vol.offset)
            member = {'tid': tid, 'task_address': hex(address)}
            output['threads'].append(member)
            try:
                files = int(thread.files)
                fs = int(thread.fs)
                member.update(files_address=hex(files), fs_address=hex(fs))
                key = (files, fs)
            except backend.errors as exc:
                backend.issue('thread_fd_context', exc, address)
                key = ('unreadable_context', address)
            if key in cached:
                cached[key]['tids'].append(tid)
                continue
            if remaining <= 0:
                backend.issue('thread_fd_budget', 'Total FD slot limit; additional table not examined', address)
                continue
            report = first if address == int(process['task_address'], 16) else list_process_fds(
                backend, host_pid, max_tasks, remaining, task=thread)
            remaining -= report['table'].get('scanned_slots', 0)
            entry = {'tids': [tid], 'path_context_tid': tid, 'report': report}
            cached[key] = entry
            output['thread_tables'].append(entry)
    except backend.errors as exc:
        backend.issue('thread_fd_walk', exc, int(process['task_address'], 16))
    groups = defaultdict(list)
    for entry in output['thread_tables']:
        tids = sorted(set(entry['tids']))
        entry['tids'] = tids
        for row in entry['report']['fds']:
            expanded = {**row, 'tids': tids,
                        'files_address': (entry['report']['process'] or {}).get('files_address'),
                        'path_context_tid': entry['path_context_tid']}
            output['fds'].append(expanded)
            if row.get('file_address'):
                groups[row['file_address']].append({key: expanded[key] for key in ('fd', 'tids', 'files_address')})
    output['same_file_object_groups'] = [
        {'file_address': address, 'fds': sorted({r['fd'] for r in references}),
         'references': references, 'basis': 'identical observed file pointer in this capture'}
        for address, references in groups.items() if len(references) > 1]
    tables = [entry['report']['table'] for entry in output['thread_tables']]
    output['table'] = {'scope': 'aggregate_decoded_fd_path_contexts',
                      'capacity': sum(t['capacity'] for t in tables) if tables and
                                  all(t.get('capacity') is not None for t in tables) else None,
                      **{name: sum(t.get(name, 0) for t in tables) for name in
                         ('scanned_slots', 'pointer_slots_read', 'marked_open_observed',
                          'file_pointers_observed', 'decoded_without_errors')},
                      'bitmap_count_complete': bool(tables) and all(t.get('bitmap_count_complete') for t in tables)}
    output['fd_tables_observed'] = len({t['files_address'] for t in output['threads'] if 'files_address' in t})
    output['fd_path_contexts_decoded'] = len(output['thread_tables'])
    output['status'] = ('ok' if output['thread_tables'] and not backend.issues and
                        all(e['report']['status'] in ('ok', 'no_files_struct') for e in output['thread_tables']) else 'partial')
    output['issues'] = backend.issues
    return output


def render_table(report):
    if 'thread_tables' in report:
        lines = [f"Process [Host PID {report['requested_host_pid']}]: {report['status']}; "
                 f"{len(report['threads'])} observed threads, {len(report['thread_tables'])} FD/path contexts."]
        for entry in report['thread_tables']:
            lines.append('TIDs ' + ', '.join(map(str, entry['tids'])) +
                         f" | path context TID {entry['path_context_tid']}\n" + render_table(entry['report']))
        if report['status'] != 'ok':
            lines.append('Incomplete thread/table coverage: ' + json.dumps(report['issues'], ensure_ascii=False))
        return '\n\n'.join(lines) + '\n'
    def safe(value):
        return "?" if value is None else json.dumps(str(value), ensure_ascii=False)[1:-1]

    def width(text):
        return sum(2 if unicodedata.east_asian_width(char) in ("W", "F") else 1 for char in text)

    process = report.get("process") or {}
    table = report.get("table") or {}
    identity = f"{safe(process.get('comm'))} / Host PID {report['requested_host_pid']}"
    if report["status"] == "no_files_struct":
        return f"Process [{identity}]: no FD table (task.files = NULL).\n"
    if not process:
        return f"Process [Host PID {report['requested_host_pid']}]: {safe(report['status'])}.\n"
    found = table.get("file_pointers_observed", 0)
    decoded = table.get("decoded_without_errors", 0)
    lines = [f"Process [{identity}]: [{decoded:,}] of [{found:,}] observed file descriptors decoded without errors",
             f"Table capacity {safe(table.get('capacity'))} | Slots read {table.get('pointer_slots_read', 0):,}"
             f" | Allocation bits set {table.get('marked_open_observed', 0):,}"
             + (" (partial count)" if not table.get("bitmap_count_complete") else "")]
    if table.get("capacity") is None:
        lines[0] = f"Process [{identity}]: FD table unavailable; installed FD count unknown."
    if report["status"] != "ok":
        lines.append("Analysis incomplete; ! marks an unresolved or inconsistent FD. Observed counts may be incomplete.")
    headers = ["FD", "TYPE", "ACCESS", "CLOEXEC", "FLAGS", "FILE OBJECT", "TARGET"]
    rows, notes = [], []
    for row in report["fds"]:
        file = row.get("file") or {}
        flags = file.get("flags")
        if flags is not None:
            flags = [flag for flag in flags if flag != "LARGEFILE"]
        path = file.get("path") or ("(no installed file)" if row["slot_state"] == "reserved_or_transition" else "(unavailable)")
        if file.get("path") and file.get("path_resolution", {}).get("status") != "resolved":
            path = "(partial path) " + path
        rows.append([safe(x) for x in (str(row["fd"]) + ("!" if row["status"] != "ok" else ""),
                     file.get("type"), file.get("access"), {True: "yes", False: "no", None: "?"}[row["close_on_exec"]],
                     ",".join(flags) or "-" if flags is not None else "?", row["file_address"], path)])
        for error in row["errors"] + file.get("errors", []):
            notes.append(f"FD {row['fd']}: {safe(error['field'])}: {safe(error['detail'])}")
    if rows:
        widths = [max(width(header), *(width(row[i]) for row in rows)) for i, header in enumerate(headers[:-1])]

        def aligned(cells):
            return "  ".join([cell + " " * (size - width(cell)) for cell, size in zip(cells[:-1], widths)] + [cells[-1]])

        lines += ["", aligned(headers), "  ".join("-" * size for size in widths + [len(headers[-1])])]
        lines += [aligned(row) for row in rows]
    if report["same_file_object_groups"]:
        lines += ["", "Shared file objects within this FD table:"]
        lines += [f"- FDs {', '.join(map(str, group['fds']))} -> {group['file_address']}"
                  for group in report["same_file_object_groups"]]
    for error in process.get("errors", []) + table.get("errors", []) + report["issues"]:
        notes.append(f"{safe(error.get('field', error.get('stage')))}: {safe(error['detail'])}")
    if notes:
        lines += ["", "Issues:"] + ["- " + note for note in notes]
    lines += ["", "ACCESS: R read / W write / RW both / PATH path reference only; not inode permission bits.",
              "CLOEXEC: descriptor closes on successful exec. Capacity is not the number of open files.",
              "FLAGS omits routine LARGEFILE; JSON retains it and the raw flag value.",
              "FILE OBJECT is a kernel struct file address. Synthetic targets are labels, not filesystem paths.",
              "Scope: FD references and metadata only; contents, socket endpoints and historical activity not examined.",
              "Use --format json for inode metadata, raw flags, file position, traversal issues and byte evidence."]
    if any((row.get("file") or {}).get("path_resolution", {}).get("basis") == "simple_dname" for row in report["fds"]):
        lines.append("Synthetic '(deleted)' suffixes follow simple_dname formatting; this alone does not prove deletion.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, type=Path)
    parser.add_argument("--symbols", required=True, type=Path)
    parser.add_argument("--pid", required=True, type=positive, help="Host process leader PID/TGID")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--output", type=Path, help="New file outside the evidence and symbols; no overwrite")
    parser.add_argument("--cache-dir", type=Path, default=cache_directory())
    parser.add_argument("--max-tasks", type=positive, default=200000)
    parser.add_argument("--max-fds", type=positive, default=1048576, help="Maximum slots across distinct thread FD/path contexts")
    parser.add_argument("--max-threads", type=positive, default=4096)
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
        backend = FdBackend(case, symbols_dir, args.cache_dir.resolve())
        report = list_process_thread_fds(backend, args.pid, args.max_tasks, args.max_fds, args.max_threads)
        report["input"], report["decoder"] = case.provenance(), backend.provenance()
        if case.manifest["status"] != "complete_for_policy":
            backend.issue("collection", f"Capture status: {case.manifest['status']}")
            if report["status"] in ("ok", "no_files_struct"):
                report["status"] = "partial"
        output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_table(report)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        else:
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            sys.stdout.write(output)
        return 0 if report["status"] in ("ok", "no_files_struct") else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        logging.error("%s", exc, exc_info=args.verbose)
        return 1
    finally:
        if backend is not None:
            backend.close()


if __name__ == "__main__":
    raise SystemExit(main())
