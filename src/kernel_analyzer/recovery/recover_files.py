"""List reachable regular-file content from a KernelDump case, then save selected IDs.

Page cache, per-process mapped views, and unverified stale XArray references stay
separate. Complete coverage is not proof of a historical disk version.
"""
from __future__ import annotations
from kernel_analyzer.common.provenance import source_hashes

import argparse
from collections import Counter
from contextlib import nullcontext
import hashlib
import html
import json
from pathlib import Path
import sys
import time

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require, sha256_file
from kernel_analyzer.common.linux import LinuxBackend
from kernel_analyzer.recovery.page_cache import Probe, page_physical, gaps
from kernel_analyzer.recovery.candidates import tree_extent
from kernel_analyzer.recovery.mapped_file_recovery import recover_all as recover_mappings, safe_name, save_json

LIMITATIONS = [
    "Only files reachable through global inode lists or reachable process-leader VMAs are discovered.",
    "No file type, system path, PID, process name or content signature filter is applied.",
    "Unlinked and path-unresolved files are retained. Names are hints, not file identities.",
    "Missing, omitted, swapped-out and overwritten bytes cannot be recreated; no zero padding.",
    "Process views, page cache and stale references are never merged into an asserted original.",
    "Candidates may contain reused physical pages and are not verified file recovery.",
    "Complete means coverage of observed size, not disk equality or a consistent atomic version.",
    "Exact Linux ISF required; existing x86-64, four-level paging and XArray layout restrictions apply.",
    "Freed-object carving, disconnected inode discovery and anonymous user-buffer carving are not implemented.",
    "Traversal corruption/bounds and route failures are reported; scan_completed does not mean all disk files exist in RAM.",
]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def rows(path):
    if path.exists():
        with path.open(encoding="utf-8", buffering=1024 * 1024) as stream:
            for line in stream:
                yield json.loads(line)


def export_candidates(case, record, evidence, layout, vmemmap, mask, page_size, output, *, scan_only=False):
    """Export tree-referenced bytes in streaming runs, retaining all validation failures."""
    result = {"inode_address": record["inode"], "inode_number": record["inode_number"],
              "size": record["size"], "path_hint": record["path_hint"],
              "prior_status": record["status"], "prior_issues": record["issues"],
              "pages": [], "issues": [], "exports": [], "recovered_bytes": 0,
              "complete_file": None, "confidence": "unverified_tree_reference"}
    result["file_identity"] = record.get("file_identity")
    chunks = []
    for folio in record["folios"]:
        page = {"original_validation": folio}
        result["pages"].append(page)
        try:
            start = folio["tree_index"] * 4096
            if start >= record["size"]:
                continue
            extent = tree_extent(folio, record, evidence, layout)
            count = extent["pages"]
            if "pages" in folio:
                require(count == folio["pages"], "Folio/XArray extent length disagreement")
            physical = page_physical(int(folio["folio"], 16), vmemmap, mask, page_size)
            require(physical % (count * 4096) == 0, "Unaligned tree-referenced extent")
            length = min(count * 4096, record["size"] - start)
            coverage = case.spans(physical, length)
            page.update(tree_extent=extent, physical_address=hex(physical), coverage=coverage)
            offset = start
            for span in coverage:
                if span["status"] == "selected":
                    chunks.append({"file_offset": offset, "bytes": span["bytes"], "physical_span": span})
                offset += span["bytes"]
        except (EvidenceError, ValueError, KeyError, OSError) as exc:
            page["error"] = str(exc)
            result["issues"].append(str(exc))
    chunks.sort(key=lambda c: c["file_offset"])
    try:
        missing = gaps(record["size"], [(c["file_offset"], c["file_offset"] + c["bytes"]) for c in chunks])
    except EvidenceError as exc:
        # Keep the original references, but do not silently choose overlapping content.
        result["issues"].append(str(exc))
        chunks, missing = [], [[0, record["size"]]] if record["size"] else []
    result["missing_file_ranges"] = missing
    runs = []
    for chunk in chunks:
        if not runs or runs[-1][-1]["file_offset"] + runs[-1][-1]["bytes"] != chunk["file_offset"]:
            runs.append([])
        runs[-1].append(chunk)
    output.mkdir(parents=True, exist_ok=False)
    full = bool(chunks) and not missing and not result["issues"]
    for run in runs:
        offset, length = run[0]["file_offset"], sum(c["bytes"] for c in run)
        name = ("unverified-" + safe_name([record["path_hint"].get("path", "")])) if full else f"unverified-offset-{offset}-length-{length}.bin"
        digest = hashlib.sha256()
        with (nullcontext(None) if scan_only else (output / name).open("xb")) as stream:
            for chunk in run:
                span = chunk["physical_span"]
                pa = int(span["physical_address"], 16)
                for displacement in range(0, chunk["bytes"], 1024 * 1024):
                    data = case.read_physical(pa + displacement, min(1024 * 1024, chunk["bytes"] - displacement))
                    if stream is not None:
                        stream.write(data)
                    digest.update(data)
        if not scan_only:
            require(sha256_file(output / name) == digest.hexdigest(), "Candidate export hash mismatch")
        result["exports"].append({"file_offset": offset, "bytes": length, "sha256": digest.hexdigest(),
                                  "output": name, "source_chunks": run})
        result["recovered_bytes"] += length
    result["status"] = ("unverified_full_size_candidate" if full else "unverified_partial_candidate"
                        if chunks else "no_candidate_bytes")
    result["content_saved"] = not scan_only
    save_json(output / "report.json", result)
    return result


class RecoveryProbe(Probe):
    """Capture only the current file's XArray proofs for automatic candidate export."""
    def __init__(self, backend, output, candidates, *, scan_only=False):
        self.tree_proofs = {}
        self.candidate_output = candidates
        super().__init__(backend, output, max_pages=None, max_recovered_bytes=None, scan_only=scan_only)

    def ev(self, obj, size=None):
        identifier = super().ev(obj, size)
        if size is not None and size == getattr(self, 'xa_node_size', None):
            self.tree_proofs[identifier] = {"raw_hex": self.last_evidence["raw_hex"]}
        return identifier

    def recover(self, row):
        self.tree_proofs.clear()
        brief = super().recover(row)
        record = brief.pop("_record", None)
        if record is None and brief.get("report"):
            record = read_json(self.output / brief["report"])
        if record is not None:
            # Missing capture bytes alone cannot be recovered by retrying another label.
            rejected = any(f.get("status") in ("error", "not_uptodate_not_exported") for f in record["folios"])
            if rejected and record["status"] != "complete_observed_size":
                folder = self.candidate_output / ("inode-" + row["inode"][2:])
                export_candidates(self.case, record, self.tree_proofs, self.offsets["xa_node"],
                                  self.vmemmap, self.b.layer.address_mask, self.page_size, folder, scan_only=self.scan_only)
            if brief.get("report") is None:
                # The scan-only fast path omits empty per-inode files. Keep the
                # compact record in JSONL (dropping large unexported folio lists).
                brief["record"] = {k: v for k, v in record.items() if k != "folios"} if self.scan_only else record
        return brief


def page_cache_route(backend, output, candidates, *, scan_only=False):
    output.mkdir()
    (output / "files").mkdir()
    probe = RecoveryProbe(backend, output, candidates, scan_only=scan_only)
    try:
        probe.inventory()
        has_file_issues = False
        with (output / "files.jsonl").open("x", encoding="utf-8", buffering=1024 * 1024) as stream:
            for i, row in enumerate(sorted(probe.files, key=lambda r: (r["nrpages"], r["inode"]))):
                brief = probe.recover(row)
                if brief.get("issue_count"):
                    has_file_issues = True
                stream.write(json.dumps(brief, ensure_ascii=True) + "\n")
                if i % 1000 == 0:
                    stream.flush()
                probe.progress("recovery")
        partial = (probe.issues or any(sb["issues"] for sb in probe.sbs)
                   or probe.counters["inode_metadata_errors"] or probe.counters["unresolved"]
                   or has_file_issues)
        report = {"status": "partial_scan" if partial else "scan_completed", "provenance": backend.case.provenance(),
                  "summary": dict(probe.counters), "root": probe.root, "superblocks": probe.sbs,
                  "issues": probe.issues, "layout_offsets": probe.offsets,
                  "address_constants_evidence": probe.constants_evidence,
                  "process_or_fd_traversal": False,
                  "evidence_verification": {"items": probe.evidence_count, "bytes": probe.evidence_bytes, "all_matched": True},
                  "content_limits": None, "limits": LIMITATIONS, "content_saved": not scan_only}
        save_json(output / "report.json", report)
        return report
    finally:
        probe.close()


def build_catalog(output, *, scan_only=False):
    """Keep every view separate. Identical paths/content do not establish object identity."""
    catalog = []
    seen = set()
    for line_number, brief in enumerate(rows(output / "page-cache" / "files.jsonl"), 1):
        inline = brief.get("report") is None
        report_path = Path("page-cache") / (brief["report"] if not inline else "files.jsonl")
        r = brief["record"] if inline else read_json(output / report_path)
        seen.add(r["inode"])
        catalog.append({"route": "page_cache", "inode_address": r["inode"], "inode_number": r["inode_number"],
                        "superblock": r["superblock"], "paths": [r["path_hint"].get("path")] if r["path_hint"].get("path") else [],
                        "path_basis": r["path_hint"]["basis"], "size": r["size"], "status": r["status"],
                        "recovered_bytes": r["recovered_bytes"], "missing_file_ranges": r["missing_file_ranges"],
                        "unlinked_inode": r["nlink"] == 0, "report": report_path.as_posix(),
                        "file_identity": r.get("file_identity"), "mapping_address": r.get("mapping"),
                        "metadata_issue_count": len(r.get("issues", [])),
                        "exports": [dict(e, output=(Path("page-cache") / e["output"]).as_posix()) for e in r["extents"]]})
        if inline:
            catalog[-1].update(report_line=line_number, report_pointer="/record")
    # Preserve regular-file metadata even when no cached pages were retained.
    for r in rows(output / "page-cache" / "inodes.jsonl"):
        if r["inode"] in seen or r.get("mode", 0) & 0o170000 != 0o100000:
            continue
        catalog.append({"route": "inode_metadata", "inode_address": r["inode"], "inode_number": r.get("inode_number"),
                        "superblock": r["superblock"], "paths": [], "size": r.get("size"),
                        "status": "metadata_unresolved" if r.get("error") else "no_cached_content",
                        "recovered_bytes": 0, "exports": [], "metadata": r,
                        "file_identity": r.get("file_identity"),
                        "report": "page-cache/inodes.jsonl"})
    for r in rows(output / "mapped" / "files.jsonl"):
        report_rel = (Path("mapped") / r["report"]).as_posix()
        if "missing_file_ranges" in r and "exports" in r:
            missing_ranges = r["missing_file_ranges"]
            raw_exports = r["exports"]
        else:
            detail = read_json(output / report_rel)
            missing_ranges = detail["missing_file_ranges"]
            raw_exports = detail["exports"]
        catalog.append(dict(r, route="process_mapping", report=report_rel,
                            missing_file_ranges=missing_ranges,
                            complete_file=(Path("mapped") / r["complete_file"]).as_posix() if r["complete_file"] else None,
                            exports=[dict(e, output=(Path("mapped") / e["output"]).as_posix()) for e in raw_exports]))
    for path in sorted((output / "candidates").glob("*/report.json")):
        r = read_json(path)
        folder = path.parent.relative_to(output)
        catalog.append({k: r[k] for k in ("inode_address", "inode_number", "size", "status", "recovered_bytes", "missing_file_ranges")}
                       | {"route": "unverified_candidate", "paths": [r["path_hint"].get("path")] if r["path_hint"].get("path") else [],
                          "report": path.relative_to(output).as_posix(),
                          "file_identity": r.get("file_identity"),
                          "exports": [dict(e, output=(folder / e["output"]).as_posix()) for e in r["exports"]]})
    if scan_only:
        from kernel_analyzer.recovery.file_selection import availability_row, assign_selection_ids, write_listing
        catalog = [availability_row(row, index) for index, row in enumerate(catalog)]
        assign_selection_ids(catalog)
        counts = Counter(views=len(catalog), views_with_available_content=sum(bool(r["save_plan"]) for r in catalog),
                         payload_files_written=0, payload_bytes_written=0)
        with (output / "files.jsonl").open("x", encoding="utf-8", buffering=1024 * 1024) as stream:
            for row in catalog:
                counts[row["status"]] += 1
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        write_listing(output / "index.html", catalog)
        return dict(counts)
    counts = Counter()
    with (output / "files.jsonl").open("x", encoding="utf-8", buffering=1024 * 1024) as stream:
        for index, r in enumerate(catalog):
            r["id"] = f"view-{index:06d}"
            stream.write(json.dumps(r, ensure_ascii=False) + "\n")
            counts[r["status"]] += 1
            counts["views"] += 1
            if r["exports"]:
                counts["views_with_exports"] += 1
                counts["export_files"] += len(r["exports"])
                key = "candidate_output_bytes" if r["route"] == "unverified_candidate" else "validated_route_output_bytes"
                counts[key] += sum(e["bytes"] for e in r["exports"])
    # Static escaped HTML, with generated relative links only. No recovered file is executed.
    with (output / "index.html").open("x", encoding="utf-8") as stream:
        stream.write('<!doctype html><meta charset="utf-8"><title>파일 복구 결과</title><style>body{font:14px sans-serif;margin:24px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:8px;text-align:left}td{overflow-wrap:anywhere}</style>')
        stream.write('<h1>파일 복구 결과</h1><p>각 행은 복구 경로별 파일 관측입니다. 같은 파일의 여러 프로세스 사본이 포함될 수 있습니다. unverified 후보는 검증된 복구본이 아닙니다. 누락 구간을 채우지 않았습니다.</p><p><a href="report.json">전체 보고서</a> | <a href="files.jsonl">전체 목록</a></p><table><tr><th>상태</th><th>경로와 식별자</th><th>확보 / 관측 크기</th><th>파일 내려받기</th><th>근거</th></tr>')
        for r in catalog:
            if not r["exports"]:
                continue
            links = ' '.join(f'<a download href="{html.escape(e["output"], quote=True)}">{e["file_offset"]}부터 {e["bytes"]}바이트</a>' for e in r["exports"])
            stream.write(f'<tr><td>{html.escape(r["status"])}</td><td>{html.escape(json.dumps(r["paths"], ensure_ascii=False))}<br>{r["id"]} {html.escape(r["route"])}</td><td>{r["recovered_bytes"]} / {r["size"]}</td><td>{links}</td><td><a href="{html.escape(r["report"], quote=True)}">상세</a></td></tr>')
        stream.write('</table>')
    return dict(counts)


def run(backend, output, *, scan_only=True, max_mapped_file_bytes=256*1024**2, max_mapped_bytes=2*1024**3):
    require(backend.layer.address_mask == (1 << 48) - 1, "Only four-level x86-64 addressing supported")
    output.mkdir(parents=True, exist_ok=False)
    (output / "candidates").mkdir()
    started = time.monotonic()
    routes = {}
    for name, action in (
        ("page_cache", lambda: page_cache_route(backend, output / "page-cache", output / "candidates", scan_only=scan_only)),
        ("process_mapping", lambda: recover_mappings(backend, output / "mapped", max_file_bytes=max_mapped_file_bytes,
                                                     max_read_bytes=max_mapped_bytes, max_output_bytes=max_mapped_bytes, scan_only=scan_only)),
    ):
        print(f"Starting {name}", flush=True)
        try:
            route = action()
            routes[name] = {"status": route["status"], "report": "page-cache/report.json" if name == "page_cache" else "mapped/report.json"}
        except Exception as exc:
            # A broken route must not prevent the other route from saving evidence.
            routes[name] = {"status": "failed", "error": str(exc), "error_type": type(exc).__name__}
            print(json.dumps(routes[name]), flush=True)
        save_json(output / (name + "-status.json"), routes[name])
    counts = build_catalog(output, scan_only=scan_only)
    report = {"schema": 1, "tool": "recover_files", "input": backend.case.provenance(),
              "decoder": backend.provenance(), "routes": routes, "counts": counts,
              "status": "partial_scan" if any(r["status"] != "scan_completed" for r in routes.values())
                        or backend.case.manifest["status"] != "complete_for_policy" else "scan_completed",
              "pid_input": None, "path_input": None, "filters": [],
              "content_byte_limits": {"mapped_file_bytes": max_mapped_file_bytes, "mapped_examined_bytes": max_mapped_bytes},
              "mode": "scan_only" if scan_only else "export", "content_saved": not scan_only,
              "elapsed_seconds": time.monotonic() - started, "limitations": LIMITATIONS,
              "source_sha256": source_hashes()}
    save_json(output / "report.json", report)
    (output / "summary.txt").write_text("파일 복구 결과\n" + json.dumps({k: report[k] for k in ("status", "counts", "routes")}, ensure_ascii=False, indent=2)
                                       + "\n\n" + "\n".join(LIMITATIONS) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    from kernel_analyzer.recovery.file_selection import cli
    return cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
