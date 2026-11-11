"""List recoverable content first; read and save payload only on explicit selection."""
from __future__ import annotations
from kernel_analyzer.common.provenance import cache_directory

import argparse
from collections import defaultdict
import hashlib
import html
import json
from pathlib import Path
import re
import sys

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require, sha256_file
from kernel_analyzer.common.file_identity import identity_from_row, classify_content

STATUS = {
    "complete_observed_size": "complete_available", "complete_mapped_content": "complete_available",
    "partial_content": "partial_available", "partial_mapped_content": "partial_available",
    "conflicting_mapped_content": "conflicting_available",
    "unverified_full_size_candidate": "unverified_full_size_available",
    "unverified_partial_candidate": "unverified_partial_available",
}
LABELS = {"complete_available": "전체 가능", "partial_available": "부분 가능",
          "unverified_fragments_available": "미검증 조각",
          "size_unknown_available": "크기 미확인",
          "conflicting_available": "내용 충돌", "unverified_full_size_available": "미검증 전체 후보",
          "unverified_partial_available": "미검증 부분 후보"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def contained(root, relative):
    path = (root / relative).resolve()
    require(path.is_relative_to(root.resolve()), "Report path escaped scan directory")
    return path


def availability_row(row, index):
    result = dict(row)
    plans = result.pop("save_plan", None)
    if plans is None:
        plans = result.pop("exports", [])
    intervals = sorted((p["file_offset"], p["file_offset"] + p["bytes"]) for p in plans)
    covered, end = 0, 0
    for start, stop in intervals:
        covered += max(0, stop - max(start, end))
        end = max(end, stop)
    result.update(id=row.get("id", f"view-{index:06d}"), status=STATUS.get(row["status"], row["status"]),
                  available_bytes=covered, planned_output_bytes=sum(p["bytes"] for p in plans),
                  recovered_bytes=0, output_bytes=0, content_saved=False, complete_file=None,
                  save_plan=plans, exports=[])
    result["content_classification"] = classify_content(row.get("size"), intervals,
        ownership_verified=row.get("route") != "unverified_candidate",
        metadata_conflict=bool(row.get("content_metadata_conflict")) or row.get("content_classification") == "unverified_fragments",
        content_conflict=row["status"] in ("conflicting_mapped_content", "conflicting_available"))
    if result["content_classification"] == "unverified_fragments" and row.get("route") != "unverified_candidate":
        result["source_recovery_status"] = row.get("source_recovery_status", row["status"])
        result["status"] = "unverified_fragments_available"
    elif result["content_classification"] == "size_unknown" and plans:
        result["status"] = "size_unknown_available"
    result.setdefault("process_links", [])
    result.setdefault("process_link_status", "not_assessed")
    return result


def load_catalog(root):
    # Legacy export catalogs can be browsed without reading their saved payloads.
    image = read_json(root / "report.json")["input"]["lime_sha256"]
    with (root / "files.jsonl").open(encoding="utf-8") as stream:
        catalog = [availability_row(json.loads(line), i) for i, line in enumerate(stream)]
    for row in catalog:
        row["file_identity"] = row.get("file_identity") or identity_from_row(row, image)
    assign_selection_ids(catalog)
    return catalog


def assign_selection_ids(catalog):
    """Short catalog-local IDs stay fixed when paging or filtering the loaded list."""
    number = 0
    for index, row in enumerate(catalog):
        row.setdefault("record_id", row["id"])
        if row["save_plan"]:
            number += 1
            row["id"] = str(number)
        else:
            row["id"] = f"metadata-{index}"


def original_basename(row):
    paths = row.get("paths") or []
    name = paths[0].replace("\\", "/").rsplit("/", 1)[-1] if paths else "recovered.bin"
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).rstrip(" .")
    if name in ("", ".", ".."):
        name = "recovered.bin"
    if re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])", name.split(".")[0].rstrip()):
        name = "recovered-" + name
    suffix = Path(name).suffix[:20]
    return name if len(name) <= 140 else name[:120] + suffix


def write_listing(path, catalog):
    with path.open("x", encoding="utf-8") as out:
        out.write('<!doctype html><meta charset="utf-8"><title>복구 가능한 파일</title><style>body{font:14px sans-serif;margin:24px}td,th{padding:8px;border:1px solid #ccc;text-align:left}table{border-collapse:collapse}</style><h1>복구 가능한 파일</h1><p>본문은 아직 저장하지 않았습니다. PowerShell 목록에서 ID를 선택하여 save 명령을 입력할 때만 저장합니다. 미검증 후보는 정상 복구본이 아닙니다.</p><table><tr><th>ID</th><th>상태</th><th>가능 / 관측 크기</th><th>경로</th></tr>')
        for row in catalog:
            if row["save_plan"]:
                out.write(f'<tr><td>{html.escape(row["id"])}</td><td>{html.escape(LABELS.get(row["status"], row["status"]))}</td><td>{row["available_bytes"]} / {row["size"]}</td><td>{html.escape(json.dumps(row.get("paths", []), ensure_ascii=False))}</td></tr>')
        out.write('</table>')


def source_plans(root, row, *, detail=None):
    """Reconstruct physical source ranges from metadata, never from prior payload files."""
    if detail is None:
        detail = read_json(contained(root, row["report"]))
    if row["route"] == "page_cache":
        sources = detail["payload_provenance"]
    elif row["route"] == "process_mapping":
        sources = [p for p in detail["pages"] if p["status"] == "recovered"]
    elif row["route"] == "unverified_candidate":
        sources = []
    else:
        raise EvidenceError("This item has no recoverable content")
    by_offset = defaultdict(list)
    for source in sources:
        by_offset[source["file_offset"]].append(source)
    plans = []
    for export in row["save_plan"]:
        start, end = export["file_offset"], export["file_offset"] + export["bytes"]
        require(0 <= start < end and (row["size"] is None or end <= row["size"]), "Invalid file extent")
        require(re.fullmatch(r"[0-9a-f]{64}", export["sha256"]) is not None, "Invalid planned digest")
        if row["route"] == "unverified_candidate":
            chunks = [dict(c, physical_address=c["physical_span"]["physical_address"])
                      for c in export["source_chunks"]]
        else:
            chunks, cursor = [], start
            while cursor < end:
                choices = by_offset.get(cursor, [])
                if export.get("kind") == "conflicting_variant":
                    choices = [p for p in choices if p["sha256"] == export["sha256"] and p["bytes"] == export["bytes"]]
                else:
                    require(len({p["sha256"] for p in choices}) <= 1, "Ambiguous source content in an accepted extent")
                require(bool(choices), "Missing physical source for planned extent")
                chunk = choices[0]
                require(0 < chunk["bytes"] <= end - cursor, "Invalid source length")
                chunks.append(chunk)
                cursor += chunk["bytes"]
        cursor = start
        for chunk in chunks:
            require(chunk["file_offset"] == cursor and 0 < chunk["bytes"] <= end - cursor, "Source gap or overlap")
            cursor += chunk["bytes"]
        require(cursor == end, "Incomplete source coverage")
        name = Path(export["output"]).name
        require(re.fullmatch(r"[A-Za-z0-9._-]+", name) is not None and name not in (".", ".."), "Unsafe output filename")
        filename = "saved-" + name
        if row["content_classification"] == "full_observed_size" and len(row["save_plan"]) == 1:
            filename = original_basename(row)
        plans.append(dict(export, filename=filename, source_chunks=chunks))
    require(len({p["filename"] for p in plans}) == len(plans), "Conflicting output filenames")
    return plans


def save_selected(case, root, ids, destination, *, selected_rows=None, detail_loader=None, verify_input=None):
    """Only called after an explicit save command. Return a receipt for selected IDs."""
    from kernel_analyzer.recovery.mapped_file_recovery import save_json
    root, destination = root.resolve(), destination.resolve()
    report = read_json(root / "report.json")
    for key in ("lime_sha256", "manifest_sha256", "ranges_sha256"):
        require(report["input"][key] == case.provenance()[key], "Scan belongs to a different dump")
    require(not destination.exists(), "Choose a new save directory")
    require(not destination.is_relative_to(case.directory) and not destination.is_relative_to(root),
            "Save outside the evidence and scan directories")
    catalog = {r["id"]: r for r in (load_catalog(root) if selected_rows is None else selected_rows)}
    ids = list(dict.fromkeys(ids))
    require(bool(ids), "Select at least one file ID")
    require(all(i in catalog and re.fullmatch(r"[1-9]\d*", i) for i in ids), "Unknown file ID")
    selected = []
    for identifier in ids:
        row = catalog[identifier]
        require(bool(row["save_plan"]), f"No recoverable bytes for {identifier}")
        detail = detail_loader(row) if detail_loader is not None else None
        selected.append((row, source_plans(root, row, detail=detail)))
    # Validate all requested IDs and source plans before creating any output.
    destination.mkdir(parents=True, exist_ok=False)
    receipt = {"status": "saving", "input": case.provenance(), "scan": str(root), "selected_ids": ids,
               "catalog_sha256": sha256_file(root / "files.jsonl"), "files": [],
               "meaning": "Selected captured content only; candidates remain unverified and holes remain unknown."}
    try:
        with case.image.open("rb") as image:
            for row, plans in selected:
                folder = destination / row["id"]
                folder.mkdir()
                saved = {"id": row["id"], "record_id": row["record_id"], "status": row["status"], "route": row["route"],
                         "file_identity": row.get("file_identity"), "content_classification": row.get("content_classification"),
                         "process_links": row.get("process_links", []),
                         "paths": row.get("paths", []), "size": row["size"],
                         "missing_file_ranges": row.get("missing_file_ranges"), "exports": []}
                receipt["files"].append(saved)
                for plan in plans:
                    target = folder / plan["filename"]
                    temporary = target.with_name(target.name + ".partial")
                    digest = hashlib.sha256()
                    with temporary.open("xb") as stream:
                        for chunk in plan["source_chunks"]:
                            chunk_digest = hashlib.sha256()
                            pa = int(chunk["physical_address"], 16)
                            for displacement in range(0, chunk["bytes"], 1024 * 1024):
                                length = min(1024 * 1024, chunk["bytes"] - displacement)
                                for span in case.spans(pa + displacement, length):
                                    require(span["status"] == "selected", "Requested bytes were not captured")
                                    image.seek(int(span["file_offset"], 16))
                                    data = image.read(span["bytes"])
                                    require(len(data) == span["bytes"], "Input was truncated")
                                    stream.write(data)
                                    digest.update(data)
                                    chunk_digest.update(data)
                            if chunk.get("sha256"):
                                require(chunk_digest.hexdigest() == chunk["sha256"], "Source changed since scan")
                    require(temporary.stat().st_size == plan["bytes"] and digest.hexdigest() == plan["sha256"],
                            "Content differs from scan; kept as .partial")
                    require(sha256_file(temporary) == digest.hexdigest(), "Saved file hash mismatch")
                    temporary.rename(target)
                    saved["exports"].append({"file_offset": plan["file_offset"], "bytes": plan["bytes"],
                                             "sha256": digest.hexdigest(), "output": target.relative_to(destination).as_posix(),
                                             "source_chunks": plan["source_chunks"]})
        if verify_input is not None:
            verify_input()
        receipt["status"] = "saved"
    except Exception as exc:
        receipt.update(status="incomplete", error=str(exc))
        raise
    finally:
        save_json(destination / "save-report.json", receipt)
    return receipt


def show_page(catalog, page=0, search="", page_size=25):
    selected = [r for r in catalog if r["save_plan"] and
                search.casefold() in (r["id"] + " " + " ".join(r.get("paths", []))).casefold()]
    pages = max(1, (len(selected) + page_size - 1) // page_size)
    page = min(max(0, page), pages - 1)
    print(f"\n복구 가능 항목 {len(selected):,}건 | {page + 1}/{pages} 페이지 | 목록 조회는 본문을 저장하지 않음")
    print("ID | 상태 | 가능 / 관측 크기(B) | 경로")
    for row in selected[page * page_size:(page + 1) * page_size]:
        paths = json.dumps(row.get("paths") or ["경로 미확인"], ensure_ascii=False)
        print(f"{row['id']} | {LABELS.get(row['status'], row['status'])} | {row['available_bytes']} / {row['size']} | {paths}")
    return page


def browse(root, *, case=None, interactive=True):
    catalog = load_catalog(root)
    report = read_json(root / "report.json")
    page, search = show_page(catalog), ""
    if not interactive:
        return
    print("명령: n 다음 | p 이전 | find 검색어 | all 검색 해제 | save ID[,ID] 선택 저장 | q 종료")
    while True:
        try:
            command = input("파일 목록> ").strip()
            if command in ("q", "quit", "exit"):
                return
            if command.startswith("save "):
                ids = command[5:].replace(",", " ").split()
                destination = input("새 저장 폴더의 전체 경로: ").strip().strip('"')
                if not destination:
                    print("저장을 취소했습니다.")
                    continue
                if case is None:
                    print("저장 전에 원본 덤프의 무결성을 확인합니다.", flush=True)
                    case = DumpCase(Path(report["input"]["directory"]))
                receipt = save_selected(case, root, ids, Path(destination))
                print(f"선택한 {len(receipt['files'])}건 저장 완료: {destination}")
                continue
            if command == "n": page += 1
            elif command == "p": page -= 1
            elif command.startswith("find "): search, page = command[5:], 0
            elif command == "all": search, page = "", 0
            else:
                print("n, p, find 검색어, all, save ID, q 중 입력하십시오.")
                continue
            page = show_page(catalog, page, search)
        except (EOFError, KeyboardInterrupt):
            print("\n목록 조회를 종료합니다.")
            return
        except (EvidenceError, OSError, ValueError, KeyError) as exc:
            print(f"실행하지 못했습니다: {exc}")


def cli(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=Path)
    parser.add_argument("--symbols", type=Path)
    parser.add_argument("--output", "--scan-dir", dest="output", type=Path, help="New metadata-only scan directory")
    parser.add_argument("--browse", type=Path, help="Open an existing scan or legacy result without exporting content")
    parser.add_argument("--select", nargs="+", help="Explicit file IDs to save")
    parser.add_argument("--save-to", type=Path, help="New destination, required with --select")
    parser.add_argument("--no-interactive", action="store_true")
    parser.add_argument('--max-mapped-file-bytes', type=int, default=256*1024**2)
    parser.add_argument('--max-mapped-bytes', type=int, default=2*1024**3)
    parser.add_argument("--cache-dir", type=Path, default=cache_directory())
    args = parser.parse_args(argv)
    if min(args.max_mapped_file_bytes, args.max_mapped_bytes) <= 0:
        parser.error('Mapped content limits must be positive')
    if bool(args.select) != bool(args.save_to):
        parser.error("--select and --save-to must be supplied together")
    if not args.browse and not all((args.case, args.symbols, args.output)):
        parser.error("Supply --case, --symbols and --output to scan, or --browse to list an existing result")
    if args.browse and (args.symbols or args.output):
        parser.error("--browse does not accept --symbols or --output; use --save-to only for explicit saves")
    backend, case = None, None
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        if args.browse:
            root = args.browse.resolve(strict=True)
            report = read_json(root / "report.json")
        else:
            from kernel_analyzer.common.linux import LinuxBackend
            from kernel_analyzer.recovery.recover_files import run
            case_dir, symbols = args.case.resolve(strict=True), args.symbols.resolve(strict=True)
            for path in (args.output.resolve(), args.cache_dir.resolve()):
                require(not path.is_relative_to(case_dir) and not path.is_relative_to(symbols),
                        "Metadata/cache must be outside evidence and symbols")
            require(not args.output.exists(), "Scan directory already exists; use --browse")
            print("목록만 분석합니다. 선택 저장 전에는 복구 본문 파일을 만들지 않습니다.", flush=True)
            case = DumpCase(case_dir)
            backend = LinuxBackend(case, symbols, args.cache_dir.resolve())
            root = args.output.resolve()
            report = run(backend, root, scan_only=True, max_mapped_file_bytes=args.max_mapped_file_bytes,
                         max_mapped_bytes=args.max_mapped_bytes)
            backend.close()
            backend = None
        if args.select:
            if case is None:
                case = DumpCase(args.case or Path(report["input"]["directory"]))
            receipt = save_selected(case, root, args.select, args.save_to)
            print(f"선택한 {len(receipt['files'])}건 저장 완료: {args.save_to.resolve()}")
        else:
            browse(root, case=case, interactive=not args.no_interactive and sys.stdin.isatty())
        return 2 if not args.browse and report["status"] == "partial_scan" else 0
    except (EvidenceError, OSError, ValueError, KeyError) as exc:
        print(f"파일 조회/저장 실패: {exc}", file=sys.stderr)
        return 1
    finally:
        if backend is not None:
            backend.close()
        if case is not None:
            case.close()
