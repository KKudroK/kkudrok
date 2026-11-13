"""Explicit file saves. Ordinary queries continue to read saved results only."""

import json
from pathlib import Path, PurePosixPath

from .contracts import QueryFilter
from .query.reader import ResultReader
from .util import SDKError, sha256


def save_file(output_dir, file_id, destination, *, kernel_dump_dir=None, include_contents=False):
    """Save one displayed file ID without modifying its analysis bundle."""
    from kernel_analyzer.common.capture import EvidenceError

    try:
        return _save_file(output_dir, file_id, destination, kernel_dump_dir=kernel_dump_dir,
                          include_contents=include_contents)
    except EvidenceError as exc:
        raise SDKError("file_save_failed", str(exc)) from exc


def _save_file(output_dir, file_id, destination, *, kernel_dump_dir=None, include_contents=False):
    from kernel_analyzer.common.capture import DumpCase
    from kernel_analyzer.recovery.file_selection import availability_row, save_selected

    out = Path(output_dir).resolve(strict=True)
    destination = Path(destination).resolve()
    if destination.exists():
        raise SDKError("save_directory_exists", "Choose a new save directory.")
    if (out / ".run.lock").exists():
        raise SDKError("run_in_progress", "Wait for analysis to finish before saving files.")
    if destination.is_relative_to(out):
        raise SDKError("save_inside_analysis", "Save outside the analysis directory.")
    with ResultReader(out) as reader:
        result = reader.query(QueryFilter(out, "files", selector=str(file_id), include_raw_detail=True))
        if len(result.records) != 1:
            raise SDKError("unknown_file_id", f"Unknown file ID: {file_id}")
        indexed = result.records[0]
        catalog_path = reader.artifact(indexed["detail_file"])
        scan = catalog_path.parent
        scan_relative = PurePosixPath(indexed["detail_file"]).parent
        reader.detail((scan_relative / "report.json").as_posix())
        row = availability_row(indexed["detail_payload"], indexed["line_number"])
        # Display IDs count all catalog rows; the legacy picker counts only
        # recoverable rows. Never pass a display ID to that picker unchanged.
        row["record_id"] = row.get("record_id", row["id"])
        row["id"] = str(file_id)
        if not row["save_plan"]:
            raise SDKError("no_file_content", "This file has no captured bytes to save.")
        inputs = [dict(item) for item in reader.conn.execute("SELECT * FROM inputs")]
        original = next((item for item in inputs if item["input_id"] == "lime:primary"), None)
        if original is None:
            raise SDKError("missing_kernel_input", "The analysis has no recorded KernelDump input.")
        for item in inputs:
            if destination.is_relative_to(Path(item["file_path"]).resolve().parent):
                raise SDKError("save_inside_input", "Save outside the original input directories.")

        def detail_loader(selected):
            relative = (scan_relative / selected["report"]).as_posix()
            path = reader.artifact(relative)
            line_number = selected.get("report_line")
            if line_number is None:
                return reader.detail(relative)
            if type(line_number) is not int or line_number < 1:
                raise SDKError("invalid_report_line", "Invalid recovery detail line.")
            with path.open("rb") as stream:
                for number, line in enumerate(stream, 1):
                    if number == line_number:
                        record = json.loads(line)
                        return record.get("record", record)
            raise SDKError("missing_report_line", "Recovery detail line is missing.")

        case_dir = Path(kernel_dump_dir) if kernel_dump_dir is not None else Path(original["file_path"]).parent
        check_hashes = original.get("sha256") not in (None, "", "skipped")
        with DumpCase(case_dir, verify_hashes=check_hashes) as case:
            if check_hashes and case.provenance()["lime_sha256"] != original["sha256"]:
                raise SDKError("different_original_input", "KernelDump differs from the analyzed input.")
            provenance = case.provenance()

            def verify_input():
                if not check_hashes:
                    return
                for path, key in ((case.image, "lime_sha256"), (case.ledger, "ranges_sha256"),
                                  (case.directory / "manifest.json", "manifest_sha256")):
                    if sha256(path) != provenance[key]:
                        raise SDKError("input_changed", "KernelDump changed while saving. See save-report.json.")

            receipt = save_selected(case, scan, [str(file_id)], destination, selected_rows=[row],
                                    detail_loader=detail_loader, verify_input=verify_input)
    receipt["destination"] = str(destination)
    if include_contents:
        for saved in receipt["files"]:
            for part in saved["exports"]:
                with (destination / part["output"]).open("rb") as stream:
                    part["data_hex"] = stream.read(256).hex()
    return receipt
