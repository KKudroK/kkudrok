"""Read and verify KernelDump schema 2 collections without inventing hole bytes."""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import stat
import struct
import threading
from dataclasses import dataclass
from pathlib import Path


class EvidenceError(Exception):
    """Invalid input, unsupported input, or unavailable evidence."""


_VALIDATED_LOCK = threading.RLock()
_VALIDATED_CASES: dict[tuple, dict] = {}


@dataclass(frozen=True)
class Range:
    start: int
    end: int  # Exclusive, unlike the inclusive end in a LiME header.
    status: str
    header_offset: int | None = None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def uint(value, name: str) -> int:
    require(type(value) is int and 0 <= value < 2**64, f"Invalid {name}")
    return value


class DumpCase:
    """Immutable input paths plus a validated physical coverage index.

    Integrity checks establish agreement with the supplied manifest, not its
    authenticity or an atomic snapshot. PFN classification is not re-executed.
    """

    def __init__(self, directory: Path, *, verify_hashes: bool | None = None):
        if verify_hashes is None:
            verify_hashes = os.environ.get("KKUDROK_SKIP_HASH_VERIFY", "").lower() not in ("1", "true", "yes")
        self.hashes_verified = bool(verify_hashes)
        self._image_stream = None
        self._native = None
        self._read_lock = threading.RLock()
        p = directory.resolve(strict=True)
        self.directory = p.parent if p.is_file() else p
        manifest_path = self.directory / "manifest.json"
        with manifest_path.open("rb") as stream:
            metadata = os.fstat(stream.fileno())
            require(stat.S_ISREG(metadata.st_mode), "Manifest must be a regular file")
            require(metadata.st_size <= 16 * 1024 * 1024, "Manifest too large")
            raw = stream.read(16 * 1024 * 1024 + 1)
            require(len(raw) <= 16 * 1024 * 1024, "Manifest grew beyond size limit")
        self.manifest = json.loads(raw)
        m = self.manifest
        require(isinstance(m, dict) and m.get("schema") == 2, "KernelDump schema 2 required")
        require(m.get("tool") == "kerneldump", "Not a KernelDump manifest")
        require(m.get("scope") in ("kernel-focused", "full-ram"), "Unsupported scope")
        require(m.get("status") in ("complete_for_policy", "partial", "failed"), "Invalid capture status")
        require(m.get("artifact") in ("memory.lime", "memory.lime.partial"), "Invalid image name")
        self.image = (self.directory / m["artifact"]).resolve(strict=True)
        require(not p.is_file() or p == self.image,
                "Requested file is not the LiME artifact declared by manifest.json")
        self.ledger = (self.directory / "ranges.jsonl").resolve(strict=True)
        require(self.image.parent == self.directory and self.ledger.parent == self.directory,
                "Evidence files must stay in the collection directory")
        self.manifest_sha256 = hashlib.sha256(raw).hexdigest()
        img_st = self.image.stat()
        ldg_st = self.ledger.stat()
        cache_key = (
            str(self.directory),
            self.manifest_sha256,
            (img_st.st_size, img_st.st_mtime_ns),
            (ldg_st.st_size, ldg_st.st_mtime_ns),
        )
        with _VALIDATED_LOCK:
            cached = _VALIDATED_CASES.get(cache_key)
        if cached is not None and (not self.hashes_verified or cached["hashes_verified"]):
            self.ranges = list(cached["ranges"])
            self.starts = list(cached["starts"])
            return
        if self.hashes_verified:
            require(sha256_file(self.image) == m.get("lime_sha256"), "LiME SHA256 mismatch")
            require(sha256_file(self.ledger) == m.get("ranges_sha256"), "Ledger SHA256 mismatch")
        self.ranges: list[Range] = []
        self._validate_ranges()
        self.starts = [r.start for r in self.ranges]
        with _VALIDATED_LOCK:
            if len(_VALIDATED_CASES) >= 8:
                _VALIDATED_CASES.pop(next(iter(_VALIDATED_CASES)), None)
            _VALIDATED_CASES[cache_key] = {
                "ranges": list(self.ranges),
                "starts": list(self.starts),
                "hashes_verified": self.hashes_verified,
            }

    def native_capture(self):
        """Use the already validated ledger; never weaken its hash/header checks."""
        from memory_analyzer.sdk.memory.native_backend import extension
        module = extension()
        if module is not None and self._native is None:
            self._native = module.Capture(self.image, [
                (r.start, r.end, r.status, r.header_offset + 32 if r.header_offset is not None else None)
                for r in self.ranges
            ])
        return self._native if module is not None else None

    def _validate_ranges(self) -> None:
        m = self.manifest
        ram = m.get("ram_ranges")
        require(isinstance(ram, list) and bool(ram), "Missing RAM ranges")
        previous = 0
        for pair in ram:
            require(isinstance(pair, list) and len(pair) == 2, "Invalid RAM range")
            a, b = (uint(pair[0], "RAM start"), uint(pair[1], "RAM end"))
            require(previous <= a < b and a % 4096 == b % 4096 == 0, "Invalid RAM ordering/alignment")
            previous = b
        chunk_bound = uint(m.get("chunk_bytes"), "chunk_bytes")
        require(0 < chunk_bound <= 16 * 1024 * 1024, "Invalid chunk bound")
        ram_index, cursor, file_offset = 0, ram[0][0], 0
        totals = {"selected": 0, "policy_excluded": 0, "unsafe_pfn": 0, "unmapped": 0}
        first_selected = None
        last_selected = None
        with self.ledger.open("rb") as ledger, self.image.open("rb") as image:
            image_size = os.fstat(image.fileno()).st_size
            while raw := ledger.readline(8 * 1024 * 1024 + 1):
                require(len(raw) <= 8 * 1024 * 1024 and raw.endswith(b"\n"), "Oversized/truncated ledger line")
                row = json.loads(raw)
                require(isinstance(row, dict), "Invalid ledger record")
                runs = row.get("flags_rle_pages_u64")
                if runs is not None:
                    require(isinstance(runs, list), "Invalid PFN flag runs")
                    flags_hash = hashlib.sha256() if self.hashes_verified else None
                    pages = 0
                    for run in runs:
                        require(isinstance(run, list) and len(run) == 2, "Invalid PFN flag run")
                        count, flags = uint(run[0], "flag run count"), uint(run[1], "PFN flags")
                        require(0 < count <= chunk_bound // 4096, "Invalid PFN flag run length")
                        pages += count
                        require(pages <= chunk_bound // 4096, "PFN flag runs exceed chunk bound")
                        if flags_hash is not None:
                            flags_hash.update(struct.pack("<Q", flags) * count)
                a, size = uint(row.get("physical_start"), "physical_start"), uint(row.get("bytes"), "bytes")
                while ram_index < len(ram) and cursor == ram[ram_index][1]:
                    ram_index += 1
                    if ram_index < len(ram):
                        cursor = ram[ram_index][0]
                require(ram_index < len(ram) and a == cursor and 0 < size <= chunk_bound
                        and size % 4096 == 0 and a + size <= ram[ram_index][1],
                        "Coverage gap, overlap, or out-of-RAM ledger entry")
                if runs is not None:
                    require(pages == size // 4096 and (flags_hash is None or row.get("flags_sha256") == flags_hash.hexdigest()),
                            "PFN flag coverage/hash mismatch")
                status = row.get("status")
                require(status in totals, "Unknown ledger status")
                if m["status"] == "complete_for_policy" and m.get("filter", {}).get("policy") == "kernel-focused-v9":
                    for name, field in (("code_pages_before", "same_pfn"),
                                        ("code_pages_after", "same_pfn"),
                                        ("resource_pages_before", "same_fields"),
                                        ("resource_pages_after", "same_fields")):
                        if name in row:
                            witnesses = row[name]
                            require(isinstance(witnesses, list) and all(
                                isinstance(item, dict) and item.get(field) is True for item in witnesses),
                                "Changed or invalid retention witness")
                header_offset = None
                if status == "selected":
                    require(row.get("file_offset") == file_offset, "LiME ledger offset mismatch")
                    if self.hashes_verified:
                        header = image.read(32)
                        require(len(header) == 32, "Truncated LiME header")
                        require(struct.unpack("<IIQQQ", header) == (0x4C694D45, 1, a, a + size - 1, 0),
                                "LiME header mismatch")
                        body = image.read(size)
                        require(len(body) == size, "Truncated LiME payload")
                        require(hashlib.sha256(body).hexdigest() == row.get("sha256"), "Range SHA256 mismatch")
                    else:
                        require(file_offset + 32 + size <= image_size, "Truncated LiME payload")
                        if first_selected is None:
                            first_selected = (file_offset, a, size)
                        last_selected = (file_offset, a, size)
                    header_offset = file_offset
                    file_offset += 32 + size
                elif status == "policy_excluded":
                    require(m["scope"] == "kernel-focused", "Exclusion in full-RAM image")
                self.ranges.append(Range(a, a + size, status, header_offset))
                totals[status] += size
                cursor = a + size
            if self.hashes_verified:
                require(image.read(1) == b"", "Unaccounted LiME bytes")
            else:
                require(file_offset == image_size, "Unaccounted LiME bytes")
                checked = set()
                for chk in (first_selected, last_selected):
                    if chk is None or chk in checked:
                        continue
                    checked.add(chk)
                    chk_off, chk_a, chk_size = chk
                    image.seek(chk_off)
                    header = image.read(32)
                    require(len(header) == 32, "Truncated LiME header")
                    require(struct.unpack("<IIQQQ", header) == (0x4C694D45, 1, chk_a, chk_a + chk_size - 1, 0),
                            "LiME header mismatch")
        expected = sum(b - a for a, b in ram)
        accounted = sum(totals.values())
        counters = {"file_bytes": file_offset, "payload_bytes": totals["selected"],
                    "policy_excluded_bytes": totals["policy_excluded"],
                    "unavailable_bytes": totals["unsafe_pfn"] + totals["unmapped"],
                    "ranges": len(self.ranges), "expected_ram_bytes": expected,
                    "accounted_bytes": accounted, "unprocessed_bytes": expected - accounted}
        for key, value in counters.items():
            require(m.get(key) == value, f"Manifest counter mismatch: {key}")
        processed_end = self.ranges[-1].end if self.ranges else 0
        missing = [{"physical_start": max(a, processed_end), "bytes": b - max(a, processed_end),
                    "status": "unprocessed"} for a, b in ram if max(a, processed_end) < b]
        require(m.get("unprocessed_ranges") == missing, "Unprocessed coverage mismatch")
        for row in missing:
            self.ranges.append(Range(row["physical_start"], row["physical_start"] + row["bytes"], "unprocessed"))
        if m["status"] == "complete_for_policy":
            require(accounted == expected and counters["unavailable_bytes"] == 0
                    and m.get("errors") == [] and m["artifact"] == "memory.lime",
                    "Invalid complete_for_policy claim")
            self._validate_complete_additions()

    def _validate_complete_additions(self) -> None:
        m = self.manifest
        strict = m.get("filter", {}).get("policy") == "kernel-focused-v9"
        stages = m.get("read_stages") or {}
        source = m.get("source") or {}
        for name in ("code_page_retention", "resource_retention"):
            report = stages.get(name)
            if not strict and report is None:
                continue
            require(isinstance(report, dict) and report.get("complete") is True,
                    f"Incomplete {name} contradicts complete capture")
            if report.get("applicable") is not False and (strict or "candidate_pages" in report):
                counts = [report.get(key) for key in ("candidate_pages", "read_candidate_pages",
                                                    "unread_candidate_pages", "issue_count")]
                require(all(type(value) is int and value >= 0 for value in counts)
                        and counts[1] + counts[2] == counts[0] and counts[2] == counts[3] == 0
                        and report.get("issues") == [],
                        f"Invalid {name} completion counters")
            pod = report.get("pod_scope_validation")
            if pod is not None:
                require(isinstance(pod, dict) and pod.get("complete") is True,
                        "Incomplete Pod identity validation")
            summary = source.get(name)
            if summary is not None:
                require(report.get("applicable") is not False and isinstance(summary, dict),
                        f"Invalid {name} discovery summary")
                if "candidate_pages" in summary:
                    require(type(summary["candidate_pages"]) is int
                            and summary["candidate_pages"] == report.get("candidate_pages"),
                            f"{name} candidate counts disagree")
                if "issues_at_discovery" in summary:
                    require(summary["issues_at_discovery"] == 0, f"{name} discovery issues remain")
        if source.get("pod_scope") is not None:
            pod = (stages.get("resource_retention") or {}).get("pod_scope_validation")
            require(isinstance(pod, dict) and pod.get("complete") is True,
                    "Requested Pod scope lacks complete validation")
        budget = source.get("shared_retention_budget")
        if budget is not None:
            require(isinstance(budget, dict), "Invalid shared retention budget")
            values = [budget.get(key) for key in ("candidate_pages", "selected_candidate_pages",
                                                  "unselected_candidate_pages", "max_candidate_pages")]
            require(all(type(value) is int and value >= 0 for value in values)
                    and values[1] + values[2] == values[0] and values[1] <= values[3],
                    "Shared retention budget counters disagree")

    def locate(self, address: int) -> Range | None:
        index = bisect.bisect_right(self.starts, address) - 1
        if index >= 0 and address < self.ranges[index].end:
            return self.ranges[index]
        return None

    def spans(self, address: int, size: int) -> list[dict]:
        require(address >= 0 and size >= 0, "Negative physical read")
        result = []
        end = address + size
        while address < end:
            r = self.locate(address)
            if r is None:
                next_index = bisect.bisect_right(self.starts, address)
                stop = min(end, self.starts[next_index] if next_index < len(self.starts) else end)
                result.append({"physical_address": hex(address), "bytes": stop - address,
                               "status": "outside_recorded_ram", "file_offset": None})
            else:
                stop = min(end, r.end)
                offset = r.header_offset + 32 + address - r.start if r.header_offset is not None else None
                result.append({"physical_address": hex(address), "bytes": stop - address,
                               "status": r.status, "file_offset": hex(offset) if offset is not None else None})
            address = stop
        return result

    def read_physical(self, address: int, size: int) -> bytes:
        native = self.native_capture()
        if native is not None and type(address) is int and type(size) is int and 0 <= address < 2**64 and 0 <= size <= 256 * 1024**2 and address + size < 2**64:
            from memory_analyzer._native import NativeError
            try:
                return native.read(address, size)
            except NativeError as exc:
                raise EvidenceError(str(exc)) from exc
        parts = self.spans(address, size)
        with self._read_lock:
            if self._image_stream is None:
                from memory_analyzer.sdk.memory.physical_io import SparseLime
                self._image_stream = SparseLime(self.image)
            data = bytearray()
            for part in parts:
                require(part["status"] == "selected", f"Physical data unavailable: {part}")
                pa = int(part["physical_address"], 16)
                for offset in range(0, part["bytes"], 65536):
                    data.extend(self._image_stream.read(pa + offset, min(65536, part["bytes"] - offset)))
            return bytes(data)

    def close(self):
        """Release the lazy reader; a subsequent read may reopen it."""
        with self._read_lock:
            self._native = None
            if self._image_stream is not None:
                self._image_stream.close()
                self._image_stream = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __del__(self):
        stream = getattr(self, '_image_stream', None)
        if stream is not None:
            stream.close()

    def provenance(self) -> dict:
        return {"directory": str(self.directory), "image": str(self.image),
                "manifest_sha256": self.manifest_sha256,
                "lime_sha256": self.manifest["lime_sha256"],
                "ranges_sha256": self.manifest["ranges_sha256"],
                "integrity": ("hashes_headers_payloads_and_coverage_checked"
                              if self.hashes_verified else "headers_and_coverage_checked"),
                "hashes_verified": self.hashes_verified,
                "capture_status": self.manifest["status"], "atomic": False,
                "source": self.manifest.get("source", {})}
