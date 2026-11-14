"""Repository-relative provenance helpers and temporary cache path selection."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def digest(data: bytes) -> str:
    """Return the SHA-256 of the supplied evidence bytes."""
    return hashlib.sha256(data).hexdigest()


def cache_directory() -> Path:
    configured = os.environ.get("KERNEL_ANALYZER_CACHE_DIR")
    if configured:
        return Path(configured)
    return Path(tempfile.gettempdir()) / "kernel_analyzer_cache"


_SOURCE_HASHES_CACHE: dict[str, str] | None = None


def source_hashes() -> dict[str, str]:
    global _SOURCE_HASHES_CACHE
    if _SOURCE_HASHES_CACHE is None:
        _SOURCE_HASHES_CACHE = {
            str(path.relative_to(PACKAGE_ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(PACKAGE_ROOT.rglob("*"))
            if path.is_file() and path.suffix in (".py", ".json")
        }
    return dict(_SOURCE_HASHES_CACHE)


def resolve_case_paths(*, case: Path | None = None, symbols: Path | None = None,
                       dump: Path | None = None, isf: Path | None = None) -> dict[str, Path | None]:
    case_dir: Path | None = None
    dump_path: Path | None = None
    raw_dump = case if case is not None else dump
    if raw_dump is None:
        raise ValueError("Provide --case or --dump")
    resolved_dump = Path(raw_dump).resolve(strict=True)
    if resolved_dump.is_dir():
        case_dir = resolved_dump
        if (resolved_dump / "memory.lime").is_file():
            dump_path = (resolved_dump / "memory.lime").resolve(strict=True)
        else:
            lime_files = sorted(resolved_dump.glob("*.lime"))
            if len(lime_files) == 1:
                dump_path = lime_files[0].resolve(strict=True)
            else:
                raise ValueError(f"No single .lime file found in {resolved_dump}")
    else:
        dump_path = resolved_dump
        case_dir = resolved_dump.parent

    raw_sym = symbols if symbols is not None else isf
    if raw_sym is None:
        raise ValueError("Provide --symbols or --isf")
    resolved_sym = Path(raw_sym).resolve(strict=True)
    if resolved_sym.is_file():
        isf_path = resolved_sym
    else:
        candidates = [
            p for p in sorted(resolved_sym.rglob("*"))
            if p.is_file() and p.name.endswith((".json", ".json.gz", ".json.xz"))
        ]
        if len(candidates) == 1:
            isf_path = candidates[0]
        elif case_dir is not None and (case_dir / "manifest.json").is_file():
            from kernel_analyzer.common.capture import DumpCase
            from kernel_analyzer.common.linux import select_isf
            banner = DumpCase(case_dir).manifest.get("source", {}).get("kernel_banner", "").encode()
            isf_path, _ = select_isf(resolved_sym, banner)
        else:
            raise ValueError(f"Expected a single ISF file in {resolved_sym}, found {len(candidates)}")
    return {"case": case_dir, "dump": dump_path, "isf": isf_path}
