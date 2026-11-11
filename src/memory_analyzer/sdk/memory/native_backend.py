"""Explicit, auditable backend selection; never retry evidence errors in Python."""
import hashlib
import importlib
import os
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=3)
def _load(mode):
    if mode not in ("auto", "python", "rust"):
        raise RuntimeError("KKUDROK_BACKEND must be auto, python or rust")
    if mode == "python":
        return None, "explicit_python"
    try:
        module = importlib.import_module("memory_analyzer._native")
    except ModuleNotFoundError as exc:
        if exc.name != "memory_analyzer._native" or mode == "rust":
            raise
        return None, "extension_not_installed"
    # An incompatible/broken extension is a deployment error, not an absent byte.
    if module.ABI_VERSION != 2:
        raise RuntimeError("Incompatible KKudroK native ABI")
    return module, None


def extension():
    return _load(os.environ.get("KKUDROK_BACKEND", "auto"))[0]


def backend_info():
    mode = os.environ.get("KKUDROK_BACKEND", "auto")
    module, reason = _load(mode)
    result = {"requested": mode, "selected": "rust" if module else "python", "reason": reason}
    if module:
        path = Path(module.__file__).resolve()
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        result.update(version=module.VERSION, abi=module.ABI_VERSION, optimized=module.OPTIMIZED,
                      module=str(path), sha256=digest,
                      scope=["validated_capture", "x64_four_level", "evidence_spans", "verified_evidence_records"],
                      calls=dict(zip(("images", "physical_reads", "translations", "evidence", "evidence_records"), module.statistics())))
    return result
