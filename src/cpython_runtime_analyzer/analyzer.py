"""Offline CPython runtime analyzer for Linux x86-64 ELF core dumps (CPython 3.10-3.13)."""

from __future__ import annotations

import dis
import json
import re
import struct
from pathlib import Path, PurePosixPath
from typing import Any

from go_runtime_analyzer.memory_input import InputLimits, ProcessMemory
from go_runtime_analyzer.memory_input.images import discover_images

from .elf_dynsym import parse_dynamic_symbols

BACKEND = "cpython-linux-amd64"
VERSION = "0.1.0"

SUPPORTED_MINORS = (10, 11, 12, 13)
LIBPYTHON_RE = re.compile(r"(?:^|/)(?:libpython|python)(3\.(\d+))")
PY_BANNER_RE = re.compile(rb"3\.(\d{1,2})\.(\d{1,2})(?:\+|[^\x00]{0,16})")

# Verified CPython x86-64 offsets across 3.10-3.13.
# Runtime-verified invariants (e.g. tstate.interp == interp and tp_name at +0x18) validate reads at runtime.
VERSION_PROFILES: dict[int, dict[str, Any]] = {
    10: {
        "runtime_interp_head_offsets": (0x28, 0x20, 0x30),
        "interp_next": 0x0,
        "interp_tstate_head": (0x18, 0x20, 0x10),
        "interp_modules": (0x18, 0x20, 0x28, 0x30, 0x38, 0x40),
        "tstate_prev_next_interp": (0x0, 0x8, 0x10),
        "tstate_frame": (0x18, 0x20),
        "tstate_native_tid": (0x90, 0x98, 0xA0, 0xA8),
        "frame_mode": "pyframeobject",
        "str_compact_size_off": 48,
    },
    11: {
        "runtime_interp_head_offsets": (0x38, 0x40, 0x48, 0x50, 0x30),
        "interp_next": 0x0,
        "interp_tstate_head": (0x48, 0x50, 0x58, 0x40),
        "tstate_prev_next_interp": (0x0, 0x8, 0x10),
        "tstate_cframe": (0x18, 0x20, 0x28),
        "cframe_current_frame": (0x8, 0x10, 0x0),
        "frame_mode": "interpreter_frame_311",
        "str_compact_size_off": 48,
    },
    12: {
        "runtime_interp_head_offsets": (0x40, 0x48, 0x50, 0x58, 0x38, 0x60),
        "interp_next": 0x0,
        "interp_tstate_head": (0x48, 0x50, 0x58, 0x60, 0x68, 0x70),
        "tstate_prev_next_interp": (0x0, 0x8, 0x10),
        "tstate_cframe": (0x30, 0x38, 0x28, 0x20, 0x18),
        "cframe_current_frame": (0x0, 0x8, 0x10),
        "frame_mode": "interpreter_frame_312",
        "str_compact_size_off": 40,
    },
    13: {
        "runtime_interp_head_offsets": (0x200, 0x208, 0x210, 0x50, 0x58, 0x60),
        "interp_next": 0x0,
        "interp_tstate_head": (0x80, 0x88, 0x90, 0x98, 0x70, 0x78),
        "tstate_prev_next_interp": (0x0, 0x8, 0x10),
        "tstate_current_frame": (0x38, 0x40, 0x48, 0x50),
        "frame_mode": "interpreter_frame_313",
        "str_compact_size_off": 40,
    },
}


class Reader:
    """Bounded read helper over ProcessMemory with page caching."""

    def __init__(self, memory: ProcessMemory):
        self.memory = memory
        self._pages: dict[int, bytes | None] = {}

    def read(self, va: int, size: int) -> bytes | None:
        if va < 0x1000 or va >= (1 << 48) or size <= 0 or size > 4 * 1024 * 1024:
            return None
        out = bytearray()
        cursor, end = va, va + size
        while cursor < end:
            page_no, off = divmod(cursor, 4096)
            if page_no not in self._pages:
                if len(self._pages) >= 16384:
                    self._pages.clear()
                res = self.memory.read_va_partial(page_no * 4096, 4096)
                if res.complete and res.fragments:
                    self._pages[page_no] = b"".join(f.data for f in res.fragments)
                elif len(res.fragments) == 1:
                    frag = res.fragments[0]
                    # Only treat exact single fragment safely via offset tuple or None
                    self._pages[page_no] = (frag.address - page_no * 4096, frag.data)
                else:
                    self._pages[page_no] = None
            page = self._pages[page_no]
            if page is None:
                return None
            take = min(end - cursor, 4096 - off)
            if isinstance(page, tuple):
                f_off, f_data = page
                if off < f_off or off + take > f_off + len(f_data):
                    return None
                out.extend(f_data[off - f_off : off - f_off + take])
            else:
                out.extend(page[off : off + take])
            cursor += take
        return bytes(out)

    def u64(self, va: int) -> int | None:
        raw = self.read(va, 8)
        return struct.unpack("<Q", raw)[0] if raw is not None else None

    def i64(self, va: int) -> int | None:
        raw = self.read(va, 8)
        return struct.unpack("<q", raw)[0] if raw is not None else None

    def u32(self, va: int) -> int | None:
        raw = self.read(va, 4)
        return struct.unpack("<I", raw)[0] if raw is not None else None

    def i32(self, va: int) -> int | None:
        raw = self.read(va, 4)
        return struct.unpack("<i", raw)[0] if raw is not None else None

    def cstr(self, va: int, max_len: int = 256) -> str | None:
        raw = self.read(va, min(max_len, 64))
        if raw is None:
            return None
        nul = raw.find(b"\x00")
        if nul >= 0:
            return raw[:nul].decode("utf-8", errors="replace")
        raw_full = self.read(va, max_len)
        if raw_full is None:
            return raw.decode("utf-8", errors="replace")
        nul = raw_full.find(b"\x00")
        body = raw_full[:nul] if nul >= 0 else raw_full
        return body.decode("utf-8", errors="replace")


def detect_cpython_from_prepared(prepared) -> dict[str, Any] | None:
    """Detect whether a prepared ProcessMemory represents CPython, and identify version + runtime ptr."""
    memory = prepared.memory
    images = prepared.images
    reader = Reader(memory)

    candidate_images = []
    for img in images.images:
        name = PurePosixPath(img.path.removesuffix(" (deleted)")).name
        if "python" in name.lower():
            candidate_images.append((0, img))
        elif img.image_id == images.main_image_id:
            candidate_images.append((1, img))
    candidate_images.sort(key=lambda item: item[0])

    symbols: dict[str, int] = {}
    py_image = None
    basis: list[str] = []

    for _, img in candidate_images:
        found = parse_dynamic_symbols(
            memory,
            img,
            ("_PyRuntime", "Py_GetVersion", "PyInterpreterState_Head", "PyEval_EvalFrameDefault"),
        )
        if found:
            symbols.update(found)
            py_image = img
            basis.append(f"ELF dynamic symbols in {PurePosixPath(img.path).name}: {', '.join(sorted(found))}")
            if "_PyRuntime" in found:
                break

    version_str = None
    minor = None
    exe_str = (memory.capture.executable or "") + " " + " ".join(img.path for img in images.images)
    for m in LIBPYTHON_RE.finditer(exe_str):
        try:
            ver_minor = int(m.group(2))
            if 6 <= ver_minor <= 15:
                minor = ver_minor
                version_str = m.group(1)
                basis.append(f"resident image path matched Python {version_str}")
                break
        except ValueError:
            pass

    if version_str is None and py_image is not None:
        # Scan executable/rodata slices of py_image for the CPython version banner
        for r in py_image.load_ranges:
            if r.flags & 2:  # Skip writable RW data first; version banner sits in RX/R segments
                continue
            chunk = reader.read(r.start, min(r.end - r.start, 2 * 1024 * 1024))
            if chunk:
                for m in re.finditer(rb"\x00(3\.(1[0-5]|[6-9])\.\d{1,2})(?:[+a-z0-9.\s()]{0,48})\x00", chunk):
                    candidate_ver = m.group(1).decode("ascii")
                    cand_minor = int(m.group(2))
                    if cand_minor in range(6, 16):
                        version_str = candidate_ver
                        minor = cand_minor
                        basis.append(f"rodata version string {version_str} in {PurePosixPath(py_image.path).name}")
                        break
            if version_str:
                break

    if not symbols and minor is None:
        return None
    if not symbols and not any("python" in PurePosixPath(i.path).name.lower() for i in images.images):
        return None

    supported = minor in SUPPORTED_MINORS and "_PyRuntime" in symbols
    routing = (
        "selected"
        if supported
        else ("unsupported" if (minor is not None and minor not in SUPPORTED_MINORS) else "incomplete")
    )
    return {
        "kind": "cpython",
        "version": version_str or (f"3.{minor}" if minor else "unknown"),
        "minor": minor,
        "routing_status": routing,
        "runtime_address": symbols.get("_PyRuntime"),
        "symbols": {k: hex(v) for k, v in symbols.items()},
        "image_id": py_image.image_id if py_image else images.main_image_id,
        "basis": basis or ["CPython ELF runtime markers"],
    }


def _py_type_name(reader: Reader, ptr: int, cache: dict[int, str | None]) -> str | None:
    if not (0x10000 <= ptr < (1 << 48)) or (ptr & 0x7):
        return None
    tp_ptr = reader.u64(ptr + 8)
    if not tp_ptr or not (0x10000 <= tp_ptr < (1 << 48)):
        return None
    if tp_ptr in cache:
        return cache[tp_ptr]
    tp_name_ptr = reader.u64(tp_ptr + 24)
    if not tp_name_ptr or not (0x10000 <= tp_name_ptr < (1 << 48)):
        cache[tp_ptr] = None
        return None
    name = reader.cstr(tp_name_ptr, 64)
    if name and all(0x20 <= ord(ch) < 0x7F for ch in name):
        cache[tp_ptr] = name
    else:
        cache[tp_ptr] = None
    return cache[tp_ptr]


def _decode_str(reader: Reader, ptr: int, compact_off: int) -> str | None:
    length = reader.i64(ptr + 16)
    state = reader.u32(ptr + 32)
    if length is None or state is None or not (0 <= length <= 65536):
        return None
    kind = (state >> 2) & 0x7
    compact = bool((state >> 5) & 1)
    ascii_flag = bool((state >> 6) & 1)
    if kind not in (1, 2, 4):
        return None
    if compact and ascii_flag:
        data_ptr = ptr + compact_off
        if compact_off == 48:
            # Verify whether CPython 3.12+ omitted wstr (40B PyASCIIObject): probe null terminator
            raw40 = reader.read(ptr + 40, length + 1)
            raw48 = reader.read(ptr + 48, length + 1)
            if raw40 and len(raw40) == length + 1 and raw40.endswith(b"\x00") and not (raw48 and raw48.endswith(b"\x00")):
                data_ptr = ptr + 40
        raw = reader.read(data_ptr, length)
        return raw.decode("latin1", errors="replace") if raw is not None else None
    if compact:
        data_ptr = ptr + (72 if compact_off == 48 else 56)
        raw = reader.read(data_ptr, length * kind)
        if raw is None:
            return None
        enc = {1: "latin1", 2: "utf-16-le", 4: "utf-32-le"}[kind]
        return raw.decode(enc, errors="replace")
    data_ptr = reader.u64(ptr + compact_off + 8)
    if not data_ptr:
        return None
    raw = reader.read(data_ptr, length * kind)
    if raw is None:
        return None
    enc = {1: "latin1", 2: "utf-16-le", 4: "utf-32-le"}[kind]
    return raw.decode(enc, errors="replace")


def _decode_bytes(reader: Reader, ptr: int) -> bytes | None:
    size = reader.i64(ptr + 16)
    if size is None or not (0 <= size <= 65536):
        return None
    return reader.read(ptr + 32, size)


def _decode_int(reader: Reader, ptr: int, minor: int) -> int | None:
    if minor >= 12:
        lv_tag = reader.u64(ptr + 16)
        if lv_tag is None:
            return None
        sign_bits = lv_tag & 0x3
        ndigits = lv_tag >> 3
        if ndigits == 0:
            return 0
        if ndigits > 64:
            return None
        digits = [reader.u32(ptr + 24 + i * 4) for i in range(ndigits)]
        if any(d is None for d in digits):
            return None
        val = 0
        for i, d in enumerate(digits):
            val += int(d) << (30 * i)
        return -val if sign_bits == 2 else val
    ob_size = reader.i64(ptr + 16)
    if ob_size is None or abs(ob_size) > 64:
        return None
    if ob_size == 0:
        return 0
    neg = ob_size < 0
    ndigits = abs(ob_size)
    digits = [reader.u32(ptr + 24 + i * 4) for i in range(ndigits)]
    if any(d is None for d in digits):
        return None
    val = 0
    for i, d in enumerate(digits):
        val += int(d) << (30 * i)
    return -val if neg else val


def _decode_object(
    reader: Reader,
    ptr: int,
    minor: int,
    compact_off: int,
    tp_cache: dict[int, str | None],
    objects_out: dict[str, dict[str, Any]],
    depth: int = 0,
) -> Any:
    if not ptr or depth > 4:
        return None
    tp = _py_type_name(reader, ptr, tp_cache)
    if tp is None:
        return None
    key = hex(ptr)
    entry = objects_out.setdefault(key, {"address": key, "type": tp})
    if tp == "NoneType":
        entry["value"] = None
        return None
    if tp == "bool":
        v = _decode_int(reader, ptr, minor)
        bval = bool(v) if v is not None else None
        entry["value"] = bval
        return bval
    if tp == "int":
        val = _decode_int(reader, ptr, minor)
        entry["value"] = val
        return val
    if tp == "str":
        s = _decode_str(reader, ptr, compact_off)
        entry["value"] = s
        return s
    if tp == "bytes":
        b = _decode_bytes(reader, ptr)
        if b is not None:
            entry["value"] = b.decode("utf-8", errors="replace")
            entry["bytes_hex"] = b[:256].hex()
            entry["length"] = len(b)
            return b[:256].decode("utf-8", errors="replace")
        return None
    if tp in ("tuple", "list"):
        size = reader.i64(ptr + 16)
        if size is not None and 0 <= size <= 256:
            base = ptr + 24 if tp == "tuple" else (reader.u64(ptr + 24) or 0)
            if base:
                items = []
                for idx in range(min(size, 64)):
                    el = reader.u64(base + idx * 8)
                    if el:
                        items.append(_decode_object(reader, el, minor, compact_off, tp_cache, objects_out, depth + 1))
                entry["length"] = size
                entry["items"] = items
                return items
    if tp in ("FileIO", "socket"):
        # Inspect small integer slot inside C struct for an active host FD
        for off in range(16, 80, 4):
            cand = reader.i32(ptr + off)
            if cand is not None and 0 <= cand <= 65536 and off in (16, 20, 24, 28, 32, 40, 48):
                entry.setdefault("candidate_fds", []).append({"offset": off, "fd": cand})
    return {"type": tp, "address": key}


def _find_interp_and_threads(
    reader: Reader, runtime_addr: int, minor: int
) -> tuple[int | None, list[tuple[int, int, int]]]:
    """Locate (interp_addr, [(tstate_addr, interp_off, tstate_head_off, link_scheme)]) via invariants."""
    prof = VERSION_PROFILES.get(minor, VERSION_PROFILES[11])
    candidates = list(prof["runtime_interp_head_offsets"])
    # Also scan aligned slots in _PyRuntime[0x18..0x500] as resilient fallback
    raw_rt = reader.read(runtime_addr, 0x500)
    if raw_rt:
        for off in range(0x18, 0x500, 8):
            if off not in candidates:
                candidates.append(off)
    for rt_off in candidates:
        interp = reader.u64(runtime_addr + rt_off)
        if not interp or not (0x10000 <= interp < (1 << 48)):
            continue
        for t_head_off in prof["interp_tstate_head"]:
            tstate = reader.u64(interp + t_head_off)
            if not tstate or not (0x10000 <= tstate < (1 << 48)):
                continue
            _prev_off, next_off, interp_back_off = prof["tstate_prev_next_interp"]
            if reader.u64(tstate + interp_back_off) == interp:
                return interp, _walk_tstates(reader, tstate, next_off, interp, interp_back_off)
            # Some versions store prev/next at +0x8/+0x10 and interp at +0x18
            if reader.u64(tstate + 0x18) == interp:
                return interp, _walk_tstates(reader, tstate, 0x10, interp, 0x18)
    return None, []


def _walk_tstates(
    reader: Reader, head: int, next_off: int, interp: int, interp_off: int
) -> list[tuple[int, int]]:
    out = []
    seen = set()
    cur = head
    while cur and cur not in seen and len(out) < 256:
        seen.add(cur)
        if reader.u64(cur + interp_off) != interp:
            break
        out.append((cur, interp_off))
        cur = reader.u64(cur + next_off)
    return out


def _probe_code_object(
    reader: Reader, code_ptr: int, minor: int, compact_off: int, tp_cache: dict[int, str | None]
) -> dict[str, Any] | None:
    if _py_type_name(reader, code_ptr, tp_cache) != "code":
        return None
    # Scan pointers in PyCodeObject header (0x18..0xc0) to locate strings (co_filename, co_name) & consts tuple
    strings: list[tuple[int, str]] = []
    tuples: list[tuple[int, int]] = []
    bytes_objs: list[tuple[int, bytes]] = []
    for off in range(0x18, 0xC8, 8):
        p = reader.u64(code_ptr + off)
        if not p:
            continue
        tp = _py_type_name(reader, p, tp_cache)
        if tp == "str":
            s = _decode_str(reader, p, compact_off)
            if s is not None:
                strings.append((off, s))
        elif tp == "tuple":
            tuples.append((off, p))
        elif tp == "bytes":
            b = _decode_bytes(reader, p)
            if b is not None:
                bytes_objs.append((off, b))

    filename = next((s for _, s in strings if s.endswith(".py") or "/" in s or s == "<string>"), None)
    name = next((s for _, s in reversed(strings) if s != filename), None)
    varnames: list[str] = []
    for _off, tp_ptr in tuples:
        size = reader.i64(tp_ptr + 16)
        if size is not None and 0 < size <= 64:
            decoded = []
            for idx in range(size):
                el = reader.u64(tp_ptr + 24 + idx * 8)
                if el and _py_type_name(reader, el, tp_cache) == "str":
                    s = _decode_str(reader, el, compact_off)
                    if s is not None:
                        decoded.append(s)
            if len(decoded) == size and not varnames:
                varnames = decoded

    co_code = bytes_objs[0][1] if bytes_objs else b""
    return {
        "code_address": hex(code_ptr),
        "name": name or "<unknown>",
        "filename": filename or "<unknown>",
        "varnames": varnames,
        "bytecode_hex": co_code[:512].hex(),
        "bytecode_len": len(co_code),
    }


def _walk_frames_for_thread(
    reader: Reader,
    tstate_addr: int,
    minor: int,
    compact_off: int,
    tp_cache: dict[int, str | None],
    objects_out: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    prof = VERSION_PROFILES.get(minor, VERSION_PROFILES[11])
    frame_ptr = None
    if prof["frame_mode"] == "pyframeobject":
        for off in prof["tstate_frame"]:
            cand = reader.u64(tstate_addr + off)
            if cand and _py_type_name(reader, cand, tp_cache) == "frame":
                frame_ptr = cand
                break
    elif prof["frame_mode"] in ("interpreter_frame_311", "interpreter_frame_312"):
        for off in prof["tstate_cframe"]:
            cframe = reader.u64(tstate_addr + off)
            if cframe and 0x10000 <= cframe < (1 << 48):
                for cf_off in prof["cframe_current_frame"]:
                    cand = reader.u64(cframe + cf_off)
                    if cand and 0x10000 <= cand < (1 << 48):
                        # Verify cand points to a plausible code/func object at first 2 words
                        p0 = reader.u64(cand)
                        p1 = reader.u64(cand + 8)
                        if any(_py_type_name(reader, p, tp_cache) in ("code", "function") for p in (p0, p1) if p):
                            frame_ptr = cand
                            break
                if frame_ptr:
                    break
    else:
        for off in prof["tstate_current_frame"]:
            cand = reader.u64(tstate_addr + off)
            if cand and 0x10000 <= cand < (1 << 48):
                p0 = reader.u64(cand)
                if p0 and _py_type_name(reader, p0, tp_cache) in ("code", "function"):
                    frame_ptr = cand
                    break

    frames: list[dict[str, Any]] = []
    seen: set[int] = set()
    cur = frame_ptr
    while cur and cur not in seen and len(frames) < 128:
        seen.add(cur)
        code_ptr = None
        next_frame = None
        locals_base = cur + 0x48
        if prof["frame_mode"] == "pyframeobject":
            next_frame = reader.u64(cur + 0x18)
            code_ptr = reader.u64(cur + 0x20)
            locals_base = cur + 0x168
        else:
            # _PyInterpreterFrame stores f_funcobj/f_executable and previous near +0x0..+0x28
            for off in (0x0, 0x8, 0x10, 0x18, 0x20):
                p = reader.u64(cur + off)
                if not p:
                    continue
                if minor >= 12 and (p & 1):
                    p = p & ~1
                tp = _py_type_name(reader, p, tp_cache)
                if tp == "code":
                    code_ptr = p
                elif tp == "function":
                    fn_code = reader.u64(p + 0x20) or reader.u64(p + 0x18) or reader.u64(p + 0x10)
                    if fn_code and _py_type_name(reader, fn_code, tp_cache) == "code":
                        code_ptr = fn_code
                elif p != cur and next_frame is None and 0x10000 <= p < (1 << 48):
                    # Candidate caller frame on interpreter frame chunk
                    p_check = reader.u64(p)
                    if p_check and _py_type_name(reader, p_check & ~1, tp_cache) in ("code", "function"):
                        next_frame = p

        code_info = _probe_code_object(reader, code_ptr, minor, compact_off, tp_cache) if code_ptr else None
        locals_map: dict[str, Any] = {}
        if code_info:
            for idx, vname in enumerate(code_info.get("varnames", ())[:32]):
                val_ptr = reader.u64(locals_base + idx * 8)
                if val_ptr and 0x10000 <= val_ptr < (1 << 48):
                    val_tp = _py_type_name(reader, val_ptr, tp_cache)
                    if val_tp:
                        decoded = _decode_object(reader, val_ptr, minor, compact_off, tp_cache, objects_out)
                        locals_map[vname] = {"address": hex(val_ptr), "type": val_tp, "value": decoded}
        elif not code_info:
            break

        frames.append(
            {
                "frame_address": hex(cur),
                "code_address": hex(code_ptr) if code_ptr else None,
                "function": code_info["name"] if code_info else "<unknown>",
                "filename": code_info["filename"] if code_info else "<unknown>",
                "bytecode_hex": code_info.get("bytecode_hex") if code_info else None,
                "locals": locals_map,
            }
        )
        cur = next_frame
    return frames


def analyze(
    core,
    manifest,
    output,
    *,
    hash_core: bool = False,
    progress=None,
    reports_ready=None,
) -> dict[str, Any]:
    """Analyze a CPython PodDump core offline and write standardized JSON detail artifacts."""
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    limits = InputLimits()

    with ProcessMemory.open(Path(core), Path(manifest), limits=limits) as memory:
        images = discover_images(memory, limits)
        if hash_core:
            memory.compute_core_hash()
        memory.verify_unchanged()

        class _Prep:
            pass

        prep = _Prep()
        prep.memory = memory
        prep.images = images
        det = detect_cpython_from_prepared(prep) or {
            "kind": "cpython",
            "version": "unknown",
            "minor": None,
            "routing_status": "unsupported",
            "runtime_address": None,
            "symbols": {},
            "basis": ["fallback CPython session"],
        }

        minor = det.get("minor")
        rt_addr = det.get("runtime_address")
        compact_off = VERSION_PROFILES.get(minor, {}).get("str_compact_size_off", 48)
        reader = Reader(memory)
        tp_cache: dict[int, str | None] = {}
        objects_out: dict[str, dict[str, Any]] = {}
        threads_out: list[dict[str, Any]] = []
        code_units: list[dict[str, Any]] = []
        issues: list[str] = []

        status = "complete"
        if det["routing_status"] == "unsupported":
            status = "unsupported"
            issues.append(f"CPython version {det['version']} has no embedded frame profile")
        elif rt_addr and minor in SUPPORTED_MINORS:
            interp_addr, tstates = _find_interp_and_threads(reader, rt_addr, minor)
            if not interp_addr:
                status = "partial"
                issues.append("_PyRuntime located, but PyInterpreterState pointer chain was uncaptured or unrecognized")
            else:
                seen_codes: set[str] = set()
                for tidx, (tstate_addr, _ioff) in enumerate(tstates):
                    frames = _walk_frames_for_thread(reader, tstate_addr, minor, compact_off, tp_cache, objects_out)
                    threads_out.append(
                        {
                            "thread_index": tidx,
                            "tstate_address": hex(tstate_addr),
                            "frames": frames,
                        }
                    )
                    for fr in frames:
                        caddr = fr.get("code_address")
                        if caddr and caddr not in seen_codes:
                            seen_codes.add(caddr)
                            bc_bytes = bytes.fromhex(fr["bytecode_hex"]) if fr.get("bytecode_hex") else b""
                            code_units.append(
                                {
                                    "code_address": caddr,
                                    "name": fr["function"],
                                    "filename": fr["filename"],
                                    "bytecode_hex": fr.get("bytecode_hex"),
                                    "instruction_count": len(bc_bytes) // 2,
                                    "disassembly": [
                                        {
                                            "offset": off,
                                            "opname": dis.opname[bc_bytes[off]],
                                            "arg": bc_bytes[off + 1],
                                        }
                                        for off in range(0, len(bc_bytes) - 1, 2)
                                        if bc_bytes[off] < len(dis.opname)
                                    ],
                                }
                            )
        else:
            status = "partial"
            issues.append("_PyRuntime dynamic symbol was not resolved in captured memory")

        ident_doc = {
            "runtime": "cpython",
            "python_version": det["version"],
            "backend": BACKEND,
            "backend_version": VERSION,
            "status": status,
            "routing": {"status": det["routing_status"], "version": det["version"]},
            "identification": {
                "runtime_address": hex(rt_addr) if rt_addr else None,
                "symbols": det.get("symbols", {}),
                "basis": det["basis"],
            },
            "core_sha256": memory.capture.core_sha256,
            "issues": issues,
        }
        state_doc = {
            "status": status,
            "threads": threads_out,
            "objects": list(objects_out.values()),
            "issues": issues,
        }
        code_doc = {
            "status": status,
            "functions": code_units,
            "issues": issues,
        }
        artifacts_doc = {
            "status": status,
            "file_io_fds": [
                {"address": obj["address"], "type": obj["type"], "candidate_fds": obj["candidate_fds"]}
                for obj in objects_out.values()
                if "candidate_fds" in obj
            ],
            "strings": [
                {"address": obj["address"], "value": obj["value"]}
                for obj in objects_out.values()
                if obj.get("type") == "str" and isinstance(obj.get("value"), str)
            ][:200],
        }

        for fname, payload in (
            ("runtime-identification.json", ident_doc),
            ("runtime-state.json", state_doc),
            ("code-reconstruction.json", code_doc),
            ("artifacts.json", artifacts_doc),
        ):
            (out / fname).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        result = {
            "backend": BACKEND,
            "status": status,
            "version": det["version"],
            "threads": threads_out,
            "objects": state_doc["objects"],
            "functions": code_units,
            "artifacts": artifacts_doc,
            "issues": issues,
        }
        if reports_ready is not None:
            reports_ready(prep, ident_doc, state_doc, code_doc, artifacts_doc)
        return result
