"""Shared runtime symbol filtering and decoded object-value formatting helpers."""

from __future__ import annotations

import re
from typing import Any

from ..net import merge_env_mapping

_CODE_BOILERPLATE_PREFIXES = (
    # Go stdlib & runtime
    "runtime.",
    "runtime/",
    "internal/",
    "syscall.",
    "syscall/",
    "reflect.",
    "fmt.",
    "sync.",
    "os.",
    "os/",
    "io.",
    "io/",
    "net.",
    "net/",
    "crypto/",
    "encoding/",
    "strings.",
    "bytes.",
    "strconv.",
    "sort.",
    "time.",
    "unicode.",
    "unicode/",
    "math.",
    "hash/",
    "bufio.",
    "context.",
    "errors.",
    "path.",
    "path/",
    "slices.",
    "maps.",
    "cmp.",
    "type:",
    "go:",
    "golang.org/",
    "vendor/",
    "expandAVX512_",
    # Rust / C++ stdlib & runtime crates
    "std::",
    "core::",
    "alloc::",
    "tokio::",
    "mio::",
    "parking_lot::",
    "hashbrown::",
    "gimli::",
    "addr2line::",
    "object::",
    "miniz_oxide::",
    "adler2::",
    "rustc_demangle::",
    "memchr::",
    "panic_unwind::",
    "rust_eh_personality",
    "libc::",
    "__gnu_cxx::",
    "__cxxabiv1::",
    "_ZN3std",
    "_ZN4core",
    "_ZN5alloc",
    "_ZNK3std",
    "_ZNK4core",
    # ELF / glibc CRT stubs
    "__libc_",
    "_dl_",
    "__cxa_",
    "__gxx_",
)

_CODE_BOILERPLATE_EXACT = frozenset({
    "_start",
    "_init",
    "_fini",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "main.init",
    "cmpbody",
    "countbody",
    "memeqbody",
    "indexbody",
    "indexbytebody",
    "aeshashbody",
    "gosave_systemstack_switch",
})

_OBJ_BOILERPLATE_TYPE_PREFIXES = (
    "std::",
    "core::",
    "alloc::raw_vec::",
    "__gnu_cxx::",
    "__cxxabiv1::",
    "runtime.",
    "internal/",
    "sync.",
    "reflect.",
    "syscall.",
    "os.",
    "net.",
    "io.",
    "fmt.",
    "time.",
    "bufio.",
    "crypto/",
    "encoding/",
)

_STD_MANGLED_RE = re.compile(r"^(?:St\d|NSt\d|_ZTVSt|_ZTISt)")
_GO_PRIMITIVE_TYPES = frozenset({
    "bool", "int", "int8", "int16", "int32", "int64",
    "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
    "float32", "float64", "byte", "rune",
})


def _strip_type_modifiers(tname: str) -> str:
    return re.sub(r"^(?:&|\*|\[\d*\])+", "", (tname or "").strip())


def _is_std_object_type(tname: str) -> bool:
    stripped = _strip_type_modifiers(tname)
    if not stripped:
        return False
    return stripped.startswith(_OBJ_BOILERPLATE_TYPE_PREFIXES) or bool(_STD_MANGLED_RE.match(stripped))

_ENV_BOILERPLATE_EXACT = frozenset({
    "PATH",
    "HOME",
    "HOSTNAME",
    "TERM",
    "LANG",
    "LC_ALL",
    "PWD",
    "SHLVL",
    "_",
})


def _clip(text: str, limit: int = 84) -> str:
    s = " ".join(str(text).split())
    if len(s) <= limit:
        return s
    return s[: limit - 3] + "..."


def is_boilerplate_symbol(name: str | None, runtime_kind: str | None = None) -> bool:
    """Return True if a function symbol is compiler CRT, allocator, or stdlib internals."""
    if not name:
        return False
    s = name.strip()
    if not s:
        return False
    if s.startswith(("<core::", "<alloc::", "<std::")):
        return True
    if s.startswith("<") and (" as core::" in s or " as alloc::" in s or " as std::" in s):
        return True
    # Handle Go method/closure forms like 'runtime.gopanic' or '(*fmt.pp).printValue'
    unwrapped = s.lstrip("(*").split(").", 1)[-1] if s.startswith("(*") and ")." in s else s
    if s in _CODE_BOILERPLATE_EXACT or unwrapped in _CODE_BOILERPLATE_EXACT:
        return True
    if runtime_kind == "go" and (s.startswith("type:.") or "." not in unwrapped):
        return True
    return s.startswith(_CODE_BOILERPLATE_PREFIXES) or unwrapped.startswith(_CODE_BOILERPLATE_PREFIXES)


def is_boilerplate_env(name: str | None) -> bool:
    """Return True for ubiquitous Kubernetes service-discovery or shell defaults."""
    if not name:
        return True
    up = name.strip().upper()
    if up in _ENV_BOILERPLATE_EXACT:
        return True
    return up.startswith(("KUBERNETES_PORT", "KUBERNETES_SERVICE_"))


def _format_entries_preview(entries: Any) -> str | None:
    if isinstance(entries, dict):
        items = [f"{k}={v}" for k, v in list(entries.items())[:4]]
        return ", ".join(items) if items else None
    if isinstance(entries, list):
        parts: list[str] = []
        for item in entries[:4]:
            if isinstance(item, dict):
                k = item.get("key") if item.get("key") is not None else item.get("name")
                v = item.get("value") if item.get("value") is not None else item.get("text")
                if k is not None or v is not None:
                    parts.append(f"{k}={v}" if k is not None else str(v))
            elif isinstance(item, str):
                parts.append(item)
        return ", ".join(parts) if parts else None
    return None


def build_view_text_map(records: list[dict[str, Any] | None] | tuple[dict[str, Any] | None, ...]) -> dict[str, str]:
    """Map Go ObjectView record IDs to short quoted string previews for struct member formatting."""
    view_texts: dict[str, str] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        rid = rec.get("id")
        flds = rec.get("fields")
        if isinstance(rid, str) and isinstance(flds, dict):
            txt = flds.get("text")
            if isinstance(txt, str) and txt.strip():
                view_texts[rid] = f'"{_clip(txt, 36)}"'
    return view_texts


def summarize_runtime_object(
    row: dict[str, Any],
    payload: dict[str, Any] | None,
    *,
    view_texts: dict[str, str] | None = None,
) -> tuple[str, bool]:
    """Return (concise_value_or_summary, is_boilerplate) from a decoded runtime_objects record."""
    kind = str(row.get("object_kind") or (payload or {}).get("kind") or "")
    tname = str(row.get("type_name") or (payload or {}).get("type") or (payload or {}).get("type_name") or "")
    if not isinstance(payload, dict):
        return (tname or kind or "-"), False

    fields = payload.get("fields")
    fields_dict = fields if isinstance(fields, dict) else {}
    is_std_type = _is_std_object_type(tname)
    is_go_prim = kind == "go_value" and _strip_type_modifiers(tname) in _GO_PRIMITIVE_TYPES

    # Go pointer wrappers and bare scalar primitives should never masquerade as user strings
    if kind == "go_value" and "pointee" in fields_dict:
        val = fields_dict.get("value")
        ptr_bp = is_std_type or is_go_prim or tname.startswith("*runtime.")
        return (f"-> {val}" if val and not fields_dict.get("nil") else "nil"), ptr_bp
    if is_go_prim:
        val = fields_dict.get("value")
        return _clip(str(val if val is not None else kind), 76), True
    if (tname == "string" and fields_dict.get("length") == 0) or any(
        k in fields_dict and fields_dict[k] == "" for k in ("text", "utf8", "preview_utf8")
    ):
        return '""', True

    # 0. Rust Child, Mutex<String>/Arc<Mutex<String>>, and fmt::Arguments candidates
    if kind in ("rust_child", "child") or tname == "std::process::Child":
        pid = fields_dict.get("pid")
        argv = fields_dict.get("argv")
        argv_txt = " ".join(str(x) for x in argv) if isinstance(argv, list) and argv else None
        summary = f"pid={pid} {argv_txt}".strip() if pid is not None else tname
        return _clip(summary or tname, 76), False

    if kind in ("rust_mutex_string", "mutex_string", "rust_arc_mutex_string", "arc_mutex_string"):
        preview = fields_dict.get("preview")
        has_preview = isinstance(preview, str) and bool(preview.strip())
        parts: list[str] = [f'"{_clip(preview, 44)}"'] if has_preview else []
        if "strong" in fields_dict and "weak" in fields_dict:
            parts.append(f"strong={fields_dict['strong']} weak={fields_dict['weak']}")
        if fields_dict.get("lock_state"):
            parts.append(f"lock={fields_dict['lock_state']}")
        return _clip(" ".join(parts) or tname, 76), (not has_preview)

    if kind in ("rust_fmt_arguments", "fmt_arguments") or tname == "core::fmt::Arguments":
        cands = fields_dict.get("layout_candidates")
        cand = cands[0] if isinstance(cands, list) and cands and isinstance(cands[0], dict) else {}
        parts = cand.get("parts") or []
        texts = [str(p.get("text")) for p in parts if isinstance(p, dict) and p.get("text")]
        argc = len(cand.get("arguments") or [])
        preview_parts = [t.strip() for t in texts if t.strip()]
        has_meaningful = bool(argc and any(any(ch.isalnum() for ch in t) for t in texts))
        if preview_parts:
            return _clip(f'fmt "{_clip(" | ".join(preview_parts), 48)}" ({argc} args)', 76), (not has_meaningful)
        return _clip(f"fmt ({argc} args)" if argc else tname, 76), (not has_meaningful)

    # 1. Explicit decoded strings / text previews (Rust String, Go string, buffers)
    for txt in (
        fields_dict.get("value"),
        fields_dict.get("text"),
        fields_dict.get("utf8"),
        fields_dict.get("preview_utf8"),
        payload.get("string_value"),
        payload.get("text"),
        payload.get("preview"),
        payload.get("value"),
    ):
        if isinstance(txt, str) and txt.strip():
            return f'"{_clip(txt, 72)}"', is_std_type

    ascii_strs = fields_dict.get("ascii_strings") or payload.get("ascii_strings") or payload.get("strings")
    if isinstance(ascii_strs, list):
        non_empty = [str(x).strip() for x in ascii_strs if isinstance(x, str) and x.strip()]
        if non_empty:
            joined = "; ".join(f'"{x}"' for x in non_empty[:3])
            return _clip(joined, 76), is_std_type

    # 2. Structured map/entries/Go struct fields
    entries_txt = _format_entries_preview(fields_dict.get("entries") or payload.get("entries"))
    if entries_txt:
        return _clip(entries_txt, 76), is_std_type

    members = fields_dict.get("members")
    if isinstance(members, list) and members:
        m_parts: list[str] = []
        for m in members[:4]:
            if isinstance(m, dict) and m.get("name") is not None:
                mname = str(m["name"])
                vid = m.get("view_id")
                if view_texts and isinstance(vid, str) and vid in view_texts:
                    m_parts.append(f"{mname}={view_texts[vid]}")
                else:
                    m_parts.append(mname)
        if m_parts:
            return _clip("{" + ", ".join(m_parts) + "}", 76), is_std_type

    if isinstance(fields, list) and fields:
        f_parts = []
        for f in fields[:4]:
            if isinstance(f, dict):
                fn = f.get("name") or f.get("field")
                fv = f.get("value") if f.get("value") is not None else f.get("preview")
                if fn is not None and fv is not None:
                    f_parts.append(f"{fn}={fv}")
        if f_parts:
            return _clip(", ".join(f_parts), 76), is_std_type

    # 3. Tokio tasks
    if kind in ("rust_tokio_task", "tokio_task") or payload.get("kind") == "tokio_task":
        tid = payload.get("task_id")
        flags = ",".join(str(x) for x in (payload.get("flags") or [])) or "IDLE"
        poll_name = (payload.get("poll") or {}).get("name")
        fbytes = payload.get("future_bytes")
        parts = [f"task#{tid}" if tid is not None else "task", f"[{flags}]"]
        if poll_name:
            parts.append(str(poll_name))
        if fbytes:
            parts.append(f"future={fbytes}B")
        return _clip(" ".join(parts), 76), False

    # 4. C++ RTTI / vtable objects
    if kind in ("cpp_object_candidate", "cpp_vptr_candidate") or payload.get("kind") == "cpp_vptr_candidate":
        alloc = payload.get("allocation") if isinstance(payload.get("allocation"), dict) else {}
        sz = alloc.get("size")
        vsym = payload.get("vtable_symbol")
        origin = payload.get("vtable_origin")
        contents = payload.get("contents") if isinstance(payload.get("contents"), dict) else {}
        ptr_texts = [
            str(p.get("text")).strip()
            for p in (contents.get("pointers") or [])
            if isinstance(p, dict) and isinstance(p.get("text"), str) and str(p.get("text")).strip()
        ]
        summary_bits = [f'"{_clip(t, 44)}"' for t in ptr_texts[:2]]
        summary_bits.extend([f"size={sz}B" if sz else None, f"vtable={vsym}" if vsym else None, origin])
        summary = ", ".join(b for b in summary_bits if b) or tname
        is_std = is_std_type or _is_std_object_type(str(payload.get("type_name_mangled") or ""))
        return _clip(summary, 76), is_std

    # 5. Rust containers / trait objects / Go metadata containers
    if "len" in fields_dict or "items" in fields_dict:
        cnt = fields_dict.get("len") if "len" in fields_dict else fields_dict.get("items")
        cap = fields_dict.get("cap") if "cap" in fields_dict else fields_dict.get("buckets")
        extra = f"/{cap}" if cap is not None else ""
        label = f"len={cnt}{extra}"
        if fields_dict.get("element_size"):
            label += f" elem={fields_dict['element_size']}B"
        # Empty std collections or opaque byte vectors are treated as lower-signal boilerplate unless --all
        is_bp = cnt == 0 or ("[" in tname and "bytes]" in tname) or is_std_type
        return label, is_bp

    if "vtable" in fields_dict:
        methods = fields_dict.get("methods") or []
        named = [m.get("symbol") or m.get("name") for m in methods if isinstance(m, dict) and (m.get("symbol") or m.get("name"))]
        vsz = fields_dict.get("value_size")
        if named:
            bp = is_std_type or all(is_boilerplate_symbol(str(sym)) for sym in named)
            return _clip(f"size={vsz}B methods={', '.join(named[:3])}", 76), bp
        return f"size={vsz}B ({len(methods)} methods)" if vsz is not None else f"{len(methods)} methods", True

    if kind == "heap_block":
        sz = payload.get("size") or fields_dict.get("size")
        sym = payload.get("symbol") or fields_dict.get("symbol")
        if sym:
            return _clip(f"{sym} ({sz}B)" if sz else str(sym), 76), False
        return (f"untyped heap block ({sz}B)" if sz else "untyped heap block"), True

    is_bp = is_std_type or is_go_prim
    return _clip(str(payload.get("rule") or kind or "-"), 76), is_bp


def extract_process_highlights(reader, target_id: str) -> dict[str, Any]:
    """Extract custom env vars, top stack/goroutine/Tokio info, and high-signal objects for one target."""
    conn = reader.conn
    custom_env: dict[str, str] = {}
    url_hints: list[str] = []
    heap_summary: dict[str, Any] | None = None

    for row in conn.execute(
        "SELECT section, record_id FROM target_observations WHERE engine='runtime' AND target_id=?",
        (target_id,),
    ):
        sec = row["section"]
        if sec not in ("memory", "tasks", "frames"):
            continue
        rec = reader.record(row["record_id"])
        if not isinstance(rec, dict):
            continue
        if sec == "memory":
            art = rec.get("artifact")
            if isinstance(art, dict):
                akind = art.get("kind")
                val = art.get("value")
                if akind == "environment_variable" and isinstance(val, dict):
                    ek = str(val.get("name") or "")
                    ev = str(val.get("value") or "").rstrip("\n")
                    if ek and not is_boilerplate_env(ek):
                        custom_env[ek] = ev
                elif akind in ("url_candidate", "secret_candidate", "token_candidate") and isinstance(val, dict):
                    txt = val.get("preview") or val.get("text")
                    if isinstance(txt, str) and txt.strip() and "launchpad.net" not in txt and txt not in url_hints:
                        url_hints.append(_clip(txt, 80))
            elif isinstance(rec.get("heap"), dict):
                hp = rec["heap"]
                heap_summary = {
                    "allocator": hp.get("allocator"),
                    "live_blocks": hp.get("live_blocks"),
                    "live_bytes": hp.get("live_bytes"),
                }
            elif rec.get("env") or rec.get("environ"):
                flat = merge_env_mapping(rec.get("env") or rec.get("environ"))
                for ek, ev in flat.items():
                    if not is_boilerplate_env(ek):
                        custom_env[ek] = str(ev)

    goroutines = []
    for g in conn.execute(
        "SELECT goid, status_label, waitreason, top_func_name, frame_count FROM goroutines WHERE target_id=? LIMIT 8",
        (target_id,),
    ):
        goroutines.append(dict(g))

    tokio_tasks = []
    for row in conn.execute(
        "SELECT record_id FROM target_observations WHERE engine='runtime' AND target_id=? AND section='tasks'",
        (target_id,),
    ):
        rec = reader.record(row["record_id"])
        if isinstance(rec, dict):
            tokio_tasks.append({
                "task_id": rec.get("task_id"),
                "flags": rec.get("flags") or [],
                "strings": rec.get("strings") or [],
                "poll": (rec.get("poll") or {}).get("name"),
                "future_bytes": rec.get("future_bytes"),
            })

    threads = []
    for row in conn.execute(
        "SELECT record_id FROM target_observations WHERE engine='runtime' AND target_id=? AND section='frames'",
        (target_id,),
    ):
        rec = reader.record(row["record_id"])
        if isinstance(rec, dict):
            frames = rec.get("frames") or []
            top_fn = None
            for fr in frames:
                if isinstance(fr, dict):
                    fn = fr.get("function") or fr.get("symbol")
                    if fn and fn not in ("syscall", "__lll_lock_wait"):
                        top_fn = fn
                        break
            if not top_fn and frames and isinstance(frames[0], dict):
                top_fn = frames[0].get("function") or frames[0].get("symbol")
            threads.append({
                "tid": rec.get("tid"),
                "syscall": rec.get("syscall"),
                "top_frame": top_fn,
                "frame_count": len(frames),
            })

    raw_objs: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
    for row in conn.execute(
        "SELECT object_id, object_kind, type_name, status, address, record_id FROM runtime_objects WHERE target_id=?",
        (target_id,),
    ):
        d = dict(row)
        rec = reader.record(d["record_id"]) if d.get("record_id") else None
        raw_objs.append((d, rec))
    view_texts = build_view_text_map([rec for _, rec in raw_objs])

    app_objects: list[dict[str, Any]] = []
    for d, rec in raw_objs:
        summary, is_bp = summarize_runtime_object(d, rec, view_texts=view_texts)
        if not is_bp:
            addr_val = d.get("address")
            addr_hex = f"0x{int.from_bytes(addr_val, 'big'):x}" if isinstance(addr_val, bytes) else (addr_val or "-")
            app_objects.append({
                "object_kind": d.get("object_kind"),
                "type_name": d.get("type_name"),
                "address": addr_hex,
                "summary": summary,
            })

    app_funcs: list[str] = []
    for row in conn.execute(
        "SELECT unit_id, name FROM code_units WHERE target_id=? AND kind='function'",
        (target_id,),
    ):
        nm = row["name"]
        rk = "go" if ":function:0x" in str(row["unit_id"] or "") else None
        if nm and not is_boilerplate_symbol(nm, rk):
            app_funcs.append(nm)

    return {
        "custom_env": custom_env,
        "url_or_text_hints": url_hints[:8],
        "heap_summary": heap_summary,
        "goroutines": goroutines,
        "tokio_tasks": tokio_tasks[:8],
        "threads": threads[:8],
        "objects": app_objects[:12],
        "app_functions": app_funcs[:12],
    }
