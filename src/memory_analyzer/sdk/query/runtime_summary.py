"""Summarize saved runtime observations without reopening input memory or analyzer reports.

Each analyzed process has one identity record that says which analyzer read it
(Go, Rust or native C/C++). Counts are grouped by that runtime. The top-level
count keys are totals over all runtimes.
"""

from collections import Counter

RUNTIMES = (
    ("go", "Go Runtime"),
    ("rust", "Rust Runtime"),
    ("cpython", "CPython Runtime"),
    ("native", "Native (C/C++)"),
    ("jvm", "JVM (Unsupported)"),
    ("nodejs", "Node.js (Unsupported)"),
    ("dotnet", ".NET (Unsupported)"),
    ("pypy", "PyPy (Unsupported)"),
)
LANGUAGE_HINTS = {
    "cpp_app_symbol_evidence": "C++ (symbols)",
    "cpp_runtime_import_evidence": "C++ (runtime imports)",
    "cpp_dependency_only": "C/C++ (C++ library only)",
    "native_elf_language_unknown": "C or other native",
}


def _skip_reason(identity):
    routing = identity.get("routing", {}).get("status")
    reasons = {
        "unknown": "Go version not identified",
        "unsupported": "Unsupported Go version or architecture",
        "incomplete": "Go identification incomplete",
        "conflict": "Conflicting Go identification",
        "unbound": "Go version not bound to main image",
    }
    if routing in reasons:
        return reasons[routing]
    profile = (identity.get("profile") or {}).get("status")
    profile_reasons = {
        "conflict": "Conflicting Go runtime profile",
        "unsupported": "Unsupported Go runtime profile",
        "not_run": "Go runtime profile not selected",
    }
    if profile in profile_reasons:
        return profile_reasons[profile]
    kind = _runtime_of(identity)
    if kind in ("jvm", "nodejs", "dotnet", "pypy"):
        return identity.get("detail") or f"{kind} runtime analysis not supported"
    if kind == "cpython":
        return identity.get("detail") or {
            "unsupported": "Unsupported CPython version",
            "failed": "CPython runtime analysis failed",
            "not_found": "CPython runtime symbols not found",
        }.get(identity.get("status"), "CPython runtime analysis not run")
    return {
        "unsupported": f"Unsupported {kind or 'runtime'} profile",
        "failed": "Runtime analysis failed",
        "not_found": "Runtime structures not found",
    }.get(identity.get("status"), "Runtime analysis not run")


def _has_instructions(reader, unit):
    data = reader.record(unit["record_id"])
    if "instruction_count" in data:
        return data["instruction_count"] > 0
    # Older bundles: completed decoding guarantees a nonempty instruction list.
    if data.get("processing_complete"):
        return True
    for row in reader.conn.execute(
        "SELECT record_id FROM code_representations WHERE unit_id=? AND kind='disassembly'",
        (unit["unit_id"],),
    ):
        part = reader.record(row["record_id"])
        component = part.get("component", "")
        if (part.get("instructions") or component.startswith("/instructions/")
                or component == "/instructions" and part.get("value")):
            return True
    return False


def _runtime_of(identity):
    return identity.get("runtime") or ("go" if "go_version" in identity else None)


def _analyzed(kind, identity):
    if identity.get("status") not in ("complete", "partial"):
        return False
    if kind == "go":
        return bool(identity.get("go_version")
                    and (identity.get("routing") or {}).get("status") in (None, "selected")
                    and (identity.get("profile") or {}).get("status") in (None, "selected"))
    return True


def _version(kind, identity):
    if kind == "go":
        return identity.get("go_version")
    if kind == "cpython":
        return identity.get("python_version") or (identity.get("routing") or {}).get("version") or "unknown"
    if kind == "rust":
        return identity.get("rust_version") or "rustc version not identified"
    if kind in ("jvm", "nodejs", "dotnet", "pypy"):
        return identity.get("version") or kind
    hint = identity.get("language_hint")
    return LANGUAGE_HINTS.get(hint, hint or "native")


def _group(reader, kind, label, identities):
    db = reader.conn
    targets = [target for target, identity in identities.items() if _analyzed(kind, identity)]
    marks = ",".join("?" for _ in targets) or "NULL"
    goroutines, frames = db.execute(
        f"SELECT count(*),coalesce(sum(frame_count),0) FROM goroutines WHERE target_id IN ({marks})", targets
    ).fetchone()
    threads = 0
    if kind != "go":
        # Rust and native stacks are saved per OS thread as "frames" observations.
        for row in db.execute(
            "SELECT record_id FROM target_observations WHERE engine='runtime' AND section='frames' "
            f"AND target_id IN ({marks})", targets,
        ):
            threads += 1
            frames += len(reader.record(row["record_id"]).get("frames", ()))
    objects, candidates = db.execute(
        "SELECT count(*),coalesce(sum(status='candidate'),0) FROM runtime_objects WHERE engine='runtime' "
        f"AND target_id IN ({marks})", targets,
    ).fetchone()
    tasks = db.execute(
        "SELECT count(*) FROM target_observations WHERE engine='runtime' AND section='tasks' "
        f"AND target_id IN ({marks})", targets,
    ).fetchone()[0]
    types = db.execute(
        "SELECT count(*) FROM target_observations WHERE engine='runtime' AND section='types' "
        f"AND target_id IN ({marks})", targets,
    ).fetchone()[0]
    units = db.execute(
        f"SELECT u.unit_id, u.record_id FROM code_units u "
        f"WHERE u.engine='runtime' AND u.kind='function' AND u.target_id IN ({marks})",
        targets,
    ).fetchall()
    disasm_reps = set()
    if units:
        for row in db.execute(
            "SELECT r.unit_id, r.record_id FROM code_representations r "
            "JOIN code_units u ON u.unit_id=r.unit_id "
            f"WHERE u.engine='runtime' AND u.kind='function' AND r.kind='disassembly' AND u.target_id IN ({marks})",
            targets,
        ):
            part = reader.record(row["record_id"])
            component = part.get("component", "")
            if (part.get("instructions") or component.startswith("/instructions/")
                    or (component == "/instructions" and part.get("value"))):
                disasm_reps.add(row["unit_id"])
    disassembled = 0
    for unit in units:
        if unit["unit_id"] in disasm_reps:
            disassembled += 1
        elif unit["record_id"] is not None:
            data = reader.record(unit["record_id"])
            if (data.get("instruction_count") or 0) > 0 or data.get("processing_complete"):
                disassembled += 1
    pseudocode = db.execute(
        "SELECT count(DISTINCT r.unit_id) FROM code_representations r JOIN code_units u ON u.unit_id=r.unit_id "
        f"WHERE u.engine='runtime' AND u.kind='function' AND r.kind='pseudocode' AND u.target_id IN ({marks})",
        targets,
    ).fetchone()[0]
    return {
        "runtime": kind, "label": label, "identified_processes": len(identities),
        "analyzed_processes": len(targets),
        "versions": dict(sorted(Counter(_version(kind, identities[t]) for t in targets).items())),
        "goroutines": goroutines, "threads": threads, "frames": frames, "tasks": tasks,
        "objects": objects, "object_candidates": candidates, "types": types, "functions": len(units),
        "disassembled": disassembled, "pseudocode": pseudocode,
    }


def runtime_summary(reader):
    if reader.version < 2:
        return None
    db = reader.conn
    identities = {}
    for row in db.execute(
        "SELECT target_id,record_id FROM target_observations WHERE engine='runtime' AND section='identity'"
    ):
        data = reader.record(row["record_id"])
        if _runtime_of(data):
            identities[row["target_id"]] = data
    if not identities:
        return None

    groups = []
    for kind, label in RUNTIMES:
        members = {t: i for t, i in identities.items() if _runtime_of(i) == kind}
        if members:
            groups.append(_group(reader, kind, label, members))
    analyzed = {t for t, i in identities.items() if _analyzed(_runtime_of(i), i)}
    targets = db.execute(
        "SELECT DISTINCT target_id,host_pid,comm FROM processes WHERE core_input_id IS NOT NULL "
        "ORDER BY host_pid,target_id"
    ).fetchall()
    failed = {r[0] for r in db.execute(
        "SELECT target_id FROM diagnostics WHERE engine_name='runtime' AND severity='error'"
    )}
    skipped, processes = [], []
    for row in targets:
        identity = identities.get(row["target_id"])
        kind = _runtime_of(identity) if identity else None
        processes.append({
            "host_pid": row["host_pid"], "comm": row["comm"], "runtime": kind,
            "version": _version(kind, identity) if identity else None,
            "status": identity.get("status") if identity else ("failed" if row["target_id"] in failed else None),
            "basis": ((identity.get("identification") or {}).get("basis") or []) if identity else [],
        })
        if row["target_id"] in analyzed:
            continue
        reason = ("Runtime analysis failed" if row["target_id"] in failed
                  else "Runtime result unavailable" if identity is None
                  else _skip_reason(identity))
        skipped.append({"host_pid": row["host_pid"], "reason": reason})

    def total(key):
        return sum(group[key] for group in groups)

    go = next((group for group in groups if group["runtime"] == "go"), None)
    return {
        "input_processes": db.execute("SELECT count(*) FROM inputs WHERE input_kind='poddump_core'").fetchone()[0],
        "analyzed_processes": len(analyzed),
        "versions": go["versions"] if go else {},
        "goroutines": total("goroutines"), "frames": total("frames"), "objects": total("objects"),
        "object_candidates": total("object_candidates"), "types": total("types"),
        "functions": total("functions"), "disassembled": total("disassembled"),
        "pseudocode": total("pseudocode"), "not_analyzed": skipped,
        "runtimes": groups, "processes": processes,
    }
