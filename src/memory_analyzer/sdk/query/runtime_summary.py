"""Summarize saved Go observations without reopening input memory/native reports."""

from collections import Counter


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
    return {
        "unsupported": "Unsupported Go runtime profile",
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


def runtime_summary(reader):
    if reader.version < 2:
        return None
    db = reader.conn
    identities = {}
    for row in db.execute(
        "SELECT target_id,record_id FROM target_observations WHERE engine='runtime' AND section='identity'"
    ):
        data = reader.record(row["record_id"])
        if "go_version" in data:
            identities[row["target_id"]] = data
    if not identities:
        return None

    analyzed = {
        key: value for key, value in identities.items()
        if value.get("go_version") and value.get("status") in ("complete", "partial")
        and (value.get("routing") or {}).get("status") in (None, "selected")
        and (value.get("profile") or {}).get("status") in (None, "selected")
    }
    targets = db.execute(
        "SELECT DISTINCT target_id,host_pid FROM processes WHERE core_input_id IS NOT NULL ORDER BY host_pid,target_id"
    ).fetchall()
    failed = {r[0] for r in db.execute(
        "SELECT target_id FROM diagnostics WHERE engine_name='runtime' AND severity='error'"
    )}
    skipped = [
        {"host_pid": row["host_pid"],
         "reason": "Runtime analysis failed" if row["target_id"] in failed
         else _skip_reason(identities[row["target_id"]]) if row["target_id"] in identities
         else "Runtime result unavailable"}
        for row in targets if row["target_id"] not in analyzed
    ]
    goroutines, frames = db.execute(
        "SELECT count(*),coalesce(sum(frame_count),0) FROM goroutines"
    ).fetchone()
    objects, candidates = db.execute(
        "SELECT count(*),coalesce(sum(status='candidate'),0) FROM runtime_objects WHERE engine='runtime'"
    ).fetchone()
    types = db.execute(
        "SELECT count(*) FROM target_observations WHERE engine='runtime' AND section='types'"
    ).fetchone()[0]
    units = db.execute(
        "SELECT unit_id,record_id FROM code_units WHERE engine='runtime' AND kind='function'"
    ).fetchall()
    pseudocode = db.execute(
        "SELECT count(DISTINCT r.unit_id) FROM code_representations r "
        "JOIN code_units u ON u.unit_id=r.unit_id "
        "WHERE u.engine='runtime' AND u.kind='function' AND r.kind='pseudocode'"
    ).fetchone()[0]
    return {
        "input_processes": db.execute("SELECT count(*) FROM inputs WHERE input_kind='poddump_core'").fetchone()[0],
        "analyzed_processes": len(analyzed),
        "versions": dict(sorted(Counter(v["go_version"] for v in analyzed.values()).items())),
        "goroutines": goroutines, "frames": frames, "objects": objects,
        "object_candidates": candidates, "types": types, "functions": len(units),
        "disassembled": sum(_has_instructions(reader, unit) for unit in units),
        "pseudocode": pseudocode, "not_analyzed": skipped,
    }
