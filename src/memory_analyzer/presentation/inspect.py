"""Terminal view of runtime identification."""

from .renderers import table
from .terminal import paint, safe_text

LABELS = {"go": "Go", "rust": "Rust", "native": "Native (C/C++)", None: "-"}


def render_inspection(result, color=False):
    rows = [{
        "pid": str(row["host_pid"]), "executable": safe_text(row["executable"] or "-"),
        "runtime": LABELS.get(row["runtime"], row["runtime"]), "version": safe_text(row.get("version") or "-"),
        "state": row["status"] if row["status"] != "identified"
        else ("supported" if row.get("analysis_supported") else "identified only"),
    } for row in result["processes"]]
    lines = [paint("KKUDROK · INSPECT", "bright_cyan", color), "",
             table(rows, [("pid", "PID"), ("executable", "EXECUTABLE"), ("runtime", "RUNTIME"),
                          ("version", "VERSION"), ("state", "ANALYSIS")], color=color)]
    for row in result["processes"]:
        lines.append("")
        lines.append(f"PID {safe_text(row['host_pid'])}  {safe_text(row['executable'] or row['core'])}")
        lines.extend("  " + safe_text(item) for item in row["basis"])
        if row.get("note"):
            lines.append("  " + paint(safe_text(row["note"]), "yellow", color))
    return "\n".join(lines)
