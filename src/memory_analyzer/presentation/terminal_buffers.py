"""One saved terminal transcript, with independent input retained when unmatched."""

import base64
import binascii
import re
import shutil

from .terminal import paint, safe_text
from .terminal_style import SGR, cell_width, styled_lines


def wrap_cells(text, width):
    parts, part, used = [], "", 0
    for char in text:
        size = cell_width(char)
        if used + size > width and part:
            parts.append(part)
            part, used = "", 0
        part += char
        used += size
    return parts + [part]


def decoded_runs(segments):
    """Return contiguous bytes and explicit gaps, never joining across a gap."""
    runs = []
    chunks = bytearray()
    expected = None

    def flush():
        if not chunks:
            return
        runs.append(bytes(chunks))
        chunks.clear()

    for segment in segments:
        offset = segment.get("offset", 0)
        if expected is not None and offset != expected:
            flush()
            runs.append(f"[GAP before offset {safe_text(offset)}]")
        try:
            if "base64" not in segment:
                flush()
                runs.append(f"[{safe_text(segment.get('status', 'NOT CAPTURED'))} at {safe_text(offset)}]")
                expected = None
                continue
            raw = base64.b64decode(segment["base64"], validate=True)
            if len(raw) != segment.get("length", len(raw)):
                raise ValueError("length mismatch")
            chunks.extend(raw)
            expected = offset + len(raw)
        except (binascii.Error, ValueError, TypeError):
            flush()
            runs.append("[PARSE ERROR: invalid base64 or length]")
            expected = None
    flush()
    return runs


def display_text(raw):
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n")
    text = re.sub(r"\x1b\[[0-9;:]*n", "", text)
    return re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", "", text)


def byte_lines(segments, *, width=100, limit=80, numbered=True, color=False):
    lines = []
    for run in decoded_runs(segments):
        if isinstance(run, bytes):
            lines.extend(styled_lines(display_text(run), width=width, color=color))
        else:
            lines.extend((part, i > 0) for i, part in enumerate(wrap_cells(run, width)))
    while lines and lines[-1][0] == "":
        lines.pop()
    output, number = [], 0
    for line, continuation in lines[:limit]:
        if not continuation:
            number += 1
        gutter = "    " if continuation else f"{number:>4}"
        output.append(f"{gutter} | {line}" if numbered else line)
    if len(lines) > limit:
        output.append(f"     … {len(lines) - limit} more display lines: --json")
    return output


def buffer_panel(title, segments, *, color=False, width=None, content=None):
    """A static terminal-like view, never a replay into the host terminal."""
    width = max(20, min(116, shutil.get_terminal_size().columns - 4)) if width is None else width
    border = lambda text: paint(text, "muted", color)
    result = [border("┌" + "─" * (width + 2) + "┐")]
    body = byte_lines(segments, width=width, numbered=False, color=color) if content is None else content
    shown = wrap_cells(safe_text(title), width) + ["─" * width] + (body or ["[No saved buffer bytes]"])
    for line in shown:
        # Buffer lines already wrap without counting generated SGR sequences.
        plain = SGR.sub("", line)
        for part in ([line] if cell_width(plain) <= width else wrap_cells(line, width)):
            padded = " " + part + " " * (width - cell_width(SGR.sub("", part)) + 1)
            result.append(border("│") + paint(padded, "terminal_buffer", color) + border("│"))
    result.append(border("└" + "─" * (width + 2) + "┘"))
    return result


def terminal_buffer(terminal):
    buffer = (terminal.get("n_tty") or {}).get("read_buf") or {}
    valid = buffer.get("counter_range_valid") is True and "segments" in buffer
    return buffer, valid, buffer.get("segments", []) if valid else buffer.get("extents", [])


def transcript_lines(group, *, width, color):
    """Fold only display duplicates; do not infer execution or a new chronology."""
    content, output_text = [], []
    inputs = []
    for terminal in group:
        buffer, valid, segments = terminal_buffer(terminal)
        if terminal.get("direction") in ("input_to_program", "local_terminal_input"):
            inputs.append((valid, segments))
            continue
        if not valid:
            content.append("[Allocation; valid length unknown]")
        content += byte_lines(segments, width=width, numbered=False, color=color)
        if valid:
            for run in decoded_runs(segments):
                # Mark every missing extent so matching cannot bridge it.
                try:
                    if isinstance(run, bytes):
                        run.decode("utf-8", "strict")
                        output_text.append(re.sub(r"\r+(?=\n)", "", SGR.sub("", display_text(run))))
                    else:
                        output_text.append("\0")
                except UnicodeDecodeError:
                    output_text.append("\0")
        output_text.append("\0")
    output = "\n".join(output_text)
    unmatched, cursor = [], 0
    for valid, segments in inputs:
        if not valid:
            unmatched.append("[Input allocation; valid length unknown]")
        for run in decoded_runs(segments):
            if not isinstance(run, bytes):
                unmatched.append(run)
                continue
            matchable = valid
            try:
                run.decode("utf-8", "strict")
            except UnicodeDecodeError:
                matchable = False
            for line in display_text(run).split("\n"):
                plain = SGR.sub("", line)
                if not plain:
                    continue
                # A whole line, either alone or after a conventional prompt.
                # A physical line wrap can divide a command; spaces/characters
                # must still match exactly. A substring such as id in uid=0
                # cannot remove input, and repeated commands consume distinct
                # output occurrences. This is text alignment, not proof of echo.
                pattern = r"(?m)^(?:[^\n\0]*[#$>%][ \t]*)?" + r"\n?".join(map(re.escape, plain)) + r"(?=\n|$)"
                match = re.compile(pattern).search(output, cursor) if matchable else None
                if match:
                    cursor = match.end()
                else:
                    unmatched.extend(part for part, _ in styled_lines(line, width=width, color=color))
    if unmatched:
        if content:
            content += ["", "─" * width, "Additional input · order unknown"]
        else:
            content.append("[Captured input; output unavailable]")
        content += unmatched[:80]
        if len(unmatched) > 80:
            content.append(f"… {len(unmatched) - 80} more input display lines: --json")
    for terminal in group:
        buffer, _, _ = terminal_buffer(terminal)
        if buffer.get("missing") or buffer.get("gaps") or buffer.get("prefix_unavailable") or buffer.get("complete_window") is False:
            content.append(f"[Buffer gaps: {safe_text(terminal.get('name'))}; --json]")
    return content


def render_terminals(value, color=False):
    from .renderers import table

    report = value.get("report", value)
    terminals = report.get("terminals", [])
    lines = ["Scope  All captured targets"] if value.get("scope") == "shared_capture_terminal_report" else []
    if not terminals:
        return lines + ["No saved terminal buffers"]
    by_address = {t.get("address"): t for t in terminals if t.get("address")}
    visited = set()
    for index, terminal in enumerate(terminals):
        if index in visited:
            continue
        group = [terminal]
        peer = by_address.get(terminal.get("link_address"))
        if (peer is not None and peer is not terminal and terminal.get("reciprocal_link_valid")
                and peer.get("reciprocal_link_valid") and peer.get("link_address") == terminal.get("address")):
            group.append(peer)
        visited.update(i for i, t in enumerate(terminals) if any(t is member for member in group))
        lines += ["", paint("Session  " + " ↔ ".join(safe_text(t.get("name")) for t in group), "bright_cyan", color)]
        holders = []
        seen = set()
        for t in group:
            for r in t.get("references", []):
                key = (r.get("pid"), r.get("process"), r.get("fd"), t.get("name"))
                if r.get("pid") is not None and key not in seen:
                    seen.add(key)
                    holders.append(dict(zip(("pid", "process", "fd", "terminal"), key)))
        if holders:
            lines.append(table(holders, [("pid", "HOST PID"), ("process", "PROCESS"), ("fd", "FD"),
                                         ("terminal", "TERMINAL")], color=color))
        width = max(20, min(116, shutil.get_terminal_size().columns - 4))
        content = transcript_lines(group, width=width, color=color)
        lines += ["", *buffer_panel("Captured terminal session", [], content=content, width=width, color=color)]
    return lines
