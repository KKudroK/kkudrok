"""Rebuild approved SGR styles; captured terminal commands are never forwarded.

SGR reference: https://learn.microsoft.com/en-us/windows/console/console-virtual-terminal-sequences#text-formatting
"""

import re
import unicodedata

from .terminal import safe_text

SGR = re.compile(r"\x1b\[([0-9;:]{0,96})m")
BASE = "\x1b[0;37;48;5;235m"


def cell_width(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def apply_style(state, params):
    """Only colors, bold, underline and reverse; no conceal or blinking."""
    pending = dict(state)
    tokens = params.split(";")
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if ":" in token:
            parts = token.split(":")
            if len(parts) == 6 and parts[1] == "2" and parts[2] in ("", "0"):
                parts.pop(2)
            if any(not p.isdecimal() for p in parts):
                return state
            values = list(map(int, parts))
            if values[:2] not in ([38, 2], [38, 5], [48, 2], [48, 5]):
                continue
            code, mode, *components = values
        else:
            code = int(token or 0)
            if code not in (38, 48):
                if code == 0:
                    pending.clear()
                elif code in (1, 4, 7):
                    pending[{1: "bold", 4: "underline", 7: "reverse"}[code]] = (code,)
                elif code in (22, 24, 27):
                    pending.pop({22: "bold", 24: "underline", 27: "reverse"}[code], None)
                elif 30 <= code <= 37 or 90 <= code <= 97:
                    pending["foreground"] = (code,)
                elif 40 <= code <= 47 or 100 <= code <= 107:
                    pending["background"] = (code,)
                elif code in (39, 49):
                    pending.pop("foreground" if code == 39 else "background", None)
                continue
            if index >= len(tokens) or not tokens[index].isdecimal():
                return state
            mode = int(tokens[index])
            index += 1
            count = 3 if mode == 2 else 1 if mode == 5 else 0
            raw = tokens[index:index + count]
            if not count or len(raw) != count or any(not p.isdecimal() for p in raw):
                return state
            components = list(map(int, raw))
            index += count
        if len(components) != (3 if mode == 2 else 1) or any(not 0 <= n <= 255 for n in components):
            return state
        pending["foreground" if code == 38 else "background"] = (code, mode, *components)
    return pending


def styled_lines(text, *, width, color):
    """Return wrapped safe text plus continuation markers, preserving SGR state."""
    rows, parts, state = [], [], {}
    used, continuation, last_style = 0, False, None

    def flush():
        nonlocal parts, used, last_style
        rows.append(("".join(parts) + (BASE if color and parts else ""), continuation))
        parts, used, last_style = [], 0, None

    def write(fragment):
        nonlocal continuation, used, last_style
        for char in fragment:
            if char == "\n":
                flush()
                continuation = False
                continue
            # Includes ESC, control bytes and bidi controls. Only normalized
            # styles created below can reach the user's terminal as controls.
            for glyph in safe_text(char):
                size = cell_width(glyph)
                if used + size > width and parts:
                    flush()
                    continuation = True
                style = tuple(n for key in sorted(state) for n in state[key])
                if color and style != last_style:
                    parts.append(BASE if not style else BASE[:-1] + ";" + ";".join(map(str, style)) + "m")
                    last_style = style
                parts.append(glyph)
                used += size

    position = 0
    for match in SGR.finditer(text):
        write(text[position:match.start()])
        state = apply_style(state, match.group(1))
        position = match.end()
    write(text[position:])
    flush()
    return rows
