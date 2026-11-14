"""English terminal chrome, color policy and event-based progress. No analysis."""

import os
import shutil
import sys
import threading
import time
import unicodedata

from .. import __version__

PALETTE = {
    "cyan": "36",
    "blue": "34",
    "green": "32",
    "yellow": "33",
    "red": "31",
    "magenta": "35",
    "white": "37",
    "muted": "90",
    "bold": "1",
    "bright_cyan": "96",
    "bright_green": "92",
    "bright_yellow": "93",
    "bright_blue": "94",
    "bright_magenta": "95",
    "bright_white": "97",
    "dim": "2",
    "section_header": "1;97",
    "terminal_buffer": "37;48;5;235",
}
STATUS_COLORS = {
    "FINISHED": "bright_green",
    "FINISHED WITH ERRORS": "bright_yellow",
    "FAILED": "red",
    "NOT CONNECTED": "bright_yellow",
    "complete": "bright_green",
    "matched": "bright_green",
    "MATCHED": "bright_green",
    "partial": "bright_yellow",
    "unconnected": "bright_yellow",
    "unsupported": "bright_yellow",
    "not_requested": "muted",
    "running": "bright_cyan",
    "failed": "red",
    "missing": "red",
    "ambiguous": "bright_yellow",
    "core_only": "bright_blue",
    "kernel_only": "bright_blue",
    "AVAILABLE": "bright_green",
    "VERIFIED": "bright_green",
    "NOT VERIFIED": "bright_yellow",
    "TARGET": "bright_cyan",
    "target": "bright_cyan",
    "ACTIVE": "bright_green",
    "active": "bright_green",
    "DEAD": "red",
    "dead": "red",
    "INDETERMINATE": "bright_yellow",
    "indeterminate": "bright_yellow",
    "INTACT": "bright_green",
    "RECOVERED": "bright_green",
    "ANALYZED": "bright_green",
    "ZEROED": "red",
    "OOM_KILLED": "red",
    "UNLINKED_OPEN": "red",
    "TERMINATED": "red",
    "POLICY_EXCLUDED": "bright_magenta",
    "ORPHAN_NETNS": "bright_yellow",
    "ORPHAN_TIMEWAIT": "bright_yellow",
    "HIGH": "bright_cyan",
    "MEDIUM": "bright_yellow",
    "LOW": "muted",
}


def safe_text(value):
    text = str(value) if value is not None else "-"
    return "".join(c if not unicodedata.category(c).startswith("C") else repr(c)[1:-1] for c in text)


def supports_color(stream, policy="auto"):
    if policy == "never":
        return False
    if policy == "always":
        return True
    if "NO_COLOR" in os.environ:
        return False
    if os.environ.get("FORCE_COLOR", "0") not in ("", "0"):
        return True
    return bool(getattr(stream, "isatty", lambda: False)()) and os.environ.get("TERM") != "dumb"


def paint(text, tone, enabled=False):
    return f"\x1b[{PALETTE[tone]}m{text}\x1b[0m" if enabled else text


def badge(status, color=False):
    label = {"unconnected": "NOT CONNECTED", "partial": "AVAILABLE"}.get(
        status, safe_text(status).upper().replace("_", " ")
    )
    return paint(label, STATUS_COLORS.get(status, "muted"), color)


def execution_state(status, errors=0):
    if status in ("complete", "partial"):
        return "FINISHED WITH ERRORS" if errors else "FINISHED"
    return {"unconnected": "NOT CONNECTED"}.get(status, status.upper().replace("_", " "))


def banner(color=False):
    return paint(f"KKUDROK v{__version__}", "bright_cyan", color) + paint("  ·  Kubernetes Memory Forensics Workstation", "muted", color)


def rule(color=False):
    return paint("─" * min(80, max(1, shutil.get_terminal_size().columns - 1)), "muted", color)


def duration(seconds):
    return f"{seconds:.1f}s" if seconds < 60 else f"{int(seconds // 60)}m {int(seconds % 60):02d}s"


def marker(text, tone, color=False):
    return paint(f"[{text}]", tone, color)


def section_title(title: str, meta: str = "", color: bool = False) -> str:
    head = paint(f"[{title}]", "section_header", color)
    return f"{head}  {meta}" if meta else head


MESSAGES = {
    "runtime_pending_integration": "Runtime analyzer is not connected. Register an analyzer module to enable this stage.",
    "runtime_unconnected": "Runtime analyzer is not connected; no runtime or goroutine analysis was performed.",
    "acquisition_core_hash_absent": "Capture-time Core hash is unavailable. Analysis-time integrity checks are recorded separately.",
    "post_hash_skipped": "Post-analysis input verification was skipped.",
    "bytes_not_saved": "No matching byte read is saved. Use read-memory with the original inputs to capture it.",
    "invalid_pagination": "Limit must be between 1 and 10000; offset must be zero or greater.",
    "output_inside_input": "Choose an output path outside protected input directories and files.",
    "output_exists": "Output directory already exists. Choose a new directory for each analysis.",
    "missing_manifest": "A PodDump manifest is required.",
    "capture_identity_mismatch": "The captures do not refer to the same node and boot.",
    "unsupported_filter": "This filter is not supported for the selected query or address space.",
    "invalid_read_range": "Invalid address or length. A single read is limited to 16 MiB.",
    "invalid_address_range": "Specify a valid address and a size between 1 byte and 16 MiB.",
    "invalid_page_table_root": "Specify an aligned physical page-table root with --pgd.",
    "missing_process_filter": "Core address queries require --pid or --target-id.",
    "unverified_process_association": "LiME reads require input and address-space context; PID association is not inferred.",
    "unknown_kernel_input": "Specify a registered LiME input ID with --input-id.",
    "wrong_address_space": "The selected input does not belong to this address space or process.",
    "detail_integrity_error": "A saved detail file has changed since it was registered.",
    "input_changed": "An input file changed during processing. Inspect the stored diagnostics.",
    "hash_mismatch": "The input hash does not match the capture record.",
    "run_in_progress": "Analysis is still running. Wait for completion before reading new bytes.",
    "read_in_progress": "Another memory read is in progress.",
    "invalid_tree_category": "Use --tree with the processes query.",
    "missing_result_database": "No analysis database found. Check progress.json or failure.json in the result directory.",
    "kernel_not_requested": "Kernel analysis was not requested for this run.",
    "kernel_mode_not_requested": "This kernel analysis mode was not requested.",
}


def diagnostic_message(record):
    code = record.get("code", "diagnostic")
    if code == "kernel_module_partial":
        return f"{safe_text(record.get('module', 'Kernel analysis'))}: only partial evidence was recovered."
    if code in MESSAGES:
        return MESSAGES[code]
    message = str(record.get("message", ""))
    if message and message.isascii():
        return safe_text(message)
    return code.replace("_", " ").capitalize() + ". See stored details for the original diagnostic."


def error_message(error):
    code = getattr(error, "code", type(error).__name__)
    if code in MESSAGES:
        return MESSAGES[code]
    if isinstance(error, OSError):
        return "Unable to access the required path: " + safe_text(getattr(error, "filename", None) or str(error))
    return diagnostic_message({"code": code, "message": str(error)})


class ProgressDisplay:
    def __init__(self, stream=None, *, color="auto", quiet=False):
        self.stream = stream if stream is not None else sys.stderr
        self.color = supports_color(self.stream, color)
        self.quiet = quiet
        self.started = time.monotonic()
        self.engines = ("runtime", "kernel")
        self.live = (
            not quiet
            and color != "never"
            and "NO_COLOR" not in os.environ
            and os.environ.get("TERM") != "dumb"
            and bool(getattr(self.stream, "isatty", lambda: False)())
        )
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread = None
        self._active = None
        self._stage_started = self.started
        self._nodes = {}
        self._global_phase = "Starting"
        self._last_non_tty_log = self.started
        self._started_logged = False
        self._finished_logged = False

    def _status_summary(self):
        if not self._nodes:
            return self._global_phase or "Analyzing"
        is_multi = len(self._nodes) > 1 or any(k != "local" for k in self._nodes)
        if not is_multi:
            info = next(iter(self._nodes.values()))
            engines = sorted(info["engines"])
            if engines:
                return " + ".join(e.capitalize() for e in engines) + (
                    f" ({info['detail']})" if info.get("detail") else ""
                )
            return info.get("phase") or self._global_phase
        total = len(self._nodes)
        done = sum(1 for v in self._nodes.values() if v["state"] != "running")
        active_parts = []
        for nname, info in self._nodes.items():
            if info["state"] == "running":
                engs = "·".join(sorted(info["engines"])) or info.get("phase") or "working"
                active_parts.append(f"{nname}: {engs}")
        active_str = " | ".join(active_parts[:3])
        if len(active_parts) > 3:
            active_str += f" (+{len(active_parts) - 3})"
        if active_str:
            return f"{active_str}  ({done}/{total} done)"
        return f"{done}/{total} nodes done"

    def _refresh_active(self):
        self._active = self._status_summary()

    def _ensure_thread(self):
        if not self.quiet and self._thread is None:
            self._thread = threading.Thread(target=self._animate, name="cli_progress", daemon=True)
            self._thread.start()

    @property
    def elapsed(self):
        return time.monotonic() - self.started

    def start(self, engines, *, header=True):
        self.engines = tuple(engines)
        with self._lock:
            if header and not self.quiet:
                self._print(banner(self.color))
                self._print(rule(self.color))
            self._refresh_active()
            if not self.quiet:
                if self.live:
                    self.stream.write(self._frame(0))
                    self.stream.flush()
                elif not self._started_logged:
                    self._started_logged = True
                    self._last_non_tty_log = time.monotonic()
                    self._print(marker("*", "cyan", self.color) + " Analyzing memory captures...")
        self._ensure_thread()

    def _print(self, text):
        if not self.quiet:
            print(text, file=self.stream, flush=True)

    def _frame(self, tick):
        label = self._active or "Analyzing"
        elapsed = duration(time.monotonic() - self.started)
        columns = shutil.get_terminal_size().columns
        room = max(1, columns - len(elapsed) - 10)
        label = label if len(label) <= room else label[: max(0, room - 1)] + "…"
        return (
            "\r\x1b[2K"
            + marker("|/-\\"[tick % 4], "cyan", self.color)
            + " "
            + label
            + "  "
            + paint(elapsed, "muted", self.color)
        )

    def _animate(self):
        tick = 0
        interval = 0.12 if self.live else 1.0
        while not self._stop.wait(interval):
            with self._lock:
                if self._finished_logged:
                    continue
                self._refresh_active()
                if self.live and self._active:
                    self.stream.write(self._frame(tick))
                    self.stream.flush()
                elif not self.live and not self.quiet:
                    now_t = time.monotonic()
                    if now_t - self._last_non_tty_log >= 5.0 and self._active:
                        self._last_non_tty_log = now_t
                        self._print(
                            marker("*", "cyan", self.color)
                            + f" {safe_text(self._active)}  "
                            + paint(duration(now_t - self.started), "muted", self.color)
                        )
            tick += 1

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self._lock:
            if self.live and self._active:
                self.stream.write("\r\x1b[2K")
                self.stream.flush()
            self._active = None

    def __call__(self, event):
        stage = event.get("stage", "")
        engine = event.get("engine", "")
        node_name = event.get("node_name")
        key = node_name or "local"
        with self._lock:
            info = self._nodes.setdefault(key, {"state": "running", "engines": set(), "phase": "Validating", "detail": ""})
            if stage == "node_started":
                info["state"] = "running"
                info["phase"] = "Starting"
            elif stage == "node_finished":
                info["engines"].clear()
                st = event.get("status", "complete")
                info["state"] = "failed" if st == "failed" else "done"
                info["phase"] = execution_state(st)
                if not self.live and not self.quiet and node_name:
                    secs = event.get("elapsed_seconds")
                    t_str = duration(secs) if secs is not None else duration(time.monotonic() - self.started)
                    tone = STATUS_COLORS.get(info["phase"], "muted")
                    sign = "+" if info["phase"] == "FINISHED" else "!"
                    self._last_non_tty_log = time.monotonic()
                    self._print(
                        marker(sign, tone, self.color)
                        + f" Node {safe_text(node_name)}: "
                        + paint(info["phase"], tone, self.color)
                        + paint("  " + t_str, "muted", self.color)
                    )
            elif stage == "validating_inputs":
                info["phase"] = "Validating inputs"
                if not node_name:
                    self._global_phase = "Validating inputs"
            elif stage == "inputs_validated":
                info["phase"] = f"{event.get('target_count', 0)} PodDumps"
            elif stage == "engine_started" and engine:
                info["engines"].add(engine)
                info["phase"] = engine.capitalize()
            elif stage == "engine_progress":
                detail_stage = (event.get("detail") or {}).get("stage", "")
                if detail_stage == "linking_results":
                    info["detail"] = "linking"
            elif stage == "engine_finished" and engine:
                info["engines"].discard(engine)
                info["detail"] = ""
            elif stage == "verifying_inputs" and not node_name:
                self._global_phase = "Saving results"
                info["phase"] = "Saving results"
            elif stage in ("finished", "failed") and not node_name:
                self._global_phase = "Finished" if stage == "finished" else "Failed"
                self._finished_logged = True
                if not self.live and not self.quiet:
                    tone = "bright_green" if stage == "finished" else "red"
                    label = "FINISHED" if stage == "finished" else "FAILED"
                    self._print(
                        marker("+" if stage == "finished" else "x", tone, self.color)
                        + " Analysis "
                        + paint(label, tone, self.color)
                        + paint("  " + duration(time.monotonic() - self.started), "muted", self.color)
                    )
            self._refresh_active()
            if self.live and self._active and not self._finished_logged:
                self.stream.write(self._frame(0))
                self.stream.flush()
        self._ensure_thread()
