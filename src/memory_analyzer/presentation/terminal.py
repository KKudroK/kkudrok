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
        self._running_engines = {}
        self._node_started = {}

    def _refresh_active(self, current=None):
        now_t = current if current is not None else time.monotonic()
        if not self._running_engines:
            self._active = None
            return
        parts = []
        for label, started in self._running_engines.items():
            parts.append(f"{label} {duration(max(0.0, now_t - started))}")
        self._active = " · ".join(parts)

    def node_event(self, node_name, status=None, elapsed_seconds=None):
        current = time.monotonic()
        with self._lock:
            if self.live and self._active:
                self.stream.write("\r\x1b[2K")
            if status is None:
                self._node_started[node_name] = current
                self._print(marker("*", "bright_cyan", self.color) + f" [Node {safe_text(node_name)}] Kernel & Pod analysis queued")
            else:
                started = self._node_started.pop(node_name, current)
                secs = elapsed_seconds if elapsed_seconds is not None else (current - started)
                tone = STATUS_COLORS.get(status, "muted")
                sign = "+" if status == "FINISHED" else "!"
                self._print(
                    marker(sign, tone, self.color)
                    + f" [Node {safe_text(node_name)}] "
                    + paint(status, tone, self.color)
                    + paint("  " + duration(secs), "muted", self.color)
                )
            if self.live and self._active:
                self.stream.write(self._frame(0))
                self.stream.flush()

    def engine_event(self, engine, status=None, *, node_name=None):
        current = time.monotonic()
        label = (f"[{node_name}] {engine.capitalize()}" if node_name else engine.capitalize())
        with self._lock:
            if self.live and self._active:
                self.stream.write("\r\x1b[2K")
            if status is None:
                self._running_engines[label] = current
                self._print(marker("*", "cyan", self.color) + " " + safe_text(label) + " analysis")
            else:
                started = self._running_engines.pop(label, current)
                tone = STATUS_COLORS.get(status, "muted")
                sign = "+" if status == "FINISHED" else "x" if status == "FAILED" else "!"
                self._print("    " + marker(sign, tone, self.color) + " " + safe_text(label)
                            + " analysis  " + paint(status, tone, self.color)
                            + paint("  " + duration(current - started), "muted", self.color))
            self._refresh_active(current)
            self._stage_started = min(self._running_engines.values(), default=current)
            if self.live and self._active:
                self.stream.write(self._frame(0))
                self.stream.flush()
        if self.live and self._active and self._thread is None:
            self._thread = threading.Thread(target=self._animate, name="cli_progress", daemon=True)
            self._thread.start()

    @property
    def elapsed(self):
        return time.monotonic() - self.started

    def start(self, engines, *, header=True):
        self.engines = tuple(engines)
        if header and not self.quiet:
            self._print(banner(self.color))
            self._print(rule(self.color))

    def _print(self, text):
        if not self.quiet:
            print(text, file=self.stream, flush=True)

    def _label(self, number, name):
        return f"Step {number}/{len(self.engines) + 2}: {name}"

    def _frame(self, tick):
        # Clip the one live line to avoid wrapping and erasing the wrong row.
        label = self._active or ""
        elapsed = duration(time.monotonic() - self._stage_started)
        columns = shutil.get_terminal_size().columns
        room = max(1, columns - len(elapsed) - 10)
        label = label[:room] if len(label) <= room else label[: max(0, room - 1)] + "…"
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
        while not self._stop.wait(0.12):
            with self._lock:
                if self._running_engines:
                    self._refresh_active()
                if self._active:
                    self.stream.write(self._frame(tick))
                    self.stream.flush()
            tick += 1

    def begin(self, number, name):
        self._stage_started = time.monotonic()
        with self._lock:
            self._active = self._label(number, name)
            self._print("")
            if self.live:
                self.stream.write(self._frame(0))
                self.stream.flush()
            else:
                self._print(marker("*", "cyan", self.color) + " " + paint(self._active, "bold", self.color))
        if self.live and self._thread is None:
            self._thread = threading.Thread(target=self._animate, name="cli_progress", daemon=True)
            self._thread.start()

    def finish(self, status="FINISHED"):
        tone = STATUS_COLORS.get(status, "muted")
        sign = "+" if status == "FINISHED" else "x" if status == "FAILED" else "!"
        with self._lock:
            elapsed = duration(time.monotonic() - self._stage_started)
            if self.live and self._active:
                self.stream.write("\r\x1b[2K")
                self._print(marker(sign, tone, self.color) + " " + paint(self._active, "bold", self.color))
            self._active = None
            self._print(
                "    "
                + marker(sign, tone, self.color)
                + " "
                + paint(status, tone, self.color)
                + paint("  " + elapsed, "muted", self.color)
            )

    def detail(self, label, value):
        self._print(
            "    " + marker("+", "green", self.color) + " " + label + ": " + paint(safe_text(value), "cyan", self.color)
        )

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        with self._lock:
            if self.live and self._active:
                self.stream.write("\r\x1b[2K")
                self.stream.flush()
            self._active = None

    def __call__(self, event):
        stage, engine = event["stage"], event.get("engine", "")
        node_name = event.get("node_name")
        prefix = f"[{node_name}] " if node_name else ""
        if stage == "node_started":
            self.node_event(node_name or "node")
        elif stage == "node_finished":
            self.node_event(
                node_name or "node",
                execution_state(event.get("status", "complete")),
                event.get("elapsed_seconds"),
            )
        elif stage == "validating_inputs" and not node_name:
            self.begin(1, "Validating inputs")
        elif stage == "inputs_validated":
            if not node_name:
                self.finish()
            pids = ", ".join(str(p) for p in event.get("pids", [])[:8])
            if len(event.get("pids", [])) > 8:
                pids += ", …"
            self.detail(prefix + "PodDump", f"{event['target_count']} Core dumps" + (f" · PID {pids}" if pids else ""))
            if "kernel_bytes" in event:
                self.detail(prefix + "KernelDump", f"LiME · {event['kernel_bytes'] / 1024**3:.2f} GiB")
            banner_text = str(event.get("kernel_banner") or "").split()
            if len(banner_text) >= 3 and banner_text[:2] == ["Linux", "version"]:
                self.detail(prefix + "Kernel", banner_text[2])
        elif stage == "engine_started":
            self.engine_event(engine, node_name=node_name)
        elif stage == "engine_finished":
            self.engine_event(engine, execution_state(event["status"], event.get("error_count", 0)), node_name=node_name)
        elif stage == "verifying_inputs" and not node_name:
            self.begin(len(self.engines) + 2, "Saving & verifying results")
        elif stage == "finished" and not node_name:
            self.finish("FINISHED" if event.get("post_analysis_hash_verified") else "NOT VERIFIED")
        elif stage == "failed" and not node_name:
            self.finish("FAILED")
