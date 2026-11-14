"""English terminal chrome, color policy and event-based progress. No analysis."""

import os
import re
import shutil
import sys
import threading
import time
import unicodedata

from .. import __version__

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _enable_windows_vt(stream):
    if os.name != "nt":
        return
    try:
        if not getattr(stream, "isatty", lambda: False)():
            return
        import ctypes
        import msvcrt

        handle = msvcrt.get_osfhandle(stream.fileno())
        kernel32 = ctypes.windll.kernel32
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except (ImportError, OSError, ValueError, AttributeError):
        return


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _truncate_ansi(text: str, max_cols: int) -> str:
    if max_cols <= 1 or _visible_len(text) <= max_cols:
        return text
    out = []
    vis = 0
    limit = max_cols - 1
    idx = 0
    has_ansi = False
    while idx < len(text):
        if text[idx] == "\x1b":
            m = _ANSI_RE.match(text, idx)
            if m:
                out.append(m.group(0))
                idx = m.end()
                has_ansi = True
                continue
        if vis >= limit:
            break
        out.append(text[idx])
        vis += 1
        idx += 1
    out.append("…")
    if has_ansi:
        out.append("\x1b[0m")
    return "".join(out)


def _human_bytes(num_bytes: float | None) -> str:
    if not num_bytes or num_bytes <= 0:
        return ""
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return ""


def _runtime_label(runtime: str | None, version: str | None = None) -> str:
    if not runtime:
        return "identifying..."
    names = {
        "go": "Go",
        "rust": "Rust",
        "native": "Native (C/C++)",
    }
    base = names.get(runtime, safe_text(runtime))
    if version and runtime in ("go", "rust"):
        return f"{base} {safe_text(version)}"
    return base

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
    _KERNEL_SUBMODES = ("relations", "network", "files", "terminal", "printk", "slab", "forensics")

    def __init__(self, stream=None, *, color="auto", quiet=False):
        self.stream = stream if stream is not None else sys.stderr
        _enable_windows_vt(self.stream)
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
        self._started = False
        self._rendered_lines = 0
        self._last_live_frame = None
        self._finished_logged = False
        self._started_logged = False
        self._last_non_tty_log = self.started
        self._logged_milestones = set()

        # Structured stage state
        self._validation_state = "pending"  # pending | running | done | failed
        self._validation_nodes = {}  # node_key -> info dict
        self._nodes = {}  # node_key -> kernel/engine state
        self._runtime_targets = {}  # (node_key, target_id) -> target info
        self._correlation_state = "pending"  # pending | running | done | failed
        self._correlation_step = ""
        self._cluster_mode = False
        self._final_status = None

    def _term_size(self):
        size = shutil.get_terminal_size((100, 30))
        return max(40, size.columns - 2), max(10, size.lines - 4)

    def _ensure_node(self, key: str, display_name: str | None = None) -> dict:
        info = self._nodes.setdefault(
            key,
            {
                "name": display_name or key,
                "state": "pending",
                "engines": set(),
                "engine_states": {},
                "kernel_status": "pending",
                "kernel_submode": "",
                "kernel_done": [],
                "kernel_pid": None,
                "kernel_pid_idx": None,
                "kernel_pid_total": None,
                "kernel_started": None,
                "kernel_elapsed": None,
                "runtime_status": "pending",
                "phase": "Waiting",
            },
        )
        if display_name and (info["name"] == "local" or info["name"] == key):
            info["name"] = display_name
        return info

    def _ensure_thread(self):
        if not self.quiet and self._thread is None:
            self._thread = threading.Thread(target=self._animate, name="cli_progress", daemon=True)
            self._thread.start()

    @property
    def elapsed(self):
        return time.monotonic() - self.started

    def _print(self, text):
        if not self.quiet:
            print(text, file=self.stream, flush=True)

    def start(self, engines, *, header=True):
        self.engines = tuple(engines)
        with self._lock:
            if self._started:
                return
            self._started = True
            if header and not self.quiet:
                self._print(banner(self.color))
                self._print(rule(self.color))
            if self._validation_state == "pending":
                self._validation_state = "running"
            if not self.quiet:
                if self.live:
                    self._render_live_locked(0)
                elif not self._started_logged:
                    self._started_logged = True
                    self._last_non_tty_log = time.monotonic()
                    self._print(section_title("INPUT_VALIDATION", "", self.color))
                    self._print("  " + marker("*", "cyan", self.color) + " Validating inputs...")
        self._ensure_thread()

    def _spinner(self, tick: int) -> str:
        return "|/-\\"[tick % 4]

    def _state_badge(self, status: str, tick: int) -> str:
        if status in ("done", "complete", "FINISHED"):
            return marker("+", "bright_green", self.color)
        if status in ("partial", "AVAILABLE", "FINISHED WITH ERRORS", "unsupported"):
            return marker("!", "bright_yellow", self.color)
        if status in ("failed", "FAILED", "parse_error", "read_error"):
            return marker("x", "red", self.color)
        if status in ("running", "analyzing", "linking"):
            return marker(self._spinner(tick), "bright_cyan", self.color)
        return marker("·", "muted", self.color)

    def _build_live_lines(self, tick: int) -> list[str]:
        max_cols, max_rows = self._term_size()
        lines: list[str] = []
        total_elapsed = duration(time.monotonic() - self.started)

        # 1. [INPUT_VALIDATION]
        lines.append(section_title("INPUT_VALIDATION", paint(total_elapsed, "muted", self.color), self.color))
        if not self._validation_nodes:
            vmark = self._state_badge(self._validation_state, tick)
            label = "Inputs validated" if self._validation_state == "done" else "Validating KernelDump, ISF and PodDump manifests..."
            lines.append(f"  {vmark} {label}")
        else:
            for ninfo in self._validation_nodes.values():
                vmark = self._state_badge(ninfo.get("status", "done"), tick)
                parts = [safe_text(ninfo.get("name") or "node")]
                if ninfo.get("kernel_release"):
                    parts.append(safe_text(ninfo["kernel_release"]))
                elif ninfo.get("isf_name"):
                    parts.append(safe_text(ninfo["isf_name"]))
                if ninfo.get("target_count") is not None:
                    parts.append(f"{ninfo['target_count']} targets")
                elif ninfo.get("manifest_count") is not None:
                    parts.append(f"{ninfo['manifest_count']} manifests")
                size_str = _human_bytes(ninfo.get("kernel_bytes"))
                if size_str:
                    parts.append(size_str)
                lines.append("  " + vmark + " " + paint(" · ", "muted", self.color).join(parts))

        # 2. [KERNEL_ANALYSIS]
        if self._nodes:
            lines.append(section_title("KERNEL_ANALYSIS", "", self.color))
            for ninfo in self._nodes.values():
                kstat = ninfo["kernel_status"]
                if kstat == "not_requested":
                    continue
                kmark = self._state_badge(kstat, tick)
                kname = safe_text(ninfo["name"])
                ktime = ""
                if ninfo.get("kernel_elapsed") is not None:
                    ktime = duration(ninfo["kernel_elapsed"])
                elif ninfo.get("kernel_started") is not None and kstat == "running":
                    ktime = duration(time.monotonic() - ninfo["kernel_started"])
                sub_parts = []
                done_set = set(ninfo["kernel_done"])
                cur_sub = ninfo["kernel_submode"]
                for sub in self._KERNEL_SUBMODES:
                    if sub in done_set:
                        sub_parts.append(paint(sub, "green", self.color))
                    elif sub == cur_sub and kstat == "running":
                        if sub in ("forensics", "peek") and ninfo.get("kernel_pid"):
                            pid_idx = ninfo.get("kernel_pid_idx")
                            pid_tot = ninfo.get("kernel_pid_total")
                            extra = f"({pid_idx}/{pid_tot})" if pid_idx and pid_tot else f"pid:{ninfo['kernel_pid']}"
                            sub_parts.append(paint(f"[{sub}:{extra}]", "bright_cyan", self.color))
                        else:
                            sub_parts.append(paint(f"[{sub}]", "bright_cyan", self.color))
                detail = " ".join(sub_parts)
                if not detail:
                    detail = paint("queued", "muted", self.color) if kstat == "pending" else paint(kstat, "muted", self.color)
                suffix = f"  {paint(ktime, 'muted', self.color)}" if ktime else ""
                lines.append(f"  {kmark} {kname}  {detail}{suffix}")

        # 3. [RUNTIME_ANALYSIS]
        if self._runtime_targets or any("runtime" in n["engines"] or n["runtime_status"] != "pending" for n in self._nodes.values()):
            lines.append(section_title("RUNTIME_ANALYSIS", "", self.color))
            if not self._runtime_targets:
                lines.append("  " + self._state_badge("running", tick) + " Preparing runtime targets...")
            else:
                # Group Node -> Pod -> Container -> Targets cleanly, respecting row budget.
                by_node: dict[str, dict[str, dict[str, list[dict]]]] = {}
                for t in self._runtime_targets.values():
                    nkey = t["node_name"]
                    ns = t.get("pod_namespace") or ""
                    pod = t.get("pod_name") or "-"
                    pod_label = f"{ns}/{pod}" if ns else pod
                    cname = t.get("container_name") or t.get("container_id") or "-"
                    by_node.setdefault(nkey, {}).setdefault(pod_label, {}).setdefault(cname, []).append(t)

                # Calculate remaining vertical budget for runtime + correlation.
                budget = max(4, max_rows - len(lines) - 2)
                rt_lines: list[str] = []
                shown_targets = 0
                total_targets = len(self._runtime_targets)
                truncated = False
                for nkey, pods in by_node.items():
                    if len(rt_lines) + 2 > budget:
                        truncated = True
                        break
                    rt_lines.append("  " + paint(safe_text(nkey), "bright_white", self.color))
                    for pod_label, containers in pods.items():
                        if len(rt_lines) + 2 > budget:
                            truncated = True
                            break
                        rt_lines.append("    " + paint(safe_text(pod_label), "cyan", self.color))
                        for cname, targets in containers.items():
                            if len(rt_lines) + 2 > budget:
                                truncated = True
                                break
                            rt_lines.append("      - " + safe_text(cname))
                            for t in sorted(targets, key=lambda x: x.get("host_pid") or 0):
                                if len(rt_lines) + 1 > budget:
                                    truncated = True
                                    break
                                tmark = self._state_badge(t["status"], tick)
                                rlabel = _runtime_label(t.get("runtime"), t.get("version"))
                                pid = t.get("host_pid") or "-"
                                comm = safe_text(t.get("comm") or "-")
                                rt_lines.append(f"        {tmark} {pid} {comm} ({rlabel})")
                                shown_targets += 1
                            if truncated:
                                break
                        if truncated:
                            break
                    if truncated:
                        break
                lines.extend(rt_lines)
                if shown_targets < total_targets:
                    done_rt = sum(1 for t in self._runtime_targets.values() if t["status"] not in ("pending", "analyzing"))
                    lines.append(
                        "  " + paint(f"... ({shown_targets}/{total_targets} shown · {done_rt}/{total_targets} done)", "muted", self.color)
                    )

        # 4. [INDEXING_AND_CORRELATION]
        if self._correlation_state != "pending":
            lines.append(section_title("INDEXING_AND_CORRELATION", "", self.color))
            cmark = self._state_badge(self._correlation_state, tick)
            cdesc = self._correlation_step or ("Correlation complete" if self._correlation_state == "done" else "Correlating results...")
            lines.append(f"  {cmark} {safe_text(cdesc)}")

        if len(lines) > max_rows:
            lines = lines[: max_rows - 1] + [paint("  ...", "muted", self.color)]
        return [_truncate_ansi(line, max_cols) for line in lines]

    def _render_live_locked(self, tick: int, *, force: bool = False):
        if not self.live or self.quiet:
            return
        lines = self._build_live_lines(tick)
        if not force and lines == self._last_live_frame:
            return
        self._last_live_frame = lines
        prefix = f"\x1b[{self._rendered_lines}A" if self._rendered_lines > 0 else ""
        buf = prefix + "\r\x1b[J" + "\n".join(lines) + "\n"
        self.stream.write(buf)
        self.stream.flush()
        self._rendered_lines = len(lines)

    def _animate(self):
        tick = 0
        interval = 0.15 if self.live else 2.0
        while not self._stop.wait(interval):
            with self._lock:
                if self._finished_logged:
                    continue
                if self.live:
                    self._render_live_locked(tick)
                elif not self.quiet:
                    now_t = time.monotonic()
                    if now_t - self._last_non_tty_log >= 10.0:
                        self._last_non_tty_log = now_t
                        active = [
                            f"{n['name']}:{'/'.join(sorted(n['engines'])) or n['phase']}"
                            for n in self._nodes.values()
                            if n["state"] == "running"
                        ]
                        summary = " | ".join(active[:3]) if active else "working"
                        self._print(
                            "  "
                            + marker("*", "cyan", self.color)
                            + f" {safe_text(summary)}  "
                            + paint(duration(now_t - self.started), "muted", self.color)
                        )
            tick += 1

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self._lock:
            if self.live and self._rendered_lines > 0:
                self._render_live_locked(0, force=True)

    def _log_milestone(self, key, text):
        if self.live or self.quiet or key in self._logged_milestones:
            return
        self._logged_milestones.add(key)
        self._last_non_tty_log = time.monotonic()
        self._print(text)

    def __call__(self, event):
        stage = event.get("stage", "")
        engine = event.get("engine", "")
        node_name = event.get("node_name")
        key = node_name or "local"
        with self._lock:
            if stage in ("validating_inputs", "cluster_validating_inputs"):
                self._validation_state = "running"
                if event.get("node_count") and event["node_count"] >= 2:
                    self._cluster_mode = True
                if node_name:
                    ninfo = self._ensure_node(key, node_name)
                    ninfo["state"] = "running"
                    ninfo["phase"] = "Validating inputs"
            elif stage == "cluster_validating_node":
                self._cluster_mode = True
                nkey = event.get("node_name") or "node"
                self._validation_nodes[nkey] = {
                    "name": nkey,
                    "isf_name": event.get("isf_name"),
                    "status": "done",
                }
                self._log_milestone(
                    ("val", nkey),
                    "  " + marker("+", "bright_green", self.color) + f" Node {safe_text(nkey)} ({safe_text(event.get('isf_name'))})",
                )
            elif stage == "cluster_inputs_validated":
                self._cluster_mode = True
                self._validation_state = "done"
                for node_entry in event.get("nodes") or []:
                    nkey = node_entry.get("node_name") or "node"
                    self._validation_nodes[nkey] = {
                        "name": nkey,
                        "isf_name": node_entry.get("isf_name"),
                        "manifest_count": node_entry.get("manifest_count"),
                        "status": "done",
                    }
                    self._ensure_node(nkey, nkey)
            elif stage == "inputs_validated":
                display_node = node_name or event.get("display_node") or "node"
                if not self._cluster_mode:
                    self._validation_state = "done"
                self._validation_nodes[key if node_name else display_node] = {
                    "name": display_node,
                    "kernel_release": event.get("kernel_release"),
                    "isf_name": event.get("isf_name"),
                    "target_count": event.get("target_count", 0),
                    "kernel_bytes": event.get("kernel_bytes"),
                    "status": "done",
                }
                ninfo = self._ensure_node(key, display_node)
                ninfo["state"] = "running"
                ninfo["phase"] = f"{event.get('target_count', 0)} targets"
                for pt in event.get("pod_targets") or []:
                    tid = pt.get("target_id")
                    if not tid:
                        continue
                    self._runtime_targets[(key, tid)] = {
                        "node_name": display_node,
                        "target_id": tid,
                        "host_pid": pt.get("host_pid"),
                        "comm": pt.get("comm") or "-",
                        "pod_namespace": pt.get("pod_namespace") or "",
                        "pod_name": pt.get("pod_name") or "",
                        "container_name": pt.get("container_name") or pt.get("container_id") or "-",
                        "container_id": pt.get("container_id") or "",
                        "runtime": None,
                        "version": None,
                        "status": "pending",
                    }
                self._log_milestone(
                    ("inputs", key),
                    "  "
                    + marker("+", "bright_green", self.color)
                    + f" {safe_text(display_node)}: {event.get('target_count', 0)} targets · {safe_text(event.get('kernel_release') or event.get('isf_name'))}",
                )
            elif stage == "node_started":
                ninfo = self._ensure_node(key, node_name)
                ninfo["state"] = "running"
                ninfo["phase"] = "Starting"
            elif stage == "engine_started" and engine:
                ninfo = self._ensure_node(key, node_name)
                ninfo["state"] = "running"
                ninfo["engines"].add(engine)
                ninfo["phase"] = engine.capitalize()
                if engine == "kernel":
                    ninfo["kernel_status"] = "running"
                    ninfo["kernel_started"] = time.monotonic()
                    self._log_milestone(("kstart", key), section_title("KERNEL_ANALYSIS", safe_text(ninfo["name"]), self.color))
                elif engine == "runtime":
                    ninfo["runtime_status"] = "running"
                    self._log_milestone(("rstart", key), section_title("RUNTIME_ANALYSIS", safe_text(ninfo["name"]), self.color))
            elif stage == "engine_progress":
                ninfo = self._ensure_node(key, node_name)
                detail = event.get("detail") or {}
                if isinstance(detail, dict):
                    detail_stage = detail.get("stage", "")
                    submode = detail.get("submode")
                    sub_status = detail.get("status")
                    if engine == "kernel":
                        if detail_stage == "linking_results":
                            ninfo["phase"] = "Linking kernel results"
                        elif detail_stage == "kernel_finished":
                            if ninfo["kernel_submode"] and ninfo["kernel_submode"] not in ninfo["kernel_done"]:
                                ninfo["kernel_done"].append(ninfo["kernel_submode"])
                            ninfo["kernel_submode"] = ""
                        else:
                            active_sub = submode or (detail_stage if detail_stage != "all" else "")
                            if active_sub:
                                prev_sub = ninfo["kernel_submode"]
                                if prev_sub and prev_sub != active_sub and prev_sub not in ninfo["kernel_done"]:
                                    ninfo["kernel_done"].append(prev_sub)
                                if sub_status in ("complete", "partial", "failed"):
                                    if active_sub not in ninfo["kernel_done"]:
                                        ninfo["kernel_done"].append(active_sub)
                                    ninfo["kernel_submode"] = ""
                                else:
                                    ninfo["kernel_submode"] = active_sub
                                self._log_milestone(
                                    ("ksub", key, active_sub),
                                    "  " + marker("*", "cyan", self.color) + f" {safe_text(ninfo['name'])}: {safe_text(active_sub)}",
                                )
                            ninfo["kernel_pid"] = detail.get("pid")
                            ninfo["kernel_pid_idx"] = detail.get("pid_index")
                            ninfo["kernel_pid_total"] = detail.get("pid_total")
                    elif detail_stage == "linking_results":
                        self._correlation_state = "running"
                        self._correlation_step = f"Linking {engine} relations..."
            elif stage == "runtime_target_started":
                ninfo = self._ensure_node(key, node_name)
                tid = event.get("target_id")
                if tid:
                    t = self._runtime_targets.setdefault(
                        (key, tid),
                        {
                            "node_name": ninfo["name"],
                            "target_id": tid,
                            "host_pid": event.get("host_pid"),
                            "comm": "-",
                            "pod_namespace": event.get("pod_namespace") or "",
                            "pod_name": event.get("pod_name") or "",
                            "container_name": event.get("container_name") or event.get("container_id") or "-",
                            "container_id": event.get("container_id") or "",
                            "runtime": None,
                            "version": None,
                            "status": "analyzing",
                        },
                    )
                    t["status"] = "analyzing"
            elif stage == "runtime_identified":
                ninfo = self._ensure_node(key, node_name)
                tid = event.get("target_id")
                if tid:
                    t = self._runtime_targets.setdefault(
                        (key, tid),
                        {
                            "node_name": ninfo["name"],
                            "target_id": tid,
                            "host_pid": event.get("host_pid"),
                            "comm": "-",
                            "pod_namespace": event.get("pod_namespace") or "",
                            "pod_name": event.get("pod_name") or "",
                            "container_name": event.get("container_name") or event.get("container_id") or "-",
                            "container_id": event.get("container_id") or "",
                            "runtime": None,
                            "version": None,
                            "status": "analyzing",
                        },
                    )
                    t["runtime"] = event.get("runtime")
                    t["version"] = event.get("version")
                    if t["status"] == "pending":
                        t["status"] = "analyzing"
            elif stage == "runtime_target_finished":
                ninfo = self._ensure_node(key, node_name)
                tid = event.get("target_id")
                if tid:
                    t = self._runtime_targets.setdefault(
                        (key, tid),
                        {
                            "node_name": ninfo["name"],
                            "target_id": tid,
                            "host_pid": event.get("host_pid"),
                            "comm": "-",
                            "pod_namespace": event.get("pod_namespace") or "",
                            "pod_name": event.get("pod_name") or "",
                            "container_name": event.get("container_name") or event.get("container_id") or "-",
                            "container_id": event.get("container_id") or "",
                            "runtime": event.get("runtime"),
                            "version": event.get("version"),
                            "status": "done",
                        },
                    )
                    if event.get("runtime"):
                        t["runtime"] = event.get("runtime")
                    if event.get("version"):
                        t["version"] = event.get("version")
                    st = event.get("status", "complete")
                    t["status"] = "done" if st in ("complete", "available") else st
                    rlabel = _runtime_label(t.get("runtime"), t.get("version"))
                    pod_lbl = f"{t['pod_namespace']}/{t['pod_name']}" if t["pod_namespace"] else t["pod_name"]
                    loc = f"{safe_text(ninfo['name'])} · {safe_text(pod_lbl)}" if pod_lbl else safe_text(ninfo["name"])
                    self._log_milestone(
                        ("rt_done", key, tid),
                        "  "
                        + self._state_badge(t["status"], 0)
                        + f" {loc} · PID {t['host_pid']} {safe_text(t['comm'])} ({rlabel})",
                    )
            elif stage == "engine_finished" and engine:
                ninfo = self._ensure_node(key, node_name)
                ninfo["engines"].discard(engine)
                st = event.get("status", "complete")
                mapped = "done" if st == "complete" else st
                if engine == "kernel":
                    if ninfo["kernel_submode"] and ninfo["kernel_submode"] not in ninfo["kernel_done"]:
                        ninfo["kernel_done"].append(ninfo["kernel_submode"])
                    ninfo["kernel_submode"] = ""
                    ninfo["kernel_status"] = mapped
                    if ninfo.get("kernel_started") is not None:
                        ninfo["kernel_elapsed"] = time.monotonic() - ninfo["kernel_started"]
                elif engine == "runtime":
                    ninfo["runtime_status"] = mapped
                    for (t_node, _), t in self._runtime_targets.items():
                        if t_node == key and t["status"] in ("pending", "analyzing"):
                            t["status"] = mapped
            elif stage == "indexing_results":
                self._correlation_state = "running"
                self._correlation_step = (
                    f"{safe_text(node_name)}: indexing results into SQLite..." if node_name else "Indexing results into SQLite..."
                )
            elif stage == "linking_results":
                self._correlation_state = "running"
                self._correlation_step = (
                    f"{safe_text(node_name)}: linking kernel and runtime evidence..."
                    if node_name
                    else "Linking kernel and runtime evidence..."
                )
            elif stage == "deriving_pod_inventory":
                self._correlation_state = "running"
                self._correlation_step = (
                    f"{safe_text(node_name)}: correlating pod inventory..."
                    if node_name
                    else "Correlating pod inventory..."
                )
            elif stage == "verifying_inputs" and not node_name:
                self._correlation_state = "running"
                self._correlation_step = "Saving and finalizing analysis bundle..."
            elif stage == "cluster_merging":
                self._correlation_state = "running"
                self._correlation_step = "Merging node databases into cluster SQLite..."
                self._log_milestone("cluster_merge", section_title("INDEXING_AND_CORRELATION", "Merging cluster nodes...", self.color))
            elif stage == "cluster_correlating":
                self._correlation_state = "running"
                self._correlation_step = "Correlating cross-node horizontal relations..."
            elif stage == "node_finished":
                ninfo = self._ensure_node(key, node_name)
                ninfo["engines"].clear()
                st = event.get("status", "complete")
                ninfo["state"] = "failed" if st == "failed" else "done"
                ninfo["phase"] = execution_state(st)
                if ninfo["kernel_status"] == "running":
                    ninfo["kernel_status"] = "failed" if st == "failed" else "done"
                if ninfo["runtime_status"] == "running":
                    ninfo["runtime_status"] = "failed" if st == "failed" else "done"
                secs = event.get("elapsed_seconds")
                t_str = duration(secs) if secs is not None else duration(time.monotonic() - self.started)
                tone = STATUS_COLORS.get(ninfo["phase"], "muted")
                sign = "+" if ninfo["phase"] == "FINISHED" else "!"
                self._log_milestone(
                    ("node_done", key),
                    "  "
                    + marker(sign, tone, self.color)
                    + f" Node {safe_text(node_name)}: "
                    + paint(ninfo["phase"], tone, self.color)
                    + paint("  " + t_str, "muted", self.color),
                )
            elif stage in ("finished", "failed") and not node_name:
                self._final_status = stage
                self._finished_logged = True
                if self._validation_state == "running":
                    self._validation_state = "failed" if stage == "failed" else "done"
                self._correlation_state = "failed" if stage == "failed" else "done"
                self._correlation_step = "Analysis failed" if stage == "failed" else "Indexing and correlation complete"
                if self.live:
                    self._render_live_locked(0, force=True)
                elif not self.quiet:
                    tone = "bright_green" if stage == "finished" else "red"
                    label = "FINISHED" if stage == "finished" else "FAILED"
                    self._print(section_title("INDEXING_AND_CORRELATION", "", self.color))
                    self._print(
                        "  "
                        + marker("+" if stage == "finished" else "x", tone, self.color)
                        + " Analysis "
                        + paint(label, tone, self.color)
                        + paint("  " + duration(time.monotonic() - self.started), "muted", self.color)
                    )
                return

            if self.live and not self._finished_logged:
                self._render_live_locked(0)
        self._ensure_thread()
