"""Shared IP, endpoint, 5-tuple, timestamp, and environment normalization helpers."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

LINUX_TCP_STATES: dict[str, str] = {
    "1": "ESTABLISHED",
    "2": "SYN_SENT",
    "3": "SYN_RECV",
    "4": "FIN_WAIT1",
    "5": "FIN_WAIT2",
    "6": "TIME_WAIT",
    "7": "CLOSE",
    "8": "CLOSE_WAIT",
    "9": "LAST_ACK",
    "10": "LISTEN",
    "11": "CLOSING",
    "12": "NEW_SYN_RECV",
}

_VAR_LOG_PODS_RE = re.compile(
    r"/var/log/pods/([^/_]+)_([^/_]+)_([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/([^/]+)(?:/|$))?"
)
_KUBELET_PODS_RE = re.compile(
    r"/var/lib/kubelet/pods/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})(?:/containers/([^/]+))?"
)
_PSEUDO_EXACT = {"drm mm object", "/drm mm object"}
_PSEUDO_PREFIXES = (
    "anon_inode:",
    "/anon_inode:",
    "pipe:[",
    "socket:[",
    "net:[",
    "mnt:[",
    "pid:[",
    "uts:[",
    "ipc:[",
    "user:[",
    "cgroup:[",
    "/dev/pts/",
)


def normalize_ip(raw: str | None) -> str | None:
    """Normalize IPv4, IPv6, zone-suffixed, and IPv4-mapped IPv6 addresses."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return text.lower()
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def clean_ip(raw: str | None) -> str | None:
    """Alias for normalize_ip handling ::ffff:x.y.z.w and zone IDs."""
    return normalize_ip(raw)


def canonical_5tuple(
    proto: str | None,
    src_ip: str | None,
    src_port: int | None,
    dst_ip: str | None,
    dst_port: int | None,
) -> tuple[str | None, str | None, int | None, str | None, int | None]:
    return (
        proto.upper() if isinstance(proto, str) else proto,
        normalize_ip(src_ip),
        src_port,
        normalize_ip(dst_ip),
        dst_port,
    )


def reverse_5tuple(
    proto: str | None,
    src_ip: str | None,
    src_port: int | None,
    dst_ip: str | None,
    dst_port: int | None,
) -> tuple[str | None, str | None, int | None, str | None, int | None]:
    p, sip, sp, dip, dp = canonical_5tuple(proto, src_ip, src_port, dst_ip, dst_port)
    return (p, dip, dp, sip, sp)


def split_host_port(addr_str: str | None) -> tuple[str | None, int | None]:
    """Split bracketed IPv6 or IPv4 host:port string into (normalized_ip, port)."""
    if not addr_str or not isinstance(addr_str, str):
        return None, None
    s = addr_str.strip()
    if not s:
        return None, None
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            return None, None
        ip_raw = s[1:end]
        rest = s[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
        return normalize_ip(ip_raw), port
    if ":" in s:
        host, _, port_s = s.rpartition(":")
        if ":" not in host and port_s.isdigit():
            return normalize_ip(host), int(port_s)
    return normalize_ip(s), None


def is_wildcard_ip(ip_str: str | None) -> bool:
    """Return True if normalized or empty IP represents a wildcard listen address."""
    if not ip_str:
        return True
    try:
        return ipaddress.ip_address(ip_str).is_unspecified
    except ValueError:
        return ip_str in ("", "0.0.0.0", "::")


def is_non_routable_ip(ip_str: str | None) -> bool:
    """Return True if IP is unparseable, loopback, or unspecified."""
    norm = normalize_ip(ip_str)
    if not norm:
        return True
    try:
        addr = ipaddress.ip_address(norm)
    except ValueError:
        return True
    return addr.is_loopback or addr.is_unspecified


def parse_timestamp_seconds(ts: str | float | None) -> float | None:
    """Parse integer nanoseconds or ISO-8601 timestamp strings into epoch/relative seconds."""
    if ts is None or ts == "" or isinstance(ts, bool):
        return None
    if isinstance(ts, int):
        return ts / 1_000_000_000.0
    if isinstance(ts, float):
        return ts
    s = str(ts).strip()
    if not s:
        return None
    if s.lstrip("-").isdigit():
        return int(s) / 1_000_000_000.0
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def merge_env_mapping(env_obj: Any) -> dict[str, Any]:
    """Flatten grouped or direct environment dictionaries without hardcoding group keys."""
    if not isinstance(env_obj, dict):
        return {}
    merged: dict[str, Any] = {}
    for key, val in env_obj.items():
        if isinstance(val, dict):
            for sub_k, sub_v in val.items():
                if not isinstance(sub_v, (dict, list)):
                    merged[str(sub_k)] = sub_v
        elif not isinstance(val, list):
            merged[str(key)] = val
    return merged


def normalize_tcp_state(raw_state: Any) -> str | None:
    """Normalize Linux TCP sk_state numeric codes ('1'..'12') or strings to names."""
    if raw_state is None:
        return None
    s = str(raw_state).strip()
    if not s:
        return None
    if s in LINUX_TCP_STATES:
        return LINUX_TCP_STATES[s]
    up = s.upper()
    if up.startswith("TCP_"):
        return up[4:]
    return up


def parse_pod_log_or_kubelet_path(path: str | None) -> tuple[str | None, str | None, str | None, str | None]:
    """Extract (pod_uid, pod_namespace, pod_name, container_name) from /var/log/pods or kubelet paths."""
    if not path or not isinstance(path, str):
        return None, None, None, None
    m = _VAR_LOG_PODS_RE.search(path)
    if m:
        ns, name, uid, cname = m.groups()
        if cname and cname.endswith(".log"):
            cname = None
        return uid.lower(), ns, name, cname
    mk = _KUBELET_PODS_RE.search(path)
    if mk:
        uid, cname = mk.groups()
        return uid.lower(), None, None, cname
    return None, None, None, None


def is_pseudo_fs_path(path: str | None) -> bool:
    """Return True if path is a kernel internal/pseudo-FS object, preserving memfd:."""
    if not path:
        return False
    low = path.strip().lower()
    if low.startswith(("/memfd:", "memfd:")):
        return False
    if low in _PSEUDO_EXACT or low.startswith(_PSEUDO_PREFIXES):
        return True
    return low.startswith(("/sys/fs/cgroup", "/sys/kernel/", "/sys/devices/", "/proc/"))


def format_capture_timestamp(raw_ts: Any) -> tuple[str, str | None]:
    """Return (clock_domain, human_display) distinguishing boot-monotonic ns from UTC epoch/ISO."""
    if raw_ts is None or raw_ts == "" or isinstance(raw_ts, bool):
        return "UNKNOWN", None
    s = str(raw_ts).strip()
    if not s:
        return "UNKNOWN", None
    if s.lstrip("-").isdigit():
        val = int(s)
        # Values < 1e18 ns (~2001 epoch) represent Linux CLOCK_BOOTTIME / CLOCK_MONOTONIC ns.
        if abs(val) < 1_000_000_000_000_000_000:
            sec = val / 1_000_000_000.0
            return "KERN_BOOT_NS", f"+{sec:.2f}s (boot_mono)"
        dt = datetime.fromtimestamp(val / 1_000_000_000.0, tz=UTC)
        return "CAPTURE_UTC", dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return "CAPTURE_UTC", s


def format_capture_window(start_ts: Any, end_ts: Any) -> str:
    """Format start/end capture timestamps cleanly without mislabeling boot_mono integers as UTC."""
    d_start, s_disp = format_capture_timestamp(start_ts)
    _, e_disp = format_capture_timestamp(end_ts)
    if not s_disp and not e_disp:
        return "-"
    if d_start == "KERN_BOOT_NS":
        s_sec = parse_timestamp_seconds(start_ts)
        e_sec = parse_timestamp_seconds(end_ts)
        if s_sec is not None and e_sec is not None:
            return f"+{s_sec:.2f}s..+{e_sec:.2f}s (boot_mono, {max(0.0, e_sec - s_sec):.2f}s)"
        return s_disp or e_disp or "-"
    return f"{s_disp or '-'} .. {e_disp or '-'}"
