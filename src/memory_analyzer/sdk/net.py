"""Shared IP, endpoint, 5-tuple, timestamp, and environment normalization helpers."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any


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
