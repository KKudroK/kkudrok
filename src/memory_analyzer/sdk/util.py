from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from pathlib import Path


class SDKError(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def now():
    return datetime.now(UTC).isoformat()


def jsonable(value):
    if is_dataclass(value):
        return jsonable(asdict(value))
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [jsonable(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return value.hex()
    return value


def sha256(path):
    with Path(path).open("rb") as f:
        # Reuse a bounded readinto buffer for tiny reports and large dumps alike.
        return hashlib.file_digest(f, "sha256").hexdigest()


def load_json(path, max_bytes=256 * 1024 * 1024):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise SDKError("duplicate_json_key", f"중복 JSON 항목: {k}")
            out[k] = v
        return out

    def reject(value):
        raise SDKError("invalid_json_number", f"유효하지 않은 JSON 숫자: {value}")

    attempts = 15 if os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            with Path(path).open("rb") as f:
                parts, remaining = [], max_bytes + 1
                while remaining:
                    block = f.read(min(65536, remaining))
                    if not block:
                        break
                    parts.append(block)
                    remaining -= len(block)
            break
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            time.sleep(0.02)
    if remaining == 0:
        raise SDKError("json_size_limit", f"JSON 크기 제한 초과: {max_bytes}")
    return json.loads(b"".join(parts), object_pairs_hook=unique, parse_constant=reject)


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            json.dump(jsonable(value), f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        attempts = 15 if os.name == "nt" else 1
        for attempt in range(attempts):
            try:
                os.replace(temp, path)
                break
            except PermissionError:
                if attempt + 1 >= attempts:
                    raise
                time.sleep(0.02)
    finally:
        if temp is not None and temp.exists():
            temp.unlink()


def contained(root, relative):
    root = Path(root).resolve()
    rel = Path(relative)
    if rel.is_absolute() or rel.drive or ".." in rel.parts:
        raise SDKError("unsafe_detail_path", "결과 폴더 밖의 파일은 조회할 수 없습니다.")
    target = (root / rel).resolve(strict=True)
    if not target.is_relative_to(root) or not target.is_file():
        raise SDKError("unsafe_detail_path", "상세 파일이 결과 폴더 안의 일반 파일이 아닙니다.")
    return target


def pointer(data, path):
    if path == "":
        return data
    if not isinstance(path, str) or not path.startswith("/"):
        raise SDKError("invalid_json_pointer", "JSON Pointer는 /로 시작해야 합니다.")
    import re

    for part in path.split("/")[1:]:
        if re.search(r"~(?![01])", part):
            raise SDKError("invalid_json_pointer", "잘못된 JSON Pointer 이스케이프입니다.")
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(data, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", part):
                raise SDKError("invalid_json_pointer", "잘못된 배열 번호입니다.")
            data = data[int(part)]
        else:
            data = data[part]
    return data


def pointer_part(value):
    return str(value).replace("~", "~0").replace("/", "~1")
