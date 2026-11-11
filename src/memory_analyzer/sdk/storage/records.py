"""Append-only, independently hashed detail records and captured byte extents."""

import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path

from ..engine_contracts import address_bytes
from ..util import SDKError, contained, jsonable

MAX_RECORD = 64 * 1024 * 1024


class RecordWriter:
    def __init__(self, output_dir, conn):
        self.root, self.conn = Path(output_dir), conn
        self.streams = {}
        self.written_bytes = 0

    @contextmanager
    def transaction(self):
        positions = {key: stream.tell() for key, stream in self.streams.items()}
        for key in ("records/details.jsonl", "blobs/captured.bin"):
            if key not in positions and (self.root / key).is_file():
                positions[key] = (self.root / key).stat().st_size
        try:
            yield
        except BaseException:
            for key, stream in self.streams.items():
                stream.flush()
                stream.truncate(positions.get(key, 0))
                stream.seek(0, 2)
            raise

    def append(self, relative, raw):
        if not raw or len(raw) > MAX_RECORD:
            raise SDKError("record_size_limit", "Record must contain 1..64 MiB")
        if relative not in self.streams:
            path = (self.root / relative).resolve()
            if not path.is_relative_to(self.root.resolve()):
                raise SDKError("unsafe_detail_path", "Record pack must stay inside the result bundle")
            path.parent.mkdir(parents=True, exist_ok=True)
            self.streams[relative] = path.open("ab")
        stream = self.streams[relative]
        offset = stream.tell()
        stream.write(raw)
        self.written_bytes += len(raw)
        return relative, offset, len(raw), hashlib.sha256(raw).hexdigest()

    def record(self, item, engine):
        raw = (
            json.dumps(jsonable(item.payload), ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
        ).encode()
        ref = self.append("records/details.jsonl", raw)
        self.conn.execute(
            "INSERT INTO record_refs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                item.record_id,
                item.kind,
                engine,
                item.target_id,
                item.input_id,
                *ref,
                item.source_file,
                item.source_pointer,
                item.schema_version,
            ),
        )
        return item.record_id

    def blob(self, item, engine):
        if type(item.data) is not bytes or item.source_file_offset < 0:
            raise SDKError("invalid_blob", "Captured bytes and their source offset are required")
        if item.address + len(item.data) > 2**64:
            raise SDKError("invalid_blob", "Captured extent exceeds its address space")
        ref = self.append("blobs/captured.bin", item.data)
        self.conn.execute(
            "INSERT INTO blob_refs VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                item.blob_id,
                engine,
                item.input_id,
                item.address_space,
                address_bytes(item.address),
                item.source_file_offset,
                *ref,
            ),
        )

    def flush(self):
        for stream in self.streams.values():
            stream.flush()
            os.fsync(stream.fileno())

    def close(self):
        for stream in self.streams.values():
            stream.close()
        self.streams.clear()


def read_record(root, row, streams=None):
    length, offset = row["byte_length"], row["byte_offset"]
    if type(length) is not int or not 0 < length <= MAX_RECORD or type(offset) is not int or offset < 0:
        raise SDKError("invalid_record_range", "Invalid saved record range")
    path = contained(root, row["path"])
    if streams is None:
        with path.open("rb") as stream:
            stream.seek(offset)
            raw = stream.read(length)
    else:
        if row["path"] not in streams:
            streams[row["path"]] = path.open("rb")
        stream = streams[row["path"]]
        stream.seek(offset)
        raw = stream.read(length)
    if len(raw) != length or hashlib.sha256(raw).hexdigest() != row["sha256"]:
        raise SDKError("detail_integrity_error", "Saved record bytes changed / 상세 파일이 바뀌었습니다")
    return raw
