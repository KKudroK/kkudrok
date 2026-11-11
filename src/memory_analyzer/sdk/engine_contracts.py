"""Versioned, bounded delivery contract; no runtime interpretation lives here.

An adapter may yield ResultBatch objects. Each batch contains typed search rows,
lossless detail records and captured bytes. Names/addresses alone never merge
observations from different inputs. IDs are scoped to one result bundle.
"""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class EvidenceRecord:
    record_id: str
    kind: str
    payload: Any
    target_id: str | None = None
    input_id: str | None = None
    source_file: str | None = None
    source_pointer: str | None = None
    schema_version: int = 1


@dataclass(frozen=True)
class CapturedBlob:
    blob_id: str
    input_id: str
    address_space: str
    address: int
    source_file_offset: int
    data: bytes


@dataclass(frozen=True)
class ResultBatch:
    records: tuple[EvidenceRecord, ...] = ()
    blobs: tuple[CapturedBlob, ...] = ()
    # Tables have explicit schemas; unknown columns and tables are rejected.
    # Code ranges use integer addresses at this boundary, not JSON floats.
    tables: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


@dataclass(frozen=True)
class Capability:
    feature: str
    status: str
    target_id: str = ""


def address_bytes(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("Address must be an unsigned 64-bit integer")
    return value.to_bytes(8, "big")
