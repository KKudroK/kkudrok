"""Bound the existing SDK delivery format; never interpret native observations."""

import json

from ...engine_contracts import ResultBatch
from ...util import SDKError, jsonable

RECORD_TARGET = 4 * 1024 * 1024
BATCH_TARGET = 16 * 1024 * 1024


def encoded_size(value):
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def components(value, pointer="", limit=RECORD_TARGET):
    """Split a large code representation by its native JSON component/range.

    Every yielded value retains its exact location; strings use character
    offsets and lists use item offsets. No reconstructed value is discarded.
    """
    if encoded_size(value) <= limit:
        yield pointer, 0, value
    elif isinstance(value, dict):
        for key, child in value.items():
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            yield from components(child, pointer + "/" + escaped, limit)
    elif isinstance(value, (str, list, tuple)) and value:
        pending = [(0, value)]
        while pending:
            offset, part = pending.pop()
            if encoded_size(part) <= limit:
                yield pointer, offset, part
            elif len(part) > 1:
                middle = len(part) // 2
                pending.extend(((offset + middle, part[middle:]), (offset, part[:middle])))
            elif isinstance(part, (list, tuple)):
                yield from components(part[0], pointer + "/" + str(offset), limit)
            else:
                raise SDKError("record_size_limit", "A character exceeds the result record limit")
    else:
        raise SDKError("record_size_limit", "A Go observation cannot fit the result record limit")


def pack_batches(batches):
    records, blobs, tables = [], [], {}
    count = size = 0
    for batch in batches:
        items = len(batch.records) + len(batch.blobs) + sum(map(len, batch.tables.values()))
        # The worker uses the same JSON conversion, including blob hex expansion.
        length = encoded_size(jsonable(batch))
        if items > 10000 or length > 128 * 1024 * 1024:
            raise SDKError("batch_size_limit", "A Go delivery item exceeds the SDK transfer limit")
        if count and (count + items > 10000 or size + length > BATCH_TARGET):
            yield ResultBatch(tuple(records), tuple(blobs), tables)
            records, blobs, tables = [], [], {}
            count = size = 0
        records.extend(batch.records)
        blobs.extend(batch.blobs)
        for name, rows in batch.tables.items():
            tables.setdefault(name, []).extend(rows)
        count += items
        size += length
    if count:
        yield ResultBatch(tuple(records), tuple(blobs), tables)
