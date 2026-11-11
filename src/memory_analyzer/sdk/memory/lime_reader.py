from ..contracts import DataExtent, MissingExtent, ReadResponse
from .physical_io import SparseLime


class LimeMemoryReader:
    def __init__(self, dump_case):
        self.dump_case = dump_case
        self.sparse_lime = SparseLime(dump_case.image)

    def read(self, request):
        extents, missing = [], []
        for span in self.dump_case.spans(request.address, request.length):
            pa, length = int(span["physical_address"], 16), span["bytes"]
            if span["status"] == "selected":
                raw = b"".join(
                    self.sparse_lime.read(pa + off, min(65536, length - off)) for off in range(0, length, 65536)
                )
                extents.append(
                    DataExtent(
                        pa,
                        length,
                        raw,
                        request.input_id,
                        int(span["file_offset"], 16),
                        physical_address=pa,
                        translation_method="physical",
                    )
                )
            else:
                missing.append(MissingExtent(pa, length, "not_in_lime_ranges", span["status"]))
        status = "partial" if extents and missing else "missing" if missing else "complete"
        return ReadResponse(request, status, tuple(extents), tuple(missing), "kerneldump_lime")

    def query_physical_ranges(self):
        return [
            {
                "address": hex(r.start),
                "length": r.end - r.start,
                "status": r.status,
                "file_offset": r.header_offset + 32 if r.header_offset is not None else None,
            }
            for r in self.dump_case.ranges
        ]

    def close(self):
        self.sparse_lime.close()
