from ..contracts import DataExtent, MissingExtent, ReadResponse


class CoreMemoryReader:
    def __init__(self, entries):
        self.source_entries = entries
        self.entries = {f"core:{key}": entry for key, entry in entries.items()}

    def read(self, request):
        core = self.entries[request.input_id].open_core()
        result = core.read_virtual(request.address, request.length, max_bytes=request.length)
        extents = tuple(
            DataExtent(
                int(e["virtual_address"], 16),
                e["length"],
                bytes.fromhex(e["data_hex"]),
                request.input_id,
                e["core_file_offset"],
                permissions=e["segment_permissions"],
                translation_method="core_pt_load",
            )
            for e in result["extents"]
        )
        missing = tuple(
            MissingExtent(int(e["virtual_address"], 16), e["length"], e["reason"]) for e in result["missing_ranges"]
        )
        return ReadResponse(
            request,
            "partial" if extents and missing else "missing" if missing else "complete",
            extents,
            missing,
            "poddump_elf_core",
        )

    def list_segments(self, input_id):
        core = self.entries[input_id].open_core()
        return [
            {
                "address": hex(s.vaddr),
                "memory_size": s.memsz,
                "captured_size": s.filesz,
                "file_offset": s.file_offset,
                "permissions": s.permissions,
            }
            for s in core.segments
        ]
