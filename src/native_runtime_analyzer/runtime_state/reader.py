"""1. 메모리 읽기  (formerly rust_state/reader.py)

Page-cached, strict reads over one prepared input. Missing bytes are None, never zeros.
"""
import struct
from bisect import bisect_right
from go_runtime_analyzer.memory_input.errors import MemoryReadError


PAGE = 4096


class StateReader:
    def __init__(self, prepared, max_cached_pages=65536):
        self.prepared = prepared
        self.memory = prepared.memory
        self.images = prepared.images
        self._pages = {}
        self._max = max_cached_pages
        loads = sorted((r.start, r.end, r.flags, i.image_id) for i in self.images.images for r in i.load_ranges)
        self._load_starts = [l[0] for l in loads]
        self._loads = loads
        self.mappings = self.memory.mappings

    # -- raw bytes -------------------------------------------------------
    def _page(self, number):
        if number in self._pages:
            return self._pages[number]
        if len(self._pages) >= self._max:
            self._pages.clear()
        address = number * PAGE
        result = self.memory.read_va_partial(address, PAGE)
        data = None
        if result.complete:
            data = b''.join(f.data for f in result.fragments)
        elif result.fragments:
            # Keep a partial page as positioned bytes; reads that hit holes return None.
            data = {f.address - address: f.data for f in result.fragments}
        self._pages[number] = data
        return data

    def read(self, address, size):
        if size <= 0 or address < 0 or address + size > 1 << 64:
            return None
        chunks = []
        cursor, end = address, address + size
        while cursor < end:
            number, offset = divmod(cursor, PAGE)
            page = self._page(number)
            take = min(end - cursor, PAGE - offset)
            if page is None:
                return None
            if isinstance(page, dict):
                piece = next((d[offset - o:offset - o + take] for o, d in page.items()
                              if o <= offset and offset + take <= o + len(d)), None)
                if piece is None:
                    return None
                chunks.append(piece)
            else:
                chunks.append(page[offset:offset + take])
            cursor += take
        return b''.join(chunks)

    def bulk(self, address, size):
        """Large strict read without caching (heap walks, scans); any hole gives None.

        Requests larger than the input layer's per-read cap are split, so a
        heap of hundreds of MiB reads the same way as a small one.
        """
        step = self.memory.max_read_size
        try:
            if size <= step:
                return self.memory.read_va(address, size)
            parts = []
            for offset in range(0, size, step):
                parts.append(self.memory.read_va(address + offset, min(step, size - offset)))
            return b''.join(parts)
        except (MemoryReadError, ValueError):
            return None

    def pieces(self, start, end, overlap=1024):
        """Bounded windows; retain boundary context only across contiguous bytes."""
        cursor, tail, previous_end = start, b'', None
        step = min(self.memory.max_read_size, 1 << 20)
        while cursor < end:
            size = min(step, end - cursor)
            result = self.memory.read_va_partial(cursor, size)
            for fragment in result.fragments:
                prefix = tail if previous_end == fragment.address else b''
                data = prefix + fragment.data
                yield fragment.address - len(prefix), data
                tail = data[-overlap:] if overlap else b''
                previous_end = fragment.address + len(fragment.data)
            cursor += size

    def u64(self, address):
        data = self.read(address, 8)
        return struct.unpack('<Q', data)[0] if data else None

    def u32(self, address):
        data = self.read(address, 4)
        return struct.unpack('<I', data)[0] if data else None

    def i32(self, address):
        data = self.read(address, 4)
        return struct.unpack('<i', data)[0] if data else None

    def u8(self, address):
        data = self.read(address, 1)
        return data[0] if data else None

    def cstring(self, address, limit=4096):
        out = bytearray()
        while len(out) < limit:
            chunk = self.read(address + len(out), min(64, limit - len(out)))
            if chunk is None:
                return None
            end = chunk.find(b'\0')
            if end >= 0:
                return bytes(out + chunk[:end])
            out += chunk
        return bytes(out)

    # -- address classification ------------------------------------------
    def load_of(self, address):
        index = bisect_right(self._load_starts, address) - 1
        if index >= 0 and address < self._loads[index][1]:
            return self._loads[index]
        return None

    def image_of(self, address):
        load = self.load_of(address)
        return load[3] if load else None

    def is_code(self, address):
        load = self.load_of(address)
        return bool(load and load[2] & 1)

    def mapping_of(self, address):
        if not 0 <= address < 1 << 64:
            return None
        return self.memory.find_mapping(address)

    def image(self, image_id):
        return next(i for i in self.images.images if i.image_id == image_id)
