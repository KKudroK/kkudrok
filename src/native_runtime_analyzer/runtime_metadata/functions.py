"""5. 함수 경계와 이름  (formerly rust_state/functions.py)

Function boundaries and names without symbol tables.

Boundaries come from unwind info (every Rust/glibc function that can be on a
stack has an FDE). Names come from data a process cannot drop: the dynamic
symbol table (dynamic linking), or a match of the function's code against the
offline profile's std signatures. Anything else stays an address.
"""
from bisect import bisect_right
from dataclasses import dataclass
from native_runtime_analyzer.runtime_metadata.signatures import signature
from native_runtime_analyzer.runtime_metadata.resident import load_resident
from native_runtime_analyzer.runtime_metadata.unwind import CfiError, EhFrame


@dataclass(frozen=True)
class FunctionInfo:
    start: int
    end: int
    image_id: str | None
    image_path: str | None
    name: str | None
    name_source: str          # dynsym | signature | none
    near: str | None = None   # nearest preceding exported symbol, a hint only
    label: str | None = None  # name, or image+offset: stable across runs of one binary


class FunctionIndex:
    def __init__(self, reader, profile=None):
        self.reader = reader
        self.signatures = (profile or {}).get('signatures', {})
        self.elves, self.frames, self.issues = {}, {}, []
        for image in reader.images.images:
            elf = load_resident(reader, image)
            self.elves[image.image_id] = elf
            self.issues.extend(f'{image.path}: {i}' for i in elf.issues)
            if elf.eh_frame_hdr is not None:
                try:
                    self.frames[image.image_id] = EhFrame(reader, elf.eh_frame_hdr)
                except CfiError as exc:
                    self.issues.append(f'{image.path}: unwind table unavailable: {exc}')
        self._cache = {}

    def fde(self, pc):
        image_id = self.reader.image_of(pc)
        frames = self.frames.get(image_id)
        return frames.lookup(pc) if frames else None

    def describe(self, pc):
        fde = self.fde(pc)
        image_id = self.reader.image_of(pc)
        if fde is None:
            return FunctionInfo(pc, pc, image_id, self._path(image_id), None, 'none', self._near(image_id, pc),
                                label=self._offset_label(image_id, pc))
        key = (image_id, fde.start)
        if key not in self._cache:
            self._cache[key] = self._name(image_id, fde.start, fde.end)
        return self._cache[key]

    def _path(self, image_id):
        elf = self.elves.get(image_id)
        return elf.path if elf else None

    def _near(self, image_id, pc):
        elf = self.elves.get(image_id)
        if not elf or not elf.symbols:
            return None
        index = bisect_right(elf.symbols, (pc, 1 << 64, '')) - 1
        return elf.symbols[index][2] if index >= 0 else None

    def _offset_label(self, image_id, address):
        elf = self.elves.get(image_id)
        if not elf:
            return f'{address:#x}'
        return f'{elf.path.rsplit("/", 1)[-1]}+{address - elf.bias:#x}'

    def _name(self, image_id, start, end):
        elf = self.elves.get(image_id)
        path = elf.path if elf else None
        if elf:
            if elf.by_address is None:
                elf.by_address = {}
                for address, _, symbol in elf.symbols:
                    elf.by_address.setdefault(address, symbol)
            name = elf.by_address.get(start)
            if name is not None:
                return FunctionInfo(start, end, image_id, path, name, 'dynsym', label=name)
        code = self.reader.read(start, end - start) if end - start < 1 << 20 else None
        key = signature(code) if code else None
        if key in self.signatures:
            name = self.signatures[key]
            return FunctionInfo(start, end, image_id, path, name, 'signature', label=name)
        return FunctionInfo(start, end, image_id, path, None, 'none', self._near(image_id, start),
                            label=self._offset_label(image_id, start))

    def all_functions(self, image_id):
        frames = self.frames.get(image_id)
        return list(frames.functions()) if frames else []
