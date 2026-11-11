"""Linux amd64 candidate layouts; selection never establishes layout validation."""
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from go_runtime_analyzer.memory_input.models import RoutingDecision


@dataclass(frozen=True)
class MetadataProfile:
    id: str
    backend: str
    module_offsets: Mapping[str, int]
    byte_order: str = 'little'
    ptr_size: int = 8
    min_lc: int = 1
    magic: bytes = b'\xf1\xff\xff\xff'
    header_size: int = 72
    func_size: int = 44
    slice_size: int = 24
    ftab_entry_size: int = 8
    ftab_sentinel_size: int = 4
    textsect_size: int = 24
    header_offsets: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({
        'magic': 0, 'pad1': 4, 'pad2': 5, 'minLC': 6, 'ptrSize': 7,
        'nfunc': 8, 'nfiles': 16, 'reserved': 24, 'funcnameOffset': 32,
        'cuOffset': 40, 'filetabOffset': 48, 'pctabOffset': 56, 'pclnOffset': 64,
    }))
    header_widths: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({
        'magic': 4, 'pad1': 1, 'pad2': 1, 'minLC': 1, 'ptrSize': 1,
        'nfunc': 8, 'nfiles': 8, 'reserved': 8, 'funcnameOffset': 8,
        'cuOffset': 8, 'filetabOffset': 8, 'pctabOffset': 8, 'pclnOffset': 8,
    }))
    func_offsets: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({
        'entryOff': 0, 'nameOff': 4, 'args': 8, 'deferreturn': 12,
        'pcsp': 16, 'pcfile': 20, 'pcln': 24, 'npcdata': 28, 'cuOffset': 32,
        'startLine': 36, 'funcID': 40, 'flag': 41, 'pad': 42, 'nfuncdata': 43,
    }))
    func_widths: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({
        'entryOff': 4, 'nameOff': 4, 'args': 4, 'deferreturn': 4,
        'pcsp': 4, 'pcfile': 4, 'pcln': 4, 'npcdata': 4, 'cuOffset': 4,
        'startLine': 4, 'funcID': 1, 'flag': 1, 'pad': 1, 'nfuncdata': 1,
    }))


# Offsets follow the official go1.26.0/go1.27.0 runtime/symtab.go structs.
# On amd64: pointers/uintptr = 8 bytes, slices = 3 words. The Go 1.27
# typedesclen/itaboffset/itabsize fields shift textsectmap by 24 bytes.
# Type/itab fields are intentionally outside this function-identification profile.
_MODULE_PREFIX = {
    'pcHeader': 0, 'funcnametab': 8, 'cutab': 32, 'filetab': 56, 'pctab': 80,
    'pclntable': 104, 'ftab': 128, 'minpc': 160, 'maxpc': 168,
    'text': 176, 'etext': 184,
}
_PROFILES = (
    MetadataProfile('go1.26.0-linux-amd64', 'go126-linux-amd64',
                    MappingProxyType({**_MODULE_PREFIX, 'textsectmap': 336})),
    MetadataProfile('go1.27-metadata-linux-amd64-candidate', 'go127-linux-amd64',
                    MappingProxyType({**_MODULE_PREFIX, 'textsectmap': 360})),
)


def select_profile(routing: RoutingDecision) -> MetadataProfile | None:
    """Consume the input layer's backend choice; do not identify versions again."""
    if routing.status != 'selected' or routing.image_id is None:
        return None
    return next((profile for profile in _PROFILES
                 if (profile.backend, profile.id) == (routing.backend_key, routing.layout_key)), None)
