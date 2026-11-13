"""In-memory ELF64 dynamic symbol and note parser for resident ProcessMemory images."""

from __future__ import annotations

import struct

PT_LOAD = 1
PT_DYNAMIC = 2

DT_NULL = 0
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_GNU_HASH = 0x6FFFFEF5

EHDR64 = struct.Struct("<16sHHIQQQIHHHHHH")
PHDR64 = struct.Struct("<IIQQQQQQ")
DYN64 = struct.Struct("<qQ")
SYM64 = struct.Struct("<IBBHQQ")


def _safe_read(memory, va: int, size: int) -> bytes | None:
    try:
        res = memory.read_va_partial(va, size)
    except Exception:  # noqa: BLE001
        return None
    if len(res.fragments) == 1 and res.fragments[0].address == va and len(res.fragments[0].data) == size:
        return res.fragments[0].data
    return None


def _relocate(bias: int, ptr: int) -> int:
    # ET_DYN shared libs sometimes store relative DT_* offsets on disk, relocated on load.
    return ptr if ptr >= bias > 0 else (bias + ptr if ptr < 0x100000000 else ptr)


def parse_dynamic_symbols(memory, image, wanted: set[str] | tuple[str, ...]) -> dict[str, int]:
    """Resolve exported dynamic symbols from an in-memory ELF64 image via PT_DYNAMIC."""
    wanted_set = set(wanted)
    found: dict[str, int] = {}
    if not wanted_set:
        return found
    raw_phdr = _safe_read(memory, image.phdr_va, image.phnum * image.phent)
    if raw_phdr is None:
        return found

    dyn_va = None
    dyn_memsz = 0
    for i in range(image.phnum):
        p_type, _flags, _off, p_vaddr, _paddr, _filesz, p_memsz, _align = PHDR64.unpack_from(raw_phdr, i * image.phent)
        if p_type == PT_DYNAMIC:
            dyn_va = image.load_bias + p_vaddr
            dyn_memsz = min(p_memsz, 1024 * 1024)
            break
    if not dyn_va or dyn_memsz < DYN64.size:
        return found

    raw_dyn = _safe_read(memory, dyn_va, dyn_memsz)
    if raw_dyn is None:
        return found

    strtab = symtab = sysv_hash = gnu_hash = strsz = None
    syment = SYM64.size
    for off in range(0, len(raw_dyn) - DYN64.size + 1, DYN64.size):
        tag, val = DYN64.unpack_from(raw_dyn, off)
        if tag == DT_NULL:
            break
        if tag == DT_STRTAB:
            strtab = _relocate(image.load_bias, val)
        elif tag == DT_SYMTAB:
            symtab = _relocate(image.load_bias, val)
        elif tag == DT_STRSZ:
            strsz = min(val, 8 * 1024 * 1024)
        elif tag == DT_SYMENT and val >= SYM64.size:
            syment = val
        elif tag == DT_HASH:
            sysv_hash = _relocate(image.load_bias, val)
        elif tag == DT_GNU_HASH:
            gnu_hash = _relocate(image.load_bias, val)

    if not (strtab and symtab):
        return found

    nsyms = None
    if sysv_hash:
        hdr = _safe_read(memory, sysv_hash, 8)
        if hdr is not None:
            _nbucket, nchain = struct.unpack("<II", hdr)
            if 0 < nchain <= 500000:
                nsyms = nchain
    if nsyms is None and gnu_hash:
        hdr = _safe_read(memory, gnu_hash, 16)
        if hdr is not None:
            nbuckets, symoffset, bloom_size, _shift = struct.unpack("<IIII", hdr)
            if 0 < nbuckets <= 200000 and bloom_size <= 100000 and symoffset < 500000:
                buckets_off = 16 + bloom_size * 8
                buckets_raw = _safe_read(memory, gnu_hash + buckets_off, nbuckets * 4)
                if buckets_raw is not None:
                    buckets = struct.unpack(f"<{nbuckets}I", buckets_raw)
                    max_idx = max(buckets, default=0)
                    if max_idx < symoffset:
                        nsyms = symoffset
                    else:
                        chain_off = buckets_off + nbuckets * 4 + (max_idx - symoffset) * 4
                        idx = max_idx
                        for step in range(4096):
                            word = _safe_read(memory, gnu_hash + chain_off + step * 4, 4)
                            if word is None:
                                break
                            val = struct.unpack("<I", word)[0]
                            idx = max_idx + step + 1
                            if val & 1:
                                break
                        nsyms = idx
    if nsyms is None:
        # Bounded fallback scan if neither hash section exposes nchain cleanly
        nsyms = min(8192, max(1, (strtab - symtab) // syment)) if strtab > symtab else 4096

    str_bytes = _safe_read(memory, strtab, strsz or 262144)
    if str_bytes is None:
        return found

    # Pre-locate target name offsets inside strtab so we avoid parsing unrelated symbol strings
    target_offsets: dict[int, str] = {}
    for name in wanted_set:
        needle = b"\x00" + name.encode("utf-8") + b"\x00"
        if str_bytes.startswith(name.encode("utf-8") + b"\x00"):
            target_offsets[0] = name
        pos = str_bytes.find(needle)
        while pos >= 0:
            target_offsets[pos + 1] = name
            pos = str_bytes.find(needle, pos + 1)
    if not target_offsets:
        return found

    chunk_syms = 512
    for base_idx in range(0, nsyms, chunk_syms):
        count = min(chunk_syms, nsyms - base_idx)
        raw_syms = _safe_read(memory, symtab + base_idx * syment, count * syment)
        if raw_syms is None:
            break
        for i in range(count):
            st_name, _info, _other, st_shndx, st_value, _st_size = SYM64.unpack_from(raw_syms, i * syment)
            name = target_offsets.get(st_name)
            if name and st_shndx != 0 and st_value:
                addr = image.load_bias + st_value if (image.load_bias and st_value < image.base_address) else st_value
                found[name] = addr
                if len(found) == len(wanted_set):
                    return found
    return found
