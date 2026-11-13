"""3. 메모리 속 ELF  (formerly rust_state/elfmem.py)

Resident ELF structures the loader and unwinder need at run time.

Only data a running process cannot do without: program headers, the dynamic
section with its symbol table (dynamic linking), and .eh_frame_hdr/.eh_frame
(stack unwinding for panics). Section headers and .symtab are never used.
"""
import struct
from dataclasses import dataclass, field


PT_DYNAMIC, PT_GNU_EH_FRAME = 2, 0x6474E550
DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_GNU_HASH = 4, 5, 6, 10, 0x6FFFFEF5


@dataclass
class ResidentElf:
    image_id: str
    path: str
    bias: int
    eh_frame_hdr: int | None = None
    dynamic: dict = field(default_factory=dict)
    symbols: list = field(default_factory=list)      # (address, size, name), functions only
    by_address: dict | None = None                    # start address -> first name, built on demand
    issues: list = field(default_factory=list)


def _ptr(value, image):
    """ld.so relocates d_ptr entries in place; a link-time value still needs the bias."""
    if value is None:
        return None
    if any(r.start <= value < r.end for r in image.load_ranges):
        return value
    return value + image.load_bias


def _gnu_hash_count(reader, address):
    head = reader.read(address, 16)
    if head is None:
        return None
    nbuckets, symoffset, bloom_size, _ = struct.unpack('<IIII', head)
    if not 0 < nbuckets < 1 << 20 or bloom_size > 1 << 20:
        return None
    buckets_at = address + 16 + bloom_size * 8
    buckets = reader.read(buckets_at, nbuckets * 4)
    if buckets is None:
        return None
    last = max(struct.unpack(f'<{nbuckets}I', buckets))
    if last < symoffset:
        return symoffset
    chains = buckets_at + nbuckets * 4
    index = last
    while index - symoffset < 1 << 20:
        value = reader.u32(chains + (index - symoffset) * 4)
        if value is None:
            return None
        if value & 1:
            return index + 1
        index += 1
    return None


def load_resident(reader, image):
    elf = ResidentElf(image.image_id, image.path, image.load_bias)
    phdrs = reader.read(image.phdr_va, image.phnum * image.phent)
    if phdrs is None:
        elf.issues.append('program headers not captured')
        return elf
    for i in range(image.phnum):
        ptype, _, _, vaddr, _, _, memsz, _ = struct.unpack_from('<IIQQQQQQ', phdrs, i * image.phent)
        if ptype == PT_GNU_EH_FRAME:
            elf.eh_frame_hdr = image.load_bias + vaddr
        elif ptype == PT_DYNAMIC:
            raw = reader.read(image.load_bias + vaddr, memsz)
            if raw is None:
                elf.issues.append('dynamic section not captured')
                continue
            for tag, value in struct.iter_unpack('<qQ', raw[:len(raw) // 16 * 16]):
                if tag == 0:
                    break
                elf.dynamic.setdefault(tag, value)
    _load_symbols(reader, image, elf)
    return elf


def _load_symbols(reader, image, elf):
    symtab = _ptr(elf.dynamic.get(DT_SYMTAB), image)
    strtab = _ptr(elf.dynamic.get(DT_STRTAB), image)
    strsz = elf.dynamic.get(DT_STRSZ)
    if not (symtab and strtab and strsz):
        return
    count = None
    if DT_GNU_HASH in elf.dynamic:
        count = _gnu_hash_count(reader, _ptr(elf.dynamic[DT_GNU_HASH], image))
    elif DT_HASH in elf.dynamic:
        count = reader.u32(_ptr(elf.dynamic[DT_HASH], image) + 4)
    if not count or count > 1 << 20:
        elf.issues.append('dynamic symbol count unavailable')
        return
    raw = reader.read(symtab, count * 24)
    names = reader.read(strtab, strsz)
    if raw is None or names is None:
        elf.issues.append('dynamic symbols not captured')
        return
    for i in range(count):
        name_off, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', raw, i * 24)
        if info & 0xF != 2 or shndx == 0 or value == 0:    # STT_FUNC, defined
            continue
        end = names.find(b'\0', name_off)
        name = names[name_off:end].decode('utf-8', 'replace')
        elf.symbols.append((image.load_bias + value, size, name))
    elf.symbols.sort()
