"""2. 함수 지문  (formerly rust_state/codesig.py)

Relocation-insensitive function signatures, shared by the profile builder and the analyzer.

A precompiled std function has the same bytes in every program built by one
rustc release, except for PC-relative displacements (calls, jumps, RIP-relative
data). Those 4-byte fields are masked before hashing. Masking scans bytes, not
decoded instructions, so it may also mask unrelated bytes; it does so identically
on both sides, so equal code still hashes equal.
"""
import hashlib


MIN_SIZE = 24   # shorter functions collide too often to name anything


def masked(code):
    data = bytearray(code)
    n = len(data)
    i = 0
    while i < n:
        b = data[i]
        if b in (0xE8, 0xE9) and i + 5 <= n:                      # call/jmp rel32
            data[i + 1:i + 5] = b'\0\0\0\0'
            i += 5
            continue
        if b == 0x0F and i + 6 <= n and 0x80 <= data[i + 1] <= 0x8F:  # jcc rel32
            data[i + 2:i + 6] = b'\0\0\0\0'
            i += 6
            continue
        if i + 6 <= n and (data[i + 1] & 0xC7) == 0x05 and b in (
                0x8D, 0x8B, 0x89, 0x3B, 0x39, 0x03, 0x2B, 0x33, 0x23, 0x0B, 0x85, 0x87,
                0xFF, 0x80, 0x81, 0x83, 0xC7, 0xC6, 0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F):
            data[i + 2:i + 6] = b'\0\0\0\0'                        # [rip+disp32]
            i += 6
            continue
        i += 1
    return bytes(data)


def signature(code):
    """Stable key for one function body; None when it is too short to be meaningful."""
    if len(code) < MIN_SIZE:
        return None
    return hashlib.sha1(len(code).to_bytes(4, 'little') + masked(code)).hexdigest()[:20]
