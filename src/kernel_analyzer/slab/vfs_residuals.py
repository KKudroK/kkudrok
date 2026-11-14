"""Policy-aware VFS residual / unlinked / tmpfs recovery from kernel memory."""
from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TMPFS_MAGIC = 0x01021994
RAMFS_MAGIC = 0x858458F6
HUGETLBFS_MAGIC = 0x958458F6
SHMFS_MAGICS = (TMPFS_MAGIC, RAMFS_MAGIC, HUGETLBFS_MAGIC)
PSEUDO_FS_MAGICS = frozenset({
    0x09041934,  # ANON_INODE_FS_MAGIC
    0x534F434B,  # SOCKFS_MAGIC
    0x50495045,  # PIPEFS_MAGIC
    0x6E736673,  # NSFS_MAGIC
    0x0027E0EB,  # CGROUP_SUPER_MAGIC
    0x63677270,  # CGROUP2_SUPER_MAGIC
    0x62656572,  # SYSFS_MAGIC
    0x00009FA0,  # PROC_SUPER_MAGIC
    0x00001CD1,  # DEVPTS_SUPER_MAGIC
    0xCAFE4A11,  # BPF_FS_MAGIC
    0x64626720,  # DEBUGFS_MAGIC
    0x74726163,  # TRACEFS_MAGIC
    0x73636673,  # SECURITYFS_MAGIC
    0x6165676C,  # PSTOREFS_MAGIC
    0x0BAD1DEA,  # FUTEXFS_SUPER_MAGIC
    0x62646576,  # BDEVFS_MAGIC
})


def is_kernel_pseudo_vfs_path(path: str | None) -> bool:
    """Filter internal kernel shmem/pseudo paths while preserving memfd: and real user paths."""
    if not path:
        return False
    low = path.strip().lower()
    if low.startswith(('/memfd:', 'memfd:')):
        return False
    if low in ('drm mm object', '/drm mm object'):
        return True
    return low.startswith(('anon_inode:', '/anon_inode:', 'pipe:[', 'socket:[', '/dev/pts/'))


@dataclass
class CapturePolicySummary:
    scope: str
    policy_name: str
    expected_ram_bytes: int | None
    payload_bytes: int | None
    policy_excluded_bytes: int | None
    retains_slab: bool
    retains_anon_free_pages: bool
    retains_lru_file_cache: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            'scope': self.scope,
            'policy_name': self.policy_name,
            'expected_ram_bytes': self.expected_ram_bytes,
            'payload_bytes': self.payload_bytes,
            'policy_excluded_bytes': self.policy_excluded_bytes,
            'retains_slab': self.retains_slab,
            'retains_anon_free_pages': self.retains_anon_free_pages,
            'retains_lru_file_cache': self.retains_lru_file_cache,
        }


def inspect_capture_policy(manifest_or_path: dict[str, Any] | Path | None) -> CapturePolicySummary:
    """Summarize what page classes a KernelDump manifest retains."""
    if manifest_or_path is None:
        return CapturePolicySummary(
            scope='unknown',
            policy_name='unknown',
            expected_ram_bytes=None,
            payload_bytes=None,
            policy_excluded_bytes=None,
            retains_slab=True,
            retains_anon_free_pages=False,
            retains_lru_file_cache=False,
        )
    data = (
        json.loads(Path(manifest_or_path).read_text(encoding='utf-8'))
        if isinstance(manifest_or_path, Path)
        else manifest_or_path
    )
    scope = str(data.get('scope') or 'unknown')
    src = data.get('source') if isinstance(data.get('source'), dict) else {}
    policy_obj = data.get('policy') if isinstance(data.get('policy'), dict) else {}
    policy_name = str(
        policy_obj.get('policy')
        or policy_obj.get('name')
        or policy_obj.get('policy_name')
        or src.get('policy')
        or data.get('policy_name')
        or (data.get('policy') if isinstance(data.get('policy'), str) else None)
        or scope
    )
    excl = str(
        policy_obj.get('exclusion_basis')
        or src.get('exclusion_basis')
        or data.get('exclusion_basis')
        or ''
    ).upper()
    is_full = scope == 'full-ram' or 'full-ram' in policy_name.lower()
    retains_anon = is_full or ('ANON' not in excl and 'BUDDY' not in excl and scope != 'kernel-focused')
    retains_lru = is_full or ('LRU' not in excl and scope != 'kernel-focused')
    return CapturePolicySummary(
        scope=scope,
        policy_name=policy_name,
        expected_ram_bytes=data.get('expected_ram_bytes') or data.get('image_bytes'),
        payload_bytes=data.get('payload_bytes'),
        policy_excluded_bytes=data.get('policy_excluded_bytes'),
        retains_slab=True,
        retains_anon_free_pages=retains_anon,
        retains_lru_file_cache=retains_lru,
    )


def _preview_bytes(blob: bytes) -> tuple[bool, str]:
    if not blob:
        return False, ''
    is_elf = blob.startswith(b'\x7fELF')
    if is_elf:
        strs = [s.decode('ascii', errors='replace') for s in re.findall(rb'[\x20-\x7e]{8,120}', blob[8:])[:4]]
        return True, f'<ELF64 {len(blob)}B>' + (f' strings={"; ".join(strs)}' if strs else '')
    head = blob[:240]
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    if head and printable / len(head) >= 0.70:
        return False, head.decode('utf-8', errors='replace')
    return False, f'<binary {len(blob)}B hex={head[:32].hex()}>'


def _walk_dentry_name(reader, rl, dentry: int, direct_base: int) -> str | None:
    parts: list[str] = []
    cur = dentry
    for _ in range(32):
        if cur < direct_base:
            break
        try:
            parent = reader.value(cur, 'dentry', 'd_parent')
            name_ptr = reader.value(cur, 'dentry', 'd_name.name')
            length = reader.value(cur, 'dentry', 'd_name.len') & 0xFFFFFFFF
            if name_ptr >= direct_base and 0 < length <= 255:
                seg = reader.read(name_ptr, length).decode('utf-8', errors='replace').strip('/')
                if seg:
                    parts.append(seg)
            if parent == cur or parent < direct_base:
                break
            cur = parent
        except Exception:
            break
    if not parts:
        return None
    return '/' + '/'.join(reversed(parts))


def _first_cached_page(reader, base_layout, rl, mapping: int, inode: int, direct_base: int, max_read: int = 4096) -> bytes | None:
    try:
        from kernel_analyzer.relations.kernel_io import ContentBudget, FileContents
        from kernel_analyzer.forensics.shared import cache_page_type

        if reader.value(mapping, 'address_space', 'host') != inode:
            return None
        source = FileContents(reader, rl, ContentBudget(max_read, max_read, max_read))
        vmemmap = reader.uint(reader.symbol('vmemmap_base'))
        page_sz = rl.sizes.get('page', base_layout.sizes.get('page', 64))
        page_type = cache_page_type(rl)
        for _first, _span, page, _slot in source.entries(mapping):
            if page is None or page < vmemmap:
                continue
            if (page - vmemmap) % page_sz != 0:
                continue
            if reader.value(page, page_type, 'mapping') != mapping:
                continue
            physical = ((page - vmemmap) // page_sz) * 4096
            raw = reader.memory.read(physical, min(4096, max_read))
            if raw:
                return raw
            break
    except Exception:
        return None
    return None


def scan_vfs_unlinked_and_tmpfs(
    reader,
    base_layout,
    rl,
    direct_base: int,
    *,
    max_superblocks: int = 256,
    max_inodes_per_sb: int = 4096,
    max_results: int = 512,
) -> list[dict[str, Any]]:
    """Walk super_blocks and recover unlinked open/cached inodes and tmpfs/ramfs files."""
    if not rl.has('super_block', 's_list') or not rl.has('inode', 'i_sb_list'):
        return []
    try:
        sb_head = reader.symbol('super_blocks')
    except Exception:
        return []

    s_list_off = rl.off('super_block', 's_list')
    i_sb_list_off = rl.off('inode', 'i_sb_list')
    nlink_field = 'i_nlink' if rl.has('inode', 'i_nlink') else '__i_nlink' if rl.has('inode', '__i_nlink') else None
    alias_field = (
        'd_u.d_alias' if rl.has('dentry', 'd_u.d_alias')
        else 'd_alias' if rl.has('dentry', 'd_alias')
        else None
    )

    results: list[dict[str, Any]] = []
    seen_sbs: set[int] = set()
    cur_sb = reader.uint(sb_head)
    while cur_sb != sb_head and cur_sb not in seen_sbs and len(seen_sbs) < max_superblocks:
        seen_sbs.add(cur_sb)
        sb = cur_sb - s_list_off
        try:
            nxt_sb = reader.uint(cur_sb)
        except Exception:
            break
        cur_sb = nxt_sb
        try:
            s_magic = reader.value(sb, 'super_block', 's_magic') & 0xFFFFFFFF
            if s_magic in PSEUDO_FS_MAGICS:
                continue
            is_shm = s_magic in SHMFS_MAGICS
            s_inodes_head = sb + rl.off('super_block', 's_inodes')
        except Exception:
            continue

        cur_in = 0
        try:
            cur_in = reader.uint(s_inodes_head)
        except Exception:
            continue
        seen_inodes: set[int] = set()
        while cur_in != s_inodes_head and cur_in not in seen_inodes and len(seen_inodes) < max_inodes_per_sb:
            seen_inodes.add(cur_in)
            inode = cur_in - i_sb_list_off
            try:
                nxt_in = reader.uint(cur_in)
            except Exception:
                break
            cur_in = nxt_in
            try:
                size = reader.value(inode, 'inode', 'i_size')
                if size <= 0 or size > (1 << 40):
                    continue
                nlink = reader.value(inode, 'inode', nlink_field) & 0xFFFFFFFF if nlink_field else None
                mapping = reader.value(inode, 'inode', 'i_mapping')
                nrpages = reader.value(mapping, 'address_space', 'nrpages') if mapping >= direct_base else 0
                ino_num = reader.value(inode, 'inode', 'i_ino')
                unlinked = (nlink == 0) if nlink is not None else False
                if not unlinked and not is_shm:
                    continue
                if unlinked is False and nrpages == 0:
                    continue

                dentry_path = None
                if alias_field and rl.has('inode', 'i_dentry'):
                    try:
                        first_d = reader.uint(inode + rl.off('inode', 'i_dentry'))
                        # hlist_bl_head bit 0 can hold lock bit.
                        first_d &= ~1
                        if first_d >= direct_base:
                            dentry_addr = first_d - rl.off('dentry', alias_field)
                            dentry_path = _walk_dentry_name(reader, rl, dentry_addr, direct_base)
                    except Exception:
                        dentry_path = None
                if is_kernel_pseudo_vfs_path(dentry_path):
                    continue

                raw = _first_cached_page(reader, base_layout, rl, mapping, inode, direct_base) if nrpages > 0 else None
                clipped = raw[: min(size, 4096)] if raw else b''
                is_elf, preview = _preview_bytes(clipped)
                results.append({
                    'inode_address': hex(inode),
                    'inode_number': ino_num,
                    'superblock_address': hex(sb),
                    'superblock_magic': hex(s_magic),
                    'fs_kind': 'tmpfs' if s_magic == TMPFS_MAGIC else 'ramfs' if s_magic == RAMFS_MAGIC else 'vfs',
                    'path': dentry_path or f'<inode:{ino_num}>',
                    'nlink': nlink,
                    'unlinked': unlinked,
                    'size_bytes': size,
                    'cached_pages': nrpages,
                    'is_elf': is_elf,
                    'preview': preview or None,
                    'vfs_state': 'UNLINKED_OPEN' if unlinked else 'TMPFS_CACHED',
                })
                if len(results) >= max_results:
                    return results
            except Exception:
                continue
    return results
