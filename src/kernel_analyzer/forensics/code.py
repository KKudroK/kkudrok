"""Inspect executable VMAs for private COW modifications and anonymous executable code."""
from __future__ import annotations
from kernel_analyzer.common.provenance import resolve_case_paths
from kernel_analyzer.common.output import write_text_new
from kernel_analyzer.common.limits import CODE_LIMITS, add_limits, selected
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from kernel_analyzer.common.core_reader import CoreIndex
from kernel_analyzer.forensics.shared import (
    FD_FIELDS, Issues, PATH_FIELDS, SYMBOLS, cache_page, find_task,
    address_space_groups, merge_fields, open_capture, path_name, source_metadata,
)
from kernel_analyzer.relations.kernel_io import AnalysisError, MissingBytes
from kernel_analyzer.relations.memory_context import MEMORY_FIELDS, walk_vma_ranges
from kernel_analyzer.relations.process_files import CONTENT_FIELDS

REQUIRED_FIELDS = merge_fields(PATH_FIELDS, FD_FIELDS, CONTENT_FIELDS, MEMORY_FIELDS, {
    'mm_struct': 'pgd mm_mt map_count context.vdso',
    'vm_area_struct': 'vm_start vm_end vm_flags vm_file vm_pgoff vm_mm',
    'file': 'f_path f_inode f_mapping',
    'inode': 'i_ino i_sb i_size i_nlink',
    'page': 'flags mapping _mapcount compound_head',
})

PTE_PRESENT = 1 << 0
PTE_RW = 1 << 1
PTE_USER = 1 << 2
PTE_PS = 1 << 7
PTE_ADDR_MASK = 0x000FFFFFFFFFF000

VM_READ = 0x1
VM_WRITE = 0x2
VM_EXEC = 0x4
VM_SHARED = 0x8

PAGE_MAPPING_ANON = 0x1
MAX_VMAS = 65536
MAX_PAGES_PER_VMA = 16384
MAX_COMPARED_PAGES = 16384
MAX_CHANGED_RANGES_PER_PAGE = 64
MAX_ANON_EXEC_PAGES = 16384


class CodeTamperingDetector:
    def __init__(self, reader, base_layout, rel_layout, core_index: CoreIndex | None = None, limits=None):
        self.limits = dict(CODE_LIMITS, **(limits or {}))
        self.r = reader
        self.base = base_layout
        self.rel = rel_layout
        self.core_index = core_index
        self.issues = Issues()
        self.vmemmap_base = self.r.uint(self.r.symbol('vmemmap_base'))
        self.page_size = self.rel.sizes['page']

    def get_struct_page(self, phys_addr):
        pfn = phys_addr >> 12
        return self.vmemmap_base + (pfn * self.page_size)

    def head_page(self, page):
        head = self.r.value(page, 'page', 'compound_head')
        return head - 1 if head & 1 else page

    def is_page_anonymous(self, phys_addr):
        page_addr = self.head_page(self.get_struct_page(phys_addr))
        mapping = self.r.value(page_addr, 'page', 'mapping')
        return (mapping & PAGE_MAPPING_ANON) != 0

    def walk_page_table(self, pgd_phys, vaddr):
        curr_table_phys = pgd_phys
        writable = True
        shifts = (48, 39, 30, 21, 12) if self.r.base.la57 else (39, 30, 21, 12)
        for shift in shifts:
            idx = (vaddr >> shift) & 0x1FF
            entry_phys = curr_table_phys + (idx * 8)
            raw = self.r.memory.read(entry_phys, 8)
            entry = struct.unpack('<Q', raw)[0]
            if not (entry & PTE_PRESENT):
                return None, None
            if not (entry & PTE_USER):
                raise AnalysisError(f'Non-user page table entry at shift {shift} for {hex(vaddr)}')
            writable = writable and bool(entry & PTE_RW)
            if shift == 12 or (shift in (30, 21) and (entry & PTE_PS)):
                page_mask = (1 << shift) - 1
                phys_base = entry & PTE_ADDR_MASK & ~page_mask
                return phys_base | (vaddr & page_mask), writable
            curr_table_phys = entry & PTE_ADDR_MASK
        return None, None

    def walk_vmas(self, mm_addr):
        expected = self.r.value(mm_addr, 'mm_struct', 'map_count')
        if not 0 <= expected <= MAX_VMAS:
            raise AnalysisError(f'Invalid mm_struct.map_count {expected}')
        vmas = []
        seen = set()
        for start, last, entry in walk_vma_ranges(self.r, self.rel, mm_addr, limit=MAX_VMAS, report_error=lambda error, entry: self.issues.issue('vma_branch', error, entry=hex(entry))):
            try:
                if entry in seen:
                    raise AnalysisError('Duplicate VMA pointer in Maple tree')
                seen.add(entry)
                if self.r.value(entry, 'vm_area_struct', 'vm_mm') != mm_addr:
                    raise AnalysisError('VMA vm_mm backlink mismatch')
                vma_start = self.r.value(entry, 'vm_area_struct', 'vm_start')
                vma_end = self.r.value(entry, 'vm_area_struct', 'vm_end')
                if vma_start != start or vma_end != last + 1 or vma_end <= vma_start:
                    raise AnalysisError('VMA range disagrees with Maple tree slot')
                vmas.append(entry)
            except AnalysisError as error:
                self.issues.issue('vma_metadata', error, entry=hex(entry))
        if len(vmas) != expected:
            self.issues.issue('vma_walk', f'Observed {len(vmas)} VMAs for map_count={expected}', mm_address=hex(mm_addr))
        return vmas

    def compare_with_file_cache(self, vma_start, vm_file, vm_pgoff, vaddr, phys_addr, core_entry=None):
        file_page_index = vm_pgoff + ((vaddr - vma_start) >> 12)
        result = {
            'file_offset': file_page_index * 4096,
            'file_page_index': file_page_index,
            'status': 'unavailable',
        }
        process_page = None
        memory_source = None
        try:
            if phys_addr is None:
                raise AnalysisError('Kernel page translation unavailable')
            process_page = self.r.memory.read(phys_addr, 4096)
            range_start, _, file_offset = self.r.memory.locate(phys_addr)
            memory_source = {
                'source': 'resident_process_page',
                'physical_address': hex(phys_addr) if phys_addr is not None else None,
                'dump_file_offset': file_offset + phys_addr - range_start,
                'sha256': hashlib.sha256(process_page).hexdigest(),
            }
        except AnalysisError as error:
            if core_entry is not None:
                try:
                    core_bytes, core_meta = core_entry.open_core().read_contiguous_prefix(vaddr, 4096)
                    if len(core_bytes) == 4096:
                        process_page = core_bytes
                        memory_source = {
                            **core_entry.provenance(),
                            'core_file_offset': core_meta['extents'][0]['core_file_offset'],
                            'sha256': hashlib.sha256(process_page).hexdigest(),
                            'kernel_page_miss_reason': str(error),
                        }
                except Exception as core_exc:
                    self.issues.issue('core_fallback', core_exc, virtual_address=hex(vaddr))
            if process_page is None:
                result['error'] = f'Process page unavailable: {error}'
                self.issues.issue('process_page_read', error, virtual_address=hex(vaddr), physical_address=hex(phys_addr) if phys_addr is not None else None)
                return result, None, None

        try:
            inode = self.r.value(vm_file, 'file', 'f_inode')
            mapping = self.r.value(vm_file, 'file', 'f_mapping')
            if not inode or not mapping:
                raise AnalysisError('Null file inode or mapping')
            cache_bytes, cache_source = cache_page(self.r, self.rel, mapping, inode, file_page_index)
        except AnalysisError as error:
            result['error'] = f'File cache baseline unavailable: {error}'
            self.issues.issue('file_cache_baseline', error, virtual_address=hex(vaddr), file_offset=file_page_index * 4096)
            return result, memory_source, None

        ranges = []
        changed_bytes = 0
        omitted_ranges = 0
        idx = 0
        while idx < 4096:
            if process_page[idx] == cache_bytes[idx]:
                idx += 1
                continue
            start = idx
            while idx < 4096 and process_page[idx] != cache_bytes[idx]:
                idx += 1
            changed_bytes += idx - start
            if len(ranges) < MAX_CHANGED_RANGES_PER_PAGE:
                ranges.append({
                    'start': start,
                    'end': idx,
                    'virtual_start': hex(vaddr + start),
                    'file_offset': file_page_index * 4096 + start,
                    'memory_hex': process_page[start:min(idx, start + 64)].hex(),
                    'cache_hex': cache_bytes[start:min(idx, start + 64)].hex(),
                })
            else:
                omitted_ranges += 1
        result.update({
            'status': 'different_from_captured_cache' if changed_bytes else 'same_as_captured_cache',
            'changed_bytes': changed_bytes,
            'changed_range_count': len(ranges) + omitted_ranges,
            'changed_ranges': ranges,
            'omitted_changed_ranges': omitted_ranges,
            'cache_source': cache_source,
            'baseline_semantics': 'captured_file_page_cache_not_trusted_external_binary',
            'comparison_time_relation': 'separate_core_and_kernel_collections' if memory_source.get('source') == 'poddump_core' else 'same_nonatomic_kernel_collection',
        })
        return result, memory_source, cache_source

    def inspect_anonymous_exec_vma(self, vma_start, vma_end, vm_flags, pgd_phys, core_entry=None):
        is_read = bool(vm_flags & VM_READ)
        is_write = bool(vm_flags & VM_WRITE)
        perms = f"{'r' if is_read else '-'}{'w' if is_write else '-'}{'x'}"
        page_count = (vma_end - vma_start) >> 12
        capped = min(page_count, self.limits["max_pages_per_vma"])
        vma_page_limit_reached = page_count > self.limits["max_pages_per_vma"]
        if page_count > self.limits["max_pages_per_vma"]:
            self.issues.issue('anon_vma_page_limit', f'Capped anonymous exec VMA scan at {self.limits["max_pages_per_vma"]} of {page_count} pages',
                              vma_start=hex(vma_start), vma_end=hex(vma_end))
        present_pages = 0
        nonpresent_pages = 0
        writable_pte_pages = 0
        elf_header_pages = []
        sample_pages = []
        sample_limit_reached = False
        for idx in range(capped):
            vaddr = vma_start + (idx << 12)
            try:
                phys_addr, pte_writable = self.walk_page_table(pgd_phys, vaddr)
            except AnalysisError as error:
                self.issues.issue('page_table_walk', error, virtual_address=hex(vaddr))
                phys_addr, pte_writable = None, None
            if phys_addr is None:
                nonpresent_pages += 1
                if core_entry is None:
                    continue
            else:
                present_pages += 1
            if pte_writable:
                writable_pte_pages += 1
            if len(sample_pages) >= self.limits["max_anon_exec_pages"]:
                if not sample_limit_reached:
                    self.issues.issue('anon_exec_sample_limit',
                                      f'Only the first {self.limits["max_anon_exec_pages"]} present pages were sampled',
                                      vma_start=hex(vma_start), vma_end=hex(vma_end))
                    sample_limit_reached = True
                continue
            raw_page = None
            source_info = None
            try:
                if phys_addr is None:
                    raise AnalysisError('Kernel page translation unavailable')
                raw_page = self.r.memory.read(phys_addr, 4096)
                range_start, _, file_offset = self.r.memory.locate(phys_addr)
                source_info = {
                    'source': 'resident_process_page',
                    'physical_address': hex(phys_addr) if phys_addr is not None else None,
                    'dump_file_offset': file_offset + phys_addr - range_start,
                    'sha256': hashlib.sha256(raw_page).hexdigest(),
                }
            except AnalysisError as error:
                self.issues.issue('anonymous_page_read', error, virtual_address=hex(vaddr))
                if core_entry is not None:
                    try:
                        core_bytes, core_meta = core_entry.open_core().read_contiguous_prefix(vaddr, 4096)
                        if core_bytes:
                            raw_page = core_bytes
                            source_info = {
                                **core_entry.provenance(),
                                'core_file_offset': core_meta['extents'][0]['core_file_offset'],
                                'sha256': hashlib.sha256(raw_page).hexdigest(),
                                'kernel_page_miss_reason': str(error),
                            }
                    except Exception as core_exc:
                        self.issues.issue('core_fallback', core_exc, virtual_address=hex(vaddr))
            has_elf = bool(raw_page and raw_page[:4] == b'\x7fELF')
            if has_elf:
                elf_header_pages.append(hex(vaddr))
            sample_pages.append({
                'virtual_address': hex(vaddr),
                'virtual_end': hex(vaddr + 4096),
                'physical_address': hex(phys_addr) if phys_addr is not None else None,
                'pte_writable': pte_writable,
                'has_elf_magic': has_elf,
                'preview_hex': raw_page[:64].hex() if raw_page else None,
                'memory_source': source_info,
            })
        return {
            'vma_start': hex(vma_start),
            'vma_end': hex(vma_end),
            'size_bytes': vma_end - vma_start,
            'permissions': f'{perms}p',
            'is_rwx_vma': is_write,
            'present_pages': present_pages,
            'nonpresent_pages': nonpresent_pages,
            'pages_examined': capped,
            'vma_page_limit_reached': vma_page_limit_reached,
            'sampled_pages': len(sample_pages),
            'sample_limit_reached': sample_limit_reached,
            'writable_pte_pages': writable_pte_pages,
            'elf_header_pages': elf_header_pages,
            'sample_pages': sample_pages,
        }

    def analyze_process(self, task_addr, pid):
        groups = address_space_groups(self.r, self.rel, task_addr, pid, self.issues,
                                      limit=self.limits['max_threads'])
        self.compared_pages = 0
        results = []
        for mm, owners in groups.items():
            representative = owners[0][0]
            try:
                result = self._analyze_address_space(representative, pid,
                                                     allow_core=any(task == task_addr for task, _ in owners))
            except AnalysisError as error:
                self.issues.issue('address_space', error, mm_address=hex(mm))
                result = {'mm_address': hex(mm) if mm else None, 'status': 'unavailable',
                          'analysis_complete': False}
            result['thread_owners'] = [{'task_address': hex(task), 'tid': tid} for task, tid in owners]
            results.append(result)
        primary = dict(results[0]) if results else {'status': 'unavailable'}
        primary.update(pid=pid, task_address=hex(task_addr), address_spaces=results,
                       summary_scope='all_observed_thread_address_spaces')
        for name in ('tampered_regions', 'anonymous_exec_regions', 'suspicious_exec_files'):
            primary[name] = [{**region, 'mm_address': result.get('mm_address'),
                              'thread_owners': result['thread_owners']}
                             for result in results for region in result.get(name, [])]
        if any(result.get('status') == 'CODE_DIFFERS_FROM_CAPTURED_FILE_CACHE' for result in results):
            primary['status'] = 'CODE_DIFFERS_FROM_CAPTURED_FILE_CACHE'
        elif any(result.get('status') == 'ANONYMOUS_EXECUTABLE_MEMORY_OBSERVED' for result in results):
            primary['status'] = 'ANONYMOUS_EXECUTABLE_MEMORY_OBSERVED'
        primary['analysis_complete'] = bool(results) and all(result.get('analysis_complete') for result in results) and self.issues.error_count == 0
        if not primary['analysis_complete'] and primary.get('status') in ('no_mm', 'NO_ANOMALOUS_EXEC_PAGES_OBSERVED'):
            primary['status'] = 'CANDIDATE_PAGE_COMPARISON_INCOMPLETE'
        primary.update(error_count=self.issues.error_count, errors=self.issues.errors)
        return primary

    def _analyze_address_space(self, task_addr, pid, *, allow_core=True):
        comm = self.r.base.comm(task_addr)
        mm_addr = self.r.value(task_addr, 'task_struct', 'mm')
        if not mm_addr:
            return {'pid': pid, 'comm': comm, 'task_address': hex(task_addr), 'status': 'no_mm', 'tampered_regions': [],
                    'anonymous_exec_regions': [], 'suspicious_exec_files': [],
                    'analysis_complete': True, 'error_count': 0, 'errors': []}

        core_entry = None
        if self.core_index is not None and allow_core:
            start_boottime = None
            if self.base.has('task_struct', 'start_boottime'):
                try:
                    start_boottime = self.r.base.u64(task_addr + self.base.off('task_struct', 'start_boottime'))
                except AnalysisError as error:
                    self.issues.issue('core_process_identity', error, pid=pid, task_address=hex(task_addr))
            core_entry, _ = self.core_index.match_process(pid, start_boottime)

        pgd_virt = self.r.value(mm_addr, 'mm_struct', 'pgd')
        pgd_phys = self.r.base.translate_kernel(pgd_virt)
        vdso_addr = 0
        if self.rel.has('mm_struct', 'context.vdso'):
            try:
                vdso_addr = self.r.value(mm_addr, 'mm_struct', 'context.vdso')
            except AnalysisError as error:
                self.issues.issue('vdso_address', error, pid=pid, mm_address=hex(mm_addr))
                vdso_addr = 0

        vmas = self.walk_vmas(mm_addr)
        tampered_regions = []
        anonymous_exec_regions = []
        suspicious_exec_files = []

        for vma in vmas:
            try:
                vma_start = self.r.value(vma, 'vm_area_struct', 'vm_start')
                vma_end = self.r.value(vma, 'vm_area_struct', 'vm_end')
                vm_flags = self.r.value(vma, 'vm_area_struct', 'vm_flags')
                vm_file = self.r.value(vma, 'vm_area_struct', 'vm_file')
                vm_pgoff = self.r.value(vma, 'vm_area_struct', 'vm_pgoff')
                if not 0 <= vma_start < vma_end <= 1 << 56:
                    raise AnalysisError('Invalid executable VMA bounds')
            except AnalysisError as error:
                self.issues.issue('vma_fields', error, vma_address=hex(vma))
                continue

            is_exec = bool(vm_flags & VM_EXEC)
            if not is_exec:
                continue

            if not vm_file:
                # Exclude kernel-mapped special VMAs such as [vdso]
                if vdso_addr and vma_start == vdso_addr:
                    continue
                anon_info = self.inspect_anonymous_exec_vma(vma_start, vma_end, vm_flags, pgd_phys, core_entry)
                anonymous_exec_regions.append(anon_info)
                continue

            is_write = bool(vm_flags & VM_WRITE)
            is_read = bool(vm_flags & VM_READ)
            is_shared = bool(vm_flags & VM_SHARED)

            try:
                file_path = path_name(self.r, self.rel, vm_file + self.rel.off('file', 'f_path')) or '<unknown>'
            except AnalysisError as error:
                file_path = '<unreadable_path>'
                self.issues.issue('vma_file_path', error, vma_address=hex(vma), file_address=hex(vm_file))

            unlinked = None
            try:
                inode = self.r.value(vm_file, 'file', 'f_inode')
                if not inode:
                    raise AnalysisError('Mapped file has no readable inode identity')
                unlinked = self.r.value(inode, 'inode', 'i_nlink') == 0
            except AnalysisError as error:
                self.issues.issue('executable_link_count', error, file_address=hex(vm_file))
            if unlinked or file_path.startswith(('/memfd:', '/dev/shm/', '/tmp/', '/var/tmp/')):
                suspicious_exec_files.append({
                    'vma_start': hex(vma_start),
                    'vma_end': hex(vma_end),
                    'file_path': file_path,
                    'unlinked': unlinked,
                    'reason': 'memfd_exec' if file_path.startswith('/memfd:') else (
                        'unlinked_exec_binary' if unlinked else 'world_writable_or_tmpfs_exec_path'),
                })

            anomalous_pages = []
            nonpresent_pages = 0
            page_count = (vma_end - vma_start) >> 12
            if page_count > self.limits["max_pages_per_vma"]:
                self.issues.issue('vma_page_limit', f'Capped VMA page scan at {self.limits["max_pages_per_vma"]} of {page_count} pages',
                                  vma_start=hex(vma_start), vma_end=hex(vma_end))
                vma_end = vma_start + (self.limits["max_pages_per_vma"] << 12)
            for vaddr in range(vma_start, vma_end, 4096):
                try:
                    phys_addr, pte_writable = self.walk_page_table(pgd_phys, vaddr)
                    if phys_addr is None:
                        nonpresent_pages += 1
                except AnalysisError as error:
                    self.issues.issue('page_table_walk', error, virtual_address=hex(vaddr))
                    phys_addr, pte_writable = None, None
                is_anon_cow = None
                if phys_addr is not None:
                    try:
                        is_anon_cow = self.is_page_anonymous(phys_addr)
                    except AnalysisError as error:
                        self.issues.issue('page_classification', error, virtual_address=hex(vaddr),
                                          physical_address=hex(phys_addr))

                if is_anon_cow or pte_writable or (phys_addr is not None and is_anon_cow is None) or (phys_addr is None and core_entry is not None):
                    page_record = {
                        'virtual_address': hex(vaddr),
                        'virtual_end': hex(vaddr + 4096),
                        'physical_address': hex(phys_addr) if phys_addr is not None else None,
                        'offset_in_file': hex((vm_pgoff << 12) + (vaddr - vma_start)),
                        'is_anonymous_copy_on_write': is_anon_cow,
                        'pte_writable': pte_writable,
                    }
                    if self.compared_pages < self.limits["max_compared_pages"]:
                        self.compared_pages += 1
                        comparison, memory_source, cache_source = self.compare_with_file_cache(
                            vma_start, vm_file, vm_pgoff, vaddr, phys_addr, core_entry)
                        page_record['comparison'] = comparison
                        if memory_source:
                            page_record['memory_source'] = memory_source
                        if cache_source:
                            page_record['cache_source'] = cache_source
                    else:
                        page_record['comparison'] = {'status': 'skipped_limit', 'limit': self.limits["max_compared_pages"]}
                        self.issues.issue('page_comparison_limit', 'Reached compared page cap', virtual_address=hex(vaddr))
                    anomalous_pages.append(page_record)

            if anomalous_pages or is_write:
                perms = f"{'r' if is_read else '-'}{'w' if is_write else '-'}{'x' if is_exec else '-'}{'s' if is_shared else 'p'}"
                diff_pages = [p for p in anomalous_pages if p.get('comparison', {}).get('status') in ('different_from_captured_cache', 'different')]
                same_pages = [p for p in anomalous_pages if p.get('comparison', {}).get('status') in ('same_as_captured_cache', 'identical')]
                unresolved_pages = [p for p in anomalous_pages if p.get('comparison', {}).get('status') not in ('different_from_captured_cache', 'different', 'same_as_captured_cache', 'identical')]
                tampered_regions.append({
                    'vma_start': hex(vma_start),
                    'vma_end': hex(vma_end),
                    'permissions': perms,
                    'file_path': file_path,
                    'is_rwx_vma': is_write and is_exec,
                    'vma_writable_wx_violation': is_write and is_exec,
                    'nonpresent_pages': nonpresent_pages,
                    'anomalous_pages_count': len(anomalous_pages),
                    'byte_different_pages_count': len(diff_pages),
                    'byte_identical_pages_count': len(same_pages),
                    'comparison_unresolved_pages_count': len(unresolved_pages),
                    'anomalous_pages': anomalous_pages,
                })

        diff_total = sum(r['byte_different_pages_count'] for r in tampered_regions)
        unresolved_total = sum(r['comparison_unresolved_pages_count'] for r in tampered_regions)
        anon_present_total = sum(r['present_pages'] for r in anonymous_exec_regions)
        status = 'CODE_DIFFERS_FROM_CAPTURED_FILE_CACHE' if diff_total else (
            'ANONYMOUS_EXECUTABLE_MEMORY_OBSERVED' if anon_present_total else (
            'CANDIDATE_PAGE_COMPARISON_INCOMPLETE' if unresolved_total or self.issues.error_count else (
            'WRITABLE_OR_COW_EXEC_PAGES_MATCH_FILE_CACHE' if tampered_regions else 'NO_ANOMALOUS_EXEC_PAGES_OBSERVED')))
        return {
            'pid': pid,
            'comm': comm,
            'task_address': hex(task_addr),
            'mm_address': hex(mm_addr),
            'status': status,
            'analysis_complete': self.issues.error_count == 0 and unresolved_total == 0,
            'tampered_regions': tampered_regions,
            'anonymous_exec_regions': anonymous_exec_regions,
            'suspicious_exec_files': suspicious_exec_files,
            'error_count': self.issues.error_count,
            'errors': self.issues.errors,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Detect Process Hollowing & Code Tampering via Kernel Page Tables')
    parser.add_argument('--case', type=Path, help='KernelDump directory')
    parser.add_argument('-s', '--symbols', type=Path, help='ISF file or directory')
    parser.add_argument('-f', '--dump', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--isf', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('-p', '--pid', required=True, type=int, help='Target Host PID')
    parser.add_argument('--core-dir', '--poddump', dest='core_dir', type=Path, action='append',
                        help='Optional PodDump directory, manifest.json, or .core file')
    parser.add_argument('--json', action='store_true', help='Output JSON to stdout')
    parser.add_argument('--output', type=Path, help='Output JSON path')
    add_limits(parser, CODE_LIMITS)
    args = parser.parse_args(argv)
    case = resolve_case_paths(case=args.case, symbols=args.symbols, dump=args.dump, isf=args.isf)

    lime, base_layout, rel_layout, reader = open_capture(case['dump'], case['isf'], REQUIRED_FIELDS)
    try:
        core_index = CoreIndex.from_paths(args.core_dir, case_dir=case.get('case')) if args.core_dir or case.get('case') else None
        detector = CodeTamperingDetector(reader, base_layout, rel_layout, core_index=core_index, limits=selected(args, CODE_LIMITS))
        task_addr = find_task(reader, base_layout, args.pid, detector.issues)
        if not task_addr:
            print(f'Error: PID {args.pid} not found in kernel task list.', file=sys.stderr)
            return 1

        result = detector.analyze_process(task_addr, args.pid)
        result['analysis_limits'] = detector.limits
        result['source'] = source_metadata(case['dump'], case['isf'], reader, __file__)
        output_str = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            write_text_new(args.output, output_str + '\n')
        else:
            print(output_str)
        return 0 if result['analysis_complete'] else 2
    finally:
        lime.close()


if __name__ == '__main__':
    raise SystemExit(main())
