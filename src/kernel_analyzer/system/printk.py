"""Kernel printk ringbuffer (dmesg) recovery across Linux 4.18 ~ 7.0 (lockless prb + legacy log_buf)."""
from __future__ import annotations
import argparse
import gzip
import json
import lzma
from pathlib import Path
import sys
from typing import Any

from kernel_analyzer.relations import process_identity as identity
from kernel_analyzer.relations.kernel_io import AnalysisError, FieldAccess, Reader, RelationLayout, file_identity

LAYOUT_VERSION = 2

DESC_SV_BITS = 64
DESC_FLAGS_SHIFT = DESC_SV_BITS - 2
DESC_FLAGS_MASK = 3 << DESC_FLAGS_SHIFT
DESC_ID_MASK = ~DESC_FLAGS_MASK & ((1 << 64) - 1)

LOG_LEVEL_NAMES = {
    0: 'EMERG',
    1: 'ALERT',
    2: 'CRIT',
    3: 'ERR',
    4: 'WARNING',
    5: 'NOTICE',
    6: 'INFO',
    7: 'DEBUG',
}

FIELDS = {
    'printk_ringbuffer': 'desc_ring text_data_ring',
    'prb_desc_ring': 'count_bits descs infos head_id.counter tail_id.counter',
    'prb_data_ring': 'size_bits data',
    'prb_desc': 'state_var.counter text_blk_lpos.begin text_blk_lpos.next',
    'printk_info': 'seq ts_nsec text_len facility flags level caller_id dev_info.subsystem dev_info.device',
    'printk_log': 'ts_nsec len text_len dict_len facility level',
    'log': 'ts_nsec len text_len dict_len facility level',
}

SYMBOLS = ('prb', 'log_buf', 'log_buf_len', 'log_first_idx', 'log_next_idx')


def _is_kvaddr(addr: int | None) -> bool:
    return bool(addr and addr >= 0xFFFF000000000000 and addr != 0xFFFFFFFFFFFFFFFF)


def _decode_caller_id(caller_id: int) -> str:
    if caller_id & 0x80000000:
        return f'CPU{caller_id & ~0x80000000}'
    return f'T{caller_id}'


def _classify_alert(msg: str, subsys: str = '') -> list[str]:
    lower = msg.lower()
    categories = []
    if any(k in lower for k in ('out of memory', 'oom-kill', 'killed process', 'oom_reaper')):
        categories.append('oom_kill')
    if any(k in lower for k in ('segfault at', 'general protection fault', 'traps:', 'invalid opcode')):
        categories.append('crash_or_fault')
    if any(k in lower for k in ('kernel panic', 'oops:', 'bug:', 'call trace:', 'rip:')):
        categories.append('kernel_oops_or_bug')
    if any(k in lower for k in ('tainted', 'insmod', 'modprobe', 'bpf', 'kretprobe', 'kprobe', 'ftrace')):
        categories.append('module_or_trace')
    if any(k in lower for k in ('audit:', 'apparmor', 'selinux', 'seccomp', 'promiscuous mode')):
        categories.append('security_or_audit')
    if any(k in lower for k in ('docker', 'containerd', 'veth', 'cali', 'flannel', 'cni', 'kube', 'overlayfs')):
        categories.append('container_or_k8s')
    return categories


class PrintkLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': file_identity(path), 'printk_layout': LAYOUT_VERSION}
        data = cache.get('printk_isf', key) if cache else None
        if data:
            return compiler(data), True
        opener = lzma.open if path.suffix == '.xz' else gzip.open if path.suffix == '.gz' else open
        with opener(path, 'rb') as stream:
            raw = json.load(stream)
        result = compiler.compile(raw, FIELDS, SYMBOLS)
        if cache:
            cache.put('printk_isf', key, result.data)
        return result, False


class PrintkAnalyzer:
    """Extracts kernel dmesg records and forensic alerts from lockless prb or legacy log_buf."""

    def __init__(self, reader, layout, max_records: int = 8192):
        self.r = reader
        self.l = layout
        self.a = FieldAccess(reader, layout)
        self.max_records = max_records

    def _read_lockless_prb(self, prb_sym: int) -> dict[str, Any] | None:
        if not (
            self.l.has('printk_ringbuffer', 'desc_ring') and
            self.l.has('printk_ringbuffer', 'text_data_ring') and
            self.l.has('prb_desc_ring', 'count_bits') and
            self.l.has('prb_data_ring', 'size_bits')
        ):
            return None

        try:
            prb_addr = prb_sym
            desc_ring = prb_addr + self.l.off('printk_ringbuffer', 'desc_ring')
            count_bits = self.a.value(desc_ring, 'prb_desc_ring', 'count_bits')
            if not (4 <= count_bits <= 24):
                deref = self.r.uint(prb_sym, 8)
                if _is_kvaddr(deref):
                    prb_addr = deref
                    desc_ring = prb_addr + self.l.off('printk_ringbuffer', 'desc_ring')
                    count_bits = self.a.value(desc_ring, 'prb_desc_ring', 'count_bits')
            if not (4 <= count_bits <= 24):
                return None

            text_ring = prb_addr + self.l.off('printk_ringbuffer', 'text_data_ring')
            descs_ptr = self.a.value(desc_ring, 'prb_desc_ring', 'descs')
            infos_ptr = self.a.value(desc_ring, 'prb_desc_ring', 'infos')
            head_id = self.a.value(desc_ring, 'prb_desc_ring', 'head_id.counter')
            tail_id = self.a.value(desc_ring, 'prb_desc_ring', 'tail_id.counter')
            size_bits = self.a.value(text_ring, 'prb_data_ring', 'size_bits')
            data_ptr = self.a.value(text_ring, 'prb_data_ring', 'data')
        except AnalysisError:
            return None

        if not (_is_kvaddr(descs_ptr) and _is_kvaddr(infos_ptr) and _is_kvaddr(data_ptr) and 8 <= size_bits <= 30):
            return None

        desc_count = 1 << count_bits
        data_size = 1 << size_bits
        data_mask = data_size - 1
        desc_sz = self.l.sizes.get('prb_desc', 24)
        info_sz = self.l.sizes.get('printk_info', 88)

        records = []
        for idx in range(min(desc_count, self.max_records)):
            d_addr = descs_ptr + idx * desc_sz
            i_addr = infos_ptr + idx * info_sz
            try:
                sv = self.a.value(d_addr, 'prb_desc', 'state_var.counter')
                begin = self.a.value(d_addr, 'prb_desc', 'text_blk_lpos.begin')
                nxt = self.a.value(d_addr, 'prb_desc', 'text_blk_lpos.next')
            except AnalysisError:
                continue

            state_val = (sv >> DESC_FLAGS_SHIFT) & 3
            desc_id = sv & DESC_ID_MASK
            if state_val not in (1, 2):
                continue
            if (begin & 1) and (nxt & 1):
                continue

            try:
                seq = self.a.value(i_addr, 'printk_info', 'seq')
                ts_nsec = self.a.value(i_addr, 'printk_info', 'ts_nsec')
                text_len = self.a.value(i_addr, 'printk_info', 'text_len')
                facility = self.a.value(i_addr, 'printk_info', 'facility') if self.l.has('printk_info', 'facility') else 0
                caller_id = self.a.value(i_addr, 'printk_info', 'caller_id') if self.l.has('printk_info', 'caller_id') else 0
                level_raw = self.a.value(i_addr, 'printk_info', 'level') if self.l.has('printk_info', 'level') else 6
                level = level_raw & 0x7 if isinstance(level_raw, int) else 6
                subsys = (
                    self.r.cstring(i_addr + self.l.off('printk_info', 'dev_info.subsystem'), 16).decode('utf-8', errors='replace')
                    if self.l.has('printk_info', 'dev_info.subsystem')
                    else ''
                )
                device = (
                    self.r.cstring(i_addr + self.l.off('printk_info', 'dev_info.device'), 48).decode('utf-8', errors='replace')
                    if self.l.has('printk_info', 'dev_info.device')
                    else ''
                )
            except AnalysisError:
                continue

            pos_begin = begin & data_mask
            pos_next = nxt & data_mask
            if pos_begin > pos_next:
                pos_begin = 0
            text_start = pos_begin + 8
            if text_start + text_len > data_size or text_len > 4096:
                continue

            try:
                raw_text = self.r.read(data_ptr + text_start, text_len)
                msg = raw_text.decode('utf-8', errors='replace').rstrip('\x00\n')
            except AnalysisError:
                continue

            alerts = _classify_alert(msg, subsys)
            records.append({
                'seq': seq,
                'desc_id': desc_id,
                'ts_nsec': ts_nsec,
                'ts_sec': round(ts_nsec / 1e9, 6),
                'level': level,
                'level_name': LOG_LEVEL_NAMES.get(level, f'LVL{level}'),
                'facility': facility,
                'caller': _decode_caller_id(caller_id),
                'subsystem': subsys or None,
                'device': device or None,
                'message': msg,
                **({'alert_categories': alerts} if alerts else {}),
            })

        records.sort(key=lambda r: (r['seq'], r['ts_nsec']))
        alerts_only = [r for r in records if r.get('alert_categories') or r['level'] <= 4]
        return {
            'status': 'analyzed',
            'format': 'printk_ringbuffer_lockless',
            'prb_address': hex(prb_addr),
            'descriptor_capacity': desc_count,
            'text_ring_bytes': data_size,
            'head_id': hex(head_id),
            'tail_id': hex(tail_id),
            'recovered_records_count': len(records),
            'forensic_alerts_count': len(alerts_only),
            'forensic_alerts': alerts_only,
            'records': records,
        }

    def _read_legacy_log_buf(self) -> dict[str, Any] | None:
        if 'log_buf' not in self.l.symbols or 'log_buf_len' not in self.l.symbols:
            return None
        struct_name = 'printk_log' if 'printk_log' in self.l.sizes else ('log' if 'log' in self.l.sizes else None)
        if not struct_name:
            return None

        try:
            buf_ptr = self.r.uint(self.a.symbol('log_buf'), 8)
            buf_len = self.r.uint(self.a.symbol('log_buf_len'), 4)
            first_idx = self.r.uint(self.a.symbol('log_first_idx'), 4) if 'log_first_idx' in self.l.symbols else 0
            next_idx = self.r.uint(self.a.symbol('log_next_idx'), 4) if 'log_next_idx' in self.l.symbols else buf_len
        except AnalysisError:
            return None

        if not _is_kvaddr(buf_ptr) or buf_len <= 0 or buf_len > (64 << 20):
            return None

        hdr_sz = self.l.sizes[struct_name]
        records = []
        offset = first_idx if first_idx < buf_len else 0
        steps = 0
        seq = 0
        while offset + hdr_sz <= buf_len and steps < self.max_records:
            steps += 1
            rec_addr = buf_ptr + offset
            try:
                rec_len = self.a.value(rec_addr, struct_name, 'len')
                text_len = self.a.value(rec_addr, struct_name, 'text_len')
                ts_nsec = self.a.value(rec_addr, struct_name, 'ts_nsec')
                level_raw = self.a.value(rec_addr, struct_name, 'level') if self.l.has(struct_name, 'level') else 6
            except AnalysisError:
                break
            if rec_len == 0:
                if offset >= first_idx and next_idx < first_idx:
                    offset = 0
                    continue
                break
            if rec_len < hdr_sz or offset + rec_len > buf_len or text_len > rec_len - hdr_sz:
                break
            try:
                raw_text = self.r.read(rec_addr + hdr_sz, text_len)
                msg = raw_text.decode('utf-8', errors='replace').rstrip('\x00\n')
            except AnalysisError:
                break
            level = level_raw & 0x7 if isinstance(level_raw, int) else 6
            alerts = _classify_alert(msg)
            records.append({
                'seq': seq,
                'ts_nsec': ts_nsec,
                'ts_sec': round(ts_nsec / 1e9, 6),
                'level': level,
                'level_name': LOG_LEVEL_NAMES.get(level, f'LVL{level}'),
                'message': msg,
                **({'alert_categories': alerts} if alerts else {}),
            })
            seq += 1
            offset += rec_len
            if offset == next_idx:
                break

        alerts_only = [r for r in records if r.get('alert_categories') or r['level'] <= 4]
        return {
            'status': 'analyzed',
            'format': f'legacy_{struct_name}',
            'log_buf_address': hex(buf_ptr),
            'log_buf_len': buf_len,
            'recovered_records_count': len(records),
            'forensic_alerts_count': len(alerts_only),
            'forensic_alerts': alerts_only,
            'records': records,
        }

    def run(self) -> dict[str, Any]:
        if 'prb' in self.l.symbols:
            res = self._read_lockless_prb(self.a.symbol('prb'))
            if res is not None:
                return res
        res = self._read_legacy_log_buf()
        if res is not None:
            return res
        return {
            'status': 'unsupported',
            'recovered_records_count': 0,
            'forensic_alerts_count': 0,
            'forensic_alerts': [],
            'records': [],
            'errors': ['Neither lockless prb nor legacy log_buf could be decoded'],
        }


def extract_printk_logs(dump_path: Path, symbols_path: Path, cache_dir: Path | None = None, max_records: int = 8192) -> dict:
    dump = Path(dump_path).resolve()
    cache = identity.Cache(Path(cache_dir) if cache_dir else None)
    metadata, _, _ = identity.acquisition_metadata(dump, cache)
    isf = identity.choose_isf(Path(symbols_path).resolve(), metadata)
    base_layout, _ = identity.Layout.load(isf, cache)
    rel_layout, _ = RelationLayout.load(isf, cache)
    printk_layout, _ = PrintkLayout.load(isf, cache, RelationLayout)
    memory = identity.SparseLime(dump)
    try:
        kernel, _ = identity.bootstrap(memory, base_layout, cache, {
            'dump': identity.file_identity(dump),
            'isf': identity.file_identity(isf),
        })
        reader = Reader(kernel, rel_layout)
        return PrintkAnalyzer(reader, printk_layout, max_records=max_records).run()
    finally:
        memory.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description='Recover kernel printk ringbuffer (dmesg) from a KernelDump image.')
    parser.add_argument('-f', '--file', type=Path, required=True, help='KernelDump LiME file')
    parser.add_argument('-s', '--symbols', type=Path, required=True, help='ISF path or directory')
    parser.add_argument('-o', '--output', type=Path, help='Output JSON path (default stdout)')
    parser.add_argument('--cache-dir', type=Path, help='Optional ISF/bootstrap cache directory')
    parser.add_argument('--max-records', type=int, default=8192)
    args = parser.parse_args(argv)
    try:
        result = extract_printk_logs(args.file, args.symbols, args.cache_dir, args.max_records)
        encoded = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(encoded, encoding='utf-8')
        else:
            print(encoded, end='')
        return 0 if result.get('status') == 'analyzed' else 2
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
