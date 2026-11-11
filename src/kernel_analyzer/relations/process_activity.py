"""Current kernel calls, arguments, stacks, waits and buffer links."""
from __future__ import annotations
from kernel_analyzer.common.isf import compile_isf
import base64
import gzip
import lzma
import json
from kernel_analyzer.relations import kernel_io as identity
import bisect
import struct
import copy
import time
from kernel_analyzer.relations.analysis_contracts import SYSCALLS, IO_REQUESTS, MappingSnapshot, StageResult, ActivityInputs
from kernel_analyzer.relations.syscall_catalog import syscall_wrapper, raw_argument_registers
from kernel_analyzer.relations.syscall_arguments import decode as decode_full_arguments, link_arguments, attach_regions, compile_user_layouts
from kernel_analyzer.relations.kernel_io import (AnalysisError, FieldAccess, ContentCapture, content_layout,
                       user_physical, page_physical, ContentBudget)


# ---- Current IO memory: contents at capture time, never a completion result ----

IO_CONTENT_FIELDS = {
    'mm_struct': 'pgd', 'iovec': 'iov_base iov_len',
    'user_msghdr': 'msg_iov msg_iovlen',
    'pipe_inode_info': 'head tail ring_size curbuf nrbufs buffers bufs tmp_page',
    'pipe_buffer': 'page offset len flags', 'page': '',
}


def _pipe_tmp_pages(reader, layout, address):
    if not layout.has('pipe_inode_info', 'tmp_page'):
        return set()
    desc = layout.field('pipe_inode_info', 'tmp_page')
    count = max(1, desc['size'] // 8)
    pages = set()
    for i in range(min(count, 8)):
        p = reader.uint(address + desc['offset'] + i * 8, 8)
        if p:
            pages.add(p)
    return pages


class IOContents:
    def __init__(self, reader, layout, budget):
        self.r, self.l, self.budget = reader, layout, budget
        self.a = FieldAccess(reader, layout)

    @staticmethod
    def layout(path, cache):
        return content_layout(path, cache, IO_CONTENT_FIELDS, ('vmemmap_base',), 'io_content_isf')

    def recover(self, thread):
        capture = ContentCapture(self.r, self.budget)
        args, number = thread['syscall_arguments'], thread['syscall']['number']
        direction, kind = IO_REQUESTS[number]
        out = {'tid': thread['tid'], 'syscall': number, 'fd': args.get('fd'),
               'mm_address': thread.get('syscall_mm_address'), 'direction': direction,
               'source': 'current_user_buffer', 'completed_bytes': None,
               'current_fd': copy.deepcopy(thread.get('wait_target')), 'vectors': []}
        try:
            # Native x86-64 user ABI only. Compat layouts must never inherit these sizes.
            if thread.get('saved_registers', {}).get('cs') != 0x33 or number & 0x40000000:
                raise AnalysisError('IO buffer recovery requires native x86-64 user ABI')
            mm = int(out['mm_address'], 16)
            translate = lambda address: user_physical(self.r, self.a, mm, address)

            def descriptor(address, typ, field):
                desc = self.l.field(typ, field)
                begin = len(capture.extents)
                capture.read(address + desc['offset'], desc['size'], translate=translate,
                             storage='io_descriptor', field=typ + '.' + field)
                extents = capture.extents[begin:]
                if sum(e['length'] for e in extents if e['status'] == 'recovered') != desc['size']:
                    raise AnalysisError('IO descriptor not completely collected')
                return int.from_bytes(b''.join(bytes.fromhex(e['data_hex']) for e in extents), 'little')

            if kind == 'direct':
                vectors = [(int(args['buffer_address'], 16), args['count'])]
            else:
                if kind == 'msghdr':
                    header = int(args['message_header_address'], 16)
                    base = descriptor(header, 'user_msghdr', 'msg_iov')
                    count = descriptor(header, 'user_msghdr', 'msg_iovlen')
                else:
                    base, count = int(args['iov_address'], 16), args['iov_count']
                if not 0 <= count <= min(1024, self.budget.nodes):
                    raise AnalysisError('IO vector count exceeds native UIO_MAXIOV/node limit')
                vectors = []
                for index in range(count):
                    address = base + index * self.l.sizes['iovec']
                    vectors.append((descriptor(address, 'iovec', 'iov_base'), descriptor(address, 'iovec', 'iov_len')))
            offset = 0
            for index, (address, length) in enumerate(vectors):
                if length < 0 or offset + length >= 1 << 63 or address + length > 1 << (56 if self.r.levels == 5 else 47):
                    raise AnalysisError('Invalid IO buffer range')
                out['vectors'].append({'index': index, 'address': hex(address), 'length': length, 'offset': offset})
                capture.read(address, length, offset, translate=translate, storage='user_buffer', vector_index=index)
                offset += length
            out['requested_bytes'] = offset
        except (AnalysisError, TypeError, ValueError) as exc:
            capture.errors.append(str(exc))
        out.update(capture.result())
        out['buffer_recovered_bytes'] = sum(e['length'] for e in capture.extents if e['status'] == 'recovered' and e.get('storage') == 'user_buffer')
        out['descriptor_recovered_bytes'] = capture.recovered - out['buffer_recovered_bytes']
        out['status'] = 'partial' if capture.errors or capture.limit_reached or any(e['status'] != 'recovered' for e in capture.extents) else 'read_current_memory'
        return out

    def pipe(self, address, files):
        capture = ContentCapture(self.r, self.budget)
        out = {'pipe_address': hex(address), 'file_addresses': sorted(files),
               'source': 'pipe_unread_and_residual_buffers', 'buffers': [], 'residual_slots': []}
        try:
            if self.l.has('pipe_inode_info', 'head') and self.l.has('pipe_inode_info', 'tail') and self.l.has('pipe_inode_info', 'ring_size'):
                head, tail, ring, bufs = (self.a.value(address, 'pipe_inode_info', f) for f in ('head', 'tail', 'ring_size', 'bufs'))
                width = self.l.field('pipe_inode_info', 'head')['size'] * 8
                count = (head - tail) & ((1 << width) - 1)
            elif self.l.has('pipe_inode_info', 'curbuf') and self.l.has('pipe_inode_info', 'nrbufs') and self.l.has('pipe_inode_info', 'buffers'):
                tail = self.a.value(address, 'pipe_inode_info', 'curbuf')
                count = self.a.value(address, 'pipe_inode_info', 'nrbufs')
                ring = self.a.value(address, 'pipe_inode_info', 'buffers')
                bufs = self.a.value(address, 'pipe_inode_info', 'bufs')
                head = (tail + count) & 0xffffffff
            else:
                raise AnalysisError('Unsupported pipe_inode_info ring fields in ISF')
            tmp_pages = _pipe_tmp_pages(self.r, self.l, address)
            out['tmp_page'] = hex(min(tmp_pages)) if tmp_pages else None
            if not ring or ring & (ring - 1) or count > min(ring, self.budget.nodes):
                raise AnalysisError('Pipe ring size/count limit or corruption')
            offset = 0
            active_slots = set()
            for index in range(count):
                slot_idx = (tail + index) & (ring - 1)
                active_slots.add(slot_idx)
                buf = bufs + slot_idx * self.l.sizes['pipe_buffer']
                page, start, length = (self.a.value(buf, 'pipe_buffer', f) for f in ('page', 'offset', 'len'))
                if start + length > 4096:
                    raise AnalysisError('Pipe buffer exceeds a page')
                out['buffers'].append({'slot_index': slot_idx, 'buffer_address': hex(buf), 'page_address': hex(page), 'offset': offset, 'length': length})
                capture.read(page_physical(self.r, self.a, page) + start, length, offset,
                             physical=True, storage='pipe_unread', slot_index=slot_idx,
                             buffer_address=hex(buf), page_address=hex(page))
                offset += length
            out['queued_bytes'] = offset
            residual_offset = 0
            for slot_idx in range(min(ring, self.budget.nodes)):
                buf = bufs + slot_idx * self.l.sizes['pipe_buffer']
                page, start, length = (self.a.value(buf, 'pipe_buffer', f) for f in ('page', 'offset', 'len'))
                if not page or start == 0 or start > 4096:
                    continue
                try:
                    pa = page_physical(self.r, self.a, page)
                except AnalysisError:
                    continue
                out['residual_slots'].append({
                    'slot_index': slot_idx, 'buffer_address': hex(buf), 'page_address': hex(page),
                    'in_active_window': slot_idx in active_slots, 'matches_tmp_page': page in tmp_pages,
                    'consumed_bytes': start, 'unread_length': length, 'residual_offset': residual_offset,
                })
                capture.read(pa, start, residual_offset, physical=True, storage='pipe_consumed_residual',
                             slot_index=slot_idx, buffer_address=hex(buf), page_address=hex(page),
                             matches_tmp_page=(page in tmp_pages))
                residual_offset += start
            out['consumed_residual_bytes'] = residual_offset
        except AnalysisError as exc:
            capture.errors.append(str(exc))
        out.update(capture.result())
        out['status'] = 'partial' if capture.errors or capture.limit_reached or any(e['status'] != 'recovered' for e in capture.extents) else 'read_in_pipe_scope'
        return out


# ---- System call arguments ----

SYSCALL_ARGUMENTS = {
    0: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64')),
    1: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64')),
    17: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
         ('file_offset', 'r10', 's64')),
    18: (('fd', 'di', 'u32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
         ('file_offset', 'r10', 's64')),
    19: (('fd', 'di', 'u64'), ('iov_address', 'si', 'pointer'), ('iov_count', 'dx', 'u64')),
    20: (('fd', 'di', 'u64'), ('iov_address', 'si', 'pointer'), ('iov_count', 'dx', 'u64')),
    42: (('fd', 'di', 's32'), ('sockaddr_address', 'si', 'pointer'), ('sockaddr_length', 'dx', 's32')),
    43: (('fd', 'di', 's32'), ('sockaddr_address', 'si', 'pointer'), ('sockaddr_length_address', 'dx', 'pointer')),
    288: (('fd', 'di', 's32'), ('sockaddr_address', 'si', 'pointer'),
          ('sockaddr_length_address', 'dx', 'pointer'), ('flags', 'r10', 's32')),
    44: (('fd', 'di', 's32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
         ('flags', 'r10', 'u32'), ('sockaddr_address', 'r8', 'pointer'), ('sockaddr_length', 'r9', 's32')),
    45: (('fd', 'di', 's32'), ('buffer_address', 'si', 'pointer'), ('count', 'dx', 'u64'),
         ('flags', 'r10', 'u32'), ('sockaddr_address', 'r8', 'pointer'), ('sockaddr_length_address', 'r9', 'pointer')),
    46: (('fd', 'di', 's32'), ('message_header_address', 'si', 'pointer'), ('flags', 'dx', 'u32')),
    47: (('fd', 'di', 's32'), ('message_header_address', 'si', 'pointer'), ('flags', 'dx', 'u32')),
    232: (('fd', 'di', 's32'), ('events_address', 'si', 'pointer'), ('max_events', 'dx', 's32'),
          ('timeout_ms', 'r10', 's32')),
    281: (('fd', 'di', 's32'), ('events_address', 'si', 'pointer'), ('max_events', 'dx', 's32'),
          ('timeout_ms', 'r10', 's32'), ('signal_mask_address', 'r8', 'pointer'), ('signal_set_size', 'r9', 'u64')),
    441: (('fd', 'di', 's32'), ('events_address', 'si', 'pointer'), ('max_events', 'dx', 's32'),
          ('timeout_address', 'r10', 'pointer'), ('signal_mask_address', 'r8', 'pointer'), ('signal_set_size', 'r9', 'u64')),
    2: (('path_address', 'di', 'pointer'), ('flags', 'si', 'u32'), ('mode', 'dx', 'u32')),
    85: (('path_address', 'di', 'pointer'), ('mode', 'si', 'u32')),
    257: (('directory_fd', 'di', 's32'), ('path_address', 'si', 'pointer'),
          ('flags', 'dx', 'u32'), ('mode', 'r10', 'u32')),
    437: (('directory_fd', 'di', 's32'), ('path_address', 'si', 'pointer'),
          ('open_how_address', 'dx', 'pointer'), ('open_how_size', 'r10', 'u64')),
    87: (('path_address', 'di', 'pointer'),),
    263: (('directory_fd', 'di', 's32'), ('path_address', 'si', 'pointer'), ('flags', 'dx', 'u32')),
    10: (('address', 'di', 'pointer'), ('length', 'si', 'u64'), ('protection', 'dx', 'u64')),
    329: (('address', 'di', 'pointer'), ('length', 'si', 'u64'),
          ('protection', 'dx', 'u64'), ('protection_key', 'r10', 's32')),
    11: (('address', 'di', 'pointer'), ('length', 'si', 'u64')),
    101: (('request', 'di', 'u64'), ('target_tid', 'si', 's32'),
          ('address', 'dx', 'pointer'), ('data', 'r10', 'pointer')),
    310: (('target_pid', 'di', 's32'), ('local_iov_address', 'si', 'pointer'),
          ('local_iov_count', 'dx', 'u64'), ('remote_iov_address', 'r10', 'pointer'),
          ('remote_iov_count', 'r8', 'u64'), ('flags', 'r9', 'u64')),
}

SYSCALL_ARGUMENTS[311] = SYSCALL_ARGUMENTS[310]

def syscall_path_matches(number, frames):
    """Allow known IO wrappers omitted by tail calls, with an exact dispatch suffix.

    Merely finding vfs_read/pipe_read anywhere is insufficient: these helpers
    also service other syscalls and kernel work. Keep the full user-register
    boundary requirement in thread(), and reject a conflicting visible wrapper.
    """
    names = [f['function'] for f in frames]
    wrapper = syscall_wrapper(number)
    wrappers = {name for name in names if name.startswith('__x64_sys_')}
    if wrappers:
        return wrapper is not None and wrappers == {wrapper}
    paths = {0: ('vfs_read', 'ksys_read'), 1: ('vfs_write', 'ksys_write'),
             19: ('vfs_readv', 'do_readv'), 20: ('vfs_writev', 'do_writev'),
             40: ('do_splice_direct', 'do_sendfile')}
    expected = paths.get(number)
    return expected is not None and tuple(names[-4:]) == expected + (
        'do_syscall_64', 'entry_SYSCALL_64_after_hwframe')

def syscall_arguments(number, registers):
    result = {}
    for name, register, kind in SYSCALL_ARGUMENTS[number]:
        value = registers[register]
        if kind == 'pointer':
            value = hex(value)
        elif kind in ('u32', 's32'):
            value &= 0xffffffff
            if kind == 's32' and value & 0x80000000:
                value -= 1 << 32
        elif kind == 's64' and value & (1 << 63):
            value -= 1 << 64
        result[name] = value
    return result


# ---- Call symbol layout ----

LAYOUT_VERSION = 11

FIELDS = {
    'mm_struct': 'pgd',
    'file': 'f_inode f_op private_data',
    'inode': 'i_private i_ino i_dentry.first',
    'dentry': 'd_parent d_name.name d_name.len d_inode d_flags d_u.d_alias.next d_alias.next',
    'mount': 'mnt mnt_parent mnt_mountpoint',
    'task_struct': 'stack thread.sp on_cpu __state state exit_state flags mm files fs sighand io_context sysvsem.undo_list nameidata thread_pid start_boottime nsproxy cred',
    'bpf_map': 'key_size value_size map_type',
    'nsproxy': 'ipc_ns', 'ipc_namespace': 'ids', 'ipc_ids': 'ipcs_idr', 'idr': 'idr_rt.xa_head',
    'xa_node': 'shift slots', 'kern_ipc_perm': 'id key deleted',
    'shmid_kernel': 'shm_perm shm_file shm_segsz', 'msg_queue': 'q_perm q_cbytes q_qnum',
    'sem_array': 'sem_perm sem_nsems', 'key': 'serial serial_node flags usage.refs.counter',
    'cred': 'thread_keyring process_keyring session_keyring request_key_auth',
    'rb_root': 'rb_node',
    'fs_struct': 'pwd root',
    'path': 'mnt dentry',
    'nameidata': 'name path',
    'filename': 'name uptr',
    'pid': 'level numbers',
    'upid': 'nr ns',
    'pid_namespace': 'ns',
    'ns_common': 'inum',
    'inactive_task_frame': 'ret_addr bp',
    'pt_regs': 'orig_ax ip sp cs di si dx r10 r8 r9',
    'orc_entry': 'sp_offset bp_offset sp_reg bp_reg type end signal',
    'eventpoll': 'rbr.rb_root.rb_node rdllist ovflist file',
    'epitem': 'rbn rdllink ep ffd.fd ffd.file event.events event.data',
    'rb_node': 'rb_left rb_right',
    'eventfd_ctx': 'count',
    'fsnotify_group': 'marks_list.next num_marks',
    'fsnotify_mark': 'g_list.next connector mask flags',
    'fsnotify_mark_connector': 'type flags obj',
    'inotify_inode_mark': 'fsn_mark wd',
    'timerfd_ctx': 'tmr ktmr clockid ticks expired tintv settime_flags',
    'hrtimer': 'node _softexpires state function',
    'pipe_inode_info': 'head tail ring_size curbuf nrbufs buffers bufs tmp_page readers writers',
    'pipe_buffer': 'page offset len flags',
    'page': '',
    'sock': 'sk_receive_queue sk_write_queue',
    'sk_buff_head': 'next prev qlen',
    'tcp_sock': 'copied_seq rcv_nxt write_seq snd_nxt snd_una snd_wnd packets_out',
    'tcp_skb_cb': 'seq end_seq tcp_flags',
    'sk_buff': 'next prev len data_len data head end cb',
    'skb_shared_info': 'nr_frags frags frag_list',
    'skb_frag_t': 'netmem bv_page offset len',
}

ACTIVITY_FIELDS = FIELDS

SYMBOLS = ('key_serial_tree', 'pidfs_file_operations', 'pidfd_fops', 'bpf_map_fops', 'init_stack', '__top_init_kernel_stack', '__start_orc_unwind_ip',
           '__stop_orc_unwind_ip', '__start_orc_unwind', '__stop_orc_unwind',
           '_stext', '_etext', 'eventpoll_fops', 'eventfd_fops', 'inotify_fops', 'fanotify_fops', 'timerfd_fops', 'vmemmap_base')


def stack_geometry(raw, layout):
    symbols = raw['symbols']
    init = symbols.get('init_stack', {})
    desc = init.get('type', {})
    size = None
    if desc.get('kind') == 'array' and desc['subtype']['kind'] == 'base':
        size = desc['count'] * raw['base_types'][desc['subtype']['name']]['size']
    top = symbols.get('__top_init_kernel_stack')
    if init and top:
        return size, top['address'] - init['address'], 'isf_init_stack_and_top_symbol'
    banner = base64.b64decode(symbols.get('linux_banner', {}).get('constant_data', '')).decode('utf-8', errors='replace')
    known_legacy_boundaries = ('6.1.189-236.400.amzn2023.x86_64', '6.8.0-1067-aws')
    if (any(banner.startswith('Linux version ' + release + ' ') for release in known_legacy_boundaries)
            and size == 16384 and layout.sizes.get('pt_regs') == 168):
        # Linux v6.1 x86-64 task_pt_regs(): stack + THREAD_SIZE -
        # TOP_OF_KERNEL_STACK_PADDING (zero on x86-64) - sizeof(pt_regs).
        # This older verified build exports no __top_init_kernel_stack symbol.
        return size, size - 168, 'exact_vendor_x86_64_task_pt_regs_definition'
    return size, None, 'unavailable_stack_boundary'

class ActivityLayout:
    @staticmethod
    def load(path, cache, compiler):
        key = {'source': identity.file_identity(path), 'activity_layout': LAYOUT_VERSION}
        # Core text labels are metadata, but larger than the identity-only cache.
        data = cache.get('activity_isf', key, max_bytes=8 * 1024 * 1024)
        if data:
            return compiler(data), True
        def compile_layout(raw):
            layout = compiler.compile(raw, FIELDS, SYMBOLS)
            symbols = raw['symbols']
            stack_size, regs_offset, boundary_basis = stack_geometry(raw, layout)
            # Only core text names; module/unregistered dynamic code is not unwound.
            lo, hi = symbols.get('_stext', {}).get('address', 0), symbols.get('_etext', {}).get('address', 0)
            names = {}
            for name, entry in symbols.items():
                address = entry['address']
                if lo <= address < hi and not name.startswith(('__pfx_', '__cfi_')):
                    old = names.get(address)
                    if old is None or name.startswith('__x64_sys_') or (old.startswith('__') and not name.startswith('__')):
                        names[address] = name
            layout.data.update(stack_size=stack_size, regs_offset=regs_offset, stack_boundary_basis=boundary_basis,
                               text_names=sorted(names.items()), syscall_user_layouts=compile_user_layouts(raw),
                               fsnotify_obj_type=raw.get('enums', {}).get('fsnotify_obj_type', {}).get('constants', {}))
            banner = base64.b64decode(symbols.get('linux_banner', {}).get('constant_data', '')).decode('utf-8', errors='replace')
            # This exact vendor configuration enables FRAME_POINTER and disables
            # ORC. Do not infer an unwinder from an incomplete ISF's missing symbols.
            fp_profiles = {
                '7.0.0-1014-aws': '5b62bbad5d3b8defbf86f42bcd5851b1ea7305928346263eecc1b975ab07f04d',
                '6.8.0-1067-aws': '1b1832a69b9a45c7738be53baad9e6e27792582d5e684b1c3dfe47b8bf1b2737',
            }
            release = next((release for release in fp_profiles if banner.startswith('Linux version ' + release + ' ')), None)
            if release:
                layout.data['stack_unwinder'] = {
                    'method': 'frame_pointer', 'basis': 'exact_vendor_config_review',
                    'config_sha256': fp_profiles[release],
                }
            return layout
        layout = compile_isf(path, compile_layout)
        cache.put('activity_isf', key, layout.data)
        return layout, False


# ---- Kernel call stack ----

def orc_entry_format(layout):
    if layout.sizes.get('orc_entry') != 6:
        raise AnalysisError('Unsupported ORC entry size')
    for name, offset in (('sp_offset', 0), ('bp_offset', 2)):
        field = layout.field('orc_entry', name)
        if (field['offset'], field['size']) != (offset, 2):
            raise AnalysisError('Unsupported ORC offset layout')
    def shape(name):
        field = layout.field('orc_entry', name)
        return field['offset'], field.get('bit_position'), field.get('bit_length')
    if shape('sp_reg') != (4, 0, 4) or shape('bp_reg') != (4, 4, 4):
        raise AnalysisError('Unsupported ORC register bit layout')
    if shape('type') == (5, 0, 2) and shape('end') == (5, 2, 1):
        return 'legacy_type2_end'
    if shape('type') == (5, 0, 3) and shape('signal') == (5, 3, 1):
        return 'type3_signal'
    raise AnalysisError('Unsupported ORC type/end/signal layout')


def decode_orc_entry(raw, format_name):
    if len(raw) != 6:
        raise AnalysisError('Truncated ORC entry')
    spoff, bpoff, regs, flags = struct.unpack('<hhBB', raw)
    if format_name == 'legacy_type2_end':
        # Linux 6.1 include/linux/objtool.h: CALL=0, REGS=1, PARTIAL=2.
        # Their meaning differs from modern ORC's UNDEFINED=0, END=1, CALL=2.
        kind = flags & 3
        if kind == 3:
            raise AnalysisError('Unsupported legacy ORC type')
        kind += 2
        end, signal = bool(flags & 4), kind != 2
    elif format_name == 'type3_signal':
        kind, end, signal = flags & 7, (flags & 7) in (0, 1), bool(flags & 8)
    else:
        raise AnalysisError('Unreviewed ORC entry format')
    return spoff, bpoff, regs & 15, regs >> 4, kind, end, signal


class KernelUnwinder:
    def __init__(self, reader, layout, fields, max_nodes=4096):
        self.r, self.l = reader, layout
        self.max_nodes = max_nodes
        self.val, self.symbol = fields.value, fields.symbol
        self.orc, self.orc_error = None, None
        self.orc_format = None
        self.names = layout.data.get('text_names', [])
        self.name_addresses = [entry[0] + reader.base.slide for entry in self.names]

    def name(self, ip):
        index = bisect.bisect_right(self.name_addresses, ip) - 1
        if index < 0 or not self.symbol('_stext') <= ip < self.symbol('_etext'):
            return None
        return self.names[index][1]

    def blob(self, address, size):
        return b''.join(self.r.read(address + offset, min(4096, size - offset))
                        for offset in range(0, size, 4096))

    def load_orc(self):
        if self.orc_error:
            raise AnalysisError(self.orc_error)
        if self.orc is not None:
            return
        try:
            begin, end = self.symbol('__start_orc_unwind_ip'), self.symbol('__stop_orc_unwind_ip')
            count, remainder = divmod(end - begin, 4)
            if remainder or not 0 < count <= 2_000_000 or self.l.sizes.get('orc_entry') != 6:
                raise AnalysisError('Unsupported/invalid ORC table shape')
            self.orc_format = orc_entry_format(self.l)
            data = self.blob(begin, count * 4)
            ips = [begin + i * 4 + x[0] for i, x in enumerate(struct.iter_unpack('<i', data))]
            if any(a > b for a, b in zip(ips, ips[1:])):
                raise AnalysisError('Unsorted ORC IP table')
            unwind = self.symbol('__start_orc_unwind')
            if self.symbol('__stop_orc_unwind') - unwind != count * 6:
                raise AnalysisError('ORC table length mismatch')
            self.orc = ips, self.blob(unwind, count * 6)
        except AnalysisError as exc:
            self.orc_error = str(exc)
            raise

    def unwind(self, task, frames):
        if self.l.data.get('stack_unwinder', {}).get('method') == 'frame_pointer':
            return self.unwind_frame_pointer(task, frames)
        self.load_orc()
        stack_size, regs_offset = self.l.data.get('stack_size'), self.l.data.get('regs_offset')
        if not stack_size or stack_size > 1024 * 1024 or regs_offset is None:
            raise AnalysisError('ISF does not describe task stack/register boundary')
        stack = self.val(task, 'task_struct', 'stack')
        if not stack or not 0 <= regs_offset <= stack_size - self.l.sizes['pt_regs']:
            raise AnalysisError('Invalid stack/register boundary')
        def word(at):
            if not stack <= at <= stack + stack_size - 8:
                raise AnalysisError('ORC read leaves task stack')
            return self.r.uint(at)
        saved = self.val(task, 'task_struct', 'thread.sp')
        size = self.l.sizes['inactive_task_frame']
        if not stack <= saved <= stack + stack_size - size:
            raise AnalysisError('Saved SP outside task stack')
        ip = word(saved + self.l.off('inactive_task_frame', 'ret_addr'))
        bp = word(saved + self.l.off('inactive_task_frame', 'bp'))
        sp, seen, signal = saved + size, set(), False
        for _ in range(min(stack_size // 8, self.max_nodes)):
            if (ip, sp) in seen or not stack <= sp < stack + stack_size:
                raise AnalysisError('ORC cycle or SP outside task stack')
            seen.add((ip, sp))
            label = self.name(ip)
            frames.append({'ip': hex(ip), 'sp': hex(sp), 'function': label})
            if not ip:
                raise AnalysisError('Saved return address is null; current kernel context cannot be validated')
            if label is None:
                raise AnalysisError('Outside supported core text (module/dynamic/IRQ unwind unsupported)')
            ips, entries = self.orc
            index = bisect.bisect_right(ips, ip if signal else ip - 1) - 1
            if index < 0:
                raise AnalysisError('No ORC entry')
            spoff, bpoff, spreg, bpreg, kind, end, next_signal = decode_orc_entry(
                entries[index * 6:index * 6 + 6], self.orc_format)
            if end:
                return None, 'end_of_kernel_stack'
            if spreg == 5:
                cfa = sp + spoff
            elif spreg == 4:
                cfa = bp + spoff
            elif spreg == 8:
                cfa = word(bp + spoff)
            elif spreg == 9:
                cfa = word(sp) + spoff
            else:
                raise AnalysisError(f'Unsupported ORC SP register {spreg}')
            if kind == 3:
                if cfa != stack + regs_offset:
                    raise AnalysisError('Full registers do not match task user-register boundary')
                values = {n: self.val(cfa, 'pt_regs', n) for n in
                          ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9')}
                if values['cs'] != 0x33:
                    raise AnalysisError('Not a supported x86-64 user register frame')
                return values, 'full_user_register_frame'
            if kind != 2:
                raise AnalysisError(f'Unsupported ORC frame type {kind}')
            next_ip = word(cfa - 8)
            if bpreg == 1:
                bp = word(cfa + bpoff)
            elif bpreg == 4:
                bp = word(bp + bpoff)
            elif bpreg != 0:
                raise AnalysisError(f'Unsupported ORC BP register {bpreg}')
            if cfa <= sp:
                raise AnalysisError('Non-increasing ORC stack')
            ip, sp, signal = next_ip, cfa, next_signal
        raise AnalysisError('ORC frame limit')

    def unwind_frame_pointer(self, task, frames):
        """Walk reviewed x86-64 task-stack frames; reject IRQ/module transitions.

        Linux arch/x86/kernel/unwind_frame.c and asm/switch_to.h define the
        inactive frame, increasing BP chain and final task_pt_regs boundary.
        Only a chain reaching that boundary may supply syscall registers.
        """
        size, offset = self.l.data.get('stack_size'), self.l.data.get('regs_offset')
        regs_size = self.l.sizes.get('pt_regs', 0)
        if not size or size > 1024 * 1024 or offset is None or not regs_size or not 0 <= offset <= size - regs_size:
            raise AnalysisError('ISF does not describe task stack/register boundary')
        stack = self.val(task, 'task_struct', 'stack')
        saved = self.val(task, 'task_struct', 'thread.sp')
        inactive_size = self.l.sizes.get('inactive_task_frame', 0)
        if not stack or not inactive_size or not stack <= saved <= stack + offset - inactive_size:
            raise AnalysisError('Saved SP outside task stack')
        bp_off = self.l.off('inactive_task_frame', 'bp')
        if self.l.off('inactive_task_frame', 'ret_addr') != bp_off + 8 or bp_off + 16 > inactive_size:
            raise AnalysisError('Unsupported inactive frame header')
        regs = stack + offset
        def word(at):
            if at % 8 or not stack <= at <= regs - 8:
                raise AnalysisError('Frame-pointer read leaves task stack')
            return self.r.uint(at)
        def user_regs():
            values = {n: self.val(regs, 'pt_regs', n) for n in
                      ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9')}
            if values['cs'] != 0x33:
                raise AnalysisError('Not a supported x86-64 user register frame')
            return values, 'full_user_register_frame'
        bp, seen = saved + bp_off, set()
        for _ in range(min(size // 16, self.max_nodes)):
            if bp in seen or bp % 8 or not stack <= bp <= regs - 16:
                raise AnalysisError('Frame-pointer cycle or frame outside task stack')
            seen.add(bp)
            ip = word(bp + 8)
            label = self.name(ip)
            if not ip or label is None:
                raise AnalysisError('Outside supported core text (module/dynamic/IRQ unwind unsupported)')
            frames.append({'ip': hex(ip), 'sp': hex(bp + 16), 'bp': hex(bp),
                           'function': label, 'unwinder': 'frame_pointer'})
            last = regs - 16
            if bp == last or (bp == last - 8 and ip == word(last + 8)) or (
                    bp == last - 24 and word(bp) == word(bp + 16) and ip == word(bp + 32)):
                return user_regs()
            next_bp = word(bp)
            if next_bp & 1:
                if next_bp & ~1 != regs or regs < bp + 16:
                    raise AnalysisError('Unsupported encoded register/IRQ frame')
                return user_regs()
            if next_bp < bp + 16:
                raise AnalysisError('Non-increasing frame-pointer stack')
            bp = next_bp
        raise AnalysisError('Frame-pointer frame limit')


# ---- Resource progress and waits ----

EVENT_BITS = {1: 'IN', 2: 'PRI', 4: 'OUT', 8: 'ERR', 16: 'HUP', 8192: 'RDHUP',
              1 << 28: 'EXCLUSIVE', 1 << 29: 'WAKEUP',
              1 << 30: 'ONESHOT', 1 << 31: 'EDGE_TRIGGERED'}

INOTIFY_BITS = {
    0x00000001: 'IN_ACCESS', 0x00000002: 'IN_MODIFY', 0x00000004: 'IN_ATTRIB',
    0x00000008: 'IN_CLOSE_WRITE', 0x00000010: 'IN_CLOSE_NOWRITE', 0x00000020: 'IN_OPEN',
    0x00000040: 'IN_MOVED_FROM', 0x00000080: 'IN_MOVED_TO', 0x00000100: 'IN_CREATE',
    0x00000200: 'IN_DELETE', 0x00000400: 'IN_DELETE_SELF', 0x00000800: 'IN_MOVE_SELF',
    0x01000000: 'IN_ONLYDIR', 0x40000000: 'IN_ISDIR',
}

CLOCK_NAMES = {
    0: 'CLOCK_REALTIME', 1: 'CLOCK_MONOTONIC', 7: 'CLOCK_BOOTTIME',
    8: 'CLOCK_REALTIME_ALARM', 9: 'CLOCK_BOOTTIME_ALARM',
}

def sequence_distance(end, start):
    """Unambiguous forward TCP sequence distance, modulo 2**32."""
    value = (end - start) & 0xffffffff
    if value >= 1 << 31:
        raise AnalysisError('Inconsistent TCP sequence order (or acquisition race)')
    return value

def event_names(mask):
    return [name for bit, name in EVENT_BITS.items() if mask & bit]

class Prefix:
    """Only a contiguous prefix; never concatenate bytes across a missing gap."""
    def __init__(self, limit):
        self.limit, self.parts, self.error = limit, [], None
        self.length = 0

    def add(self, read, address, size):
        if self.error or self.length >= self.limit or not size:
            return
        count = min(size, self.limit - self.length)
        try:
            self.parts.append(read(address, count))
            self.length += count
        except (AnalysisError, ValueError) as exc:
            self.error = str(exc)

    def result(self, total):
        expected = min(total, self.limit)
        status = ('empty' if not total else 'disabled' if not self.limit else
                  'captured_prefix' if self.length == expected and not self.error else
                  'partial_prefix' if self.length else 'not_captured_or_unsupported')
        out = {'status': status, 'total_bytes': total, 'captured_bytes': self.length,
               'limit_bytes': self.limit, 'complete_payload': self.length == total and not self.error,
               'prefix_hex': b''.join(self.parts).hex()}
        if self.error:
            out['error'] = self.error
        return out

def present_data(raw):
    """Small per-resource view; raw addresses/sequence internals remain evidence."""
    out = {key: value for key, value in raw.items() if key in (
        'kind', 'status', 'reason', 'receive_unread_bytes', 'send_not_sent_bytes',
        'send_unacknowledged_bytes', 'peer_receive_window_bytes', 'queued_bytes',
        'buffer_count', 'counter')}
    if raw.get('payload') is not None:
        out['payload'] = {k: v for k, v in raw['payload'].items() if k != 'error'}
        data = bytes.fromhex(raw['payload'].get('prefix_hex', ''))
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            text = None
        if text and all(c.isprintable() or c in '\r\n\t' for c in text):
            out['payload']['preview_text'] = text
        if raw['payload'].get('error'):
            out['payload']['issue'] = '데이터 일부가 수집되지 않았거나 지원하지 않는 저장 형태입니다.'
    if raw.get('error'):
        out['issue'] = '커널 자료 일부를 읽거나 검증하지 못했습니다. 상세 원인은 원시 근거에 있습니다.'
    return out

class ResourceActivity:
    def __init__(self, reader, layout, file_records, fields, max_nodes, payload_bytes, stats):
        self.r, self.l, self.file_records = reader, layout, file_records
        self.val, self.symbol = fields.value, fields.symbol
        self.max_nodes, self.payload_bytes, self.stats = max_nodes, payload_bytes, stats
        self.files, self.pipes, self.sockets = {}, {}, {}

    def page_physical(self, page):
        base = self.r.uint(self.symbol('vmemmap_base'))
        size = self.l.sizes.get('page', 0)
        if not size or page < base or (page - base) % size:
            raise AnalysisError('Invalid vmemmap page reference')
        return (page - base) // size * 4096

    def pipe(self, address):
        if address in self.pipes:
            return self.pipes[address]
        self.stats['unique_pipes'] += 1
        out, prefix = {'kind': 'pipe', 'buffers': []}, Prefix(self.payload_bytes)
        self.pipes[address] = out
        try:
            if self.l.has('pipe_inode_info', 'head') and self.l.has('pipe_inode_info', 'tail') and self.l.has('pipe_inode_info', 'ring_size'):
                head, tail, ring, bufs = (self.val(address, 'pipe_inode_info', n) for n in ('head', 'tail', 'ring_size', 'bufs'))
                width = self.l.field('pipe_inode_info', 'head')['size'] * 8
                count = (head - tail) & ((1 << width) - 1)
            elif self.l.has('pipe_inode_info', 'curbuf') and self.l.has('pipe_inode_info', 'nrbufs') and self.l.has('pipe_inode_info', 'buffers'):
                tail = self.val(address, 'pipe_inode_info', 'curbuf')
                count = self.val(address, 'pipe_inode_info', 'nrbufs')
                ring = self.val(address, 'pipe_inode_info', 'buffers')
                bufs = self.val(address, 'pipe_inode_info', 'bufs')
                head = (tail + count) & 0xffffffff
            else:
                raise AnalysisError('Unsupported pipe_inode_info ring fields in ISF')
            if not ring or ring & (ring - 1) or count > ring or count > self.max_nodes:
                raise AnalysisError('Pipe ring inconsistent or exceeds node limit')
            total = 0
            for index in range(count):
                buf = bufs + ((tail + index) & (ring - 1)) * self.l.sizes['pipe_buffer']
                page, offset, length = (self.val(buf, 'pipe_buffer', n) for n in ('page', 'offset', 'len'))
                if length > 16 * 1024 * 1024:
                    raise AnalysisError('Pipe buffer length outside bound')
                out['buffers'].append({'page': hex(page), 'offset': offset, 'length': length})
                if length and prefix.length < prefix.limit and not prefix.error:
                    try:
                        prefix.add(self.r.memory.read, self.page_physical(page) + offset, length)
                    except AnalysisError as exc:
                        prefix.error = str(exc)
                total += length
            consumed_bytes = 0
            for slot_idx in range(min(ring, self.max_nodes)):
                buf = bufs + slot_idx * self.l.sizes['pipe_buffer']
                page, offset = self.val(buf, 'pipe_buffer', 'page'), self.val(buf, 'pipe_buffer', 'offset')
                if page and 0 < offset <= 4096:
                    consumed_bytes += offset
            tmp_pages = _pipe_tmp_pages(self.r, self.l, address)
            out.update(status='read', queued_bytes=total, buffer_count=count,
                       consumed_residual_bytes=consumed_bytes,
                       tmp_page=hex(min(tmp_pages)) if tmp_pages else None,
                       payload=prefix.result(total), head=head, tail=tail)
        except AnalysisError as exc:
            out.update(status='partial', error=str(exc))
        return out

    def dentry_chain_path(self, dentry):
        parts, seen = [], set()
        current = dentry
        for _ in range(128):
            if not current or current in seen:
                break
            seen.add(current)
            parent = self.val(current, 'dentry', 'd_parent')
            length = self.val(current, 'dentry', 'd_name.len')
            pointer = self.val(current, 'dentry', 'd_name.name')
            if length > 255:
                raise AnalysisError('Invalid dentry name length')
            name = self.r.read(pointer, length).decode('utf-8', 'backslashreplace') if length else ''
            if name and name != '/':
                parts.append(name)
            if not parent or parent == current:
                break
            current = parent
        return '/' + '/'.join(reversed(parts)) if parts else '/'

    def fsnotify(self, kind, address):
        out = {'kind': kind, 'watches': [], 'watch_count': 0}
        try:
            head = address + self.l.off('fsnotify_group', 'marks_list.next')
            off_glist = self.l.off('fsnotify_mark', 'g_list.next')
            off_dalias = (self.l.off('dentry', 'd_u.d_alias.next') if self.l.has('dentry', 'd_u.d_alias.next')
                          else self.l.off('dentry', 'd_alias.next') if self.l.has('dentry', 'd_alias.next') else None)
            obj_types = self.l.data.get('fsnotify_obj_type') or {}
            inode_type = obj_types.get('FSNOTIFY_OBJ_TYPE_INODE', 0)
            vfsmnt_type = obj_types.get('FSNOTIFY_OBJ_TYPE_VFSMOUNT', 1)
            node, previous, seen = self.r.uint(head), head, set()
            while node and node != head:
                if node in seen or len(seen) >= self.max_nodes:
                    raise AnalysisError('fsnotify marks_list cycle/limit')
                seen.add(node)
                following, backward = struct.unpack('<QQ', self.r.read(node, 16))
                if backward != previous:
                    raise AnalysisError('fsnotify marks_list backlink mismatch')
                mark = node - off_glist
                mask = self.val(mark, 'fsnotify_mark', 'mask')
                conn = self.val(mark, 'fsnotify_mark', 'connector') if self.l.has('fsnotify_mark', 'connector') else 0
                watch = {
                    'mark_address': hex(mark),
                    'event_mask': mask,
                    'events': [name for bit, name in INOTIFY_BITS.items() if mask & bit],
                }
                if kind == 'inotify' and self.l.has('inotify_inode_mark', 'fsn_mark') and self.l.has('inotify_inode_mark', 'wd'):
                    try:
                        imark = mark - self.l.off('inotify_inode_mark', 'fsn_mark')
                        watch['wd'] = self.val(imark, 'inotify_inode_mark', 'wd')
                    except AnalysisError:
                        pass
                if conn:
                    ctype = self.val(conn, 'fsnotify_mark_connector', 'type')
                    obj = self.val(conn, 'fsnotify_mark_connector', 'obj')
                    watch['object_type'] = 'inode' if ctype == inode_type else 'vfsmount' if ctype == vfsmnt_type else f'type_{ctype}'
                    watch['object_address'] = hex(obj) if obj else None
                    if obj:
                        try:
                            if ctype == inode_type:
                                watch['inode'] = self.val(obj, 'inode', 'i_ino')
                                if off_dalias is not None and self.l.has('inode', 'i_dentry.first'):
                                    alias = self.val(obj, 'inode', 'i_dentry.first')
                                    if alias:
                                        watch['watched_path'] = self.dentry_chain_path(alias - off_dalias)
                            elif ctype == vfsmnt_type and self.l.has('mount', 'mnt_mountpoint'):
                                mp = self.val(obj, 'mount', 'mnt_mountpoint')
                                if mp:
                                    watch['watched_path'] = self.dentry_chain_path(mp)
                        except AnalysisError as exc:
                            watch['path_error'] = str(exc)
                out['watches'].append(watch)
                previous, node = node, following
            out['watch_count'] = len(out['watches'])
            out['status'] = 'read'
        except AnalysisError as exc:
            out.update(status='partial', error=str(exc))
        return out

    def timerfd(self, address):
        out = {'kind': 'timerfd'}
        try:
            clockid = self.val(address, 'timerfd_ctx', 'clockid')
            tintv = self.val(address, 'timerfd_ctx', 'tintv')
            ticks = self.val(address, 'timerfd_ctx', 'ticks')
            expired = self.val(address, 'timerfd_ctx', 'expired')
            tmr_off = (self.l.off('timerfd_ctx', 'tmr') if self.l.has('timerfd_ctx', 'tmr')
                       else self.l.off('timerfd_ctx', 'ktmr') if self.l.has('timerfd_ctx', 'ktmr') else None)
            softexp = self.val(address + tmr_off, 'hrtimer', '_softexpires') if tmr_off is not None and self.l.has('hrtimer', '_softexpires') else None
            state = self.val(address + tmr_off, 'hrtimer', 'state') if tmr_off is not None and self.l.has('hrtimer', 'state') else None
            out.update(status='read', clockid=clockid, clock_name=CLOCK_NAMES.get(clockid, f'CLOCK_{clockid}'),
                       interval_ns=tintv, softexpires_ns=softexp, ticks=ticks, expired=expired, hrtimer_state=state)
        except AnalysisError as exc:
            out.update(status='partial', error=str(exc))
        return out

    def eventpoll(self, file, address):
        self.stats['unique_epolls'] += 1
        out = {'kind': 'epoll', 'interests': [], 'ready_list_count': None}
        try:
            if self.l.has('eventpoll', 'file') and self.val(address, 'eventpoll', 'file') != file:
                raise AnalysisError('Epoll file backlink mismatch')
            head = address + self.l.off('eventpoll', 'rdllist')
            link, previous, ready = self.r.uint(head), head, set()
            while link != head:
                if not link or link in ready or len(ready) >= self.max_nodes:
                    raise AnalysisError('Epoll ready list cycle/null/limit')
                following, backward = struct.unpack('<QQ', self.r.read(link, 16))
                if backward != previous:
                    raise AnalysisError('Epoll ready list backlink mismatch')
                ready.add(link)
                previous, link = link, following
            out['ready_list_count'] = len(ready)
            if self.r.uint(head + 8) != previous:
                raise AnalysisError('Epoll ready list tail mismatch')
            overflow = self.val(address, 'eventpoll', 'ovflist')
            out['overflow_transfer_active'] = overflow != (1 << 64) - 1
            todo, seen = [self.val(address, 'eventpoll', 'rbr.rb_root.rb_node')], set()
            interests = set()
            while todo:
                node = todo.pop()
                if not node:
                    continue
                if node in seen or len(seen) >= self.max_nodes:
                    raise AnalysisError('Epoll interest tree cycle/limit')
                seen.add(node)
                epi = node - self.l.off('epitem', 'rbn')
                if self.val(epi, 'epitem', 'ep') != address:
                    raise AnalysisError('Epoll item backlink mismatch')
                interests.add(epi + self.l.off('epitem', 'rdllink'))
                mask = self.val(epi, 'epitem', 'event.events')
                out['interests'].append({'registered_fd': self.val(epi, 'epitem', 'ffd.fd'),
                    'file_address': hex(self.val(epi, 'epitem', 'ffd.file')),
                    'event_mask': mask, 'events': event_names(mask),
                    'on_ready_list': epi + self.l.off('epitem', 'rdllink') in ready})
                todo.extend((self.val(node, 'rb_node', 'rb_left'), self.val(node, 'rb_node', 'rb_right')))
            if ready - interests:
                raise AnalysisError('Ready epoll item absent from interest tree')
            out['interests'].sort(key=lambda x: (x['registered_fd'], x['file_address']))
            out['status'] = 'partial' if out['overflow_transfer_active'] else 'read'
            if out['overflow_transfer_active']:
                out['error'] = 'Events transferring through overflow list; ready list is incomplete'
        except AnalysisError as exc:
            out.update(status='partial', error=str(exc))
        return out

    def file(self, address):
        if address in self.files:
            return self.files[address]
        out = {}
        self.files[address] = out
        try:
            data = self.file_records.get(address, {})
            if data.get('kind') == 'pipe' and data.get('pipe_address'):
                out = self.pipe(int(data['pipe_address'], 16))
            else:
                fop = self.r.value(address, 'file', 'f_op')
                if 'eventpoll_fops' in self.l.symbols and fop == self.symbol('eventpoll_fops'):
                    out = self.eventpoll(address, self.r.value(address, 'file', 'private_data'))
                elif 'eventfd_fops' in self.l.symbols and fop == self.symbol('eventfd_fops'):
                    ctx = self.r.value(address, 'file', 'private_data')
                    out = {'kind': 'eventfd', 'status': 'read', 'counter': self.val(ctx, 'eventfd_ctx', 'count')}
                elif 'inotify_fops' in self.l.symbols and fop == self.symbol('inotify_fops'):
                    ctx = self.r.value(address, 'file', 'private_data')
                    if ctx:
                        out = self.fsnotify('inotify', ctx)
                elif 'fanotify_fops' in self.l.symbols and fop == self.symbol('fanotify_fops'):
                    ctx = self.r.value(address, 'file', 'private_data')
                    if ctx:
                        out = self.fsnotify('fanotify', ctx)
                elif 'timerfd_fops' in self.l.symbols and fop == self.symbol('timerfd_fops'):
                    ctx = self.r.value(address, 'file', 'private_data')
                    if ctx:
                        out = self.timerfd(ctx)
        except AnalysisError as exc:
            out = {'status': 'unavailable', 'error': str(exc)}
        self.files[address] = out
        return out

    def skb_prefix(self, skb, consumed, prefix):
        """Append unread bytes, accounting for already-consumed linear/frag data."""
        length, non_linear = self.val(skb, 'sk_buff', 'len'), self.val(skb, 'sk_buff', 'data_len')
        if non_linear > length or length > 16 * 1024 * 1024:
            raise AnalysisError('Invalid skb lengths')
        linear = length - non_linear
        skip = consumed
        if skip < linear:
            prefix.add(self.r.read, self.val(skb, 'sk_buff', 'data') + skip, linear - skip)
        skip = max(0, skip - linear)
        if prefix.length >= prefix.limit or prefix.error or not non_linear:
            return
        info = self.val(skb, 'sk_buff', 'head') + self.val(skb, 'sk_buff', 'end')
        count = self.val(info, 'skb_shared_info', 'nr_frags')
        size = self.l.sizes.get('skb_frag_t', 0)
        if not size or count > self.l.field('skb_shared_info', 'frags')['size'] // size:
            raise AnalysisError('Invalid skb fragment array')
        remaining = non_linear
        for i in range(count):
            frag = info + self.l.off('skb_shared_info', 'frags') + i * size
            page_field = 'netmem' if self.l.has('skb_frag_t', 'netmem') else 'bv_page'
            page, offset, n = (self.val(frag, 'skb_frag_t', k) for k in (page_field, 'offset', 'len'))
            if n > remaining:
                raise AnalysisError('Fragment lengths exceed skb data_len')
            remaining -= n
            if skip >= n:
                skip -= n
                continue
            if page_field == 'netmem' and page & 1:
                raise AnalysisError('net_iov-backed fragment unsupported')
            prefix.add(self.r.memory.read, self.page_physical(page) + offset + skip, n - skip)
            skip = 0
            if prefix.length >= prefix.limit or prefix.error:
                return
        if remaining and prefix.length < prefix.limit:
            raise AnalysisError('skb frag_list or unrepresented fragment payload unsupported')

    def tcp(self, sk, socket):
        if sk in self.sockets:
            return self.sockets[sk]
        self.stats['unique_tcp_sockets'] += 1
        out = {'kind': 'tcp', 'status': 'not_applicable'}
        self.sockets[sk] = out
        if socket.get('state') != 'ESTABLISHED':
            out['reason'] = 'Sequence-byte accounting currently supports ESTABLISHED TCP only'
            return out
        prefix = Prefix(self.payload_bytes)
        try:
            values = {n: self.val(sk, 'tcp_sock', n) for n in
                      ('copied_seq', 'rcv_nxt', 'write_seq', 'snd_nxt', 'snd_una', 'snd_wnd', 'packets_out')}
            receive = sequence_distance(values['rcv_nxt'], values['copied_seq'])
            prefix.limit = min(prefix.limit, receive)
            not_sent = sequence_distance(values['write_seq'], values['snd_nxt'])
            unacked = sequence_distance(values['snd_nxt'], values['snd_una'])
            out.update(status='read', receive_unread_bytes=receive, send_not_sent_bytes=not_sent,
                       send_unacknowledged_bytes=unacked, peer_receive_window_bytes=values['snd_wnd'],
                       sequences=values, receive_queue_walked=0)
            if not self.payload_bytes:
                return out
            head = sk + self.l.off('sock', 'sk_receive_queue')
            current, previous, seen = self.val(head, 'sk_buff_head', 'next'), head, set()
            while current != head:
                if not current or current in seen or len(seen) >= self.max_nodes:
                    raise AnalysisError('TCP receive queue cycle/null/limit')
                seen.add(current)
                if self.val(current, 'sk_buff', 'prev') != previous:
                    raise AnalysisError('TCP receive queue backlink mismatch')
                if receive and prefix.length < min(receive, prefix.limit) and not prefix.error:
                    try:
                        cb = current + self.l.off('sk_buff', 'cb')
                        seq = self.val(cb, 'tcp_skb_cb', 'seq')
                        # We expose a contiguous stream prefix, not stale consumed bytes.
                        expected = (values['copied_seq'] + prefix.length) & 0xffffffff
                        skip = (expected - seq) & 0xffffffff
                        if skip >= 1 << 31:
                            raise AnalysisError('TCP receive sequence gap before payload prefix')
                        if skip < self.val(current, 'sk_buff', 'len'):
                            self.skb_prefix(current, skip, prefix)
                    except AnalysisError as exc:
                        prefix.error = str(exc)
                previous, current = current, self.val(current, 'sk_buff', 'next')
            out['receive_queue_walked'] = len(seen)
            if self.val(head, 'sk_buff_head', 'prev') != previous or self.val(head, 'sk_buff_head', 'qlen') != len(seen):
                raise AnalysisError('TCP receive queue length/tail mismatch')
            if receive and self.payload_bytes and prefix.length < min(receive, prefix.limit) and not prefix.error:
                prefix.error = 'Unread sequence bytes not fully represented in walked receive queue'
            out['payload'] = prefix.result(receive)
        except AnalysisError as exc:
            out.update(status='partial', error=str(exc))
            if 'receive_unread_bytes' in out:
                out['payload'] = prefix.result(out['receive_unread_bytes'])
        return out


# ---- Call buffer and memory links ----

def attach_memory_regions(processes, mappings):
    """Join the requested interval to already enumerated, current VMAs."""
    for process in processes.values():
        for thread in process.get('activity', {}).get('threads', []):
            if thread.get('syscall_details'):
                attach_regions(thread['syscall_details'], mappings)
            mm = thread.get('syscall_mm_address')
            if mm is None:
                continue
            arguments = thread.get('syscall_arguments', {})
            if 'buffer_address' in arguments:
                attach_buffer_regions(thread, mappings.mms.get(int(mm, 16)))
            # Other pointer arguments identify structures for the runtime
            # reader. They are not direct payload ranges or mprotect requests.
            if not ('address' in arguments and 'length' in arguments):
                continue
            meta = mappings.mms.get(int(mm, 16))
            thread['current_memory_regions'] = None
            if meta is None:
                continue
            arguments = thread['syscall_arguments']
            lo = int(arguments['address'], 16)
            length = arguments['length']
            if length > (1 << 64) - lo:
                thread.setdefault('errors', []).append('Requested address interval overflows 64 bits')
                continue
            hi = lo + length
            thread['current_memory_regions'] = [{
                'vma_address': hex(v['address']), 'mm_address': mm,
                'start': hex(v['start']), 'end': hex(v['end']), 'flags': v['flags'],
                'file_address': hex(v['file']) if v['file'] else None,
                'file_page_offset': v['file_page_offset']}
                for v in meta['vmas'] if v['start'] < hi and lo < v['end'] and length]
            if meta.get('vma_status') != 'read':
                thread.setdefault('errors', []).append('Current VMA enumeration is incomplete')
        if any(t.get('errors') for t in process.get('activity', {}).get('threads', [])):
            process['activity']['status'] = 'partial'

def attach_buffer_regions(thread, meta):
    """Intersect a requested direct user buffer with existing VMA metadata.

    mapped_file_offset refers to the buffer's backing file, never the FD
    being read/written. No user bytes, page-cache bytes or vector contents
    are read. A request count is not a completed transfer count.
    """
    thread['buffer_memory_regions'] = None
    args = thread['syscall_arguments']
    start, count = int(args['buffer_address'], 16), args['count']
    if not 0 <= start < 1 << 64 or not 0 <= count <= (1 << 64) - start:
        thread.setdefault('errors', []).append('Requested buffer interval overflows 64 bits')
        return
    if meta is None:
        return
    regions = []
    for v in meta['vmas']:
        lo, hi = max(start, v['start']), min(start + count, v['end'])
        if lo >= hi:
            continue
        entry = {'mm_address': thread['syscall_mm_address'], 'vma_address': hex(v['address']),
                 'start': hex(lo), 'end': hex(hi), 'buffer_offset': lo - start,
                 'flags': v['flags'], 'file_address': hex(v['file']) if v['file'] else None}
        if v['file']:
            # The reader supports Linux x86-64 with 4 KiB base pages.
            entry['mapped_file_offset'] = v['file_page_offset'] * 4096 + lo - v['start']
        regions.append(entry)
    thread['buffer_memory_regions'] = regions
    if meta.get('vma_status') != 'read':
        thread.setdefault('errors', []).append('Current buffer VMA enumeration is incomplete')

def link_call_memory(processes, mappings: MappingSnapshot) -> StageResult:
    workspace = {pid: {'activity': copy.deepcopy(record['activity'])}
                 for pid, record in processes.items() if 'activity' in record}
    attach_memory_regions(workspace, mappings)
    return {'processes': workspace, 'scope': {}}


# ---- Current thread calls ----


_attach_memory_regions = attach_memory_regions; _attach_buffer_regions = attach_buffer_regions


# Linux x86-64 syscall ABI. A saved number alone is NOT accepted: the bounded
# ORC walk must reach the task's full user register frame and matching entry path.
# x86-64 ABI arguments, retaining pointer values even when user pages are absent.
# "pointer" is a location, not bytes read from that location.


class Activity:
    def __init__(self, inputs: ActivityInputs, layout, max_nodes=4096, payload_bytes=160,
                 read_user_arguments=True):
        self.inputs, self.l, self.r = inputs, layout, inputs.r
        self.max_nodes, self.payload_bytes = max_nodes, payload_bytes
        self.read_user_arguments = read_user_arguments
        self.argument_budget = ContentBudget(65536, 4 * 1024 * 1024, min(max_nodes, 1024))
        self.referenced_files = {}
        self.pid_targets, self.pid_target_errors, self.seconds = None, [], 0.0
        self.stats = {'processes': 0, 'threads': 0, 'syscalls_verified': 0,
                      'unique_epolls': 0, 'unique_pipes': 0, 'unique_tcp_sockets': 0}
        fields = FieldAccess(self.r, layout)
        self.val, self.symbol = fields.value, fields.symbol
        self.unwinder = KernelUnwinder(self.r, layout, fields, max_nodes)
        self.unwind = self.unwinder.unwind
        self.resources = ResourceActivity(self.r, layout, inputs.files, fields, max_nodes, payload_bytes, self.stats)

    attach_memory_regions = staticmethod(_attach_memory_regions)
    attach_buffer_regions = staticmethod(_attach_buffer_regions)


    def fd_target(self, task, fd):
        table = self.r.value(task, 'task_struct', 'files')
        info = self.inputs.tables.get(table)
        if info is None:
            return {'fd': fd, 'files_struct': hex(table) if table else None,
                    'status': 'fd_table_not_indexed', 'errors': ['Current FD table was not indexed']}
        found = [file for number, file in info['entries'] if number == fd]
        if len(found) != 1:
            return {'fd': fd, 'files_struct': hex(table), 'status': 'not_in_current_fd_table',
                    'errors': ['FD has no unique binding in the observed current table']}
        return {'fd': fd, 'file_address': hex(found[0]), 'files_struct': hex(table),
                'status': 'current_fd_binding_candidate'}

    def pid_numbers(self, task, host_tid):
        pointer = self.val(task, 'task_struct', 'thread_pid')
        if not pointer:
            raise AnalysisError('Null task thread_pid')
        level = self.val(pointer, 'pid', 'level')
        if not 0 <= level <= 32:
            raise AnalysisError('Invalid PID namespace level')
        base = pointer + self.l.off('pid', 'numbers')
        values = []
        for index in range(level + 1):
            entry = base + index * self.l.sizes['upid']
            number = self.val(entry, 'upid', 'nr')
            namespace = self.val(entry, 'upid', 'ns')
            if not namespace or number <= 0 or (index == 0 and number != host_tid):
                raise AnalysisError('PID namespace number does not match task')
            inum = self.val(namespace + self.l.off('pid_namespace', 'ns'), 'ns_common', 'inum')
            values.append((namespace, inum, number))
        return values

    def thread_identity(self, task, tid):
        """Kernel-only join keys, including threads whose saved context is stale.

        Identity read failure must not suppress an otherwise verifiable call.
        Neither namespace IDs nor start times are guessed from the process leader.
        """
        out = {'namespace_tid': None, 'pid_namespace_inum': None,
               'start_boottime_ns': None, 'mm_address': None}
        errors = []
        try:
            _, namespace, number = self.pid_numbers(task, tid)[-1]
            out.update(namespace_tid=number, pid_namespace_inum=namespace)
        except AnalysisError as exc:
            errors.append('thread PID namespace: ' + str(exc))
        for field, key in (('start_boottime', 'start_boottime_ns'), ('mm', 'mm_address')):
            try:
                if not self.l.has('task_struct', field):
                    raise AnalysisError('Missing task_struct.' + field)
                value = self.val(task, 'task_struct', field)
                out[key] = (hex(value) if value else None) if field == 'mm' else value
            except AnalysisError as exc:
                errors.append('thread ' + field + ': ' + str(exc))
        if errors:
            out['identity_errors'] = errors
        return out

    def process_targets(self, task, tid, number):
        if number <= 0:
            return []
        namespace, inum, _ = self.pid_numbers(task, tid)[-1]
        if self.pid_targets is None:
            self.pid_targets = {}
            for pid, leader in self.inputs.tasks.items():
                try:
                    for other, other_tid in self.inputs.threads(pid, leader):
                        for ns, ns_inum, ns_tid in self.pid_numbers(other, other_tid):
                            self.pid_targets.setdefault((ns, ns_tid), []).append({
                                'pid': pid, 'tid': other_tid, 'task_address': hex(other),
                                'namespace_tid': ns_tid, 'pid_namespace_inum': ns_inum})
                except AnalysisError as exc:
                    self.pid_target_errors.append({'pid': pid, 'error': str(exc)})
        found = self.pid_targets.get((namespace, number), [])
        if len(found) != 1:
            raise AnalysisError(f'Target TID {number} in PID namespace {inum}: {len(found)} indexed matches')
        return found

    def kernel_string(self, address, limit=4096):
        pieces, total = [], 0
        while total < limit:
            take = min(64, 4096 - ((address + total) & 4095), limit - total)
            block = self.r.read(address + total, take)
            end = block.find(b'\0')
            pieces.append(block if end < 0 else block[:end])
            if end >= 0:
                return b''.join(pieces)
            total += take
        raise AnalysisError('Kernel pathname has no terminator within PATH_MAX')

    def path_reference(self, address):
        mnt = self.val(address, 'path', 'mnt')
        dentry = self.val(address, 'path', 'dentry')
        if not mnt or not dentry:
            raise AnalysisError('Null VFS path reference')
        return {'mount_address': hex(mnt), 'dentry_address': hex(dentry),
                'inode_address': hex(self.r.value(dentry, 'dentry', 'd_inode'))}

    def pathname_context(self, task, arguments):
        result = {'path_lookup': None}
        directory_fd = arguments.get('directory_fd', -100)
        if directory_fd >= 0:
            result['directory_fd'] = self.fd_target(task, directory_fd)
        elif directory_fd == -100:
            fs = self.val(task, 'task_struct', 'fs')
            if not fs:
                raise AnalysisError('Null task fs')
            result['current_directory'] = self.path_reference(fs + self.l.off('fs_struct', 'pwd'))
        nd = self.val(task, 'task_struct', 'nameidata')
        if not nd:
            return result
        filename = self.val(nd, 'nameidata', 'name')
        if not filename:
            return result
        uptr = self.val(filename, 'filename', 'uptr')
        if uptr != int(arguments['path_address'], 16):
            raise AnalysisError('Active nameidata filename does not match syscall user pointer')
        name = self.kernel_string(self.val(filename, 'filename', 'name'))
        item = {'nameidata_address': hex(nd), 'filename_address': hex(filename),
                'user_address': hex(uptr), 'name_bytes_hex': name.hex()}
        try:
            item['name'] = name.decode('utf-8')
        except UnicodeDecodeError:
            pass  # Original bytes remain lossless in name_bytes_hex.
        item['path'] = self.path_reference(nd + self.l.off('nameidata', 'path'))
        result['path_lookup'] = item
        return result


    def thread(self, task, tid):
        out = {'tid': tid, 'task_address': hex(task), 'kernel_frames': [],
               'unwinder': self.l.data.get('stack_unwinder', {'method': 'orc'}),
               **self.thread_identity(task, tid)}
        self.stats['threads'] += 1
        try:
            state_name = '__state' if self.l.has('task_struct', '__state') else 'state'
            state = self.val(task, 'task_struct', state_name)
            on_cpu = self.val(task, 'task_struct', 'on_cpu')
            out.update(state_bits=state, on_cpu=on_cpu)
            exiting = self.val(task, 'task_struct', 'exit_state') if self.l.has('task_struct', 'exit_state') else 0
            out['state'] = ('exiting' if exiting else 'running_or_runnable' if not state or on_cpu else
                            'stopped' if state & 4 else 'traced' if state & 8 else
                            'uninterruptible' if state & 2 else 'interruptible' if state & 1 else 'other')
            if out['state'] in ('running_or_runnable', 'stopped', 'traced', 'exiting'):
                out['status'] = 'saved_context_not_used'
                return out
            values, stop = self.unwind(task, out['kernel_frames'])
            out.update(status='read', unwind_stop=stop)
            if out['unwinder']['method'] == 'orc':
                out['unwinder'] = {'method': 'orc', 'entry_format': self.unwinder.orc_format,
                                  'basis': 'input_isf_exact_bit_layout'}
            out['unwinder'] = {**out['unwinder'],
                              'stack_boundary_basis': self.l.data.get('stack_boundary_basis', 'unavailable')}
            if values is None:
                out['syscall_status'] = 'no_full_user_register_frame'
                return out
            out['saved_registers'] = values
            number = values['orig_ax']
            out['saved_syscall_number'] = number
            if 0x40000000 <= number < 0x80000000:
                out['syscall_abi'] = 'x32'
                out['syscall_status'] = 'unsupported_abi'
                return out
            if values.get('cs') != 0x33:
                out['syscall_status'] = 'unsupported_abi'
                return out
            out['syscall_abi'] = 'x86_64'
            if number not in SYSCALLS:
                out['syscall_status'] = 'unknown_number_or_not_a_syscall'
                return out
            name, kind = SYSCALLS[number]
            out['saved_syscall_name'] = name
            if not syscall_path_matches(number, out['kernel_frames']):
                out['syscall_status'] = 'saved_number_and_stack_disagree'
                return out
            out['syscall'] = {'name': name, 'number': number}
            out['syscall_status'], out['wait_kind'] = 'verified_saved_context', kind
            out['syscall_raw_arguments'] = raw_argument_registers(values)
            details = decode_full_arguments(number, values)
            out['syscall_details'] = details
            out['syscall_arguments'] = {a['name']: a['value'] for a in details['arguments'] if not a.get('ignored')}
            out['syscall_argument_status'] = 'decoded_fixed_arguments'
            out['syscall_mm_address'] = out.get('mm_address')
            link_arguments(self, task, tid, details)
            if details['errors']:
                out['status'] = 'partial'
            self.stats['syscalls_verified'] += 1
            if kind in ('fd', 'epoll'):
                out['wait_target'] = self.fd_target(task, values['di'] & 0xffffffff)
            elif kind == 'futex':
                out['wait_target'] = {'kind': 'futex', 'user_address': hex(values['di']),
                                      'operation': values['si'] & 0xffffffff,
                                      'owner_status': 'not_determined_from_kernel_alone'}
                mm = self.val(task, 'task_struct', 'mm')
                out['syscall_mm_address'] = hex(mm) if mm else None
                if not any('futex' in f['function'] and 'wait' in f['function'] for f in out['kernel_frames']):
                    out['wait_target']['status'] = 'syscall_argument_only_wait_not_verified'
            elif kind == 'timer':
                out['wait_target'] = {'kind': 'timer'}
            elif kind == 'signal':
                out['wait_target'] = {'kind': 'signal'}
            elif kind == 'child':
                out['wait_target'] = {'kind': 'child_process'}
            if number in SYSCALL_ARGUMENTS:
                arguments = syscall_arguments(number, values)
                out['syscall_arguments'] = arguments
                out['syscall_argument_status'] = 'decoded'
                if 'buffer_address' in arguments:
                    out['buffer_memory_regions'] = None
                mm = self.val(task, 'task_struct', 'mm')
                out['syscall_mm_address'] = hex(mm) if mm else None
                if kind == 'pathname':
                    out.update(self.pathname_context(task, arguments))
                elif kind == 'process' and not (number == 101 and arguments['request'] == 0):
                    target = arguments.get('target_tid', arguments.get('target_pid'))
                    out['target_processes'] = None
                    out['target_processes'] = self.process_targets(task, tid, target)
        except AnalysisError as exc:
            out.update(status='partial' if out['kernel_frames'] else 'unavailable', error=str(exc))
        return out


    def run(self, pid, process):
        """Return this process's activity/resource patches; do not mutate the input."""
        workspace = {key: copy.deepcopy(process.get(key, [])) for key in ('files', 'ipc', 'network')}
        self._populate_process(pid, workspace)
        return workspace

    def _populate_process(self, pid, process):
        started = time.perf_counter()
        self.stats['processes'] += 1
        activity = {'status': 'read_in_supported_scope', 'threads': [], 'errors': []}
        process['activity'] = activity
        try:
            for task, tid in self.inputs.threads(pid, self.inputs.tasks[pid]):
                if len(activity['threads']) >= self.max_nodes:
                    raise AnalysisError('Activity thread limit')
                activity['threads'].append(self.thread(task, tid))
        except AnalysisError as exc:
            activity['errors'].append(str(exc))
        self.populate_resources(process)
        if (activity['errors'] or any(t['status'] in ('partial', 'unavailable') or t.get('identity_errors') for t in activity['threads']) or
                any(e.get('kernel_data', {}).get('status') in ('partial', 'unavailable')
                    for group in ('files', 'network', 'ipc') for e in process[group])):
            activity['status'] = 'partial'
        activity['threads'].sort(key=lambda t: t['tid'])
        self.seconds += time.perf_counter() - started

    def populate_resources(self, process):
        """Enrich newly selected resources without walking thread stacks twice."""
        for group in ('files', 'ipc', 'network'):
            for entry in process[group]:
                if group != 'network':
                    result = self.resources.file(int(entry['file_address'], 16))
                    if result:
                        entry['kernel_data'] = result
                else:
                    sockets = [entry] + entry.get('mptcp_subflows', [])
                    for sock in sockets:
                        if sock.get('protocol') == 'tcp' and sock.get('socket_protocol') != 'mptcp':
                            sock['kernel_data'] = self.resources.tcp(int(sock['sk_address'], 16), sock)
                        else:
                            sock['kernel_data'] = {'status': 'unsupported',
                                'reason': 'Payload/progress decoding supports TCP, pipe and eventfd in this version'}


if __name__ == '__main__':
    from kernel_analyzer.relations.process_relations import main as feature_main
    raise SystemExit(feature_main(feature='activity'))
