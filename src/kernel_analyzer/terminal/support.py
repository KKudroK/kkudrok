"""Version-derived layouts and ordered, hole-preserving terminal evidence."""
import base64
import gzip
import json
import lzma
from pathlib import Path

from kernel_analyzer.relations.kernel_io import (
    AnalysisError, Cache, Layout, Reader, RelationLayout, SparseLime,
    FieldAccess, bootstrap, file_identity, page_physical,
)
from kernel_analyzer.forensics.shared import PATH_FIELDS, FD_FIELDS, SYMBOLS, merge_fields, fds
from kernel_analyzer.relations.process_files import CONTENT_FIELDS

PIPE_FIELDS = {
    'file': 'f_op private_data', 'inode': 'i_pipe',
    'pipe_inode_info': 'head tail ring_size bufs tmp_page',
    'pipe_buffer': 'page offset len ops', 'page': '',
}


def tty_driver_constants(raw):
    """The numeric driver types became an enum with different values.

    Prefer constants attached to this kernel's actual field type. Older kernels
    expose integer fields and the reviewed tty_driver.h macro values instead.
    """
    profiles = {
        'type': {'TTY_DRIVER_TYPE_SYSTEM': 1, 'TTY_DRIVER_TYPE_CONSOLE': 2,
                 'TTY_DRIVER_TYPE_SERIAL': 3, 'TTY_DRIVER_TYPE_PTY': 4,
                 'TTY_DRIVER_TYPE_SCC': 5, 'TTY_DRIVER_TYPE_SYSCONS': 6},
        'subtype': {'PTY_TYPE_MASTER': 1, 'PTY_TYPE_SLAVE': 2},
    }
    result = {}
    fields = raw.get('user_types', {}).get('tty_driver', {}).get('fields', {})
    for field, legacy in profiles.items():
        desc = fields.get(field, {}).get('type', {})
        if desc.get('kind') == 'enum':
            values = raw.get('enums', {}).get(desc.get('name'), {}).get('constants', {})
            if not all(name in values for name in legacy):
                raise AnalysisError('Incomplete tty_driver enum constants for ' + field)
            result[field] = {name: int(values[name]) for name in legacy}
            result[field + '_basis'] = 'same_kernel_isf_enum'
        elif desc.get('kind') == 'base':
            result[field] = legacy
            result[field + '_basis'] = 'reviewed_legacy_tty_driver_macros'
        else:
            raise AnalysisError('Unsupported tty_driver field type: ' + field)
    return result


def flip_has_status_flags(flags, flags_size=1):
    if flags not in (0, 1) or flags_size not in (1, 4):
        raise AnalysisError('Unsupported tty_buffer flags layout or value')
    # Legacy int TTYB_NORMAL=1 means no status array; newer bool flags=true
    # means a status array is present. The polarity is intentionally reversed.
    return bool(flags) if flags_size == 1 else not bool(flags)


def flip_capacity(size, flags, flags_size=1):
    """Linux tty_buffer reserves 2*size bytes, shared with optional status flags.

    With bool flags=false all of that allocation stores characters. See Linux
    drivers/tty/tty_buffer.c::__tty_buffer_request_room (v6.8 and v6.18).
    """
    has_flags = flip_has_status_flags(flags, flags_size)
    if not 0 <= size <= 1024 * 1024:
        raise AnalysisError('Unsupported tty_buffer flags or allocation size')
    return size if has_flags else 2 * size


def open_capture(dump, isf, fields):
    dump, isf = Path(dump), Path(isf)
    opener = gzip.open if isf.suffix == '.gz' else lzma.open if isf.suffix == '.xz' else open
    with opener(isf, 'rt', encoding='utf-8') as source:
        raw = json.load(source)
    cache = Cache(None)
    base, _ = Layout.load(isf, cache)
    layout = RelationLayout.compile(raw, merge_fields(PATH_FIELDS, FD_FIELDS, CONTENT_FIELDS, PIPE_FIELDS, fields),
                                    (*SYMBOLS, 'pipefifo_fops'))
    memory = SparseLime(dump)
    try:
        kernel, _ = bootstrap(memory, base, cache, {'dump': file_identity(dump), 'isf': file_identity(isf)})
        return memory, base, layout, Reader(kernel, layout), raw
    except BaseException:
        memory.close()
        raise


def ring_window(evidence, head, tail, capacity, prefix='read'):
    """Do not concatenate bytes across holes or interpret echo opcodes as ANSI.

    Counters are kernel size_t values. At unsigned wrap the previous full cycle
    is ambiguous, so only the queue can be given an unambiguous length.
    """
    bits = 64
    distance = (head - tail) & ((1 << bits) - 1)
    valid = capacity > 0 and capacity & (capacity - 1) == 0 and distance <= capacity
    row = {'counter_range_valid': valid, 'segments': [], 'pending_segments': [],
           'encoding': 'kernel_echo_operations' if prefix == 'echo' else 'terminal_byte_stream',
           'counter_wrap_observed': tail > head}
    if not valid:
        row['ordering_error'] = 'Queue distance exceeds ring capacity or invalid capacity'
        return row
    length = capacity if tail > head else min(head, capacity)
    start = (head - length) & ((1 << bits) - 1)
    row.update(window_start=start, window_end=head, window_length=length,
               prefix_unavailable=head > capacity or tail > head,
               pending_length=distance)

    def slice_ring(first, count):
        result = []
        done = 0
        while done < count:
            index = (first + done) % capacity
            extent = next((e for e in evidence['extents'] if e['offset'] <= index < e['offset'] + e['length']), None)
            if extent is None:
                take = min(count - done, capacity - index)
                result.append({'status': 'unreadable', 'offset': done, 'length': take})
            else:
                at = index - extent['offset']
                take = min(count - done, capacity - index, extent['length'] - at)
                item = {'status': extent['status'], 'offset': done, 'length': take,
                        'allocation_offset': index, 'counter': (first + done) & ((1 << bits) - 1)}
                if extent['status'] == 'read':
                    data = base64.b64decode(extent['base64'])[at:at + take]
                    item.update(base64=base64.b64encode(data).decode(),
                                dump_file_offset=extent['dump_file_offset'] + at,
                                physical_address=hex(int(extent['physical_address'], 16) + at))
                else:
                    item['error'] = extent.get('error', 'Missing bytes')
                result.append(item)
            done += take
        return result

    row['segments'] = slice_ring(start, length)
    row['pending_segments'] = slice_ring(head - distance, distance)
    row['complete_window'] = all(s['status'] == 'read' for s in row['segments'])
    return row


def recover_pipes(memory, layout, reader, selected_tasks, evidence, issues):
    """Read queues and separately labeled allocation residues; no invented order."""
    if 'pipefifo_fops' not in layout.symbols:
        issues.issue('pipe_support', 'pipefifo_fops symbol unavailable')
        return []
    # Unused optional pipe layouts must not mark a PTY-only selection partial.
    has_pipe = False
    for task, pid in selected_tasks:
        for fd, file in fds(reader, layout, task, issues):
            try:
                if reader.value(file, 'file', 'f_op') == reader.symbol('pipefifo_fops'):
                    has_pipe = True
                    break
            except AnalysisError as error:
                issues.issue('pipe_fd', error, pid=pid, fd=fd, file_address=hex(file))
        if has_pipe:
            break
    if not has_pipe:
        return []
    if not all(layout.has('pipe_inode_info', f) for f in ('head', 'tail', 'ring_size', 'bufs', 'tmp_page')):
        issues.issue('pipe_support', 'Pipe layout unsupported by supplied ISF')
        return []
    access = FieldAccess(reader, layout)
    seen = {}

    def page_content(page, label):
        row = {'page_address': hex(page), 'classification': label}
        try:
            physical = page_physical(reader, access, page)
            row['evidence'], _ = evidence(reader.base.direct_base + physical, 4096, label)
        except AnalysisError as error:
            row.update(status='not_collected_or_unreadable', error=str(error))
            issues.issue('pipe_page', error, page_address=hex(page))
        return row

    for task, pid in selected_tasks:
        for fd, file in fds(reader, layout, task, issues):
            try:
                if reader.value(file, 'file', 'f_op') != reader.symbol('pipefifo_fops'):
                    continue
                inode = reader.value(file, 'file', 'f_inode')
                pipe = reader.value(inode, 'inode', 'i_pipe')
                owner = {'pid': pid, 'fd': fd, 'file_address': hex(file)}
                if pipe in seen:
                    seen[pipe]['owners'].append(owner)
                    continue
                head, tail, ring, buffers = [reader.value(pipe, 'pipe_inode_info', f) for f in ('head', 'tail', 'ring_size', 'bufs')]
                pending = (head - tail) & 0xffffffff
                if not ring or ring > 4096 or ring & (ring - 1) or pending > ring or not buffers:
                    raise AnalysisError('Invalid pipe ring bounds')
                row = {'pipe_address': hex(pipe), 'owners': [owner], 'head': head, 'tail': tail,
                       'ring_size': ring, 'pending_entries': pending, 'slots': [], 'temporary_pages': []}
                seen[pipe] = row
                active = {(tail + i) & (ring - 1): i for i in range(pending)}
                temp = reader.value(pipe, 'pipe_inode_info', 'tmp_page')
                if temp:
                    row['temporary_pages'].append(page_content(temp, 'retained_tmp_page_residue_not_current_output'))
                for i in range(ring):
                    address = buffers + i * layout.sizes['pipe_buffer']
                    page = reader.value(address, 'pipe_buffer', 'page')
                    if not page:
                        continue
                    offset = reader.value(address, 'pipe_buffer', 'offset')
                    length = reader.value(address, 'pipe_buffer', 'len')
                    if not 0 <= offset <= 4096 or not 0 <= length <= 4096 - offset:
                        issues.issue('pipe_slot_bounds', 'Invalid offset/length', pipe_address=hex(pipe), slot=i)
                        continue
                    item = {'slot': i, 'active': i in active, 'offset': offset, 'length': length,
                            'matches_tmp_page': page == temp}
                    if i in active:
                        item['queue_order'] = active[i]
                    item['page'] = page_content(page, 'active_queue' if i in active else 'inactive_slot_candidate_liveness_unconfirmed')
                    row['slots'].append(item)
            except AnalysisError as error:
                issues.issue('pipe', error, pid=pid, fd=fd)
    return list(seen.values())
