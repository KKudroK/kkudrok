"""Runtime state of a native (C/C++) process.

C and C++ have no runtime tables like Go's goroutine list or typed heap. What
the captured memory does give is used here: thread registers, unwind tables
for call stacks, the glibc allocator's own block headers, and C++ RTTI.
"""
import re
import struct

from native_runtime_analyzer.runtime_metadata.demangle import demangle, demangle_type
from native_runtime_analyzer.runtime_metadata.functions import FunctionIndex

from .heap_glibc import recover_heap
from .native_state import recover_state
from .reader import StateReader
from .threads import recover_threads

__all__ = ['FunctionIndex', 'StateReader', 'recover_heap', 'recover_native_state', 'recover_state',
           'recover_threads']

MAX_LISTED_ALLOCATIONS = 20000
MAX_DESCRIBED_BLOCKS = 4000
MAX_BLOCK_BYTES = 512
TEXT = re.compile(rb'[\x20-\x7e]{4,}')


def _text_at(reader, address, limit):
    """Printable text that starts exactly at address, or None."""
    data = reader.read(address, min(limit, 256))
    if not data:
        return None
    end = 0
    while end < len(data) and 0x20 <= data[end] < 0x7f:
        end += 1
    return data[:end].decode('ascii') if end >= 4 else None


def describe_block(reader, heap, functions, address, size):
    """What one heap block holds that can be read without type information.

    Returns pointers (with what they point to) and printable text found inside the
    block. C and C++ keep no field names in memory, so each item is given by its
    offset in the block.
    """
    data = reader.read(address, min(size, MAX_BLOCK_BYTES))
    if not data:
        return None
    pointers = []
    for offset in range(0, len(data) - 7, 8):
        value = struct.unpack_from('<Q', data, offset)[0]
        if value < 0x10000:
            continue
        block = heap.find(value)
        if block is not None:
            item = dict(offset=offset, target=hex(value), kind='heap', block=hex(block.address),
                        block_size=block.size)
            text = _text_at(reader, value, block.address + block.size - value)
            if text:
                item['text'] = text
            pointers.append(item)
        elif reader.is_code(value):
            info = functions.describe(value)
            pointers.append(dict(offset=offset, target=hex(value), kind='code',
                                 function=demangle(info.name) if info.name else info.label))
        elif reader.mapping_of(value) is not None and reader.read(value, 1) is not None:
            item = dict(offset=offset, target=hex(value), kind='data')
            text = _text_at(reader, value, 256)
            if text:
                item['text'] = text
            pointers.append(item)
    texts = [dict(offset=m.start(), text=m.group().decode('ascii')) for m in TEXT.finditer(data)]
    if not pointers and not texts:
        return None
    return dict(address=hex(address), size=size, pointers=pointers, text=texts,
                truncated=size > len(data))


def _frame(frame):
    info = frame.function
    known = info.end > info.start
    return dict(index=frame.index, pc=hex(frame.pc), sp=hex(frame.sp) if frame.sp else None,
                function=demangle(info.name) if info.name else info.label,
                symbol=info.name, function_address=hex(info.start) if known else None,
                offset=frame.offset, name_source=info.name_source, near=info.near, image=info.image_path,
                method=frame.method, frame_status='observed' if frame.index == 0 else 'unwound')


def recover_native_state(prepared, metadata, reader=None, functions=None):
    """Return (state dict, reader, function index, heap report)."""
    memory, images = prepared.memory, prepared.images
    reader = reader or StateReader(prepared)
    functions = functions or FunctionIndex(reader)
    state = recover_state(memory, images, metadata)      # frame-pointer frames, pointer roots, C++ vptrs
    details = memory.capture.collection.get('details', {})
    comms = {t['tid']: t.get('comm') for t in details.get('threads', ()) if isinstance(t, dict) and 'tid' in t}
    issues = list(state['issues'])
    issues.extend(f'unwind: {issue}' for issue in functions.issues)
    by_tid = {t['tid']: t for t in state['threads']}
    threads = []
    for record in recover_threads(reader, functions, comms):
        base = by_tid.get(record.tid, {})
        frames = [_frame(f) for f in record.frames]
        complete = record.stop_reason == 'outermost frame'
        threads.append(dict(
            tid=record.tid, name=record.name, leader=record.leader, syscall=record.syscall,
            syscall_args=[hex(a) for a in record.syscall_args],
            stack=dict(start=hex(record.stack[0]), end=hex(record.stack[1]), path=record.stack[2])
            if record.stack else None,
            registers=base.get('registers', {}), frames=frames, stop_reason=record.stop_reason,
            unwind_status='complete' if complete else 'partial',
            unwind_method='unwind tables (CFI); a frame marked stack_scan is a guess from a return address',
            frame_pointer_frames=base.get('frames', [])))
    state['threads'] = threads
    if any(t['unwind_status'] != 'complete' for t in threads):
        issues.append('some thread stacks could not be followed to the outermost frame')

    heap = recover_heap(reader)
    listed = heap.allocations[:MAX_LISTED_ALLOCATIONS]
    state['heap'] = dict(
        status=heap.status, allocator='glibc malloc' if heap.allocations else 'not identified',
        arenas=[{k: (hex(v) if isinstance(v, int) and k in ('arena', 'heap', 'first_chunk', 'top', 'walked_end')
                     else v) for k, v in arena.items()} for arena in heap.arenas],
        live_blocks=len(heap.allocations), live_bytes=sum(a.size for a in heap.allocations),
        free_blocks=len(heap.free), unknown_blocks=len(heap.unknown),
        allocations=[dict(address=hex(a.address), size=a.size, arena=a.arena) for a in listed],
        allocations_listed=len(listed), issues=list(heap.issues),
        note='block boundaries come from allocator headers; C and C++ keep no per-block type')
    if len(heap.allocations) > len(listed):
        issues.append(f'heap listing limit reached: {len(listed)} of {len(heap.allocations)} blocks listed')
    issues.extend(f'heap: {issue}' for issue in heap.issues)

    # Heap blocks with readable content: pointers and text by offset. This is the C/C++ counterpart
    # of typed objects: the allocator gives the block, the bytes give values, nothing gives names.
    blocks = []
    for allocation in heap.allocations:
        if len(blocks) >= MAX_DESCRIBED_BLOCKS:
            issues.append(f'heap block description limit reached: {MAX_DESCRIBED_BLOCKS} blocks described')
            break
        described = describe_block(reader, heap, functions, allocation.address, allocation.size)
        if described is not None:
            blocks.append(described)
    state['heap_blocks'] = blocks
    by_block = {block['address']: block for block in blocks}

    # A C++ object on the heap starts at a block that holds its vptr: the block gives the object size.
    objects = []
    for item in state['cpp_vptr_candidates']:
        slot = int(item['slot_va'], 16)
        base = item.get('complete_object_base_candidate')
        start = int(base, 16) if base else slot
        block = heap.find(start)
        mangled = item.get('type_name_mangled')
        item['type_name'] = demangle_type(mangled) if mangled else None
        if item.get('vtable_symbol'):
            item['vtable'] = demangle(item['vtable_symbol'])
        item['allocation'] = (dict(address=hex(block.address), size=block.size,
                                   object_at_block_start=block.address == start) if block else None)
        item['contents'] = by_block.get(hex(block.address)) if block else None
        objects.append(item)
    state['cpp_objects'] = objects
    state['issues'] = list(dict.fromkeys(issues))
    state['status'] = 'partial' if state['issues'] else 'complete'
    state['local_variables'] = dict(
        status='unavailable', reason='a Core has no variable names; stack slots are shown in pseudocode')
    return state, reader, functions, heap
