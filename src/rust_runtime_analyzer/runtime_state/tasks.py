"""9. tokio task  (formerly rust_state/tasks.py)

tokio task census from the runtime's own task headers.

Every spawned tokio task is one heap block that starts with
``task::core::Header`` (repr(C)): state (AtomicUsize), queue_next, vtable,
owner_id. The vtable is a static of seven function pointers (poll, schedule,
dealloc, try_read_output, drop_join_handle_slow, drop_abort_handle, shutdown)
followed by trailer_offset, scheduler_offset and id_offset. The poll pointer
is distinct per future type, so it groups tasks by what they run.

Status: derived from tokio 1.x sources. In this repository it is verified only
against synthetic memory, because the build environment had no crates.io
access; results are reported as ``heuristic`` until a real tokio fixture runs.
"""
from array import array
from dataclasses import dataclass, field


STATE_BITS = ((1, 'RUNNING'), (2, 'COMPLETE'), (4, 'NOTIFIED'), (8, 'JOIN_INTEREST'),
              (16, 'JOIN_WAKER'), (32, 'CANCELLED'))
REF_ONE = 64
HEADER_VTABLE = 16
FN_SLOTS = 7


@dataclass
class TaskVtable:
    address: int
    functions: tuple
    trailer_offset: int
    scheduler_offset: int
    id_offset: int


@dataclass
class TaskRecord:
    address: int
    task_id: int | None
    state: int
    flags: tuple
    references: int
    vtable: int
    poll: dict
    future_bytes: int | None
    status: str = 'heuristic'
    strings: list = field(default_factory=list)


def find_task_vtables(reader, starts):
    found = {}
    for image in reader.images.images:
        for load in image.load_ranges:
            if load.flags & 1:
                continue
            for piece_start, data in reader.pieces(load.start, load.end):
                skip = (-piece_start) % 8
                _scan_task_vtables(data[skip:], piece_start + skip, starts, found)
    return found


def _scan_task_vtables(data, base, starts, found):
    """Seven function starts followed by trailer/scheduler/id offsets, in one captured run."""
    words = array('Q')
    words.frombytes(data[:len(data) // 8 * 8])
    for i in range(len(words) - FN_SLOTS - 3 + 1):
        if words[i] not in starts or words[i + 6] not in starts:
            continue
        fns = words[i:i + FN_SLOTS]
        if not all(f in starts for f in fns) or len(set(fns)) < 5:
            continue
        trailer, scheduler, ident = words[i + FN_SLOTS:i + FN_SLOTS + 3]
        if not (32 <= scheduler < ident < trailer < 1 << 16 and scheduler % 8 == 0
                and ident % 8 == 0 and trailer % 8 == 0):
            continue
        found[base + i * 8] = TaskVtable(base + i * 8, tuple(fns), trailer, scheduler, ident)
    return found


def recover_tasks(reader, heap, functions, objects=()):
    starts = set()
    for image_id in functions.frames:
        starts.update(s for s, _ in functions.all_functions(image_id))
    vtables = find_task_vtables(reader, starts)
    tasks = []
    if not vtables:
        return tasks, vtables
    strings_by_block = {}
    for obj in objects:
        if obj.kind == 'string' and obj.holder.startswith('alloc:'):
            strings_by_block.setdefault(int(obj.holder[6:], 16), []).append(obj.fields['value'])
    for block in heap.allocations:
        vt = reader.u64(block.address + HEADER_VTABLE)
        if vt not in vtables:
            continue
        table = vtables[vt]
        state = reader.u64(block.address)
        references = state // REF_ONE
        if not 0 < references < 1 << 20 or block.size < table.trailer_offset:
            continue
        poll = functions.describe(table.functions[0])
        tasks.append(TaskRecord(
            block.address, reader.u64(block.address + table.id_offset), state,
            tuple(name for bit, name in STATE_BITS if state & bit), references, vt,
            dict(address=table.functions[0], name=poll.name, source=poll.name_source),
            table.trailer_offset - table.id_offset - 8,
            strings=strings_by_block.get(block.address, [])[:16]))
    return tasks, vtables
