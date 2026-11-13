"""6. 스레드  (formerly rust_state/threads.py)

Per-thread state: registers, blocking system call, and CFI-unwound frames.
"""
import struct
from dataclasses import dataclass, field
from native_runtime_analyzer.runtime_metadata.unwind import CfiError, RA, RSP, step


# x86-64 numbers of calls a parked thread is usually sitting in.
SYSCALLS = {0: 'read', 1: 'write', 7: 'poll', 23: 'select', 35: 'nanosleep', 43: 'accept',
            44: 'sendto', 45: 'recvfrom', 46: 'sendmsg', 47: 'recvmsg', 61: 'wait4', 202: 'futex',
            230: 'clock_nanosleep', 232: 'epoll_wait', 247: 'waitid', 270: 'pselect6', 271: 'ppoll',
            281: 'epoll_pwait', 288: 'accept4', 441: 'epoll_pwait2', 34: 'pause', 42: 'connect',
            17: 'pread64', 18: 'pwrite64', 19: 'readv', 20: 'writev', 435: 'clone3', 56: 'clone'}
REG_INDEX = {'rax': 0, 'rdx': 1, 'rcx': 2, 'rbx': 3, 'rsi': 4, 'rdi': 5, 'rbp': 6, 'rsp': 7,
             'r8': 8, 'r9': 9, 'r10': 10, 'r11': 11, 'r12': 12, 'r13': 13, 'r14': 14, 'r15': 15, 'rip': 16}
MAX_FRAMES = 256


@dataclass
class Frame:
    index: int
    pc: int
    sp: int
    function: object
    offset: int | None
    method: str = 'cfi'        # cfi | stack_scan (heuristic: no unwind info for the callee)


@dataclass
class ThreadRecord:
    tid: int
    name: str | None
    leader: bool
    syscall: str | None
    syscall_args: tuple
    stack: tuple | None
    frames: list = field(default_factory=list)
    stop_reason: str | None = None


def _stack_mapping(reader, sp):
    mapping = reader.mapping_of(sp)
    return (mapping.start, mapping.end, mapping.path) if mapping else None


MAX_SCANS = 8          # stack-scan recoveries per thread
SCAN_WORDS = 512       # how far above sp a return address is searched (4 KiB)


def _scan_return(reader, functions, sp):
    """(slot, return address) of the first stack word above sp that follows a call.

    A word qualifies when it points into code that has unwind info (so the walk
    can continue with CFI) and the bytes before it encode a call: E8 rel32, or
    FF /2 in register, [reg], [reg+disp8], [rip+disp32]/[reg+disp32] forms.
    """
    if sp is None:
        return None
    data = reader.read(sp, SCAN_WORDS * 8)
    if data is None:
        for size in (2048, 512, 64):
            data = reader.read(sp, size)
            if data:
                break
    if not data:
        return None
    for i in range(len(data) // 8):
        word = struct.unpack_from('<Q', data, i * 8)[0]
        if not reader.is_code(word) or functions.fde(word - 1) is None:
            continue
        before = reader.read(word - 7, 7)
        if before is None:
            continue
        if before[2] == 0xE8 or (before[5] == 0xFF and 0xD0 <= before[6] <= 0xD7) \
                or (before[4] == 0xFF and before[5] & 0x38 == 0x10) \
                or (before[1] == 0xFF and before[2] & 0x38 == 0x10) \
                or (before[0] == 0xFF and before[1] & 0x38 == 0x10):
            return sp + i * 8, word
    return None


def recover_threads(reader, functions, comms=None):
    comms = comms or {}
    records = []
    for thread in reader.memory.threads:
        regs = thread.registers
        orig = regs['orig_rax']
        syscall = None
        if orig != (1 << 64) - 1:
            syscall = SYSCALLS.get(orig, f'syscall#{orig}')
        record = ThreadRecord(thread.tid, comms.get(thread.tid), thread.tid == reader.memory.pid, syscall,
                              (regs['rdi'], regs['rsi'], regs['rdx']) if syscall else (),
                              _stack_mapping(reader, regs['rsp']))
        current = {REG_INDEX[n]: regs[n] for n in REG_INDEX if n in regs}
        pc = current[RA]
        scans, pending_method = 0, 'cfi'
        for index in range(MAX_FRAMES):
            # A return address points after the call; look up the call itself.
            lookup = pc if index == 0 else pc - 1
            info = functions.describe(lookup)
            record.frames.append(Frame(index, pc, current.get(RSP), info,
                                       lookup - info.start if info.end > info.start else None, pending_method))
            pending_method = 'cfi'
            fde = functions.fde(lookup)
            caller = None
            if fde is not None:
                try:
                    caller, _ = step(reader, fde, current, lookup)
                except CfiError as exc:
                    record.stop_reason = str(exc)
            if fde is None or record.stop_reason:
                # No usable CFI (musl syscall stubs, panic=abort code): look for the
                # nearest stack word that is a return address right after a call.
                found = _scan_return(reader, functions, current.get(RSP))
                if found is None or scans >= MAX_SCANS:
                    # No CFI and no return address above: start routines without unwind
                    # info (musl, hand-written assembly) end the stack here.
                    record.stop_reason = record.stop_reason or (
                        'stack end (no unwind info, no return address above)' if found is None
                        else 'stack-scan limit')
                    break
                record.stop_reason = None
                scans += 1
                slot, ret = found
                caller = dict(current)
                caller[RA], caller[RSP] = ret, slot + 8
                pc, current = ret, caller
                pending_method = 'stack_scan'
                continue
            if caller is None:
                record.stop_reason = 'outermost frame'
                break
            pc = caller[RA]
            if pc == 0:
                record.stop_reason = 'outermost frame'
                break
            if caller.get(RSP, 0) <= current.get(RSP, 0):
                record.stop_reason = 'stack pointer did not advance'
                break
            current = caller
        else:
            record.stop_reason = 'frame limit'
        records.append(record)
    return records
