"""Find function starts in an image that carries no unwind information.

Some programs (for example static musl builds) drop .eh_frame. Their functions
are found by following code: start at known entry points, decode until the code
ends, and treat every direct call target as another function. Starts found this
way are estimates and are reported as such.
"""
import struct

MAX_SPAN = 256 << 10


def image_code_ranges(reader, image):
    return [(r.start, r.end) for r in image.load_ranges if r.flags & 1]


def _pointers_into_code(reader, image, ranges, limit=4 << 20):
    """Words in the image's data that hold an address inside its own code."""
    found, scanned = set(), 0
    for load in image.load_ranges:
        if load.flags & 1 or scanned >= limit:
            continue
        for address, data in reader.pieces(load.start, min(load.end, load.start + limit - scanned), overlap=0):
            scanned += len(data)
            usable = len(data) - len(data) % 8
            for (value,) in struct.iter_unpack('<Q', bytes(data[:usable])):
                if any(start <= value < end for start, end in ranges):
                    found.add(value)
    return found


def discover_functions(reader, decoder, image, seeds, *, max_functions=20000, max_bytes=16 << 20):
    """Return ({start: end}, issues) for one image, by following calls from the seeds."""
    ranges = image_code_ranges(reader, image)
    issues = []
    if not ranges:
        return {}, ['image has no executable range']

    def in_code(address):
        return any(start <= address < end for start, end in ranges)

    confident = [s for s in seeds if in_code(s)]
    candidates = sorted(_pointers_into_code(reader, image, ranges) - set(confident))
    covered = {}                 # instruction address -> function start that reached it
    ends, order, budget = {}, [], 0
    work = list(dict.fromkeys(confident))
    queued = set(work)
    weak = list(reversed(candidates))
    while work or weak:
        if work:
            start = work.pop()
        else:
            start = weak.pop()
            # A pointer into the middle of a known function is data, not a function start.
            if start in covered or start in ends:
                continue
        if start in ends:
            continue
        if len(ends) >= max_functions or budget >= max_bytes:
            issues.append('function discovery budget reached')
            break
        end, calls, decoded = _walk(reader, decoder, start, in_code, ends, covered)
        if not decoded:
            continue
        ends[start] = end
        order.append(start)
        budget += end - start
        for target in calls:
            if in_code(target) and target not in ends and target not in queued:
                queued.add(target)
                work.append(target)
    starts = sorted(ends)
    for position, start in enumerate(starts):
        following = starts[position + 1] if position + 1 < len(starts) else None
        if following is not None and ends[start] > following:
            ends[start] = following          # two estimates overlap: stop at the next start
    return ends, issues


def _walk(reader, decoder, start, in_code, known, covered):
    """Follow branches from `start`. Returns (end, call targets, instructions decoded)."""
    work, seen, calls = [start], set(), set()
    end, decoded = start, 0
    limit = start + MAX_SPAN
    while work:
        pc = work.pop()
        while True:
            if pc in seen or not in_code(pc) or pc >= limit or (pc != start and pc in known):
                break
            data = reader.read(pc, 512)
            if data is None:
                for size in (128, 32, 16):
                    data = reader.read(pc, size)
                    if data is not None:
                        break
            if not data:
                break
            stop = False
            progressed = False
            for insn in decoder.decode(data, pc):
                if insn.pc in seen or (insn.pc != start and insn.pc in known):
                    stop = True
                    break
                if insn.pc + insn.size > pc + len(data) - 15 and len(data) >= 512:
                    break                          # near the end of this read: fetch the next chunk
                seen.add(insn.pc)
                covered.setdefault(insn.pc, start)
                decoded += 1
                progressed = True
                end = max(end, insn.pc + insn.size)
                following = insn.pc + insn.size
                if insn.control == 'call':
                    if insn.target is not None:
                        calls.add(insn.target)
                elif insn.control == 'conditional_jump':
                    if insn.target is not None and start <= insn.target < limit:
                        work.append(insn.target)
                elif insn.control == 'jump':
                    target = insn.target
                    if target is not None:
                        # A jump just past the code seen so far stays in the function;
                        # a jump backwards before the start or far ahead is a tail call.
                        if start <= target <= end + 4096 and target not in known:
                            work.append(target)
                        else:
                            calls.add(target)
                    stop = True
                    break
                elif insn.control in ('return', 'trap'):
                    stop = True
                    break
                pc = following
            if stop or not progressed:
                break
    return end, calls, decoded
