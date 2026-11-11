"""Runtime-budgeted access to the existing positioned partial-read model."""
from go_runtime_analyzer.memory_input.elf import ADDRESS_LIMIT
from go_runtime_analyzer.memory_input.models import MemoryGap, ReadResult

from .models import FieldObservation


class StateReader:
    """Charge the whole request before any I/O, or return one budget gap.

    No partial prefix is read on denial. Callers can retain independently read
    fields and explicitly request a smaller chunk using budget.remaining().
    InputChangedError propagates at both boundaries, including denied reads.
    """
    def __init__(self, memory, budget):
        self.memory, self.budget = memory, budget

    def read(self, address, size, *, purpose='decode'):
        if (type(address) is not int or type(size) is not int
                or not 0 <= address < ADDRESS_LIMIT or size < 0
                or address + size > ADDRESS_LIMIT):
            raise ValueError('request must be a nonnegative range in the 64-bit address space')
        if purpose not in ('scan', 'decode'):
            raise ValueError('read purpose must be scan or decode')
        self.memory.verify_unchanged()
        kind = purpose+'_bytes'
        if not self.budget.consume(kind, size):
            self.memory.verify_unchanged()
            return ReadResult(address, size, (),
                              (MemoryGap(address, address + size, 'runtime_budget:'+kind),))
        fragments, gaps = [], []
        cursor = address
        while cursor < address + size:
            amount = min(address + size - cursor, self.memory.limits.max_read_bytes,
                         self.memory.max_read_size)
            result = self.memory.read_va_partial(cursor, amount)
            fragments.extend(result.fragments)
            gaps.extend(result.gaps)
            cursor += amount
        self.memory.verify_unchanged()
        return ReadResult(address, size, tuple(fragments), tuple(gaps))

    def field(self, address, size, *, signed=False):
        if type(size) is not int or size <= 0:
            raise ValueError('field width must be a positive integer')
        if type(signed) is not bool:
            raise ValueError('signed must be a boolean')
        result = self.read(address, size)
        if not result.complete:
            issues = tuple(dict.fromkeys(gap.reason for gap in result.gaps))
            return FieldObservation(address, read=result, issues=issues)
        value = int.from_bytes(b''.join(fragment.data for fragment in result.fragments),
                               'little', signed=signed)
        return FieldObservation(address, value, result)
