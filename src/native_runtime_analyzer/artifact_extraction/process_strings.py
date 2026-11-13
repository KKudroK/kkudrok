"""Environment strings the kernel placed at the top of the main stack.

execve copies argv and envp strings to the highest addresses of the initial
stack. They stay there for the life of the process unless the program
overwrites them, so a Core usually still holds the values the process started
with. A later setenv() stores its value on the heap and is not found here.
"""
import re

ENVIRONMENT = re.compile(rb'([A-Za-z_][A-Za-z0-9_]{0,127})=([^\x00]{0,8192})\x00')
TAIL_BYTES = 256 << 10


def startup_strings(memory, store):
    """Add environment variables found in the initial stack area. Returns how many."""
    stack = next((m for m in memory.mappings if m.path == '[stack]'), None)
    if stack is None:
        store.issues.append('initial stack mapping not present; startup environment not read')
        return 0
    start = max(stack.start, stack.end - TAIL_BYTES)
    result = memory.read_va_partial(start, stack.end - start)
    found = 0
    for fragment in result.fragments:
        for match in ENVIRONMENT.finditer(fragment.data):
            name = match.group(1).decode('ascii')
            value = match.group(2).decode('utf-8', 'replace')
            store.add('environment_variable', dict(name=name, value=value),
                      address=fragment.address + match.start(), size=match.end() - match.start() - 1,
                      status='observed',
                      reason='string in the initial stack area; value at process start, later changes not shown')
            found += 1
    if result.gaps:
        store.issues.append('part of the initial stack area was not captured')
    return found
