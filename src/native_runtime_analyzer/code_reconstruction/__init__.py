"""Machine code recovery shared by the C/C++ and Rust analyzers.

For each function with unwind information this layer decodes the captured
bytes, builds basic blocks and call sites, and writes C-like pseudocode. It
reads only bytes present in the Core and never opens the executable on disk.
"""
from native_runtime_analyzer.runtime_metadata.demangle import demangle

from .cfg import build_cfg
from .decode import Decoder
from .discover import discover_functions
from .models import (Block, CallSite, CodeLimits, CodeReport, Edge, FunctionCode, Instruction, Pseudocode)
from .pseudocode import render_function

__all__ = ['Block', 'CallSite', 'CodeContext', 'CodeLimits', 'CodeReport', 'Edge', 'FunctionCode',
           'Instruction', 'Pseudocode', 'recover_code']

PRINTABLE = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


class CodeContext:
    """Names for addresses: functions, imported symbols and string literals."""

    def __init__(self, reader, functions, imports, limits, decoder):
        self.reader, self.functions, self.imports = reader, functions, imports or {}
        self.limits, self.decoder = limits, decoder
        self._literals, self._targets, self._stubs = {}, {}, {}
        self.discovered = {}         # start -> (end, name) for images without unwind information

    def display(self, name):
        return demangle(name) if name else name

    def default_name(self, address):
        """Name for a function without a symbol: its offset inside its image, stable across runs."""
        image_id = self.reader.image_of(address)
        if image_id is not None:
            try:
                return f'sub_{address - self.reader.image(image_id).load_bias:x}'
            except StopIteration:
                pass
        return f'sub_{address:x}'

    def _function_name(self, address):
        if address in self.discovered:
            return self.discovered[address][1], True
        info = self.functions.describe(address)
        exact = info.end > info.start and info.start == address
        return (info.name if exact or info.name else None), exact

    def _stub(self, address):
        """Name of the import a PLT stub jumps to, or None."""
        if address in self._stubs:
            return self._stubs[address]
        name = None
        data = self.reader.read(address, 16)
        if data and self.reader.is_code(address):
            for insn in self.decoder.decode(data, address):
                if insn.mnemonic in ('endbr64', 'nop'):
                    continue
                if insn.control == 'jump' and insn.ops and insn.ops[0][0] == 'mem' and insn.ops[0][7]:
                    name = self.imports.get(insn.ops[0][4])
                    if name is None:
                        pointer = self.reader.u64(insn.ops[0][4])
                        if pointer and self.reader.is_code(pointer):
                            name = self._function_name(pointer)[0]
                break
        self._stubs[address] = name
        return name

    def resolver(self, address, slot=False):
        """(name, is_function_start) of a call or jump destination."""
        key = (address, slot)
        if key in self._targets:
            return self._targets[key]
        if slot:
            name = self.imports.get(address)
            if name is None:
                pointer = self.reader.u64(address)
                if pointer and self.reader.is_code(pointer):
                    name = self._function_name(pointer)[0]
            result = (name, True)
        else:
            name, exact = self._function_name(address)
            if name is None or not exact:
                stub = self._stub(address)
                if stub:
                    name, exact = stub, True
                elif not exact:
                    name = None
            result = (name, exact)
        self._targets[key] = result
        return result

    def slot_name(self, address):
        name = self.imports.get(address)
        return self.display(name) if name else None

    def literal(self, address):
        """What an address the code refers to holds, else None.

        ('function', name), ('string', text) for a NUL-terminated string, or ('text', text) for
        printable bytes without a terminator (Rust literals): there the run can continue into
        the next literal, and only a length known elsewhere says where the string ends.
        """
        if address in self._literals:
            return self._literals[address]
        result = None
        if self.reader.is_code(address):
            name, exact = self._function_name(address)
            if exact:
                result = ('function', self.display(name) if name else self.default_name(address))
        elif self.reader.mapping_of(address) is not None:
            limit = self.limits.max_literal_bytes
            data = self.reader.read(address, limit + 1)
            if data is None:                         # the string may end before the captured page does
                for size in (64, 32, 16, 8):
                    data = self.reader.read(address, size)
                    if data is not None:
                        break
            if data:
                length = 0
                while length < len(data) and data[length] in PRINTABLE:
                    length += 1
                if length >= 4:
                    text = data[:length].decode('ascii')
                    terminated = length < len(data) and data[length] == 0
                    if not terminated and length >= limit:
                        text = text[:limit] + '...'
                    result = ('string' if terminated else 'text', text)
        self._literals[address] = result
        return result


def _read_fragments(reader, start, size):
    """Captured pieces of [start, start+size) and the ranges that are missing."""
    fragments, gaps = [], []
    step = reader.memory.max_read_size
    for offset in range(0, size, step):
        result = reader.memory.read_va_partial(start + offset, min(step, size - offset))
        fragments.extend((f.address, f.file_offset, f.data) for f in result.fragments)
        gaps.extend(dict(start=hex(g.start), end=hex(g.end), reason=g.reason) for g in result.gaps)
    return fragments, gaps


def decode_function(reader, decoder, start, end, limits):
    """(instructions, fragments, gaps) for one function range."""
    size = min(end - start, limits.max_function_bytes)
    fragments, gaps = _read_fragments(reader, start, size)
    if size < end - start:
        gaps.append(dict(start=hex(start + size), end=hex(end), reason='per-function byte budget'))
    instructions = []
    for address, file_offset, data in fragments:
        last = address
        for insn in decoder.decode(data, address, file_offset):
            instructions.append(insn)
            last = insn.pc + insn.size
        if last < address + len(data):
            gaps.append(dict(start=hex(last), end=hex(address + len(data)), reason='bytes do not decode as x86-64'))
    return instructions, fragments, gaps


def recover_code(reader, functions, *, imports=None, interesting=None, limits=None,
                 rust_abi=False, progress=None):
    """Decode, structure and render functions of the main image.

    rust_abi=True applies two Rust conventions when reading code: a function can return a
    pair in rax and rdx, and a string is a pointer with a separate length, not NUL-terminated.

    interesting maps a function start to the reasons it matters (a thread is
    inside it, a vtable points at it). Those functions go first, and library
    functions are decoded only when they are interesting.
    """
    limits = limits or CodeLimits()
    interesting = interesting or {}
    decoder = Decoder()
    context = CodeContext(reader, functions, imports, limits, decoder)
    bounds = {}
    for image_id in functions.frames:
        for start, end in functions.all_functions(image_id):
            if end > start:
                bounds.setdefault(start, (end, image_id))
    main = reader.images.main_image_id
    report = CodeReport('partial', [], 0, limits=limits)
    boundary = {}
    if main is not None and not any(image_id == main for _, image_id in bounds.values()):
        # No unwind information in the program itself: follow calls from known entry points.
        image = reader.image(main)
        elf = functions.elves.get(main)
        symbols = {address: name for address, _, name in (elf.symbols if elf else ())}
        seeds = [image.entry, *symbols, *interesting,
                 *(t.registers.get('rip', 0) for t in reader.memory.threads)]
        found, discovery_issues = discover_functions(reader, decoder, image, seeds,
                                                     max_functions=limits.max_functions,
                                                     max_bytes=limits.max_code_bytes)
        report.issues.extend(discovery_issues)
        for start, end in found.items():
            if end > start and start not in bounds:
                bounds[start] = (end, main)
                boundary[start] = 'call_target_discovery'
                context.discovered[start] = (end, symbols.get(start))
        if found:
            report.issues.append('function starts in the main image are estimated by following calls '
                                 '(no unwind information)')
    order = sorted(bounds, key=lambda s: (s not in interesting, bounds[s][1] != main, s))
    wanted = [s for s in order if s in interesting or bounds[s][1] == main]
    report.indexed_functions = len(bounds)
    total = 0
    for position, start in enumerate(wanted):
        if len(report.functions) >= limits.max_functions or total >= limits.max_code_bytes:
            report.issues.append(
                f'code budget reached: {len(wanted) - position} of {len(wanted)} functions not decoded')
            break
        end, image_id = bounds[start]
        if start in context.discovered:
            name = context.discovered[start][1]
            name_source, path = ('dynsym' if name else 'none'), reader.image(image_id).path
        else:
            info = functions.describe(start)
            name, name_source, path = info.name, info.name_source, info.image_path
        display = demangle(name) if name else context.default_name(start)
        function = FunctionCode(start, end, name, display, name_source, image_id, path,
                                boundary.get(start, 'unwind_info'), tuple(sorted(interesting.get(start, ()))))
        try:
            function.instructions, function.fragments, function.gaps = decode_function(
                reader, decoder, start, end, limits)
            total += sum(len(data) for _, _, data in function.fragments)
            build_cfg(function, context.resolver)
            function.pseudocode = render_function(function, context, limits, rust_abi=rust_abi)
            if function.pseudocode is not None:
                function.issues.extend(function.pseudocode.issues)
        except Exception as exc:  # noqa: BLE001 -- keep the other functions; the failure stays visible
            function.issues.append(f'code recovery failed: {type(exc).__name__}: {exc}')
        if not function.instructions and not function.issues:
            function.issues.append('code bytes were not captured')
        report.functions.append(function)
        if progress is not None and position % 500 == 499:
            progress(position + 1, len(wanted))
    incomplete = sum(1 for f in report.functions if not f.complete)
    if incomplete:
        report.issues.append(f'{incomplete} of {len(report.functions)} functions are partial')
    report.status = 'complete' if report.functions and not report.issues else 'partial'
    return report
