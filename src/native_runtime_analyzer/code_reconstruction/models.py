"""Records of recovered machine code. Every address interval is [start, end)."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CodeLimits:
    """Budgets are reported when reached; a reached budget never looks like absence."""
    max_functions: int = 6000
    max_code_bytes: int = 12 << 20
    max_function_bytes: int = 256 << 10
    max_pseudocode_instructions: int = 6000
    max_literal_bytes: int = 96


@dataclass(slots=True)
class Instruction:
    pc: int
    size: int
    raw: bytes
    mnemonic: str            # without prefixes such as rep, lock, bnd, notrack
    op_str: str
    ops: tuple               # ('reg', name, bits) | ('imm', value, bits)
    #                          | ('mem', base, index, scale, disp, bits, segment, rip_relative)
    #                          a rip-relative operand stores the absolute address in disp
    control: str             # other | call | jump | conditional_jump | return | trap | syscall
    target: int | None       # direct branch or call destination
    cc: str | None           # condition code of jcc / setcc / cmovcc
    reads: frozenset         # canonical 64-bit register names
    writes: frozenset
    file_offset: int | None  # position of these bytes in the Core file
    target_name: str | None
    prefix: str

    def to_dict(self):
        return dict(pc=hex(self.pc), size=self.size, bytes_hex=self.raw.hex(),
                    mnemonic=(self.prefix + ' ' if self.prefix else '') + self.mnemonic,
                    operands=self.op_str, control=self.control,
                    target=hex(self.target) if self.target is not None else None,
                    target_name=self.target_name, core_offset=self.file_offset)


@dataclass
class Block:
    start: int
    end: int
    instructions: list
    terminator: str
    successors: list = field(default_factory=list)      # block start addresses inside the function
    predecessors: list = field(default_factory=list)

    def to_dict(self):
        return dict(start=hex(self.start), end=hex(self.end),
                    instruction_pcs=[hex(i.pc) for i in self.instructions], terminator=self.terminator)


@dataclass(frozen=True)
class Edge:
    source: int
    target: int | None
    kind: str        # taken | fallthrough | jump | tail_call | indirect | external
    status: str      # resolved | external | unresolved

    def to_dict(self):
        return dict(source=hex(self.source), target=hex(self.target) if self.target is not None else None,
                    kind=self.kind, status=self.status)


@dataclass(frozen=True)
class CallSite:
    caller: int
    pc: int
    target: int | None
    target_name: str | None
    kind: str        # direct | plt | got_indirect | indirect | tail | syscall
    status: str      # resolved | candidate | unresolved_indirect
    file_offset: int | None
    raw: bytes

    def to_dict(self):
        return dict(caller=hex(self.caller), pc=hex(self.pc),
                    target=hex(self.target) if self.target is not None else None,
                    target_name=self.target_name, kind=self.kind, status=self.status,
                    execution_proven=False,
                    evidence=dict(va=hex(self.pc), core_offset=self.file_offset, bytes_hex=self.raw.hex()))


@dataclass
class Pseudocode:
    text: str
    line_map: list           # [{line, pcs}] each generated line and the instructions it came from
    mode: str                # structured | labels | machine_listing
    issues: list = field(default_factory=list)

    @property
    def complete(self):
        return not self.issues


@dataclass
class FunctionCode:
    start: int
    end: int
    name: str | None
    display_name: str
    name_source: str         # dynsym | signature | none
    module: str | None       # image id
    module_path: str | None
    boundary: str            # unwind_info | symbol_size
    reasons: tuple = ()      # why this function matters: stack:<tid>, vtable method, ...
    instructions: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    edges: list = field(default_factory=list)
    calls: list = field(default_factory=list)
    literals: list = field(default_factory=list)     # {pc, address, text, kind}
    gaps: list = field(default_factory=list)         # {start, end, reason}: bytes that could not be decoded
    fragments: list = field(default_factory=list)    # (address, file_offset, bytes) captured machine code
    pseudocode: Pseudocode | None = None
    issues: list = field(default_factory=list)

    @property
    def decoded_bytes(self):
        return sum(i.size for i in self.instructions)

    @property
    def complete(self):
        return bool(self.instructions) and not self.gaps and not self.issues


@dataclass
class CodeReport:
    status: str
    functions: list
    indexed_functions: int
    issues: list = field(default_factory=list)
    limits: CodeLimits = field(default_factory=CodeLimits)
    limitations: tuple = (
        'pseudocode is generated from machine code; it is not the original source',
        'variable and function names without symbols are generated',
        'a decoded call or branch shows what the code can do, not that it ran',
        'indirect calls and jump tables are shown unresolved',
    )

    @property
    def calls(self):
        return [call for function in self.functions for call in function.calls]
