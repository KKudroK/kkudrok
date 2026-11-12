"""Input-local evidence, function budgets and aggregate resource accounting."""
from dataclasses import asdict, dataclass, field, fields

from go_runtime_analyzer.memory_input.models import PreparedInput
from go_runtime_analyzer.runtime_state.models import RuntimeStateReport


@dataclass(frozen=True)
class CodeLimits:
    max_read_bytes: int = 256 << 20
    max_functions: int = 200_000
    max_instructions: int = 1_000_000
    max_blocks: int = 200_000
    max_edges: int = 400_000
    max_calls: int = 200_000
    max_ir_nodes: int = 2_000_000
    max_worklist_steps: int = 1_000_000
    max_block_updates: int = 64
    max_value_candidates: int = 8
    max_summary_updates: int = 4
    max_type_depth: int = 32
    max_type_nodes: int = 4096
    max_model_bytes: int = 4096
    max_summary_expr_nodes: int = 4096
    max_expression_nodes: int = 1_000_000
    max_total_work: int = 20_000_000

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or not 0 < value < 1 << 64:
                raise ValueError(f'{item.name} must be a positive 64-bit integer')


_BUDGET_KINDS = ('read_bytes', 'functions', 'instructions', 'blocks', 'edges', 'calls',
                 'ir_nodes', 'worklist_steps', 'expression_nodes')
_GLOBAL_KINDS = ('read_bytes', 'functions')


@dataclass
class CodeBudget:
    """Function-local limits, separate shared indexes, and one total-work cap.

    Public counters are totals. Function views persist across analysis revisions;
    read bytes and admitted function count always use the global limits.
    """
    limits: CodeLimits = field(default_factory=CodeLimits)
    read_bytes: int = field(default=0, init=False)
    functions: int = field(default=0, init=False)
    instructions: int = field(default=0, init=False)
    blocks: int = field(default=0, init=False)
    edges: int = field(default=0, init=False)
    calls: int = field(default=0, init=False)
    ir_nodes: int = field(default=0, init=False)
    worklist_steps: int = field(default=0, init=False)
    expression_nodes: int = field(default=0, init=False)
    issues: list[str] = field(default_factory=list, init=False)
    total_work: int = field(default=0, init=False)
    _shared: dict = field(default_factory=dict, init=False, repr=False)
    _functions: dict = field(default_factory=dict, init=False, repr=False)

    @property
    def exhausted(self):
        return bool(self.issues)

    @property
    def global_exhausted(self):
        return 'total_work budget exhausted' in self.issues

    @property
    def last_failure(self):
        return dict(self._shared['last_failure'])

    def for_function(self, key):
        return FunctionBudget(self, tuple(key))

    def remaining(self, kind):
        return self._remaining(kind, self._shared)

    def _remaining(self, kind, usage):
        if kind not in _BUDGET_KINDS:
            raise ValueError(f'unknown code budget: {kind}')
        if kind in _GLOBAL_KINDS:
            return max(0, getattr(self.limits, 'max_'+kind) - getattr(self, kind))
        return max(0, min(getattr(self.limits, 'max_'+kind) - usage.get(kind, 0),
                          self.limits.max_total_work - self.total_work))

    def consume(self, kind, amount):
        return self._consume(kind, amount, self._shared)

    def _consume(self, kind, amount, usage):
        if type(amount) is not int or not 0 <= amount < 1 << 64:
            raise ValueError('budget charge must be a non-negative 64-bit integer')
        remaining = self._remaining(kind, usage)
        if amount > remaining:
            global_stop = kind not in _GLOBAL_KINDS and amount > self.limits.max_total_work - self.total_work
            reason = 'total_work budget exhausted' if global_stop else f'{kind} budget exhausted'
            scope = 'global' if global_stop or kind in _GLOBAL_KINDS else 'shared' if usage is self._shared else 'function'
            usage['last_failure'] = dict(reason=reason, scope=scope,
                used=self.total_work if global_stop else getattr(self, kind) if kind in _GLOBAL_KINDS else usage.get(kind, 0),
                limit=self.limits.max_total_work if global_stop else getattr(self.limits, 'max_'+kind))
            local_issues = usage.setdefault('issues', [])
            if reason not in local_issues:
                local_issues.append(reason)
            if reason not in self.issues:
                self.issues.append(reason)
            return False
        setattr(self, kind, getattr(self, kind)+amount)
        usage[kind] = usage.get(kind, 0)+amount
        if kind not in _GLOBAL_KINDS:
            self.total_work += amount
        return True

    def function_report(self, key):
        usage = self._functions.get(tuple(key), {})
        return dict(scope='function',
                    used={kind: usage.get(kind, 0) for kind in _BUDGET_KINDS if kind not in _GLOBAL_KINDS},
                    issues=list(usage.get('issues', ())))

    def to_dict(self):
        return dict(scope='aggregate', limits=asdict(self.limits),
                    **{kind: getattr(self, kind) for kind in _BUDGET_KINDS},
                    total_work=self.total_work, issues=list(self.issues),
                    shared={kind: self._shared.get(kind, 0) for kind in _BUDGET_KINDS},
                    shared_issues=list(self._shared.get('issues', ())),
                    global_limits=['max_read_bytes', 'max_functions', 'max_total_work'])


class FunctionBudget:
    """An identity-bound view; creating another view never resets its counters."""
    def __init__(self, parent, key):
        self.parent, self.key = parent, key
        self.usage = parent._functions.setdefault(key, {})

    @property
    def limits(self):
        return self.parent.limits

    @property
    def global_exhausted(self):
        return self.parent.global_exhausted

    def remaining(self, kind):
        return self.parent._remaining(kind, self.usage)

    def consume(self, kind, amount):
        return self.parent._consume(kind, amount, self.usage)

    def used(self, kind):
        return self.usage.get(kind, 0)

    @property
    def last_failure(self):
        return dict(self.usage['last_failure'])


@dataclass
class Instruction:
    """Canonical record compatible with the existing Go1.26 IR lifter."""
    address: int
    size: int
    bytes_hex: str
    mnemonic: str
    op_str: str
    instruction_id: int
    groups: list
    operands: list
    registers_read: list | None
    registers_written: list | None
    flags: dict
    control: str
    target: int | None
    provenance: list
    annotation_index: int | None = None
    access_status: str = 'backend_reported'
    reason: str | None = None

    @property
    def end(self):
        return self.address + self.size

    def to_dict(self):
        return {item.name: getattr(self, item.name) for item in fields(self)}


@dataclass
class Block:
    start: int
    end: int
    instructions: list[int]
    terminator: str
    entry_reachable: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class ControlEdge:
    source_block: int
    instruction: int
    kind: str
    target: int | None
    destination_block: int | None
    status: str
    reason: str | None = None
    condition: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class CallSite:
    caller: list
    address: int
    kind: str
    form: str
    target: int | None
    expression: dict | None
    callee: dict | None
    target_kind: str | None
    target_offset: int | None
    boundary_status: str
    possible_continuation: int | None
    status: str
    reason: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class FunctionCode:
    module_address: int | None
    function: dict
    metadata: object
    instructions: list[Instruction] = field(default_factory=list)
    fragments: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    code_evidence: dict = field(default_factory=dict)
    anchor_status: str = 'rejected'
    structured_complete: bool = False
    processing_complete: bool = False
    issues: list[str] = field(default_factory=list)
    unexplored_instructions: list = field(default_factory=list)
    unexplored_targets: list = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)
    edges: list[ControlEdge] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)
    unreachable_instructions: list[int] = field(default_factory=list)
    cfg_closed: bool = False
    budget_events: list = field(default_factory=list)
    ir: object = field(default=None, repr=False)
    dataflow: object = field(default=None, repr=False)
    dataflow_attempts: list = field(default_factory=list, repr=False)
    signature: object = field(default=None, repr=False)
    summary: object = field(default=None, repr=False)
    call_analysis: object = field(default=None, repr=False)
    runtime_observations: list = field(default_factory=list)
    indirect_targets: list = field(default_factory=list)
    pseudocode: object = field(default=None, repr=False)
    source_map: dict = field(default_factory=dict)
    expression_status: object = field(default=None, repr=False)
    failures: list = field(default_factory=list)
    _presentation_inputs: tuple = field(default=(), repr=False)
    _unresolved_edges: int = field(default=0, init=False, repr=False)

    @property
    def key(self):
        return self.module_address, self.function['index']


@dataclass
class CodeContext:
    prepared: PreparedInput
    runtime: RuntimeStateReport
    budget: CodeBudget = field(default_factory=CodeBudget)
    functions: dict = field(default_factory=dict, init=False)
    decoded: dict = field(default_factory=dict, init=False)
    cfg: dict = field(default_factory=dict, init=False)
    _session_token: object = field(default_factory=object, init=False, repr=False)
    evidence: object = field(default=None, init=False, repr=False)
    engine_budget: object = field(default=None, init=False, repr=False)
    call_analysis: object = field(default=None, init=False, repr=False)
    observations: object = field(default=None, init=False, repr=False)
    _function_index: object = field(default=None, init=False, repr=False)
    _instruction_indexes: dict = field(default_factory=dict, init=False, repr=False)
    _pending_calls: dict = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self):
        memory = self.prepared.memory
        if memory is None or self.runtime.source_memory is not memory:
            raise ValueError('runtime report must belong to this open PreparedInput memory')
        memory.verify_unchanged()
        from .analysis import EngineBudget, EvidenceStore
        self.evidence = EvidenceStore(self._session_token)
        self.engine_budget = EngineBudget(self.budget)
        if self.runtime.metadata is not None:
            for result in self.runtime.metadata.modules:
                for function in result.functions:
                    self.functions.setdefault((result.module.address, function.index), []).append(
                        (result.module, function))

    def engine_for(self, code):
        from .analysis import EngineBudget
        return EngineBudget(self.budget.for_function(code.key))

# The original constant/address lattice and byte-memory state are canonical.
from .data_flow.models import Value as AbstractValue, State


@dataclass
class CodeRecoveryReport:
    """Retained fourth-layer results; exporting never consults the input session."""
    go_version: str | None
    status: str
    input_status: str
    functions: list = field(default_factory=list)
    budget: CodeBudget = field(default_factory=CodeBudget)
    evidence: dict = field(default_factory=dict)
    call_analysis: object = None
    observations: object = None
    stages: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    failures: list = field(default_factory=list)
    source_runtime: object = field(default=None, repr=False, compare=False)

    def to_dict(self):
        from .output import code_report_dict
        return code_report_dict(self)
