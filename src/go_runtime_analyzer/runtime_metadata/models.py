"""Metadata observations and the agreed summary output; intervals are [start, end)."""
from dataclasses import dataclass, field, fields

from go_runtime_analyzer.memory_input.models import EvidenceRange, ReadResult, ScanRange


@dataclass(frozen=True)
class MetadataLimits:
    max_scan_bytes: int = 512 << 20
    max_decode_bytes: int = 256 << 20
    max_candidates: int = 256
    max_functions: int = 200_000
    max_text_sections: int = 4096
    max_name_bytes: int = 16 << 10
    scan_chunk_bytes: int = 1 << 20

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or not 0 < value <= (1 << 64) - 1:
                raise ValueError(f'{item.name} must be an integer in 1..{(1 << 64) - 1}')


_BUDGET_LIMITS = {
    'scan_bytes': 'max_scan_bytes', 'decode_bytes': 'max_decode_bytes',
    'candidates': 'max_candidates', 'functions': 'max_functions',
}


@dataclass
class MetadataBudget:
    """One instance is shared by both scan passes and every candidate decoder.

    Charge before doing work. A refused charge leaves usage unchanged and records
    incomplete work. Reaching a boundary exactly does not itself imply truncation.
    """
    limits: MetadataLimits = field(default_factory=MetadataLimits)
    scan_bytes: int = field(default=0, init=False)
    decode_bytes: int = field(default=0, init=False)
    candidates: int = field(default=0, init=False)
    functions: int = field(default=0, init=False)
    issues: list[str] = field(default_factory=list, init=False)
    scan_results: list['ScanResult'] = field(default_factory=list, init=False)

    @property
    def exhausted(self) -> bool:
        return bool(self.issues)

    def remaining(self, kind: str) -> int:
        if kind not in _BUDGET_LIMITS:
            raise ValueError(f'unknown metadata budget: {kind}')
        return getattr(self.limits, _BUDGET_LIMITS[kind]) - getattr(self, kind)

    def consume(self, kind: str, amount: int) -> bool:
        if type(amount) is not int or amount < 0:
            raise ValueError('budget charge must be a non-negative integer')
        if amount > self.remaining(kind):
            reason = f'{kind} budget exhausted'
            if reason not in self.issues:
                self.issues.append(reason)
            return False
        setattr(self, kind, getattr(self, kind) + amount)
        return True


@dataclass(frozen=True)
class FieldObservation:
    address: int | None = None
    value: int | None = None
    read: ReadResult | None = None
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class SliceObservation:
    data: FieldObservation = field(default_factory=FieldObservation)
    length: FieldObservation = field(default_factory=FieldObservation)
    capacity: FieldObservation = field(default_factory=FieldObservation)


@dataclass(frozen=True)
class HeaderRecord:
    address: int
    nfunc: int | None = None
    nfiles: int | None = None
    table_offsets: dict[str, int | None] = field(default_factory=dict)
    fields: dict[str, FieldObservation] = field(default_factory=dict)
    validation: str = 'not_checked'
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class TextSection:
    vaddr: int
    end: int
    baseaddr: int


@dataclass(frozen=True)
class ModuleRecord:
    address: int | None
    header: HeaderRecord
    scalars: dict[str, FieldObservation] = field(default_factory=dict)
    slices: dict[str, SliceObservation] = field(default_factory=dict)
    text_sections: tuple[TextSection, ...] = ()
    validation: str = 'not_checked'
    issues: tuple[str, ...] = ()
    checks: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class FunctionRecord:
    index: int
    name: str | None = None
    metadata_address: int | None = None
    entry_address: int | None = None
    end_address_upper_bound: int | None = None
    code_ranges: tuple[tuple[int, int], ...] = ()
    code_capture: str = 'not_checked'
    fields: dict[str, FieldObservation] = field(default_factory=dict)
    evidence: tuple[EvidenceRange, ...] = ()
    issues: tuple[str, ...] = ()
    name_read: ReadResult | None = None
    validation: str = 'not_checked'


@dataclass(frozen=True)
class ModuleResult:
    module: ModuleRecord
    functions: tuple[FunctionRecord, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    matches: tuple[int, ...] = ()
    complete: bool = True
    unscanned_ranges: tuple[ScanRange, ...] = ()
    issues: tuple[str, ...] = ()


def _address(value: int | None) -> str | None:
    return None if value is None else hex(value)


@dataclass(frozen=True)
class MetadataReport:
    go_version: str | None
    status: str
    modules: tuple[ModuleResult, ...] = ()
    issues: tuple[str, ...] = ()
    image_id: str | None = None
    scope: str = 'selected main image only'
    usage: MetadataBudget | None = None
    evidence: tuple[EvidenceRange, ...] = ()

    headers: tuple[HeaderRecord, ...] = ()
    module_candidates: tuple[ModuleRecord, ...] = ()

    def to_dict(self) -> dict:
        modules = []
        for result in self.modules:
            module = result.module
            header = module.header
            modules.append({
                'pc_header': {'address': _address(header.address),
                              'function_count': header.nfunc, 'file_count': header.nfiles},
                'moduledata': {
                    'address': _address(module.address),
                    'funcnametab': _address(module.slices.get('funcnametab', SliceObservation()).data.value),
                    'pclntable': _address(module.slices.get('pclntable', SliceObservation()).data.value),
                    'text_start': _address(module.scalars.get('text', FieldObservation()).value),
                    'text_end': _address(module.scalars.get('etext', FieldObservation()).value),
                },
                'functions': [{
                    'index': function.index, 'name': function.name,
                    'metadata_address': _address(function.metadata_address),
                    'entry_address': _address(function.entry_address),
                    'end_address_upper_bound': _address(function.end_address_upper_bound),
                    'code_capture': function.code_capture, 'issues': list(function.issues),
                } for function in result.functions],
                'issues': list(module.issues),
            })
        return {'go_version': self.go_version, 'status': self.status,
                'modules': modules, 'issues': list(self.issues)}
