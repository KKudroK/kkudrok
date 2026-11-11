"""Shared runtime observations; unknown values remain None, observed zero stays zero.

Identities are local to one PreparedInput: types use (module, address), functions
use (module, index), and views use (address, type_id, extent). Raw read evidence
stays internal; the public report deliberately emits a small summary.
"""
from dataclasses import dataclass, field, fields
from typing import Mapping

from go_runtime_analyzer.memory_input.models import EvidenceRange, ReadResult, ThreadContext
from go_runtime_analyzer.runtime_metadata.models import FieldObservation, SliceObservation


@dataclass(frozen=True)
class RuntimeLimits:
    max_scan_bytes: int = 512 << 20
    max_decode_bytes: int = 256 << 20
    max_candidates: int = 1_024
    max_types: int = 100_000
    max_goroutines: int = 100_000
    max_spans: int = 100_000
    max_slots: int = 250_000
    max_frames: int = 100_000
    max_frames_per_goroutine: int = 256
    max_views: int = 50_000
    max_edges: int = 200_000
    max_depth: int = 8
    max_string_preview_bytes: int = 4 << 10
    max_collection_elements: int = 4_096
    max_preview_bytes: int = 16 << 20

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or not 0 < value < 1 << 64:
                raise ValueError(f'{item.name} must be an integer in 1..{(1 << 64)-1}')


_BUDGET_KINDS = ('scan_bytes', 'decode_bytes', 'candidates', 'types', 'goroutines',
                 'spans', 'slots', 'frames', 'views', 'edges', 'preview_bytes')


@dataclass
class RuntimeBudget:
    """One cumulative budget for every runtime worker, separate from metadata.

    Per-value depth/collection/preview and per-goroutine frame bounds are exposed
    on limits; consumers enforce those locally as well as charging totals here.
    A denied request is atomic: no usage counter changes. Exact use is allowed.
    """
    limits: RuntimeLimits = field(default_factory=RuntimeLimits)
    scan_bytes: int = field(default=0, init=False)
    decode_bytes: int = field(default=0, init=False)
    candidates: int = field(default=0, init=False)
    types: int = field(default=0, init=False)
    goroutines: int = field(default=0, init=False)
    spans: int = field(default=0, init=False)
    slots: int = field(default=0, init=False)
    frames: int = field(default=0, init=False)
    views: int = field(default=0, init=False)
    edges: int = field(default=0, init=False)
    preview_bytes: int = field(default=0, init=False)
    issues: list[str] = field(default_factory=list, init=False)

    @property
    def exhausted(self):
        return bool(self.issues)

    def remaining(self, kind: str) -> int:
        if kind not in _BUDGET_KINDS:
            raise ValueError(f'unknown runtime budget: {kind}')
        return getattr(self.limits, 'max_'+kind) - getattr(self, kind)

    def consume(self, kind: str, amount: int) -> bool:
        if type(amount) is not int or not 0 <= amount < 1 << 64:
            raise ValueError('budget charge must be a non-negative 64-bit integer')
        if amount > self.remaining(kind):
            reason = f'{kind} budget exhausted'
            if reason not in self.issues:
                self.issues.append(reason)
            return False
        setattr(self, kind, getattr(self, kind) + amount)
        return True


@dataclass(frozen=True)
class RuntimeProfileDecision:
    status: str
    profile: object | None = None
    reasons: tuple[str, ...] = ()
    go_version: str | None = None
    image_id: str | None = None
    candidate_addresses: tuple[int, ...] = ()
    layout_validation: str = 'not_run'
    runtime_validation: str = 'not_run'


@dataclass(frozen=True)
class RuntimeModule:
    module_address: int | None = None
    metadata: object | None = None
    ranges: Mapping[str, tuple[int | None, int | None]] = field(default_factory=dict)
    fields: Mapping[str, FieldObservation] = field(default_factory=dict)
    slices: Mapping[str, SliceObservation] = field(default_factory=dict)
    checks: Mapping[str, str] = field(default_factory=dict)
    status: str = 'not_checked'
    issues: tuple[str, ...] = ()
    evidence: tuple[EvidenceRange, ...] = ()


@dataclass(frozen=True)
class TypeRecord:
    module_address: int | None = None
    address: int | None = None
    name: str | None = None
    kind: int | None = None
    size: int | None = None
    fields: Mapping[str, object] = field(default_factory=dict)
    references: Mapping[str, object] = field(default_factory=dict)
    status: str = 'not_checked'
    issues: tuple[str, ...] = ()
    evidence: tuple[object, ...] = ()

    @property
    def id(self):
        return self.module_address, self.address


@dataclass(frozen=True)
class TypeCatalog:
    records: Mapping[tuple[int, int], TypeRecord] = field(default_factory=dict)
    references: tuple[object, ...] = ()
    enumeration_complete: bool = False
    unresolved: tuple[object, ...] = ()
    invalid: tuple[object, ...] = ()
    status: str = 'not_run'
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class PCMetadata:
    """Records indexed by (module address, function index); streams stay separate.

    Worker-specific records retain logical intervals, independently decoded SP,
    source and stack-map states, and their original read evidence.
    """
    records: Mapping[tuple[int, int], object] = field(default_factory=dict)
    completion: bool = False
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class RuntimeSliceCandidate:
    header: int | None = None
    data: FieldObservation = field(default_factory=FieldObservation)
    length: FieldObservation = field(default_factory=FieldObservation)
    capacity: FieldObservation = field(default_factory=FieldObservation)
    records: tuple[object, ...] = ()
    discovery_basis: tuple[str, ...] = ()
    membership_status: str = 'candidate'
    completion: bool = False
    issues: tuple[str, ...] = ()
    evidence: tuple[object, ...] = ()
    status: str = 'partial'


@dataclass(frozen=True)
class GoroutineRecord:
    address: int | None = None
    goid: int | None = None
    status: str = 'partial'
    context_source: str | None = None
    frames: tuple[object, ...] = ()
    fields: Mapping[str, object] = field(default_factory=dict)
    completion: bool = False
    issues: tuple[str, ...] = ()
    evidence: tuple[object, ...] = ()
    native_fields: Mapping[str, FieldObservation] = field(default_factory=dict)


@dataclass(frozen=True)
class GoroutineReport:
    records: tuple[GoroutineRecord, ...] = ()
    candidates: tuple[RuntimeSliceCandidate, ...] = ()
    status: str = 'not_run'
    completion: bool = False
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class HeapReport:
    spans: tuple[object, ...] = ()
    allocations: tuple[object, ...] = ()
    candidates: tuple[RuntimeSliceCandidate, ...] = ()
    status: str = 'not_run'
    completion: bool = False
    issues: tuple[str, ...] = ()

    @property
    def records(self):
        return self.allocations


@dataclass(frozen=True)
class RootReport:
    records: tuple[object, ...] = ()
    candidates: tuple[object, ...] = ()
    status: str = 'not_run'
    completion: bool = False
    issues: tuple[str, ...] = ()
    regions: tuple[object, ...] = ()


@dataclass(frozen=True)
class ObjectSeed:
    address: int | None = None
    type_id: tuple[int, int] | None = None
    extent: int | None = None
    basis: tuple[str, ...] = ()
    status: str = 'candidate'
    evidence: tuple[object, ...] = ()


@dataclass(frozen=True)
class ObjectView:
    address: int | None = None
    type_id: tuple[int, int] | None = None
    extent: int | None = None
    allocation_status: str = 'unknown'
    status: str = 'partial'
    fields: Mapping[str, object] = field(default_factory=dict)
    issues: tuple[str, ...] = ()
    evidence: tuple[object, ...] = ()
    type_name: str | None = None

    @property
    def identity(self):
        return self.address, self.type_id, self.extent

    @property
    def id(self):
        module, descriptor = self.type_id if self.type_id is not None else (None, None)
        return ':'.join('?' if part is None else hex(part)
                        for part in (self.address, module, descriptor, self.extent))


@dataclass(frozen=True)
class ReferenceEdge:
    source: str | None = None
    target: str | None = None
    source_address: int | None = None
    target_address: int | None = None
    relation: str = 'pointer'
    status: str = 'candidate'
    evidence: tuple[object, ...] = ()
    issues: tuple[str, ...] = ()


@dataclass(frozen=True)
class DecodedValue:
    view: ObjectView | None = None
    child_seeds: tuple[ObjectSeed, ...] = ()
    edges: tuple[ReferenceEdge, ...] = ()
    issues: tuple[str, ...] = ()
    completion: bool = False


@dataclass(frozen=True)
class ObjectGraph:
    views: tuple[ObjectView, ...] = ()
    edges: tuple[ReferenceEdge, ...] = ()
    completion: bool = False
    issues: tuple[str, ...] = ()
    usage: RuntimeBudget | None = None


def _address(value):
    return None if value is None else hex(value)


_PRIVATE_FIELDS = frozenset(('evidence', 'read', 'raw', 'metadata', 'profile', 'usage'))
_ADDRESS_FIELDS = frozenset(('address', 'source_address', 'target_address', 'pc', 'sp',
    'bp', 'fp', 'raw_pc', 'lookup_pc', 'sp_lookup_pc', 'stackmap_pc', 'argp', 'varp',
    'return_address_at', 'return_pc', 'start', 'end', 'start_address', 'end_address', 'header', 'data_address',
    'payload_address', 'type_address', 'module_address', 'entry_address', 'span_address', 'mheap_address'))


def _summary(value, *, addresses=False):
    """Summarize worker records without serializing read buffers or evidence.

    Object value fields use addresses=False: a scalar field named pc/address is
    still a scalar. Address-bearing value structures supply their own strings.
    """
    if isinstance(value, FieldObservation):
        return value.value
    if isinstance(value, (ReadResult, EvidenceRange)):
        return None
    if isinstance(value, bytes):
        return value.hex()
    if hasattr(value, '__dataclass_fields__'):
        value = {item.name: getattr(value, item.name) for item in fields(value)
                 if item.name not in _PRIVATE_FIELDS}
    if isinstance(value, Mapping):
        result={str(key): (_address(item) if addresses and key in _ADDRESS_FIELDS
                          and (item is None or type(item) is int)
                          else _summary(item, addresses=addresses))
                for key, item in value.items() if not addresses or key not in _PRIVATE_FIELDS}
        if addresses:
            if 'candidate_headers' in value:
                result['candidate_headers']=[_address(header) for header in value['candidate_headers']]
            identity=value.get('type_id')
            if isinstance(identity,tuple) and len(identity)==2:
                result['type_id']={'module_address':_address(identity[0]),'address':_address(identity[1])}
        return result
    if isinstance(value, (tuple, list)):
        return [_summary(item, addresses=addresses) for item in value]
    return value


def _span_summary(span):
    result = _summary(span, addresses=True)
    # These are native mspan pointers, not similarly named Go object members.
    native = span.get('fields', {})
    for name in ('startAddr', 'allocBits', 'gcmarkBits', 'limit', 'largeType'):
        if name in native:
            value = native[name]
            result['fields'][name] = _address(value.value if isinstance(value, FieldObservation) else value)
    return result


def _frame_summary(frame):
    result = _summary(frame, addresses=True)
    if isinstance(frame, Mapping):
        identity = frame.get('function')
        if isinstance(identity, tuple) and len(identity) == 2:
            result['function'] = {'module_address': _address(identity[0]), 'index': identity[1]}
    return result


@dataclass(frozen=True)
class RuntimeStateReport:
    go_version: str | None
    status: str
    threads: tuple[ThreadContext, ...] = ()
    goroutines: GoroutineReport = field(default_factory=GoroutineReport)
    heap: HeapReport = field(default_factory=HeapReport)
    objects: tuple[ObjectView, ...] = ()
    references: tuple[ReferenceEdge, ...] = ()
    issues: tuple[str, ...] = ()
    metadata: object | None = None
    profile_decision: RuntimeProfileDecision | None = None
    modules: tuple[RuntimeModule, ...] = ()
    types: TypeCatalog = field(default_factory=TypeCatalog)
    pc_metadata: PCMetadata = field(default_factory=PCMetadata)
    roots: RootReport = field(default_factory=RootReport)
    usage: RuntimeBudget | None = None
    source_memory: object | None = field(default=None, repr=False, compare=False)

    def to_dict(self):
        goroutines = [{
            'address': _address(record.address), 'goid': record.goid,
            'status': record.status, 'context_source': record.context_source,
            'frames': [_frame_summary(frame) for frame in record.frames],
            'fields': _summary(record.fields), 'completion': record.completion,
            'issues': list(record.issues),
        } for record in self.goroutines.records]
        objects = [{
            'id': view.id, 'address': _address(view.address), 'type_name': view.type_name,
            'allocation_status': view.allocation_status, 'status': view.status,
            'fields': _summary(view.fields), 'issues': list(view.issues),
        } for view in self.objects]
        return {
            'go_version': self.go_version, 'status': self.status,
            'threads': [{'tid': thread.tid,
                         'registers': {name: _address(value) for name, value in thread.registers.items()}}
                        for thread in self.threads],
            'goroutines': goroutines,
            'heap': {'spans': [_span_summary(span) for span in self.heap.spans],
                     'allocations': _summary(self.heap.allocations, addresses=True),
                     'status': self.heap.status, 'completion': self.heap.completion,
                     'issues': list(self.heap.issues)},
            'objects': objects, 'references': _summary(self.references, addresses=True),
            'issues': list(self.issues),
        }
