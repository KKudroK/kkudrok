"""Retained, bounded fifth-layer observations. Export never touches process memory."""
import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from collections.abc import Mapping

from go_runtime_analyzer.memory_input.models import ReadResult, EvidenceRange
from go_runtime_analyzer.runtime_metadata.models import FieldObservation


@dataclass(frozen=True)
class ArtifactLimits:
    max_records: int = 10_000
    max_relations: int = 50_000
    max_nodes: int = 250_000
    max_steps: int = 1_000_000
    max_evidence: int = 100_000
    max_bytes: int = 16 << 20
    max_value_bytes: int = 4096
    max_depth: int = 24
    max_paths: int = 32
    max_elements: int = 256

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if type(value) is not int or not 0 < value < 1 << 64:
                raise ValueError(item.name + ' must be a positive integer below 2**64')


@dataclass
class ArtifactReport:
    go_version: str | None
    status: str = 'partial'
    limits: ArtifactLimits = field(default_factory=ArtifactLimits)
    artifacts: list = field(default_factory=list)
    relations: list = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    input_status: dict = field(default_factory=dict)
    capture: dict = field(default_factory=dict)
    rules: dict = field(default_factory=dict)
    _evidence_sources: dict = field(default_factory=dict, repr=False)
    _expanded_evidence: set = field(default_factory=set, repr=False)

    def issue(self, reason):
        if reason not in self.issues:
            self.issues.append(reason)

    def remaining(self, kind):
        return getattr(self.limits, 'max_' + kind) - self.usage.get(kind, 0)

    def take(self, kind='steps', amount=1):
        if type(amount) is not int or amount < 0:
            raise ValueError('invalid artifact budget charge')
        if amount > self.remaining(kind):
            self.issue(kind + ' budget exhausted')
            return False
        self.usage[kind] = self.usage.get(kind, 0) + amount
        return True

    def retain_bytes(self, raw):
        size = min(len(raw), self.limits.max_value_bytes, self.remaining('bytes'))
        self.take('bytes', size)
        if size != len(raw):
            self.issue('artifact byte preview incomplete')
        return raw[:size]

    def add_evidence(self, item):
        """Small identity/positioned witnesses; never recursively serialize a graph."""
        if item is None:
            return None
        key = id(item)
        if key in self._evidence_sources:
            return self._evidence_sources[key][1]
        if not self.take('evidence'):
            return None
        eid = 'ev_' + str(len(self.evidence))
        row = {}
        self._evidence_sources[key] = (item, eid)  # retain identity, prevent id reuse
        self.evidence[eid] = row
        if isinstance(item, FieldObservation):
            row.update(kind='field', address=_hex(item.address), value=item.value,
                       issues=list(item.issues), read=self.add_evidence(item.read))
        elif isinstance(item, ReadResult):
            fragments, gaps = [], []
            omitted = False
            for frag in item.fragments:
                if not self.take():
                    omitted = True
                    break
                raw = self.retain_bytes(frag.data)
                fragments.append(dict(address=_hex(frag.address), file_offset=frag.file_offset,
                                      size=len(frag.data), hex=raw.hex()))
                omitted |= len(raw) != len(frag.data)
            for gap in item.gaps:
                if not self.take():
                    omitted = True
                    break
                gaps.append(dict(start=_hex(gap.start), end=_hex(gap.end), reason=gap.reason, errno=gap.errno))
            row.update(kind='memory', address=_hex(item.address), size=item.size,
                       capture_status=item.status, fragments=fragments, gaps=gaps, bytes_omitted=omitted)
        elif isinstance(item, EvidenceRange):
            row.update(kind='range', address=_hex(item.address), size=item.size,
                       file_offset=item.file_offset)
        elif isinstance(item, dict):
            # Runtime roots/frame records are producer-owned, not arbitrary Go members.
            keys = ('kind', 'slot_address', 'value', 'goroutine_address', 'frame_index',
                    'function', 'raw_pc', 'status', 'allocation_status', 'reason')
            row.update(kind='runtime_record', observation={k: _plain(item[k]) for k in keys if k in item})
        else:
            keys = ('id', 'address', 'type_id', 'type_name', 'status', 'allocation_status',
                    'source', 'target', 'source_address', 'target_address', 'relation', 'issues')
            row.update(kind=type(item).__name__,
                       observation={k: _plain(getattr(item, k)) for k in keys if hasattr(item, k)})
        return eid

    def witnesses(self, items):
        """Retain a shared evidence graph, expanding each witness at most once."""
        result, pending = [], []
        for item in items:
            if not self.take():
                break
            if item is None:
                continue
            eid = self.add_evidence(item)
            if eid is None:
                break
            result.append(eid)
            if eid not in self._expanded_evidence:
                pending.append((item, eid, 0))
            while pending:
                node, node_id, depth = pending.pop()
                if node_id in self._expanded_evidence:
                    continue
                self._expanded_evidence.add(node_id)
                row = self.evidence[node_id]
                row['evidence_ids'] = children = []
                nested = node.get('evidence', ()) if isinstance(node, dict) else getattr(node, 'evidence', ())
                for child in nested:
                    if depth >= self.limits.max_depth or not self.take():
                        self.issue('evidence traversal incomplete')
                        row['evidence_complete'] = False
                        break
                    child_id = self.add_evidence(child)
                    if child_id is None:
                        row['evidence_complete'] = False
                        break
                    children.append(child_id)
                    if child_id not in self._expanded_evidence:
                        pending.append((child, child_id, depth + 1))
        return list(dict.fromkeys(result))

    def add_artifact(self, kind, value, *, source_object=None, status='candidate',
                     evidence_ids=(), field_evidence=None, issues=(), **details):
        if not self.take('records'):
            return None
        artifact = dict(id='artifact_' + str(len(self.artifacts)), kind=kind,
                        value=value, source_object=source_object, status=status,
                        evidence_ids=list(dict.fromkeys(evidence_ids)), issues=list(issues),
                        execution_proven=False, **details)
        if field_evidence:
            artifact['field_evidence'] = field_evidence
        self.artifacts.append(artifact)
        return artifact

    def add_relation(self, source, target, relation, *, status='candidate', evidence_ids=(), **details):
        if not self.take('relations'):
            return None
        row = dict(id='relation_' + str(len(self.relations)), source=source, target=target,
                   relation=relation, status=status, evidence_ids=list(dict.fromkeys(evidence_ids)),
                   execution_proven=False, **details)
        self.relations.append(row)
        return row

    def to_dict(self):
        return dict(go_version=self.go_version, status=self.status, input_status=self.input_status,
                    capture=self.capture, rules=self.rules, artifacts=self.artifacts,
                    relations=self.relations, evidence=self.evidence, usage=dict(self.usage),
                    limits={f.name: getattr(self.limits, f.name) for f in fields(self.limits)},
                    issues=list(self.issues), execution_history=False)


def _hex(value):
    return hex(value) if type(value) is int else value


def _plain(value):
    if isinstance(value, (tuple, list)):
        return [_plain(x) for x in value]
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(type(value).__name__)


def save_artifact_report(report, path):
    with Path(path).open('x', encoding='utf-8') as stream:
        json.dump(report.to_dict(), stream, ensure_ascii=True, indent=2, allow_nan=False)
        stream.write('\n')
