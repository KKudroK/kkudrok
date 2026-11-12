"""Small compatibility contracts for the ported semantic engine.

The single CodeBudget remains authoritative. Effects, SSA values, dependency
edges, byte cells, binding rows and raw expression construction/traversal each
consume one ir_nodes unit; dequeued blocks consume
worklist_steps. Local block bounds still apply independently. No stage resets.
"""
from dataclasses import asdict, dataclass, field
import hashlib
import json


class AdvancedLimit(Exception):
    pass


class EngineBudget:
    _kinds = dict(ir_ops='ir_nodes', ssa_values='ir_nodes', memory_cells='ir_nodes',
                  def_use_edges='ir_nodes', effect_bindings='ir_nodes',
                  expression_nodes='ir_nodes', worklist_updates='worklist_steps',
                  abi_components='ir_nodes', signature_nodes='ir_nodes',
                  signature_bindings='ir_nodes', summary_nodes='ir_nodes',
                  model_bytes='ir_nodes')

    def __init__(self, shared):
        self.shared = shared
        self.limits = shared.limits
        self.stops = []

    def take(self, kind, count=1):
        if not self.shared.consume(self._kinds[kind], count):
            reason = ('total_work_limit' if self.shared.last_failure['reason']=='total_work budget exhausted'
                      else kind + '_limit')
            if reason not in self.stops:
                self.stops.append(reason)
            raise AdvancedLimit(reason)


class EvidenceStore:
    def __init__(self, session_token):
        self.session_token = session_token
        self.records = {}

    def instruction(self, identity, pc, bytes_hex, provenance):
        # Host paths, file offsets and private ownership never enter public IDs.
        payload = [list(identity), pc, bytes_hex]
        key = hashlib.sha256(json.dumps(payload, separators=(',', ':')).encode()).hexdigest()[:32]
        self.records.setdefault(key, dict(kind='captured_instruction', identity=list(identity),
                                         pc=pc, bytes_hex=bytes_hex, provenance=provenance))
        return key


@dataclass
class StageStatus:
    processing: bool = False
    coverage: bool = False
    convergence: bool | None = None
    issues: list = field(default_factory=list)

    @property
    def complete(self):
        return self.processing and self.coverage and self.convergence is not False and not self.issues

    def to_dict(self):
        return dict(complete=self.complete, **asdict(self))
