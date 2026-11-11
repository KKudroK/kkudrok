from dataclasses import dataclass,field,fields
from go_runtime_analyzer.code_reconstruction.analysis import StageStatus

@dataclass
class GoNode:
    kind: str
    id: str
    width: int = 0
    type_ref: object = None
    children: list = field(default_factory=list)
    origins: list = field(default_factory=list)
    effects: list = field(default_factory=list)
    data: dict = field(default_factory=dict)
    def to_dict(self):return {f.name:getattr(self,f.name) for f in fields(self)}

@dataclass
class GoFunction:
    identity: tuple
    session_token: object
    revision: int
    name: str
    entry_pc: int
    mode: str = 'go_like'
    fallback_reason: str | None = None
    status: StageStatus = field(default_factory=StageStatus)
    nodes: list = field(default_factory=list)
    values: dict = field(default_factory=dict)
    variables: dict = field(default_factory=dict)
    source_cfg: dict = field(default_factory=dict)
    presentation_cfg: dict = field(default_factory=dict)
    transformations: list = field(default_factory=list)
    signature: dict = field(default_factory=lambda:dict(status='unavailable'))
    phi_inputs: dict = field(default_factory=dict)
    pruned_edges: list = field(default_factory=list)
    omitted: list = field(default_factory=list)
    expressions: dict = field(default_factory=dict)
    live_values: list = field(default_factory=list)
    uses: dict = field(default_factory=dict)
    value_variables: dict = field(default_factory=dict)
    variables_complete: bool = False
    stack_slots: list = field(default_factory=list)
    type_facts: dict = field(default_factory=dict)
    typed_groups: list = field(default_factory=list)
    regions: dict = field(default_factory=dict)
    runtime_folds: list = field(default_factory=list)
    text: str = ''
    line_map: list = field(default_factory=list)
    source_map: dict = field(default_factory=dict)
    presentation: dict = field(default_factory=dict)
    source_status: dict = field(default_factory=dict)
    def fallback(self,reason):
        self.mode='machine_fallback';self.fallback_reason=reason;self.status.coverage=False
        if reason not in self.status.issues:self.status.issues.append(reason)
        return self
    return_protocols: dict = field(default_factory=dict)
    def to_dict(self):
        # All members are plain admitted presentation data; never copy ownership.
        result={f.name:getattr(self,f.name) for f in fields(self) if f.name!='session_token'}
        result['nodes']=[n.to_dict() for n in self.nodes]
        result['status']=self.status.to_dict()
        result.update(original_source=False,generated_names=True,executable_source=False,
                      execution_history=False,snapshot_values_used=False)
        return result
