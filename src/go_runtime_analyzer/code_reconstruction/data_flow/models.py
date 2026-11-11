"""Machine-level facts. IDs denote definitions, never source variable names."""
from dataclasses import dataclass, field
from go_runtime_analyzer.code_reconstruction.analysis import StageStatus

@dataclass(frozen=True)
class Value:
    id: str
    width: int
    constant: int | None = None
    address: tuple | None = None
    def fact(self):
        return dict(value=self.id, constant=self.constant,
                    address=None if self.address is None else dict(base=self.address[0],offset=self.address[1]))

@dataclass
class State:
    registers: dict
    cells: dict
    memory: Value
    may_writes: set = field(default_factory=set)
    memory_unknown: bool = False
    def copy(self):return State(dict(self.registers),dict(self.cells),self.memory,set(self.may_writes),self.memory_unknown)
    def to_dict(self):
        return dict(registers={k:v.id for k,v in self.registers.items()},memory=self.memory.id,
                    cells=[dict(base=k[0],offset=k[1],value=v.id) for k,v in sorted(self.cells.items())],
                    may_writes=[list(k) for k in sorted(self.may_writes)],memory_unknown=self.memory_unknown)

@dataclass
class DataFlowReport:
    identity: tuple
    session_token: object
    values: dict = field(default_factory=dict)
    block_inputs: dict = field(default_factory=dict)
    block_outputs: dict = field(default_factory=dict)
    calls: list = field(default_factory=list)
    returns: list = field(default_factory=list)
    boundaries: list = field(default_factory=list)
    pruned_edges: list = field(default_factory=list)
    status: StageStatus = field(default_factory=StageStatus)
    revision: int = 0
    observed_states: dict = field(default_factory=dict)
    effect_bindings: dict = field(default_factory=dict)
    phi_inputs: dict = field(default_factory=dict)
    bindings_status: StageStatus = field(default_factory=StageStatus)
    iterations: int = 0
    block_updates: dict = field(default_factory=dict)
    def to_dict(self):
        return dict(identity=list(self.identity),revision=self.revision,observed_states=self.observed_states,status=self.status.to_dict(),
                    effect_bindings=list(self.effect_bindings.values()),phi_inputs=self.phi_inputs,bindings_status=self.bindings_status.to_dict(),
                    semantics='intraprocedural_path_insensitive_may_dependencies',execution_history=False,
                    snapshot_values_used=False,source_variable_names_recovered=False,
                    values=list(self.values.values()),block_inputs=self.block_inputs,block_outputs=self.block_outputs,
                    calls=self.calls,returns=self.returns,boundaries=self.boundaries,pruned_edges=self.pruned_edges,iterations=self.iterations,
                    block_updates=self.block_updates)
