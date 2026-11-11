"""Expressions read the instruction's pre-state; effects commit in order."""
from dataclasses import dataclass,field,asdict
from go_runtime_analyzer.code_reconstruction.analysis import StageStatus

@dataclass(frozen=True)
class Expr:
    op: str
    width: int
    args: tuple = ()
    value: int | None = None
    name: str | None = None
    def to_dict(self):
        return dict(op=self.op,width=self.width,args=[a.to_dict() for a in self.args],value=self.value,name=self.name)

def encode(value):
    if isinstance(value,Expr):return value.to_dict()
    if isinstance(value,dict):return {k:encode(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)):return [encode(v) for v in value]
    return value

@dataclass
class Effect:
    kind: str
    target: str | None = None
    expr: Expr | None = None
    address: Expr | None = None
    width: int = 0
    extra: dict = field(default_factory=dict)
    def to_dict(self):return dict(kind=self.kind,target=self.target,expr=encode(self.expr),address=encode(self.address),width=self.width,extra=encode(self.extra))

@dataclass
class IRInstruction:
    pc: int
    size: int
    mnemonic: str
    effects: list
    evidence: str
    supported: bool = True
    reason: str | None = None
    assumptions: list = field(default_factory=list)
    def to_dict(self):return dict(pc=self.pc,size=self.size,mnemonic=self.mnemonic,effects=[e.to_dict() for e in self.effects],evidence=self.evidence,supported=self.supported,reason=self.reason,assumptions=self.assumptions)

@dataclass
class IRFunction:
    identity: tuple
    function: dict
    session_token: object
    instructions: list = field(default_factory=list)
    blocks: list = field(default_factory=list)
    edges: list = field(default_factory=list)
    status: StageStatus = field(default_factory=StageStatus)
    excluded_instructions: list = field(default_factory=list)
    source_status: dict = field(default_factory=dict)
    call_targets: dict = field(default_factory=dict, repr=False)
    def to_dict(self):return dict(identity=list(self.identity),function=self.function,
        instructions=[i.to_dict() for i in self.instructions],blocks=self.blocks,edges=self.edges,
        status=self.status.to_dict(),excluded_instructions=self.excluded_instructions,source_status=self.source_status)
