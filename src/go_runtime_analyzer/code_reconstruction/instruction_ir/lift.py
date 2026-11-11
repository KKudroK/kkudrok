"""Lift only validated entry-reachable instructions; keep boundary failures."""
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from copy import deepcopy
from .models import IRFunction
from .amd64 import lift_instruction


def lift_function(flow,*,evidence,budget,call_modes=None):
    result=IRFunction(flow.key,dict(flow.function),evidence.session_token)
    result.source_status=dict(decode_complete=flow.code_evidence.get('decode_complete'),
        traversal=deepcopy(flow.code_evidence.get('traversal')),
        structured_complete=flow.structured_complete,processing_complete=flow.processing_complete,
        cfg_closed=flow.cfg_closed,issues=list(flow.issues),budget_events=deepcopy(flow.budget_events),
        unexplored_instructions=list(flow.unexplored_instructions),unexplored_targets=deepcopy(flow.unexplored_targets))
    result.blocks=[b.to_dict() for b in flow.blocks];result.edges=[e.to_dict() for e in flow.edges]
    selected={pc for b in flow.blocks for pc in b.instructions}
    result.excluded_instructions=[i.address for i in flow.instructions if i.address not in selected]
    # Per-function adapter keeps the shared evidence store independent of mutable identity.
    class BoundEvidence:
        session_token=evidence.session_token
        identity=flow.key
        instruction=staticmethod(evidence.instruction)
    try:
        for ins in flow.instructions:
            if ins.address in selected:result.instructions.append(lift_instruction(ins,evidence=BoundEvidence,
                budget=budget,call_mode=(call_modes or {}).get(ins.address,'unknown')))
    except AdvancedLimit as exc:result.status.issues.append(str(exc))
    result.status.processing=(flow.processing_complete and flow.cfg_closed and bool(selected)
                              and len(result.instructions)==len(selected) and not result.status.issues)
    result.status.coverage=bool(result.instructions) and all(i.supported for i in result.instructions)
    if not flow.cfg_closed:result.status.issues.append('cfg_boundary_incomplete')
    if not flow.processing_complete:result.status.issues.append('source_instruction_processing_incomplete')
    if flow.budget_events:result.status.issues.append('cfg_budget_exceeded')
    return result
