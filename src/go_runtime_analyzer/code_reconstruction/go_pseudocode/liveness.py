"""Bounded liveness over final ordered operands, not historical may-dependencies."""
from .protocol import return_protocol

def roots(function,*,full_state=False):
    result=[]
    compact=function.presentation.get('compact_machine_state') and not full_state
    protocols={n.id:return_protocol(function,n) for n in function.nodes if n.kind=='return'}
    protocol_loads={v for v in protocols.values() if v is not None}
    for node in function.nodes:
        if node.kind=='load' and node.data['value'] in protocol_loads:continue
        if node.effects and not (node.kind=='return' and protocols[node.id] is not None):result.extend(node.children)
        if node.kind=='return':
            if protocols[node.id] is not None:
                for row in node.data.get('results',[]):
                    result.extend(c['value'] for c in row['components'] if c.get('value'))
                    result.extend(c['value'] for c in row.get('cells',[]))
            else:
                result.extend(v for v in (node.data.get('return_pc'),node.data.get('caller_sp')) if v)
                if not compact:result.extend(node.data.get('raw_outputs',{}).values())
                else:
                    result.extend(c['value'] for row in node.data.get('results',[]) for c in row['components'] if c.get('value'))
        if node.kind=='call':
            if compact:
                result.extend(c['value'] for row in node.data.get('arguments',[]) for c in row['components'] if c.get('value'))
            else:result.extend(node.data.get('raw_state',{}).get('registers',{}).values())
    return result


def live_values(function,*,budget,full_state=False):
    todo=roots(function,full_state=full_state);live=set()
    compact=function.presentation.get('compact_machine_state') and not full_state
    while todo:
        ident=todo.pop()
        if ident in live:continue
        budget.take('go_rewrite_steps');live.add(ident)
        if ident in function.values:
            value=function.values[ident];operands=value.get('operands',[])
            if compact:
                # Scheduled loads retain their address and read effect. Memory
                # epochs and opaque call dependencies belong to analysis.json,
                # not to the expression producing this Go value.
                if value['kind']=='load':operands=operands[:1]
                elif value['kind'] in ('clobber','unknown','call_dependency','memory_checkpoint','memory_write','entry_memory'):operands=[]
                elif (value.get('detail') or {}).get('call_output'):operands=[]
            todo.extend(operands)
    return live
