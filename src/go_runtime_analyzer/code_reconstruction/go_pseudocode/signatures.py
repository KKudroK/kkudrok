"""Bind semantic roles only through complete, exact ABI evidence."""
import re
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit


def display_symbol(original,identity):
    stem=re.sub(r'[^A-Za-z0-9_]', '_',original or '').strip('_') or 'function'
    if stem[0].isdigit():stem='fn_'+stem
    return f'{stem}__m{(identity[0] or 0):x}_f{identity[1]}'


def eligible(record,pc=None):
    return (record is not None and record.status=='associated' and record.signature is not None
        and record.layout is not None and record.layout.complete and record.abi=='go_internal'
        and (pc is None or record.entry_pc==pc))


def locate(rows,state,values,*,entry,budget):
    """Stack locations are roles, not reads. Never substitute uninitialized spills."""
    out=[]
    for row in rows:
        budget.take('go_nodes');r={k:budget.copy(row[k]) for k in ('index','role','type','size','storage')}
        r['name']='receiver' if row['role']=='receiver' else ('result' if row['role']=='result' else 'arg')+str(row['index'])
        r['components']=[]
        if row['storage']=='registers':
            for part in row['components']:
                budget.take('go_nodes');r['components'].append(dict(budget.copy(part),value=state.get('registers',{}).get(part['register'])))
        else:
            # Function entry/return stack results use the stable callee-entry base.
            # A call-site stack location instead uses the caller's pre-call RSP.
            offset=row['stack_offset']+(8 if entry else 0)
            base=dict(base='entry_sp',offset=offset) if entry else dict(base_value=state.get('registers',{}).get('rsp'),offset=offset)
            r['location']=base;r['value_status']='location_only'
            r['cells']=[]
            if entry and row['role']=='result':
                r['cells']=[budget.copy(c) for c in state.get('cells',[]) if c['base']=='entry_sp' and offset<=c['offset']<offset+row['size']]
        out.append(r)
    return out


def bind_roles(function,df,signatures,call_context,*,budget):
    if function.identity!=df.identity or function.session_token is not df.session_token or function.revision!=df.revision or signatures.session_token is not df.session_token:
        raise ValueError('Go role input/session/revision mismatch')
    if function.mode=='machine_fallback':return function
    rec=signatures.records.get(function.identity)
    function.signature=dict(status='unavailable' if rec is None else rec.status,complete=False,
        original_symbol=function.name,display_symbol=display_symbol(function.name,function.identity),display_symbol_generated=True,arguments=[],results=[])
    budget.take('roles',len(df.values)+len(df.returns)+len(df.calls)+len(call_context))
    entries={v['detail']['machine_register']:v['id'] for v in df.values.values() if v['kind']=='entry' and v.get('detail')}
    own=eligible(rec,function.entry_pc)
    if own:
        args=locate(rec.layout.arguments,dict(registers=entries),df.values,entry=True,budget=budget)
        function.signature.update(complete=True,abi=rec.abi,arguments=args,results=budget.copy(rec.layout.results),evidence=budget.copy(rec.evidence))
        for row in args:function.variables[row['name']]=dict(row,basis=rec.status)
    returns={r['pc']:r for r in df.returns};calls={c['pc']:c for c in df.calls}
    contexts={c['pc']:c for c in call_context if tuple(c.get('identity',()))==df.identity}
    for node in function.nodes:
        budget.take('roles');pc=node.data.get('pc')
        if node.kind=='return' and pc in returns:
            row=returns[pc];node.data.update(role='go_return' if own else 'machine_return',return_pc=row['return_address']['value'],
                caller_sp=row['caller_sp']['value'],raw_outputs=budget.copy(row['raw_register_candidates']),results=[])
            if own:node.data['results']=locate(rec.layout.results,row['state'],df.values,entry=True,budget=budget)
        elif node.kind=='call' and pc in calls:
            row=calls[pc];context=contexts.get(pc,{})
            if context and context.get('dataflow_revision')!=df.revision:raise ValueError('stale call context')
            key=tuple(context.get('summary_identity') or ());sig=signatures.records.get(key)
            node.data.update(signature_status='unavailable',arguments=[],results=[],raw_state=budget.copy(row['incoming_state']),outgoing_state=budget.copy(row.get('outgoing_state',{})))
            if eligible(sig,row['target'].get('constant')) and row['target'].get('constant')==sig.entry_pc and key:
                node.data.update(signature_status=sig.status,callee_identity=list(key),signature_evidence=budget.copy(sig.evidence),
                    arguments=locate(sig.layout.arguments,row['incoming_state'],df.values,entry=False,budget=budget),
                    results=locate(sig.layout.results,row.get('outgoing_state',{}),df.values,entry=False,budget=budget))
    return function
