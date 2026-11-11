"""Fixed-width pre-state reads, ordered commits, and explicit boundary transfers.

Port of the original machine fallback; line provenance is recorded at emission.
"""
import json
from collections import defaultdict
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from go_runtime_analyzer.code_reconstruction.go_pseudocode.support import single_line, logical_edge
from .structure import recognize


def expression(e,budget,depth=0):
    if e is None:return ''
    budget.take('machine_expression')
    if depth>=64:raise AdvancedLimit('machine_expression_depth_limit')
    if e.op=='reg':return 'reg_'+single_line(e.name)
    if e.op=='const':return f'u{e.width}({hex(e.value)})'
    args=[expression(a,budget,depth+1) for a in e.args]
    budget.take('expression_copy',sum((len(a)+63)//64 for a in args))
    if sum(map(len,args))>65536:raise AdvancedLimit('expression_text_limit')
    if e.op=='load':return f'mem{e.width}[{", ".join(args)}]'
    if e.value is not None:args.append('bit='+str(e.value))
    if e.name is not None:args.append('mode='+json.dumps(e.name))
    return f'{e.op}{e.width}({", ".join(args)})'


def render_machine(function,ir,df,calls,*,budget):
    lines=[];maps=[];operations=defaultdict(list);temps={};transfers=defaultdict(list)
    budget.take('machine_prepass',len(ir.instructions)+len(ir.blocks)+len(ir.edges))
    blockmap={b['start']:b for b in ir.blocks}
    contexts={c['pc']:c for c in calls.call_context if tuple(c['identity'])==ir.identity}
    def emit(text,origins=(),indent=''):
        budget.text(text)
        lines.append(indent+single_line(text))
        maps.append(dict(line=len(lines),node=None,origins=list(origins)))
    for ins in ir.instructions:
        for ordinal,e in enumerate(ins.effects):
            budget.take('machine_operation');prefix=f'v_{ins.pc:x}_{ordinal}';reads=[]
            origin=dict(pc=ins.pc,ordinal=ordinal,evidence=ins.evidence)
            for field in ('expr','address'):
                value=getattr(e,field)
                if value is not None:
                    name=prefix+'_'+field;reads.append(f'{name} = {expression(value,budget)};');temps[ins.pc,ordinal,field]=name
            val=temps.get((ins.pc,ordinal,'expr'),'unknown');addr=temps.get((ins.pc,ordinal,'address'),'unknown')
            if e.kind in ('set_register','set_flag'):text=f'reg_{e.target} = {val};'
            elif e.kind=='write_memory':text=f'mem{e.width}[{addr}] = trunc{e.width}({val});'
            elif e.kind=='read_memory':text=f'// read{e.width}[{addr}] (pre-state)'
            elif e.kind=='call':text=f'machine_call({val});'
            elif e.kind=='call_resume':
                context=contexts.get(ins.pc,{})
                text='apply_verified_call_summary();' if context.get('summary_status') in ('modeled','complete') else 'unknown_call_effects(registers, memory, SP);'
            elif e.kind=='return':text=f'machine_return({val}); // raw machine state; result type unavailable'
            elif e.kind=='branch':text=f'// conditional transfer: {val}'
            elif e.kind=='jump':text=f'// machine jump: {val}'
            elif e.kind=='barrier':text='opaque_effects(); // canonical IR retains all clobbers'
            else:text=e.kind+'('+val+');'
            operations[ins.pc].append(dict(kind=e.kind,origin=origin,reads=reads,text=text,ordinal=ordinal))
        if not ins.effects:operations[ins.pc].append(dict(kind='nop',origin=dict(pc=ins.pc,ordinal=-1,evidence=ins.evidence),reads=[],text='noop;',ordinal=-1))
    for index,edge in enumerate(ir.edges):
        if logical_edge(edge):transfers[edge['source_block']].append((index,edge))
    def emit_block(start,indent=''):
        for pc in blockmap[start]['instructions']:
            ops=operations[pc]
            if not ops:emit(f'unknown_instruction(0x{pc:x});',[dict(pc=pc)],indent);continue
            emit(f'// PC 0x{pc:x}',[dict(pc=pc)],indent)
            # All pre-state reads precede ordered instruction commits.
            for op in ops:
                for text in op['reads']:emit(text,[op['origin']],indent)
            for op in ops:emit(op['text'],[op['origin']],indent)
    def condition(start):
        for pc in reversed(blockmap[start]['instructions']):
            for op in operations[pc]:
                if op['kind']=='branch':return temps.get((pc,op['ordinal'],'expr'),'unknown_condition')
        return 'unknown_condition'
    def control_origins(start):
        return [dict(source_edge=i) for i,e in transfers[start]]
    form=recognize(ir,budget)
    function.regions=dict(form,edge_coverage=[i for i,e in enumerate(ir.edges) if logical_edge(e)])
    emit('// Fixed-width machine pseudocode; generated names; static provenance')
    if form['kind']=='if_else':
        head=form['header'];emit_block(head)
        emit('if ('+condition(head)+') {',control_origins(head));emit_block(form['then_block'],'  ')
        emit('} else {',control_origins(head));emit_block(form['else_block'],'  ');emit('}')
        emit_block(form['exit'])
    elif form['kind']=='loop':
        head=form['header'];emit('while (true) {',control_origins(head));emit_block(head,'  ')
        emit('if ('+('' if form['exit_on_true'] else '!')+condition(head)+') break;',control_origins(head),'  ')
        emit_block(form['body'],'  ');emit('}');emit_block(form['exit'])
    else:
        for start in blockmap:
            emit(f'L_{start:x}:');emit_block(start,'  ');cond=condition(start)
            conditional=cond!='unknown_condition' or any(e['kind'] in ('taken','not_taken') for _,e in transfers[start])
            for index,edge in transfers[start]:
                if edge['status']=='resolved' and edge['destination_block'] in blockmap:
                    text=f'goto L_{edge["destination_block"]:x};'
                else:text='boundary_transfer('+json.dumps(edge,sort_keys=True)+');'
                # Edge guards describe the transfer, independently of whether its
                # destination is local, external or unresolved. Missing predicates
                # remain explicit unknowns, never unconditional fallthrough.
                prefix=f'if ({cond}) ' if edge['kind']=='taken' else f'if (!{cond}) ' if edge['kind'] in ('fallthrough','not_taken') and conditional else ''
                emit(prefix+text,[dict(source_edge=index)],'  ')
            if not transfers[start] and not any(op['kind'] in ('return','barrier') for pc in blockmap[start]['instructions'] for op in operations[pc]):emit('boundary_transfer("no_verified_successor");',indent='  ')
    function.text='\n'.join(lines);function.line_map=maps
