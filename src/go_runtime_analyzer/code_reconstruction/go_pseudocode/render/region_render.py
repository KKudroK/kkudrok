"""Render generated variables, edge copies and structured/labelled regions."""
from collections import defaultdict
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from go_runtime_analyzer.code_reconstruction.go_pseudocode.protocol import return_protocol


from ..support import single_line, type_label


def render_regions(function,*,budget):
    from .render import Expressions,convert,type_name
    from .calls import go_type,bind_components,bind_results,call_text,predicate,argument,renderable_call
    lines=[];maps=[];byblock=defaultdict(list);ex=Expressions(function,budget);temps={};sig=function.signature
    readable=bool(function.presentation)
    def bits(width):return 'uint8' if width==1 else 'uint'+str(width) if width in (8,16,32,64) else 'word'+str(width)
    def declared(t):
        if readable:return go_type(t)
        if t['kind']=='ptr':return '*type_'+type_label(t.get('target_type'))
        if t['kind']=='string':return 'string'
        if t['kind']=='slice':return '[]type_'+type_label(t.get('target_type'))
        return type_name(t)
    def emit(text,indent=0,node=None,origins=None):
        budget.text(text);lines.append('    '*indent+single_line(text))
        maps.append(dict(line=len(lines),node=None if node is None else node.id,origins=origins if origins is not None else [] if node is None else list(node.origins)))
    def expression(v):return ex.expr(v)
    def adapt(value,target):
        if target.startswith('*') and value[1]!=target:
            if value[1]=='constant' and int(value[0])==0:return 'nil'
            ex.unknown=True;return 'machinePointerCast['+target[1:]+']('+value[0]+')'
        if value[1].startswith('*') and value[1]!=target:ex.unknown=True
        return convert(value,target)
    def vartype(ident):
        fact=function.type_facts.get(ident,{})
        if fact.get('kind')=='ptr' and fact.get('offset')==0 and fact.get('component')=='scalar':return declared(fact['type'])
        return bits(function.values[ident]['width'])
    try:
        for row in sig.get('arguments',[]):
            if row['type']['kind']=='ptr' and len(row['components'])==1:
                ex.args[row['components'][0]['value']]=(row['name'],declared(row['type']))
        for group in function.typed_groups:
            for c in group['components']:
                member=c['component'];name=group['name']
                if member in ('len','cap'):ex.args[c['value']]=('uint64('+member+'('+name+'))','uint64')
                elif member=='data':ex.args[c['value']]=(group['kind']+'Data('+name+')','uint64');ex.unknown=True
        if readable:
            for row in sig.get('arguments',[]):bind_components(row,ex.args,function.values)
        for ident,name in function.value_variables.items():ex.refs[ident]=(name,vartype(ident))
        protocol={n.id:return_protocol(function,n) for n in function.nodes if n.kind=='return'}
        protocol_ids={v for v in protocol.values() if v is not None}
        for n in function.nodes:
            byblock[n.data['block']].append(n)
            if n.kind=='load' and n.data['value'] not in protocol_ids:
                if readable and n.data['value'] not in function.live_values:continue
                name='tmp'+str(len(temps));temps[n.data['value']]=name;ex.refs[n.data['value']]=(name,bits(n.width))
        for n in function.nodes:
            if n.kind=='call' and not readable:
                for reg,v in n.data.get('outgoing_state',{}).get('registers',{}).items():
                    ex.refs[v]=(f'afterCall_{n.data["pc"]:x}.{reg}',bits(function.values[v]['width']))
        if readable:bind_results(function,ex)
        typed=sig.get('complete',False)
        unsupported=('float32','float64','struct','array') if readable else ('float32','float64','bool','interface','struct','array')
        if typed and any(r['storage']!='registers' or r['type']['kind'] in unsupported for r in sig['arguments']+sig['results']):
            function.fallback('unsupported_signature_presentation');return function.text,function.line_map
        args=', '.join(r['name']+' '+declared(r['type']) for r in sig['arguments']) if typed else '/* machine inputs; signature unavailable */'
        returns=[declared(r['type']) for r in sig['results']] if typed else []
        suffix=(' '+returns[0] if len(returns)==1 else ' ('+', '.join(returns)+')') if returns else ''
        emit('// '+single_line(function.name if function.name is not None else sig['display_symbol']));emit('// signature: '+sig['status']+'; generated names; Go-like pseudocode')
        display=sig['display_symbol']
        if readable:emit('// Unresolved machine states and static provenance retained in the analysis result')
        emit('func '+display+'('+args+')'+suffix+' {')
        declarations=[(name,vartype(ident)) for ident,name in function.value_variables.items()]
        declarations.extend((name,vartype(ident)) for ident,name in temps.items())
        if readable:
            for n in function.nodes:
                if n.kind=='call' and renderable_call(n.data):
                    declarations.extend((row['name'],declared(row['type'])) for row in n.data.get('results',[]))
        if readable:
            groups=defaultdict(list)
            for name,ty in declarations:groups[ty].append(name)
            for ty,names in groups.items():
                for i in range(0,len(names),6):emit('var '+', '.join(names[i:i+6])+' '+ty,1)
        else:
            for name,ty in declarations:emit('var '+name+' '+ty,1)
        def copies(rows,indent,origin):
            if not rows:return
            # One Go parallel assignment evaluates every RHS before any commit;
            # the explicit temporary schedule is retained in presentation_cfg.
            lhs=[];rhs=[]
            for c in rows:
                budget.take('go_rewrite_steps');lhs.append(c['target'])
                ident=function.variables[c['target']]['definitions'][0]['value'];rhs.append(adapt(expression(c['source']),vartype(ident)))
            emit(', '.join(lhs)+' = '+', '.join(rhs),indent,origins=origin)
        copies(function.presentation_cfg['entry_copies'],1,[dict(kind='entry_seed')])
        folds={node_id:record for record in function.runtime_folds if record['kind'] in ('frame_setup','frame_restore') for node_id in record['nodes']}
        displayed_folds=set()
        def block(start,indent):
            for node in byblock[start]:
                budget.take('go_rewrite_steps');data=node.data
                if node.id in folds:
                    record=folds[node.id];key=record['kind']
                    if key not in displayed_folds:
                        displayed_folds.add(key);outputs=[]
                        for grouped in function.nodes:
                            if grouped.id not in record['nodes']:continue
                            ident=grouped.data.get('materialize')
                            if ident:outputs.append(function.value_variables[ident])
                            if grouped.kind=='load' and grouped.data['value'] in temps:outputs.append(temps[grouped.data['value']])
                        primitive='machineFrameSetup' if key=='frame_setup' else 'machineFrameRestore'
                        ex.unknown=True;emit((', '.join(outputs)+' = ' if outputs else '')+primitive+'()',indent,origins=record['origins'])
                        for name in outputs:emit('_ = '+name,indent)
                    continue
                if node.kind in ('branch','jump'):continue
                if node.kind=='load':
                    ident=data['value']
                    if ident in protocol_ids:continue
                    access=data.get('typed_access')
                    if access:
                        field=access['base_name']+'.'+access['field']
                        if access['field_kind'] in ('uint8','uint16','uint32','uint64','int8','int16','int32','int64','int','uint','uintptr'):
                            value=adapt((field,access['field_kind']),bits(node.width))
                        else:ex.unknown=True;value='machineFieldBits'+str(node.width)+'('+field+')'
                    else:value='load'+str(node.width)+'('+expression(node.children[0])[0]+')'
                    emit((temps[ident] if ident in temps else '_')+' = '+value,indent,node)
                    if not readable:emit('_ = '+temps[ident],indent)
                elif node.kind in ('set_register','set_flag'):
                    ident=data.get('materialize')
                    if ident:emit(function.value_variables[ident]+' = '+adapt(expression(data['expression']),vartype(ident)),indent,node)
                elif node.kind in ('nop','read_memory'):continue
                elif node.kind=='write_memory':
                    access=data.get('typed_access');value=expression(data['expression'])
                    if access:
                        if access['field_kind'] in ('uint8','uint16','uint32','uint64','int8','int16','int32','int64','int','uint','uintptr'):text=access['base_name']+'.'+access['field']+' = '+adapt(value,access['field_kind'])
                        else:ex.unknown=True;text='machineStoreFieldBits'+str(node.width)+'('+access['base_name']+', '+repr(access['field'])+', '+value[0]+')'
                    else:text='store'+str(node.width)+'('+expression(data['address'])[0]+', '+adapt(value,bits(node.width))+')'
                    if data.get('stack_variable'):text+=' // '+data['stack_variable']
                    emit(text,indent,node)
                elif node.kind=='call':
                    if readable:emit(call_text(node,ex,adapt),indent,node)
                    else:
                        ex.unknown=True;target=expression(data['expression'])[0]
                        primitive='runtimeStackGrowth' if data.get('runtime_fold')=='morestack_retry' else 'callUnknownABI'
                        emit(f'afterCall_{data["pc"]:x} := '+primitive+'('+target+', machineState('+str(data['pc'])+'))',indent,node)
                elif node.kind=='call_resume':
                    function.transformations.append(dict(rule='call_effects_in_state_result',source_origins=node.origins,target_nodes=[f'afterCall_{data["pc"]:x}'],preconditions=['same_call_pc']))
                elif node.kind=='barrier':ex.unknown=True;emit('opaqueEffects()',indent,node)
                elif node.kind=='return':
                    normal=typed and protocol[node.id] is not None;terms=[]
                    if normal:
                        for row in data['results']:
                            if readable:terms.append(argument(row,ex,adapt))
                            else:
                                if len(row['components'])!=1:raise ValueError('aggregate_return_presentation')
                                terms.append(adapt(expression(row['components'][0]['value']),declared(row['type'])))
                        origins=list(node.origins)
                        for load in byblock[node.data['block']]:
                            if load.kind=='load' and load.data['value']==protocol[node.id]:origins.extend(load.origins)
                        emit('return'+(' '+', '.join(terms) if terms else ''),indent,node,origins)
                        function.transformations.append(dict(rule='return_protocol',source_origins=node.origins,target_nodes=[node.id],preconditions=['unchanged_return_pc_slot','restored_entry_sp'],retained_effects=['return_address_read','control_transfer','caller_sp_update']))
                    else:
                        ex.unknown=True
                        raw=('machineState(0x'+format(data['pc'],'x')+')' if readable else
                             '{'+', '.join(k+': '+expression(v)[0] for k,v in data.get('raw_outputs',{}).items())+'}')
                        emit('machineReturn('+expression(data['return_pc'])[0]+', '+expression(data['caller_sp'])[0]+', '+raw+')',indent,node)
                else:ex.unknown=True;emit('unknownEffect('+repr(node.kind)+')',indent,node)
        def condition(start):
            ns=[n for n in byblock[start] if n.kind=='branch']
            if len(ns)!=1:ex.unknown=True;return f'machineCondition({start})'
            if readable:
                simple=predicate(ns[0].data['expression'],ex)
                if simple is not None:return simple
            value,t=expression(ns[0].data['expression']);return value if t=='bool' else '('+value+') != 0'
        def edge(index,indent):
            row=function.presentation_cfg['edge_copies'][index]
            copies(row['copies'],indent,[dict(source_edge=index)])
        def tree(nodes,indent):
            incoming=[]
            for node in nodes:
                budget.take('go_region_steps');kind=node['kind']
                if kind=='block':block(node['block'],indent)
                elif kind=='edge':
                    incoming=[dict(source_edge=node['source_edge'])];edge(node['source_edge'],indent)
                elif kind=='if':
                    emit('if '+condition(node['block'])+' {',indent,origins=[dict(block=node['block'])]);tree(node['then'],indent+1)
                    emit('} else {',indent,origins=[dict(block=node['block'])]);tree(node['otherwise'],indent+1);emit('}',indent)
                elif kind=='loop':emit('for {',indent,origins=[dict(block=node['header'])]);tree(node['body'],indent+1);emit('}',indent)
                elif kind in ('break','continue'):emit(kind,indent,origins=incoming)
        if function.regions.get('kind')=='structured':tree(function.regions['body'],1)
        else:
            logical=function.presentation_cfg['logical_edges'];outgoing=defaultdict(list)
            for e in logical:outgoing[e['source_block']].append(e)
            label_blocks=function.regions.get('blocks',list(byblock));labels=set(label_blocks)
            following=dict(zip(label_blocks,label_blocks[1:]))
            visible_labels={e['destination_block'] for e in logical
                            if e['destination_block']!=following.get(e['source_block'])} if readable else labels
            def transfer(e,indent):
                edge(e['source_edge'],indent)
                if e['destination_block'] in labels and e['status']=='resolved':emit(f'goto L_{e["destination_block"]:x}',indent,origins=[dict(source_edge=e['source_edge'])])
                else:
                    ex.unknown=True;emit('boundaryTransfer() // source edge '+str(e['source_edge']),indent,origins=[dict(source_edge=e['source_edge'])])
            for start in label_blocks:
                if start in visible_labels:emit(f'L_{start:x}:',1)
                block(start,1);edges=outgoing[start]
                if len(edges)==2:
                    yes=next((e for e in edges if e['kind']=='taken'),None);no=next((e for e in edges if e['kind'] in ('fallthrough','not_taken')),None)
                    if yes is None or no is None:ex.unknown=True;emit('boundaryTransfer()',1);continue
                    if readable:
                        fall=next((e for e in (no,yes) if e['status']=='resolved' and e['destination_block']==following.get(start)),None)
                        if fall is not None:
                            other=yes if fall is no else no
                            cond=condition(start) if fall is no else '!('+condition(start)+')'
                            emit('if '+cond+' {',1,origins=[dict(block=start)]);transfer(other,2);emit('}',1)
                            edge(fall['source_edge'],1)
                            function.transformations.append(dict(rule='sequential_fallthrough',source_origins=[dict(source_edge=fall['source_edge'])],target_nodes=[],preconditions=['same_adjacent_destination','edge_copies_retained']))
                            continue
                    emit('if '+condition(start)+' {',1,origins=[dict(block=start)]);transfer(yes,2)
                    emit('} else {',1,origins=[dict(block=start)]);transfer(no,2);emit('}',1)
                elif len(edges)==1:
                    e=edges[0]
                    if readable and e['status']=='resolved' and e['destination_block']==following.get(start):
                        edge(e['source_edge'],1)
                        function.transformations.append(dict(rule='sequential_fallthrough',source_origins=[dict(source_edge=e['source_edge'])],target_nodes=[],preconditions=['same_adjacent_destination','edge_copies_retained']))
                    else:transfer(e,1)
                elif edges:ex.unknown=True;emit('boundaryTransfer()',1)
                elif not any(n.kind=='return' for n in byblock[start]) and not any(e['source_block']==start and e['kind']=='trap' and e['status']=='resolved' for e in function.source_cfg['edges']):ex.unknown=True;emit('boundaryTransfer()',1)
        import re
        emit('}');function.text='\n'.join(lines)
        if not readable:function.text=re.sub(r'(?<![A-Za-z0-9_])\(([A-Za-z_][A-Za-z_0-9]*|[0-9]+)\)',r'\1',function.text)
        function.line_map=maps
        if ex.unknown:function.status.coverage=False;function.status.issues.append('machine_expression_intrinsics_retained')
    except (AdvancedLimit,RecursionError,ValueError) as exc:
        function.fallback(str(exc));function.text='\n'.join(lines)+'\n// incomplete: '+str(exc);function.line_map=maps
    return function.text,function.line_map
