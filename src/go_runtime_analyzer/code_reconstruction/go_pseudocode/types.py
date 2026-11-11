"""ABI-seeded types only. A snapshot address match is never a type proof."""
from dataclasses import dataclass
import re
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from go_runtime_analyzer.runtime_state.models import TypeCatalog
from go_runtime_analyzer.code_reconstruction.abi import observed, KINDS

@dataclass
class TypeContext:
    session_token: object
    index: TypeCatalog


def bind_types(function,type_index,*,budget):
    if type_index is not None and (not isinstance(type_index,TypeContext) or type_index.session_token!=function.session_token):raise ValueError('type context session mismatch')
    if function.mode=='machine_fallback':return function
    facts={};groups=[]
    try:
        role_rows=list(function.signature.get('arguments',[]))
        if function.presentation:
            role_rows.extend(row for node in function.nodes if node.kind=='call' for row in node.data.get('results',[]))
        for row in role_rows:
            comps=row['components'];kind=row['type']['kind']
            if row['storage']!='registers':continue
            if kind in ('string','slice') and len(comps)==(2 if kind=='string' else 3):
                groups.append(dict(name=row['name'],kind=kind,basis=row.get('basis',function.signature['status']),components=budget.copy(comps)))
            for c in comps:
                budget.take('go_nodes');v=c.get('value')
                if v is None:continue
                facts[v]=dict(base_name=row['name'],kind=kind,target_type=row['type'].get('target_type'),offset=0,
                    component=c.get('component'),component_offset=c['offset'],basis=row.get('basis',function.signature['status']),type=budget.copy(row['type']))
        # Facts flow through exact-width copies and unanimous phi inputs. They do
        # not flow through arbitrary arithmetic or byte-slot/address coincidences.
        def copy_fact(root):
            # A pure-copy SCC carries one entry value only when every external
            # leaf has the same evidence. A cycle by itself proves no type/value.
            todo=[root];seen=set();leaves=[];width=function.values[root]['width']
            while todo:
                ident=todo.pop();budget.take('go_rewrite_steps')
                if ident in seen:continue
                seen.add(ident)
                if ident in facts:
                    if function.values[ident]['width']!=width:return None
                    leaves.append(facts[ident]);continue
                e=function.expressions.get(ident)
                if e is None or e['op'] not in ('alias','phi') or not e['args'] or e['width']!=width:return None
                todo.extend(e['args'])
            return leaves[0] if leaves and all(x==leaves[0] for x in leaves) else None
        changed=True
        while changed:
            changed=False
            for ident,e in function.expressions.items():
                budget.take('go_rewrite_steps')
                if ident in facts:continue
                operands=e['args'];fact=None
                if e['op'] in ('alias','phi') and operands:fact=copy_fact(ident)
                elif function.presentation and e['op']=='load':
                    source=(function.values[ident].get('detail') or {}).get('passthrough')
                    if source in facts and function.values[source]['width']==e['width']:
                        fact=facts[source]
                elif e['op'] in ('add','sub') and len(operands)==2 and operands[0] in facts:
                    delta=function.values[operands[1]].get('constant');candidate=facts[operands[0]]
                    if candidate['kind']=='ptr' and delta is not None and 0<=delta<1<<31:
                        fact=dict(candidate,offset=candidate['offset']+(delta if e['op']=='add' else -delta))
                if fact is not None:facts[ident]=budget.copy(fact);changed=True
        function.type_facts=facts;function.typed_groups=groups
        for ident,name in function.value_variables.items():
            if ident in facts:function.variables[name]['type_ref']=budget.copy(facts[ident])
        if type_index is None:return function
        for node in function.nodes:
            address=node.children[0] if node.kind=='load' else node.data.get('address') if node.kind=='write_memory' else None
            fact=facts.get(address)
            if not fact or fact['kind']!='ptr' or fact['component']!='scalar':continue
            t=type_index.index.records.get(fact['target_type'])
            if t is None or t.kind!=25 or t.status!='valid':continue
            matches=[]
            refs=t.references.get('struct_fields',())
            for index,field in enumerate(t.fields.get('struct_fields',())):
                budget.take('go_rewrite_steps')
                target=refs[index] if index<len(refs) else None
                # TypeCatalog links are module-scoped; never fall back to address only.
                child=type_index.index.records.get(target) if isinstance(target,tuple) else None
                if not observed(field.get('Offset')) or not observed(field.get('Typ')) or child is None or field['Typ'].value!=child.address:continue
                if any(not observed(child.fields.get(key)) for key in ('Kind_','Size_','Align_')):continue
                if child.fields['Kind_'].value!=child.kind or child.fields['Size_'].value!=child.size:continue
                offset=getattr(field.get('Offset'),'value',None)
                align=getattr(child.fields.get('Align_'),'value',None) if child else None
                if child is None or child.status!='valid' or child.size is None or child.size*8!=node.width or offset!=fact['offset']:continue
                if not align or offset<0 or offset+child.size>t.size or offset%align:continue
                name=field.get('name')
                if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',name) or name=='_':continue
                matches.append(dict(field=name,field_type=child.id,field_kind=KINDS.get(child.kind,'unknown'),owner_type=t.id,offset=offset,
                    base_name=fact['base_name'],basis=fact['basis'],width=node.width,memory_effects_retained=True))
            if len(matches)==1:node.data['typed_access']=matches[0]
    except AdvancedLimit as exc:function.fallback(str(exc))
    return function
