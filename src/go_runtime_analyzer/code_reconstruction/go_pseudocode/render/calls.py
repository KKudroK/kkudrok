"""Go call syntax from bound ABI components; unknown components stay explicit."""
import json
import re
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from ..support import single_line, type_label


def symbol(name):
    name=name.replace('\n',' ').replace('\r',' ')
    name=name.rsplit('/',1)[-1]
    method=re.fullmatch(r'([A-Za-z_]\w*)\.\((\*?[A-Za-z_]\w*)\)\.([A-Za-z_]\w*)',name)
    if method:
        pkg,receiver,method_name=method.groups()
        return '('+('*' if receiver.startswith('*') else '')+pkg+'.'+receiver.lstrip('*')+').'+method_name
    if re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',name):return name
    return 'symbolAt('+json.dumps(name,ensure_ascii=True)+')'


def go_type(spec):
    name=spec.get('display_name')
    if name:
        name=re.sub(r'(?:[A-Za-z0-9_.-]+/)+([A-Za-z_]\w*\.)',r'\1',name)
        if re.fullmatch(r'(?:\*|\[\d*\])*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*',name):return name
    kind=spec['kind']
    if kind=='ptr':return '*type_'+type_label(spec.get('target_type'))
    if kind=='slice':return '[]byte' if (spec.get('element') or {}).get('kind')=='uint8' else '[]unknownType'
    if kind=='interface':return 'any'
    return kind if kind in ('string','bool','int','uint','uintptr','int8','int16','int32','int64',
                          'uint8','uint16','uint32','uint64','float32','float64') else 'unknownType'


def renderable_call(data):
    return (data.get('callee_symbol') and data.get('signature_status')=='associated'
            and all(r['storage']=='registers' and r['type']['kind'] not in ('float32','float64','struct','array')
                    for r in data.get('arguments',[])+data.get('results',[])))


def bind_components(row, references, values):
    if row['storage']!='registers':return
    name=row['name'];kind=row['type']['kind'];ty=go_type(row['type'])
    for component in row['components']:
        value=component.get('value');part=component['component']
        if not value or component['size']*8!=values[value]['width']:continue
        if part=='scalar':references[value]=(name,ty)
        elif part in ('len','cap'):references[value]=(f'uint64({part}({name}))','uint64')
        elif part=='metadata':references[value]=(f'interfaceType({name})','uint64')
        elif part=='data':references[value]=(f'{kind}Data({name})','uint64')


def bind_results(function,expressions):
    """Replace only actual result components; scratch registers remain unknown."""
    for node in function.nodes:
        if node.kind!='call':continue
        data=node.data
        typed=renderable_call(data)
        for reg,ident in data.get('outgoing_state',{}).get('registers',{}).items():
            value=function.values[ident]
            # Retained registers are value aliases, not new call results.
            if (value.get('detail') or {}).get('preserved') or value.get('kind')!='definition':continue
            if not (value.get('detail') or {}).get('call_output'):continue
            width=value['width'];ty='uint'+str(width) if width in (8,16,32,64) else 'word'+str(width)
            text=(f'unknownRegister[{ty}](0x{data["pc"]:x}, "{reg}")' if typed
                  else f'afterCall_{data["pc"]:x}.{reg}')
            expressions.refs[ident]=(text,ty)
        if not typed:continue
        for row in data.get('results',[]):
            bind_components(row,expressions.refs,function.values)


def argument(row,ex,adapt):
    kind=row['type']['kind'];target=go_type(row['type'])
    if row['storage']!='registers':return 'stackArgument('+str(row.get('index',0))+')'
    parts=[ex.expr(c.get('value')) for c in row['components']]
    if kind=='string':
        if len(parts)!=2:return 'unknownString()'
        ptr,length=parts
        m=re.fullmatch(r'stringData\((\w+)\)',ptr[0])
        if m and length[0] in ('len('+m[1]+')','uint64(len('+m[1]+'))'):return m[1]
        if length==('0','constant'):return '""'
        return 'stringAt('+ptr[0]+', '+length[0]+')'
    if kind=='slice':
        if len(parts)!=3:return 'unknownSlice()'
        if all(p==('0','constant') for p in parts):return 'nil'
        m=re.fullmatch(r'sliceData\((\w+)\)',parts[0][0])
        if m and all(parts[i][0]=='uint64('+part+'('+m[1]+'))' for i,part in ((1,'len'),(2,'cap'))):return m[1]
        return 'sliceAt['+target.removeprefix('[]')+']('+', '.join(p[0] for p in parts)+')'
    if kind=='interface':
        if len(parts)!=2:return 'unknownInterface()'
        m=re.fullmatch(r'interfaceType\((\w+)\)',parts[0][0])
        if m and parts[1][0]=='interfaceData('+m[1]+')':return m[1]
        if all(p==('0','constant') for p in parts):return 'nil'
        return 'interfaceAt('+', '.join(p[0] for p in parts)+')'
    if len(parts)!=1:return 'unknownArgument('+str(row['index'])+')'
    value=parts[0]
    if kind=='ptr':
        if value==('0','constant'):return 'nil'
        if value[1]==target:return value[0]
        return 'pointerAt['+target+']('+value[0]+')'
    if kind=='unsafe.Pointer':
        return 'nil' if value==('0','constant') else 'unsafe.Pointer('+value[0]+')'
    if kind=='bool':return value[0] if value[1]=='bool' else 'uint8('+value[0]+') != 0'
    if row['type'].get('display_name')=='os.FileMode' and value[1]=='constant':return oct(int(value[0]))
    if kind in ('map','chan','func'):
        return 'nil' if value==('0','constant') else kind+'At('+value[0]+')'
    return adapt(value,kind)


def call_text(node,ex,adapt):
    data=node.data;name=data.get('callee_symbol')
    if renderable_call(data):
        args=[argument(row,ex,adapt) for row in data['arguments']]
        if data['arguments'] and data['arguments'][0]['role']=='receiver' and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',name.rsplit('.',1)[-1]):
            expression=args[0]+'.'+name.rsplit('.',1)[-1]+'('+', '.join(args[1:])+')'
        else:expression=symbol(name)+'('+', '.join(args)+')'
        names=[r['name'] for r in data['results']]
        return (', '.join(names)+' = ' if names else '')+expression
    ex.unknown=True
    target=symbol(name) if name else ex.expr(data['expression'])[0]
    primitive='runtimeStackGrowth' if data.get('runtime_fold')=='morestack_retry' else 'callUnknownABI'
    return f'afterCall_{data["pc"]:x} := '+primitive+'('+target+f', machineState(0x{data["pc"]:x}))'


def predicate(ident,ex,seen=None):
    value=_predicate(ident,ex,seen)
    if value is not None:ex.budget.text(value)
    return value


def _predicate(ident,ex,seen=None):
    """Compose one-bit conditions as booleans without losing fixed-width tests."""
    seen=set() if seen is None else seen
    ex.budget.take('go_rewrite_steps')
    if len(seen)>=64:raise AdvancedLimit('predicate_depth_limit')
    if ident in seen:return None
    seen=seen|{ident};e=ex.function.expressions.get(ident)
    if e is None:return None
    op=e['op'];args=e['args']
    if op=='alias' and args:return predicate(args[0],ex,seen)
    if e['width']==1 and op in ('and','or') and len(args)==2:
        a=predicate(args[0],ex,seen);b=predicate(args[1],ex,seen)
        if a is not None and b is not None:return '('+a+') '+('&&' if op=='and' else '||')+' ('+b+')'
    if e['width']==1 and op=='xor' and len(args)==2:
        for a,b in (args,args[::-1]):
            if ex.function.values[b].get('constant')==1:
                value=predicate(a,ex,seen)
                if value is not None:
                    if re.fullmatch(r'\w+ == (?:nil|\w+)',value):return value.replace(' == ',' != ',1)
                    return '!('+value+')'
    if op=='eq' and len(args)==2:
        a,b=args
        if ex.function.values[b].get('constant')==0:
            term=ex.function.expressions.get(a,{})
            while term.get('op')=='alias':
                ex.budget.take('go_rewrite_steps')
                if a in seen:return None
                seen.add(a)
                a=term['args'][0];term=ex.function.expressions.get(a,{})
            if term.get('op')=='and' and len(set(term['args']))==1:a=term['args'][0]
            if term.get('op')=='sub' and len(term['args'])==2:
                left,right=term['args']
                if ex.function.values[left]['width']==ex.function.values[right]['width']==term['width']:
                    return ex.expr(left)[0]+' == '+ex.expr(right)[0]
            value=ex.expr(a)[0]
            error=re.fullmatch(r'interfaceType\((\w+)\)',value)
            if error:return error[1]+' == nil'
        return ex.expr(a)[0]+' == '+ex.expr(b)[0]
    if op in ('ult','slt'):
        return ex.expr(ident)[0]
    return None
