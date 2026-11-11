"""First-increment scalar renderer. Other regions retain explicit machine output."""
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit
from go_runtime_analyzer.code_reconstruction.go_pseudocode.rewrite import PURE

SCALARS={'bool','int8','int16','int32','int64','int','uint8','uint16','uint32','uint64','uint','uintptr','float32','float64'}


def type_name(t):
    kind=t['kind']
    return kind if kind in SCALARS else 'abiType'


def convert(value,target):
    text,source=value
    if source==target:return text
    if source=='constant' and target in SCALARS and target not in ('bool','float32','float64'):
        width=64 if target in ('int','uint','uintptr') else int(target.removeprefix('uint').removeprefix('int'))
        bits=int(text)&((1<<width)-1)
        if target.startswith('int') and bits&(1<<(width-1)):bits-=1<<width
        return str(bits)
    if source.startswith('*'):return 'machinePointerBits_'+target+'('+text+')'
    if source=='bool':
        # Go does not cast bool to integer. This expression defines the exact
        # machine 0/1 conversion instead of relying on an implicit convention.
        return 'func() '+target+' { if '+text+' { return 1 }; return 0 }()'
    return target+'('+text+')'


class Expressions:
    def __init__(self,function,budget):
        self.function=function;self.budget=budget;self.args={};self.active=set();self.refs={};self.unknown=False
        for row in function.signature.get('arguments',[]):
            if row['storage']=='registers' and len(row['components'])==1 and row['type']['kind'] in SCALARS:
                c=row['components'][0];v=function.values.get(c.get('value'),{})
                if c['size']*8==v.get('width') and c.get('path','')=='':self.args[c['value']]=(row['name'],type_name(row['type']))
    def expr(self,ident,depth=0):
        value=self._expr(ident,depth)
        self.budget.text(value[0])
        return value

    def _expr(self,ident,depth=0):
        self.budget.take('go_rewrite_steps')
        if depth>=self.budget.limits.max_go_expression_depth:raise AdvancedLimit('go_expression_depth_limit')
        if ident in self.refs:return self.refs[ident]
        if ident in self.args:return self.args[ident]
        if ident in self.active:raise AdvancedLimit('cyclic_expression_requires_phi_lowering')
        e=self.function.expressions.get(ident)
        if e is None:self.unknown=True;return 'machineValue("'+str(ident)+'")','word'
        op=e['op'];w=e['width'];d=e['detail'];ty='uint8' if w==1 else 'uint'+str(w) if w in (8,16,32,64) else 'word'+str(w)
        if op=='const':return str(e['constant']),'constant'
        if op=='entry':
            self.unknown=True;return 'in_'+d.get('machine_register',ident),ty
        if op=='load':return 'read_'+ident,ty
        if op not in PURE|{'alias'}:
            self.unknown=True;return 'machineValue("'+ident+'")',ty
        self.active.add(ident)
        try:a=[self.expr(v,depth+1) for v in e['args']]
        finally:self.active.remove(ident)
        if sum(len(x[0]) for x in a)>65536:raise AdvancedLimit('expression_text_limit')
        self.budget.take('expression_copy',sum((len(x[0])+63)//64 for x in a))
        def cast(x,t):
            if x[1].startswith('*') or t.startswith('word'):self.unknown=True
            return convert(x,t)
        def par(s):
            if self.function.presentation and (s.isidentifier() or s.isdecimal()):return s
            return '('+s+')'
        if op=='alias':return a[0]
        if w not in (1,8,16,32,64):
            self.unknown=True;return 'machine_'+op+str(w)+'('+', '.join(x[0] for x in a)+')',ty
        # Fold only operations whose inputs are literal constants. Reads have refs.
        if e['constant'] is not None and all(x[1]=='constant' for x in a):return str(e['constant']),'constant'
        if op in ('add','sub','and','or','xor'):
            sign={'add':'+','sub':'-','and':'&','or':'|','xor':'^'}[op]
            text=par(cast(a[0],ty))+' '+sign+' '+par(cast(a[1],ty))
            return ('('+text+') & 1' if w==1 else text),ty
        if op=='not':return ('(^'+par(cast(a[0],ty))+') & 1' if w==1 else '^'+par(cast(a[0],ty))),ty
        if op in ('zext','trunc'):
            text=cast(a[0],ty);return ('('+text+') & 1' if w==1 else text),ty
        if op=='sext':
            src=self.function.expressions[e['args'][0]]['width']
            if src==1:
                text='(uint64(0) - '+cast(a[0],'uint64')+')';return ty+'('+text+')',ty
            return ty+'('+cast(a[0],'int'+str(src))+')',ty
        if op=='extract':
            source_width=self.function.expressions[e['args'][0]]['width']
            source_type='uint8' if source_width==1 else 'uint'+str(source_width)
            text=ty+'(('+cast(a[0],source_type)+') >> '+str(d.get('parameter') or 0)+')'
            return ('('+text+') & 1' if w==1 else text),ty
        if op=='insert':
            n=d.get('parameter') or 0;size=self.function.expressions[e['args'][1]]['width'];mask=((1<<size)-1)<<n
            return '('+cast(a[0],ty)+' &^ '+str(mask)+') | ('+cast(a[1],ty)+' << '+str(n)+')',ty
        if op in ('shl','shr','sar'):
            lhs=cast(a[0],ty) if op!='sar' else cast(a[0],'int'+str(w))
            body='('+lhs+') '+('<<' if op=='shl' else '>>')+' ('+a[1][0]+')'
            return (ty+'('+body+')' if op=='sar' else body),ty
        if op in ('eq','ult','slt'):
            aw=self.function.expressions[e['args'][0]]['width'];t=('int' if op=='slt' else 'uint')+str(8 if aw==1 else aw)
            return '('+cast(a[0],t)+(' == ' if op=='eq' else ' < ')+cast(a[1],t)+')','bool'
        if op=='ite':
            self.unknown=True;return 'selectBits('+', '.join(x[0] for x in a)+')',ty
        # Flags/byte assembly not safely expressed by a Go scalar operator.
        self.unknown=True
        label='machine_'+op+(('_'+d['name']) if d.get('name') else '')
        return label+str(w)+'('+', '.join(x[0] for x in a)+')',ty



def render_function(function,*,budget):
    if function.mode=='machine_fallback':return function.text,function.line_map
    if not function.variables_complete:
        function.fallback('variable_recovery_incomplete')
        return function.text,function.line_map
    from .region_render import render_regions
    return render_regions(function,budget=budget)
