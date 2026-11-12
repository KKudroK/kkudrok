"""One shared presentation budget, bounded plain-data copies and safe text."""
import json
from types import SimpleNamespace
from go_runtime_analyzer.code_reconstruction.analysis import AdvancedLimit


def single_line(value):
    # JSON escapes all ASCII controls; ensure_ascii also covers Unicode line breaks.
    return ''.join(json.dumps(c,ensure_ascii=True)[1:-1] if ord(c)<32 or ord(c) in (127,133,8232,8233) else c for c in str(value))


def type_label(identity):
    if not isinstance(identity,(tuple,list)) or len(identity)!=2:return 'unknown'
    return 'm'+format(identity[0] or 0,'x')+'_t'+format(identity[1] or 0,'x')


class PresentationBudget:
    def __init__(self,shared):
        self.shared=shared
        self.limits=SimpleNamespace(max_go_expression_depth=64)

    def take(self,kind,count=1):
        if not self.shared.consume('expression_nodes',count):
            raise AdvancedLimit('total_work_limit' if self.shared.last_failure['reason']=='total_work budget exhausted'
                                else 'expression_nodes_limit')

    def text(self,text):
        # Charge before appending/copying output; one unit per 64 characters.
        self.take('text',1+(len(text)+63)//64)
        if len(text)>65536:raise AdvancedLimit('expression_text_limit')
        return text

    def copy(self,value,depth=0):
        self.take('copy')
        if depth>=64:raise AdvancedLimit('presentation_copy_depth_limit')
        if isinstance(value,dict):return {self.copy(k,depth+1):self.copy(v,depth+1) for k,v in value.items()}
        if isinstance(value,list):return [self.copy(v,depth+1) for v in value]
        if isinstance(value,tuple):return tuple(self.copy(v,depth+1) for v in value)
        if isinstance(value,str):self.take('copy_text',(len(value)+63)//64)
        if value is None or isinstance(value,(str,int,float,bool)):return value
        raise ValueError('presentation copy requires plain data')


def logical_edge(edge):
    return edge['kind'] not in ('call','return','trap')
