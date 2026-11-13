"""Stable per-program-point IDs and a budgeted union of possible definitions."""
from .models import Value
import hashlib

class Values:
    def __init__(self,report,budget):
        self.report=report;self.budget=budget;self.keys={};self.dependencies={}
        self._id_prefix=f'({repr(report.identity)}, '.encode()
    def define(self,key,width,kind,dependencies=(),*,constant=None,address=None,pc=None,evidence=None,detail=None):
        if key not in self.keys:
            self.budget.take('ssa_values')
            digest=hashlib.sha256(self._id_prefix+repr(key).encode()+b')').hexdigest()[:24]
            ident='v'+digest;self.keys[key]=ident;self.dependencies[ident]=set()
            self.report.values[ident]=dict(id=ident,width=width,kind=kind,pc=pc,evidence=evidence,
                                          dependencies=[],constant=None,address=None,detail=detail)
        ident=self.keys[key];row=self.report.values[ident];deps=self.dependencies[ident]
        for dep in dependencies:
            name=dep.id if isinstance(dep,Value) else dep
            if name not in deps:
                self.budget.take('def_use_edges');deps.add(name)
        row.update(dependencies=sorted(deps),operands=[d.id if isinstance(d,Value) else d for d in dependencies],constant=constant,
                   address=None if address is None else dict(base=address[0],offset=address[1]))
        if detail is not None:row["detail"]=detail
        return Value(ident,width,constant,address)
    def phi(self,key,values,*,pc=None):
        first=values[0]
        return self.define(key,first.width,'phi',values,
            constant=first.constant if all(v.constant==first.constant for v in values) else None,
            address=first.address if all(v.address==first.address for v in values) else None,pc=pc)
