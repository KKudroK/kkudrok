"""Byte cells for one proven address; unknown stores retain may-effects via epochs."""
from go_runtime_analyzer.code_reconstruction.instruction_ir.evaluate import mask

def location(value):
    if value.address is not None:return value.address
    if value.constant is not None:return ('absolute',value.constant)
    return None

def byte_key(base,index):return (base[0],(base[1]+index)&mask(64))

class MemoryModel:
    def __init__(self,values,budget,boundary):
        self.values=values;self.budget=budget;self.boundary=boundary;self.allocated=set()
    def load(self,state,address,width,key,*,pc,evidence):
        base=location(address);cells=[]
        if base is not None:cells=[state.cells.get(byte_key(base,i)) for i in range(width//8)]
        known=len(cells)==width//8 and all(v is not None and v.constant is not None for v in cells)
        constant=sum(v.constant<<(i*8) for i,v in enumerate(cells)) if known else None
        source=None
        if cells and all(cells):
            def origin(ident,bit):
                pending=[ident];seen=set();sources=set()
                while pending:
                    ident=pending.pop()
                    if ident in seen:continue
                    seen.add(ident);row=self.values.report.values[ident]
                    self.budget.take('expression_nodes')
                    if row['kind']=='phi':pending.extend(row.get('operands',[]))
                    elif row['kind']=='memory_byte' and (row.get('detail') or {}).get('source_bit')==bit:
                        sources.update(row.get('operands',[]))
                    else:return None
                return next(iter(sources)) if len(sources)==1 else None
            ids=[origin(v.id,i*8) for i,v in enumerate(cells)]
            if ids[0] is not None and all(i==ids[0] for i in ids):
                candidate=self.values.report.values[ids[0]]
                if candidate['width']==width:source=candidate
        address_fact=None if source is None else source.get('address')
        return self.values.define(key,width,'load',[address,state.memory]+[v for v in cells if v is not None],
            constant=constant,address=None if address_fact is None else (address_fact['base'],address_fact['offset']),pc=pc,evidence=evidence,
            detail=dict(address_value=address.id,content_sources=[v.id for v in cells if v is not None],
                        passthrough=None if source is None else source['id'],load_cells=[None if v is None else v.id for v in cells],snapshot_read=False))
    def store(self,state,address,value,width,key,*,pc,evidence):
        # Even strong updates retain a memory epoch dependency for uncertain future aliases.
        state.memory=self.values.define((key,'epoch'),0,'memory_write',[state.memory,address,value],pc=pc,evidence=evidence,detail=dict(write_width=width))
        base=location(address)
        if base is None:
            state.memory_unknown=True;state.cells.clear();self.boundary(pc,'unknown_store','potential_aliases_invalidated',evidence);return
        # Entry-relative stack and absolute addresses are not proven disjoint.
        state.cells={k:v for k,v in state.cells.items() if k[0]==base[0]}
        for i in range(width//8):
            target=byte_key(base,i);state.may_writes.add(target)
            if target not in self.allocated:self.budget.take('memory_cells');self.allocated.add(target)
            state.cells[target]=self.values.define((key,'byte',i),8,'memory_byte',[value],
                constant=None if value.constant is None else (value.constant>>(8*i))&255,
                pc=pc,evidence=evidence,detail=dict(source_bit=i*8,store_memory=state.memory.id))
