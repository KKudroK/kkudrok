"""Small native runtime graphs; no raw memory or JSON stand-ins."""
from dataclasses import replace
from go_runtime_analyzer.runtime_metadata.models import FieldObservation
from go_runtime_analyzer.runtime_state.models import (TypeRecord, TypeCatalog, ObjectView, ReferenceEdge,
                                  RuntimeStateReport, RuntimeProfileDecision)


class GraphFixture:
    def __init__(self, version='go1.26.10'):
        self.version, self.types, self.views, self.edges = version, {}, [], []
        self.address, self.descriptor = 0x10000, 0x5000

    def typ(self, name, kind, size, fields=None, refs=None):
        self.descriptor += 0x100
        t = TypeRecord(0x1000, self.descriptor, name, kind, size, fields or {}, refs or {}, 'valid')
        self.types[t.id] = t
        return t

    def view(self, t, fields, *, address=None, status='observed'):
        if address is None:
            self.address += 0x1000
            address = self.address
        v = ObjectView(address, t.id, t.size, 'allocated', status, fields, type_name=t.name)
        self.views.append(v)
        return v

    def string(self, text, *, address=None, complete=True):
        raw = text.encode() if isinstance(text, str) else text
        return self.view(self.typ('string', 24, 16), dict(raw_bytes=raw.hex(),
            text=raw.decode('utf-8', errors='replace'), length=len(raw) if complete else len(raw)+4,
            preview_complete=complete), address=address)

    def number(self, value, name='int', kind=2, size=8, *, address=None):
        return self.view(self.typ(name, kind, size), {'value': value}, address=address)

    def edge(self, source, target, relation, source_address):
        e = ReferenceEdge(source.id, target.id, source_address, target.address, relation, 'observed')
        self.edges.append(e)
        return e

    def struct(self, name, members, *, status='observed'):
        # Place actual by-value children at descriptor-authorized interior offsets.
        self.address += 0x1000
        address = self.address
        fields, refs, decoded, offset = [], [], [], 0
        for field_name, original in members.items():
            child = self.relocate(original, address+offset)
            fields.append(dict(name=field_name, Offset=FieldObservation(value=offset)))
            refs.append(child.type_id)
            decoded.append(dict(index=len(decoded), name=field_name, address=hex(child.address),
                                view_id=child.id, status='observed'))
            offset += max(8, child.extent)
        t = self.typ(name, 25, offset, {'struct_fields': fields}, {'struct_fields': tuple(refs)})
        root = self.view(t, {'members': decoded}, address=address, status=status)
        for item in decoded:
            child = next(v for v in self.views if v.id == item['view_id'])
            self.edge(root, child, 'field', child.address)
        return root

    def relocate(self, original, address):
        fields = dict(original.fields)
        replacements = {}
        if 'members' in fields:
            members = []
            for item in fields['members']:
                old = next(v for v in self.views if v.id==item['view_id'])
                child = self.relocate(old, address+old.address-original.address)
                replacements[old.id] = child
                members.append({**item, 'view_id':child.id, 'address':hex(child.address)})
            fields['members'] = members
        clone = replace(original, address=address, fields=fields)
        self.views.append(clone)
        for edge in tuple(self.edges):
            if edge.source != original.id:
                continue
            target = replacements.get(edge.target)
            self.edges.append(replace(edge, source=clone.id,
                target=target.id if target else edge.target,
                target_address=target.address if target else edge.target_address,
                source_address=(address+edge.source_address-original.address
                                if edge.relation in ('field','pointer','interface') else edge.source_address)))
        return clone

    def pointer(self, target):
        p = self.view(self.typ('*'+target.type_name, 22, 8, refs={'Elem': target.type_id}),
                      {'pointee': {'view_id': target.id, 'address': hex(target.address)},
                       'value': hex(target.address), 'nil': False})
        self.edge(p, target, 'pointer', p.address)
        return p

    def sequence(self, values, name='[]string'):
        self.address += 0x1000
        data = self.address
        children = [replace(v, address=data+i*v.extent) for i,v in enumerate(values)]
        self.views.extend(children)
        elem = children[0].type_id if children else self.typ('string', 24, 16).id
        # All elements have one actual descriptor, as Go slices require.
        children = [replace(v, type_id=elem) for v in children]
        if children:
            self.views[-len(children):] = children
        root = self.view(self.typ(name, 23, 24, refs={'Elem': elem}),
                         dict(length=len(children), capacity=len(children), data_address=hex(data), nil=False,
                              elements=[dict(index=i, view_id=v.id, address=hex(v.address)) for i,v in enumerate(children)]))
        for child in children:
            self.edge(root, child, 'element', child.address)
        return root

    def runtime(self):
        return RuntimeStateReport(self.version, 'complete', objects=tuple(self.views),
            references=tuple(self.edges), types=TypeCatalog(self.types),
            profile_decision=RuntimeProfileDecision('selected', go_version=self.version))
