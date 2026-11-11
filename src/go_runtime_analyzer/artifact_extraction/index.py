"""Bounded access to already-decoded values, authorized by types and real edges."""
from dataclasses import dataclass
from go_runtime_analyzer.runtime_state.values import usable, extent_ok


def address(value):
    if type(value) is int:
        return value
    if isinstance(value, str):
        try:
            return int(value, 16)
        except ValueError:
            pass
    return None


@dataclass(frozen=True)
class Selection:
    view: object
    witnesses: tuple = ()
    candidate: bool = False
    partial: bool = False


class ObjectIndex:
    def __init__(self, runtime, report):
        self.report, self.types = report, runtime.types.records
        self.views, self.incoming, self.outgoing, self.edges = {}, {}, {}, {}
        self.semantic_records = {}
        self._edge_witnesses = {}
        self._member_cache = {}
        self._authorized_sources = set()
        self._authorized_keys = set()
        ambiguous = set()
        for view in runtime.objects:
            if not report.take('nodes'):
                # An unseen suffix could contain a duplicate of any admitted ID.
                self.views.clear()
                report.issue('object index incomplete; identities withheld')
                break
            record=self.types.get(view.type_id)
            if (not extent_ok(view.address,view.extent) or not usable(record) or view.extent<record.size):
                continue
            if view.id in self.views or view.id in ambiguous:
                self.views.pop(view.id, None)
                ambiguous.add(view.id)
                report.issue('ambiguous duplicate object identity')
            else:
                self.views[view.id] = view
        for number, edge in enumerate(runtime.references):
            if not report.take():
                break
            target = self.views.get(edge.target)
            if target is None or edge.target_address != target.address:
                continue
            self.edges[number] = edge
            self.incoming.setdefault(edge.target, []).append((number, edge))
            self.outgoing.setdefault(edge.source, []).append((number, edge))
            key=(edge.source,edge.target,edge.relation,edge.source_address,edge.target_address)
            self._edge_witnesses.setdefault(key,[]).append(edge)

    def select(self, view):
        record=self.types[view.type_id]
        return Selection(view, (view,record),view.status=='candidate',
                         view.status not in ('observed','candidate') or record.status!='valid')

    def record(self, selection):
        return self.types.get(selection.view.type_id)

    def linked(self, selection, link, relation, source_address, expected=None, target_address=None):
        if not self.report.take() or not isinstance(link, dict):
            return None
        target = self.views.get(link.get('view_id'))
        if target is None or (expected is not None and target.type_id != expected):
            return None
        if target_address is not None and target.address != target_address:
            return None
        if address(link.get('address')) != target.address:
            return None
        matches = []
        key=(selection.view.id,target.id,relation,source_address,target.address)
        for edge in self._edge_witnesses.get(key, ()):
            if not self.report.take():
                return None
            if (edge.target==target.id and edge.relation==relation
                    and edge.source_address==source_address and edge.target_address==target.address):
                if edge.status not in ('observed','candidate','partial'):
                    continue
                matches.append(edge)
        if not matches:
            return None
        return Selection(target, selection.witnesses+tuple(matches)+(target,self.types[target.type_id]),
                         selection.candidate or target.status=='candidate' or
                         link.get('status')=='candidate' or any(e.status=='candidate' for e in matches),
                         selection.partial or target.status not in ('observed','candidate') or
                         self.types[target.type_id].status!='valid' or link.get('status')=='partial' or
                         any(e.status=='partial' for e in matches))

    def _members(self, selection):
        ident=selection.view.id
        if ident in self._member_cache:
            return self._member_cache[ident]
        self._member_cache[ident]={}
        record=self.record(selection)
        if record.kind!=25:
            return {}
        descriptors=record.fields.get('struct_fields')
        refs=record.references.get('struct_fields',())
        if descriptors is None:
            return {}
        by_name,duplicates={},set()
        for i,descriptor in enumerate(descriptors):
            if not self.report.take():
                return {}
            name=descriptor.get('name')
            if name in by_name:
                duplicates.add(name)
            by_name[name]=(i,descriptor)
        decoded,ambiguous={},set()
        for member in selection.view.fields.get('members',()):
            if not self.report.take():
                return {}
            key=(member.get('index'),member.get('name'))
            if key in decoded:
                ambiguous.add(key)
            decoded[key]=member
        links={}
        for name,(i,descriptor) in by_name.items():
            if not self.report.take():
                return {}
            key=(i,name)
            if name in duplicates or key in ambiguous or key not in decoded:
                continue
            offset=getattr(descriptor.get('Offset'),'value',None)
            expected=refs[i] if i<len(refs) else None
            child=self.types.get(expected)
            if (type(offset) is not int or offset<0 or not usable(child)
                    or offset+child.size>record.size or offset+child.size>selection.view.extent):
                continue
            links[name]=(decoded[key],selection.view.address+offset,expected)
        self._member_cache[ident]=links
        return links

    def field(self, selection, name):
        item=self._members(selection).get(name)
        if item is None:
            return None
        link,position,expected=item
        return self.linked(selection,link,'field',position,expected,position)

    def _hop(self, selection):
        record,fields=self.record(selection),selection.view.fields
        if fields.get('nil') is True:
            return None
        if record.kind==22:
            if record.size!=8:
                return None
            pointer=address(fields.get('value'))
            if record.references.get('Elem') not in self.types or pointer in (None,0):
                return None
            return self.linked(selection,fields.get('pointee'),'pointer',selection.view.address,
                               record.references['Elem'],pointer)
        if record.kind==20:
            if record.size!=16:
                return None
            direct=fields.get('direct')
            storage=selection.view.address+8 if direct is True else address(fields.get('data_address'))
            if type(direct) is not bool or storage is None:
                return None
            return self.linked(selection,fields.get('dynamic_value'),'interface',selection.view.address+8,
                               target_address=storage)
        return None

    def deref(self, selection):
        seen = set()
        for _ in range(self.report.limits.max_depth):
            if selection.view.id in seen:
                self.report.issue('object dereference cycle')
                return None
            seen.add(selection.view.id)
            record, fields = self.record(selection), selection.view.fields
            if record.kind not in (20,22):
                return selection
            selection=self._hop(selection)
            if selection is None:
                return None
        self.report.issue('object dereference depth limit')
        return None

    def path(self, selection, path):
        for name in path.split('.'):
            selection = self.deref(selection)
            if selection is None:
                return None
            selection = self.field(selection,name)
            if selection is None:
                return None
        return selection

    def sequence(self, selection):
        record, fields = self.record(selection), selection.view.fields
        count, data = fields.get('length'), address(fields.get('data_address'))
        if record.kind not in (17,23) or type(count) is not int or count<0:
            return {}, None
        if record.kind==17:
            data=selection.view.address
        else:
            capacity=fields.get('capacity')
            if type(capacity) is not int or not 0<=count<=capacity or (not data and capacity):
                return {},None
        element=self.types.get(record.references.get('Elem'))
        if not usable(element) or not extent_ok(data,count*element.size):
            return {}, None
        if record.kind==17:
            declared=getattr(record.fields.get('Len'),'value',None)
            if declared!=count or element.size*count!=record.size:
                return {},None
        elif record.size!=24 or not extent_ok(data,fields['capacity']*element.size):
            return {},None
        result, ambiguous = {}, set()
        for item in fields.get('elements', ()):
            if not self.report.take():
                break
            i=item.get('index')
            if type(i) is not int or not 0<=i<count or i>=self.report.limits.max_elements:
                continue
            if i in result or i in ambiguous:
                result.pop(i,None); ambiguous.add(i)
                continue
            pos=data+i*element.size
            child=self.linked(selection,item,'element',pos,element.id,pos)
            if child is not None:
                result[i]=child
        return result,count

    def map_entries(self, selection):
        """Use producer-retained direct or indirect Swiss entry storage, not ABI offsets."""
        record=self.record(selection)
        key=self.types.get(record.references.get('Key'))
        elem=self.types.get(record.references.get('Elem'))
        if record.kind!=21 or record.size!=8 or not usable(key) or not usable(elem):
            return []
        result=[]
        for i,entry in enumerate(selection.view.fields.get('entries',())):
            if i>=self.report.limits.max_elements:
                self.report.issue('map reference element limit')
                break
            if not self.report.take():
                break
            pair=[]
            for name,relation,slot_name,expected in (
                ('key','map_key','key_address',key.id),('value','map_value','element_address',elem.id)):
                link=entry.get(name)
                slot=address(entry.get(slot_name))
                if not isinstance(link,dict) or slot is None:
                    pair.append(None)
                    continue
                if 'storage_address' in link:
                    if (address(link['storage_address'])!=slot or
                            address(link.get('storage_pointer'))!=address(link.get('address'))):
                        pair.append(None)
                        continue
                    target=None
                else:
                    target=slot
                pair.append(self.linked(selection,link,relation,slot,expected,target))
            result.append(tuple(pair))
        return result

    def channel_elements(self, selection):
        record,fields=self.record(selection),selection.view.fields
        element=self.types.get(record.references.get('Elem'))
        count,capacity=fields.get('raw_qcount'),fields.get('raw_dataqsiz')
        data=address(fields.get('buffer_address'))
        receive,send=fields.get('receive_index'),fields.get('send_index')
        if (record.kind!=18 or record.size!=8 or not usable(element) or fields.get('nil') is True or
                any(type(v) is not int for v in (count,capacity,receive,send)) or
                not 0<=count<=capacity or capacity==0 or not 0<=receive<capacity or
                not 0<=send<capacity or send!=(receive+count)%capacity or
                not extent_ok(data,capacity*element.size) or (not data and element.size)):
            return {}
        result,ambiguous={},set()
        for item in fields.get('queue',()):
            if not self.report.take():
                break
            i=item.get('index'); physical=item.get('physical_index')
            if (type(i) is not int or not 0<=i<count or i>=self.report.limits.max_elements or
                    type(physical) is not int or physical!=(receive+i)%capacity):
                continue
            if i in result or i in ambiguous:
                result.pop(i,None); ambiguous.add(i)
                continue
            position=data+physical*element.size
            child=self.linked(selection,item,'channel_element',position,element.id,position)
            if child is not None:
                result[i]=child
        return result

    def authorizes(self, edge_index):
        """Authorize non-root reverse paths through the same retained native accessors."""
        edge=self.edges.get(edge_index)
        if edge is None:
            return False
        source=self.views.get(edge.source)
        if source is None:
            self.report.issue('runtime reference source unavailable')
            return False
        key=(edge.source,edge.target,edge.relation,edge.source_address,edge.target_address)
        cache=(edge.source,edge.relation)
        if cache not in self._authorized_sources:
            self._authorized_sources.add(cache)
            selection=self.select(source)
            kind=self.record(selection).kind
            selections=[]
            if edge.relation=='field' and kind==25:
                for name in self._members(selection):
                    if not self.report.take():
                        break
                    child=self.field(selection,name)
                    if child is not None:
                        selections.append(child)
            elif edge.relation in ('pointer','interface') and kind=={'pointer':22,'interface':20}[edge.relation]:
                child=self._hop(selection)
                if child is not None:
                    selections.append(child)
            elif edge.relation=='element' and kind in (17,23):
                selections=list(self.sequence(selection)[0].values())
            elif edge.relation in ('map_key','map_value') and kind==21:
                position=0 if edge.relation=='map_key' else 1
                selections=[pair[position] for pair in self.map_entries(selection) if pair[position] is not None]
            elif edge.relation=='channel_element' and kind==18:
                selections=list(self.channel_elements(selection).values())
            else:
                self.report.issue('unsupported runtime reference relation or source kind')
            for child in selections:
                for witness in child.witnesses:
                    if not self.report.take():
                        break
                    if (getattr(witness,'source',None)==edge.source and
                            getattr(witness,'relation',None)==edge.relation):
                        self._authorized_keys.add((witness.source,witness.target,witness.relation,
                                                   witness.source_address,witness.target_address))
        valid=key in self._authorized_keys and edge.status in ('observed','partial','candidate')
        if not valid:
            self.report.issue('runtime reference edge lacks descriptor-authorized source link')
        return valid
