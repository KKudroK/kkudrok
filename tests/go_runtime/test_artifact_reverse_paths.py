"""Mutation checks for reverse traversal using real native object accessors."""
import unittest
from dataclasses import replace
from go_runtime_analyzer.artifact_extraction.index import ObjectIndex
from go_runtime_analyzer.artifact_extraction.models import ArtifactReport, ArtifactLimits
from tests.go_runtime.artifact_fixtures import GraphFixture


class ReverseAuthorizationTests(unittest.TestCase):
    def index(self,g,**limits):
        report=ArtifactReport(g.version,limits=ArtifactLimits(**limits))
        index=ObjectIndex(g.runtime(),report)
        self.assertTrue(callable(getattr(index,'authorizes',None)), 'reverse authorization accessor must exist')
        return index,report

    def test_pointer_slot_link_and_field_geometry_are_authorized(self):
        for version in ('go1.26.10','go1.27.3'):
            g=GraphFixture(version)
            obj=g.struct('os.Process',{'Pid':g.number(9)})
            ptr=g.pointer(obj)
            index,report=self.index(g)
            self.assertTrue(all(index.authorizes(i) for i in index.edges))
            for mutation in ('slot','link','value','field_offset','field_type','relation'):
                broken=GraphFixture(version)
                obj=broken.struct('os.Process',{'Pid':broken.number(9)})
                ptr=broken.pointer(obj)
                edge_index=len(broken.edges)-1
                if mutation=='slot':
                    broken.edges[edge_index]=replace(broken.edges[edge_index],source_address=0xdeadbeef)
                elif mutation=='link':
                    broken.views=[replace(v,fields={**v.fields,'pointee':{}}) if v.id==ptr.id else v for v in broken.views]
                elif mutation=='value':
                    broken.views=[replace(v,fields={**v.fields,'value':'0xdeadbeef'}) if v.id==ptr.id else v for v in broken.views]
                elif mutation=='field_offset':
                    t=broken.types[obj.type_id]
                    from go_runtime_analyzer.runtime_metadata.models import FieldObservation
                    broken.types[t.id]=replace(t,fields={'struct_fields':[{'name':'Pid','Offset':FieldObservation(value=4)}]})
                    edge_index=0
                elif mutation=='field_type':
                    t=broken.types[obj.type_id]
                    wrong=broken.typ('string',24,16)
                    broken.types[t.id]=replace(t,references={'struct_fields':(wrong.id,)})
                    edge_index=0
                else:
                    broken.edges[edge_index]=replace(broken.edges[edge_index],relation='invented')
                index,report=self.index(broken)
                self.assertFalse(index.authorizes(edge_index),mutation)
                self.assertTrue(report.issues)

    def test_backing_slice_and_map_slots_outside_header_remain_valid(self):
        g=GraphFixture()
        seq=g.sequence([g.string('a'),g.string('b')])
        key=g.string('K')
        maptype=g.typ('http.Header',21,8,refs={'Key':key.type_id,'Elem':seq.type_id})
        mapping=g.view(maptype,{'nil':False,'entries':[{
            'key_address':hex(key.address),'element_address':hex(seq.address),
            'key':{'view_id':key.id,'address':hex(key.address)},
            'value':{'view_id':seq.id,'address':hex(seq.address)}}]})
        g.edge(mapping,key,'map_key',key.address)
        g.edge(mapping,seq,'map_value',seq.address)
        index,report=self.index(g)
        self.assertTrue(all(index.authorizes(i) for i in index.edges))
        self.assertFalse(report.issues)
        before=report.usage['steps']
        for i in range(100):
            self.assertTrue(index.authorizes(len(g.edges)-1))
        self.assertLessEqual(report.usage['steps']-before,100)
        # Indirect map storage uses its actual slot, not the target value address.
        entry=mapping.fields['entries'][0]
        entry['key']['storage_address']='0x900000'
        index,report=self.index(g)
        self.assertFalse(index.authorizes(len(g.edges)-2))
        entry['key_address']='0x900000'
        entry['key']['storage_pointer']=hex(key.address)
        g.edges[-2]=replace(g.edges[-2],source_address=0x900000)
        index,_=self.index(g)
        self.assertTrue(index.authorizes(len(g.edges)-2))

    def test_channel_queue_uses_physical_storage_and_declared_element(self):
        g=GraphFixture()
        elem=g.number(7,address=0x800008)
        channel=g.view(g.typ('chan int',18,8,refs={'Elem':elem.type_id}),{
            'nil':False,'buffer_address':'0x800000','raw_qcount':1,'raw_dataqsiz':2,
            'receive_index':1,'send_index':0,'queue':[{'index':0,'physical_index':1,
                'address':hex(elem.address),'view_id':elem.id}]})
        g.edge(channel,elem,'channel_element',elem.address)
        index,_=self.index(g)
        self.assertTrue(index.authorizes(0))
        channel.fields['queue'][0]['physical_index']=0
        index,report=self.index(g)
        self.assertFalse(index.authorizes(0))
        self.assertTrue(report.issues)

    def test_authorization_stays_bounded_for_large_sequence(self):
        g=GraphFixture()
        g.sequence([g.number(i%256,'uint8',8,1) for i in range(1024)],'[]uint8')
        index,report=self.index(g,max_steps=10000,max_elements=1024)
        self.assertTrue(all(index.authorizes(i) for i in index.edges))
        self.assertLessEqual(report.usage['steps'],10000)
        self.assertFalse(report.issues)

    def test_native_root_path_drops_corrupted_pointer_slot(self):
        from go_runtime_analyzer.artifact_extraction.rules import extract_objects
        from go_runtime_analyzer.artifact_extraction.links import link_artifacts
        from go_runtime_analyzer.runtime_state.models import ReferenceEdge,RootReport
        from go_runtime_analyzer.code_reconstruction.models import CodeRecoveryReport
        for corrupt in (False,True):
            g=GraphFixture()
            obj=g.struct('os.Process',{'Pid':g.number(9)})
            ptr=g.pointer(obj)
            if corrupt:
                g.edges[-1]=replace(g.edges[-1],source_address=0xdeadbeef)
            root={'kind':'global','slot_address':0x9000,'value':ptr.address,'status':'observed'}
            g.edges.append(ReferenceEdge('root:36864',ptr.id,0x9000,ptr.address,'root','observed',(root,)))
            runtime=replace(g.runtime(),roots=RootReport((root,)))
            report=ArtifactReport(g.version)
            index=extract_objects(runtime,report)
            code=CodeRecoveryReport(g.version,'complete','complete',source_runtime=runtime)
            link_artifacts(runtime,code,report,index)
            paths=[r for r in report.relations if r['relation']=='root_reference']
            self.assertEqual(len(paths),0 if corrupt else 1)

    def test_interface_dynamic_storage_and_slot_require_matching_native_link(self):
        g=GraphFixture()
        obj=g.struct('os.Process',{'Pid':g.number(3)})
        iface=g.view(g.typ('interface {}',20,16,{'interface_methods':[]}),{
            'nil':False,'direct':False,'data_address':hex(obj.address),
            'dynamic_value':{'view_id':obj.id,'address':hex(obj.address)}})
        g.edge(iface,obj,'interface',iface.address+8)
        index,_=self.index(g)
        self.assertTrue(index.authorizes(len(g.edges)-1))
        g.edges[-1]=replace(g.edges[-1],source_address=iface.address)
        index,_=self.index(g)
        self.assertFalse(index.authorizes(len(g.edges)-1))

    def test_array_elements_require_declared_length_and_extent(self):
        from go_runtime_analyzer.runtime_metadata.models import FieldObservation
        g=GraphFixture()
        element=g.number(7,address=0x900008)
        array=g.view(g.typ('[2]int',17,16,{'Len':FieldObservation(value=2)},
                            {'Elem':element.type_id}),
            {'length':2,'elements':[{'index':1,'view_id':element.id,'address':hex(element.address)}]},address=0x900000)
        g.edge(array,element,'element',element.address)
        index,_=self.index(g)
        self.assertTrue(index.authorizes(0))
        t=g.types[array.type_id]
        g.types[t.id]=replace(t,fields={'Len':FieldObservation(value=3)})
        index,_=self.index(g)
        self.assertFalse(index.authorizes(0))
