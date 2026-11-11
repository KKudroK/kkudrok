import unittest
from dataclasses import replace
from go_runtime_analyzer.artifact_extraction.models import ArtifactReport, ArtifactLimits
from tests.go_runtime.artifact_fixtures import GraphFixture
try:
    from go_runtime_analyzer.artifact_extraction.rules import extract_objects
except ImportError:
    extract_objects = None


class ArtifactRuleTests(unittest.TestCase):
    def run_graph(self, graph, **limits):
        self.assertTrue(callable(extract_objects), 'semantic extraction must exist')
        report = ArtifactReport(graph.version, limits=ArtifactLimits(**limits))
        index = extract_objects(graph.runtime(), report)
        return report, index

    def artifact(self, report, kind, source=None):
        return next(a for a in report.artifacts if a['kind']==kind and
                    (source is None or a['source_object']==source.id))

    def test_file_zero_negative_fd_and_missing_siblings_both_versions(self):
        for version in ('go1.26.10', 'go1.27.3'):
            for fd in (0, -1):
                g = GraphFixture(version)
                pfd = g.struct('poll.FD', {'Sysfd': g.number(fd)})
                f = g.struct('os.file', {'name': g.string('/tmp/a'), 'pfd': pfd})
                report, _ = self.run_graph(g)
                a = self.artifact(report, 'file', f)
                self.assertEqual(a['value']['name'], '/tmp/a')
                self.assertEqual(a['value']['fd'], fd)
                self.assertEqual(a['status'], 'candidate')  # package identity not resolved upstream
                self.assertTrue(a['field_evidence']['fd']['evidence_ids'])
            g = GraphFixture(version)
            f = g.struct('os.file', {'name': g.string('/retained')})
            report, _ = self.run_graph(g)
            a = self.artifact(report, 'file', f)
            self.assertEqual(a['value']['name'], '/retained')
            self.assertEqual(a['field_evidence']['fd']['status'], 'unavailable')

    def test_descriptor_and_edge_removal_prevents_field_association(self):
        g = GraphFixture()
        f = g.struct('os.file', {'name': g.string('/secret')})
        report, _ = self.run_graph(g)
        self.assertEqual(self.artifact(report, 'file', f)['value']['name'], '/secret')
        g.edges = [e for e in g.edges if e.source != f.id]
        report, _ = self.run_graph(g)
        self.assertNotIn('name', self.artifact(report, 'file', f)['value'])
        g.types[f.type_id] = replace(g.types[f.type_id], fields={})
        report, _ = self.run_graph(g)
        self.assertFalse(any(a['kind']=='file' for a in report.artifacts))

    def test_command_preserves_args_array_and_process_requires_pointer_witness(self):
        g = GraphFixture()
        process = g.struct('os.Process', {'Pid': g.number(7)})
        pointer = g.pointer(process)
        cmd = g.struct('exec.Cmd', {'Path': g.string('/bin/echo'), 'Args': g.sequence([g.string('echo'),g.string('x y')]),
                                    'Dir':g.string(''), 'Process':pointer})
        # Interior pointer storage must have its own witnessed pointee edge.
        p = next(v for v in g.views if v.id==cmd.fields['members'][-1]['view_id'])
        g.edge(p, process, 'pointer', p.address)
        args = next(v for v in g.views if v.id==cmd.fields['members'][1]['view_id'])
        for e in tuple(g.edges):
            if e.source == next(v.id for v in g.views if v.type_id==args.type_id and v.id!=args.id):
                g.edges.append(replace(e, source=args.id))
        report, _ = self.run_graph(g)
        a = self.artifact(report,'command',cmd)
        self.assertEqual(a['value']['Args'], ['echo','x y'])
        self.assertEqual(a['value']['Process.Pid'], 7)
        g.edges = [e for e in g.edges if not(e.source==p.id and e.relation=='pointer')]
        report, _ = self.run_graph(g)
        self.assertNotIn('Process.Pid',self.artifact(report,'command',cmd)['value'])

    def test_url_http_and_typed_candidates_keep_identity_and_partial_prefix(self):
        g = GraphFixture()
        url = g.struct('url.URL', {'Scheme':g.string('https'), 'Host':g.string('example.com'), 'Path':g.string('/a')})
        req = g.struct('http.Request', {'Method':g.string('GET'), 'Host':g.string('example.com'),
                                       'ContentLength':g.number(0,'int64',6)})
        s1, s2 = g.string('https://example.com/x'), g.string('https://example.com/x')
        partial = g.string('https://trunc.example/',complete=False)
        report, _ = self.run_graph(g)
        self.assertEqual(self.artifact(report,'url',url)['value']['Host'],'example.com')
        self.assertEqual(self.artifact(report,'http_request',req)['value']['ContentLength'],0)
        found = [a for a in report.artifacts if a['kind']=='url_candidate' and a['source_object'] in (s1.id,s2.id)]
        self.assertEqual(len(found),2)
        self.assertTrue(all(a['status']=='candidate' for a in found))
        a = self.artifact(report,'url_candidate',partial)
        self.assertFalse(a['value']['complete'])

    def test_buffers_preserve_windows_and_never_shift_sparse_elements(self):
        for name, fields, want in (
            ('bytes.Buffer', {'off':2}, b'cd'), ('bytes.Reader', {'i':99}, b''),
            ('bufio.Reader', {'r':1,'w':3}, b'bc'), ('bufio.Writer', {'n':2}, b'ab')):
            g=GraphFixture()
            seq=g.sequence([g.number(x,'uint8',8,1) for x in b'abcd'],'[]uint8')
            key='s' if name=='bytes.Reader' else 'buf'
            root=g.struct(name,{key:seq,**{k:g.number(v,'int64' if k=='i' else 'int',6 if k=='i' else 2) for k,v in fields.items()}})
            interior=next(v for v in g.views if v.id==root.fields['members'][0]['view_id'])
            g.edges.extend(replace(e,source=interior.id) for e in tuple(g.edges) if e.source==seq.id)
            report,_=self.run_graph(g)
            a=self.artifact(report,'buffer',root)
            self.assertEqual(a['value']['raw_hex'],want.hex())
            self.assertFalse(a['value']['transmission_proven'])
        g=GraphFixture(); seq=g.sequence([g.number(x,'uint8',8,1) for x in b'abcd'],'[]uint8')
        root=g.struct('bytes.Buffer',{'buf':seq,'off':g.number(0)})
        interior=next(v for v in g.views if v.id==root.fields['members'][0]['view_id'])
        g.edges.extend(replace(e,source=interior.id) for e in tuple(g.edges) if e.source==seq.id)
        missing=interior.fields['elements'][1]['view_id']
        g.edges=[e for e in g.edges if not(e.source==interior.id and e.target==missing)]
        report,_=self.run_graph(g)
        a=self.artifact(report,'buffer',root)
        self.assertEqual(a['value']['raw_hex'],'61')
        self.assertFalse(a['value']['complete'])

    def test_duplicate_identities_and_tiny_budgets_withhold_unsafe_values(self):
        g=GraphFixture(); f=g.struct('os.file',{'name':g.string('/a')})
        g.views.append(replace(f,fields={'members':[]}))
        report,index=self.run_graph(g)
        self.assertNotIn(f.id,index.views)
        self.assertFalse(any(a['source_object']==f.id for a in report.artifacts))
        report,_=self.run_graph(g,max_nodes=1,max_steps=2,max_bytes=1)
        self.assertLessEqual(report.usage.get('nodes',0),1)
        self.assertLessEqual(report.usage.get('steps',0),2)
        self.assertTrue(report.issues)

    def test_confirmed_package_candidate_element_and_wrong_intermediate_type(self):
        g=GraphFixture()
        seq=g.sequence([g.number(65,'uint8',8,1)],'[]uint8')
        root=g.struct('bytes.Buffer',{'buf':seq,'off':g.number(0)})
        g.types[root.type_id]=replace(g.types[root.type_id],fields={**g.types[root.type_id].fields,'package_path':'bytes'})
        interior=next(v for v in g.views if v.id==root.fields['members'][0]['view_id'])
        g.edges=[replace(e,status='candidate') if e.source==interior.id and e.relation=='element' else e for e in g.edges]
        report,_=self.run_graph(g)
        self.assertEqual(self.artifact(report,'buffer',root)['status'],'candidate')
        g=GraphFixture()
        fake=g.struct('evil.FD',{'Sysfd':g.number(77)})
        f=g.struct('os.file',{'pfd':fake,'name':g.string('/ok')})
        report,_=self.run_graph(g)
        self.assertNotIn('fd',self.artifact(report,'file',f)['value'])
        g.types[f.type_id]=replace(g.types[f.type_id],fields={**g.types[f.type_id].fields,'package_path':'evil/os'})
        report,_=self.run_graph(g)
        self.assertFalse(any(a['kind']=='file' and a['source_object']==f.id for a in report.artifacts))

    def test_network_endpoint_headers_pipes_and_unix_values(self):
        for version in ('go1.26.10','go1.27.3'):
            g=GraphFixture(version)
            ip=g.sequence([g.number(x,'uint8',8,1) for x in (127,0,0,1)],'net.IP')
            tcp=g.struct('net.TCPAddr',{'IP':ip,'Port':g.number(0),'Zone':g.string('')})
            unix=g.struct('net.UnixAddr',{'Name':g.string('@abstract'),'Net':g.string('unix')})
            fd=g.struct('net.netFD',{'pfd':g.struct('poll.FD',{'Sysfd':g.number(-1)}),
                'net':g.string('tcp'),'family':g.number(2),'sotype':g.number(1),'isConnected':g.number(False,'bool',1,1)})
            channel=g.view(g.typ('chan int',18,8,refs={'Elem':g.number(0).type_id}),{'nil':False,'length':0})
            pipe=g.struct('io.pipe',{'rdCh':channel})
            reader=g.struct('io.PipeReader',{'pipe':pipe})
            report,_=self.run_graph(g)
            self.assertEqual(self.artifact(report,'network_address',tcp)['value']['IP']['address'],'127.0.0.1')
            self.assertEqual(self.artifact(report,'network_address',tcp)['value']['Port'],0)
            self.assertEqual(self.artifact(report,'unix_address',unix)['value']['Name'],'@abstract')
            self.assertEqual(self.artifact(report,'socket',fd)['value']['fd'],-1)
            self.assertIn('pipe',self.artifact(report,'pipe',reader)['value'])
            self.assertFalse(self.artifact(report,'pipe',reader)['execution_proven'])

    def test_truncated_and_invalid_buffer_windows_and_byte_indexed_reader(self):
        for name,positions in (('bytes.Buffer',{'off':-1}),('bufio.Reader',{'r':3,'w':1}),('bufio.Writer',{'n':9})):
            g=GraphFixture()
            seq=g.sequence([g.number(x,'uint8',8,1) for x in b'ab'],'[]uint8')
            root=g.struct(name,{'buf':seq,**{k:g.number(v) for k,v in positions.items()}})
            report,_=self.run_graph(g)
            a=self.artifact(report,'buffer',root)
            self.assertNotIn('raw_hex',a['value'])
            self.assertEqual(a['field_evidence']['window']['status'],'unavailable')
        g=GraphFixture()
        root=g.struct('strings.Reader',{'s':g.string('가a'),'i':g.number(1,'int64',6)})
        report,_=self.run_graph(g)
        self.assertEqual(self.artifact(report,'buffer',root)['value']['raw_hex'],'b08061')

    def test_byte_previews_and_elements_are_bounded_with_evidence(self):
        g=GraphFixture()
        seq=g.sequence([g.string('one'),g.string('two')])
        cmd=g.struct('exec.Cmd',{'Args':seq})
        report,_=self.run_graph(g)
        a=self.artifact(report,'command',cmd)
        ids=a['field_evidence']['Args']['evidence_ids']
        observations=[report.evidence[e].get('observation',{}).get('id') for e in ids]
        interior=next(v for v in g.views if v.id==cmd.fields['members'][0]['view_id'])
        self.assertIn(interior.fields['elements'][1]['view_id'],observations)
        report,_=self.run_graph(g,max_bytes=3,max_value_bytes=2,max_elements=1)
        self.assertLessEqual(report.usage.get('bytes',0),3)
        self.assertLessEqual(len(self.artifact(report,'command',cmd)['value'].get('Args',[])),1)

    def test_file_wrapper_deduplicates_only_shared_witnessed_identity(self):
        g=GraphFixture()
        internal=g.struct('os.file',{'name':g.string('/same')})
        wrapper=g.struct('os.File',{'file':g.pointer(internal)})
        other=g.struct('os.file',{'name':g.string('/same')})
        report,_=self.run_graph(g)
        files=[a for a in report.artifacts if a['kind']=='file']
        self.assertEqual(len(files),2)
        a=self.artifact(report,'file',internal)
        observed=[report.evidence[e].get('observation',{}).get('id') for e in a['evidence_ids']]
        self.assertIn(wrapper.id,observed)
        self.assertNotEqual(a['source_object'],other.id)

    def test_http_header_map_entries_and_pointer_url_require_real_edges(self):
        g=GraphFixture()
        key=g.string('X-Trace')
        values=g.sequence([g.string('a'),g.string('b')])
        map_type=g.typ('http.Header',21,8,refs={'Key':key.type_id,'Elem':values.type_id})
        header=g.view(map_type,{'nil':False,'entries':[{'key_address':hex(key.address),
            'element_address':hex(values.address),'key':{'view_id':key.id,'address':hex(key.address)},
            'value':{'view_id':values.id,'address':hex(values.address)}}]})
        g.edge(header,key,'map_key',key.address); g.edge(header,values,'map_value',values.address)
        url=g.struct('url.URL',{'Host':g.string('example.com')})
        request=g.struct('http.Request',{'Header':header,'URL':g.pointer(url),'Method':g.string('GET')})
        report,_=self.run_graph(g)
        a=self.artifact(report,'http_request',request)
        self.assertEqual(a['value']['Header']['entries'],[{'key':'X-Trace','values':['a','b']}])
        self.assertEqual(a['value']['URL']['object_id'],url.id)
        ptr=next(v for v in g.views if v.id==request.fields['members'][1]['view_id'])
        g.edges=[e for e in g.edges if e.source!=ptr.id]
        report,_=self.run_graph(g)
        self.assertNotIn('URL',self.artifact(report,'http_request',request)['value'])

    def test_candidate_root_does_not_promote_when_dereferencing_observed_target(self):
        g=GraphFixture()
        process=g.struct('os.Process',{'Pid':g.number(0)})
        cmd=g.struct('exec.Cmd',{'Process':g.pointer(process)},status='candidate')
        g.types[cmd.type_id]=replace(g.types[cmd.type_id],fields={**g.types[cmd.type_id].fields,'package_path':'os/exec'})
        report,_=self.run_graph(g)
        a=self.artifact(report,'command',cmd)
        self.assertEqual(a['value']['Process.Pid'],0)
        self.assertEqual(a['status'],'candidate')
        self.assertEqual(a['field_evidence']['Process.Pid']['status'],'candidate')

    def test_non_candidates_do_not_consume_the_retained_artifact_byte_budget(self):
        g=GraphFixture()
        g.string('ordinary harmless text '*100)
        candidate=g.string('https://x.io')
        report,_=self.run_graph(g,max_bytes=20,max_value_bytes=20)
        self.assertEqual(self.artifact(report,'url_candidate',candidate)['value']['text'],'https://x.io')
        self.assertEqual(report.usage['bytes'],12)

    def test_corrupt_slice_capacity_cannot_authorize_command_args(self):
        g=GraphFixture()
        args=g.sequence([g.string('a'),g.string('b')])
        args=replace(args,fields={**args.fields,'capacity':1})
        cmd=g.struct('exec.Cmd',{'Args':args})
        report,_=self.run_graph(g)
        self.assertNotIn('Args',self.artifact(report,'command',cmd)['value'])

    def test_record_limit_and_partial_type_metadata_remain_explicit(self):
        g=GraphFixture()
        g.string('https://a.io'); g.string('https://b.io')
        report,_=self.run_graph(g,max_records=1)
        self.assertIn('records budget exhausted',report.issues)
        g=GraphFixture()
        root=g.struct('os.Process',{'Pid':g.number(0)})
        t=g.types[root.type_id]
        g.types[t.id]=replace(t,status='partial',fields={**t.fields,'package_path':'os','descriptor_size':128},issues=('unrelated missing descriptor field',))
        report,_=self.run_graph(g)
        self.assertEqual(self.artifact(report,'process',root)['status'],'partial')
        g.types[t.id]=replace(t,fields={**t.fields,'package_path':'os'})
        member=next(v for v in g.views if v.id==root.fields['members'][0]['view_id'])
        scalar=g.types[member.type_id]
        g.types[scalar.id]=replace(scalar,status='partial',fields={'descriptor_size':48})
        report,_=self.run_graph(g)
        self.assertEqual(self.artifact(report,'process',root)['field_evidence']['Pid']['status'],'partial')

    def test_large_sequence_edge_lookup_is_linear_within_step_budget(self):
        from go_runtime_analyzer.artifact_extraction.index import ObjectIndex
        g=GraphFixture()
        seq=g.sequence([g.number(i%256,'uint8',8,1) for i in range(1024)],'[]uint8')
        report=ArtifactReport(g.version,limits=ArtifactLimits(max_steps=5000,max_elements=1024))
        index=ObjectIndex(g.runtime(),report)
        elements,count=index.sequence(index.select(index.views[seq.id]))
        self.assertEqual(count,1024)
        self.assertEqual(len(elements),1024)
        self.assertLessEqual(report.usage['steps'],5000)
        self.assertNotIn('steps budget exhausted',report.issues)

    def test_partial_witness_edges_and_ancestors_do_not_promote_fields(self):
        for version in ('go1.26.10','go1.27.3'):
            for weakness in ('edge','ancestor','descriptor'):
                g=GraphFixture(version)
                process=g.struct('os.Process',{'Pid':g.number(7)})
                cmd=g.struct('exec.Cmd',{'Process':g.pointer(process),'Path':g.string('/ok')})
                g.types[cmd.type_id]=replace(g.types[cmd.type_id],fields={**g.types[cmd.type_id].fields,'package_path':'os/exec'})
                pointer=next(v for v in g.views if v.id==cmd.fields['members'][0]['view_id'])
                for tid in (process.type_id,pointer.type_id):
                    t=g.types[tid]
                    g.types[tid]=replace(t,fields={**t.fields,'package_path':'os'})
                if weakness=='edge':
                    g.edges=[replace(e,status='partial') if e.source==pointer.id else e for e in g.edges]
                elif weakness=='ancestor':
                    g.views=[replace(v,status='partial') if v.id==pointer.id else v for v in g.views]
                else:
                    t=g.types[pointer.type_id]
                    g.types[t.id]=replace(t,status='partial',fields={**t.fields,'descriptor_size':56})
                report,_=self.run_graph(g)
                a=self.artifact(report,'command',cmd)
                self.assertEqual(a['field_evidence']['Process.Pid']['status'],'partial')
                self.assertEqual(a['field_evidence']['Path']['status'],'observed')
                self.assertEqual(a['status'],'partial')
                self.assertTrue(a['field_evidence']['Process.Pid']['issues'])


if __name__=='__main__': unittest.main()
