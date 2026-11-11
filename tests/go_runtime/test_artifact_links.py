import unittest
from types import SimpleNamespace
from dataclasses import replace
from go_runtime_analyzer.runtime_state.models import ObjectView, ReferenceEdge, RootReport, RuntimeStateReport
from go_runtime_analyzer.code_reconstruction.models import CodeRecoveryReport, FunctionCode, CallSite
from go_runtime_analyzer.artifact_extraction.models import ArtifactReport, ArtifactLimits
try:
    from go_runtime_analyzer.artifact_extraction.links import link_artifacts
except ImportError:
    link_artifacts = None


class ArtifactLinkTests(unittest.TestCase):
    def fixture(self, weak=False):
        a = ObjectView(0x3000, (0x1000,0x2000), 8, status='observed')
        b = ObjectView(0x4000, (0x1000,0x2000), 8, status='observed')
        root = dict(kind='global', slot_address=0x5000, value=a.address, status='observed')
        edges = (ReferenceEdge('root:20480', a.id, 0x5000, a.address, 'root', 'observed', (root,)),
                 ReferenceEdge(a.id, b.id, a.address, b.address, 'pointer', 'candidate' if weak else 'observed'))
        runtime = RuntimeStateReport('go1.26.10','partial', objects=(a,b),references=edges,roots=RootReport((root,)))
        idx = SimpleNamespace(views={a.id:a,b.id:b},edges=dict(enumerate(edges)),
                              incoming={a.id:[(0,edges[0])],b.id:[(1,edges[1])]})
        idx.authorizes = lambda n: idx.edges[n].source_address == idx.views[idx.edges[n].source].address
        idx.select = lambda v: SimpleNamespace(partial=v.status!='observed',candidate=v.status=='candidate')
        code = CodeRecoveryReport('go1.26.10','partial','partial',source_runtime=runtime)
        report = ArtifactReport(runtime.go_version)
        report.add_artifact('file',{'name':'x'},source_object=b.id,status='observed')
        return runtime,idx,code,report

    def test_witnessed_path_weakness_and_removed_edge(self):
        self.assertIsNotNone(link_artifacts)
        for weak in (False, True):
            r,i,c,out=self.fixture(weak)
            link_artifacts(r,c,out,i)
            paths=[x for x in out.relations if x['relation']=='root_reference']
            self.assertEqual(len(paths),1)
            self.assertEqual(paths[0]['edge_indices'],[0,1])
            self.assertEqual(paths[0]['status'],'candidate' if weak else 'observed')
            self.assertFalse(paths[0]['execution_proven'])
        r,i,c,out=self.fixture()
        i.incoming.clear()
        link_artifacts(r,c,out,i)
        self.assertFalse(out.relations)

    def test_cycles_and_missing_root_witness_do_not_invent_paths(self):
        self.assertIsNotNone(link_artifacts)
        r,i,c,out=self.fixture()
        e=replace(i.edges[0],evidence=())
        i.edges[0]=e;i.incoming[r.objects[0].id]=[(0,e)]
        link_artifacts(r,c,out,i)
        self.assertFalse(out.relations)
        r,i,c,out=self.fixture()
        out.limits=ArtifactLimits(max_steps=1)
        link_artifacts(r,c,out,i)
        self.assertTrue(out.issues)

    def test_depth_budget_includes_exact_boundary_without_counting_root_marker(self):
        r,i,c,out=self.fixture()
        out.limits=ArtifactLimits(max_depth=1)
        link_artifacts(r,c,out,i)
        self.assertEqual(len([x for x in out.relations if x['relation']=='root_reference']),1)

    def test_partial_parent_descriptor_cannot_make_observed_root_path(self):
        from tests.go_runtime.artifact_fixtures import GraphFixture
        from go_runtime_analyzer.artifact_extraction.rules import extract_objects
        g=GraphFixture()
        obj=g.struct('os.Process',{'Pid':g.number(9)})
        t=g.types[obj.type_id]
        g.types[t.id]=replace(t,fields={**t.fields,'package_path':'os'})
        pointer=g.pointer(obj)
        t=g.types[pointer.type_id]
        g.types[t.id]=replace(t,status='partial',fields={**t.fields,'descriptor_size':56})
        root=dict(kind='global',slot_address=0x9000,value=pointer.address,status='observed')
        g.edges.append(ReferenceEdge('root:36864',pointer.id,0x9000,pointer.address,'root','observed',(root,)))
        runtime=replace(g.runtime(),roots=RootReport((root,)))
        out=ArtifactReport(g.version)
        idx=extract_objects(runtime,out)
        code=CodeRecoveryReport(g.version,'partial','partial',source_runtime=runtime)
        link_artifacts(runtime,code,out,idx)
        paths=[x for x in out.relations if x['relation']=='root_reference']
        self.assertTrue(paths)
        self.assertTrue(all(x['status']!='observed' for x in paths))

    def test_static_reference_without_pseudocode_or_runtime_objects(self):
        self.assertIsNotNone(link_artifacts)
        r,i,c,out=self.fixture()
        out.artifacts.clear();i.views.clear();i.incoming.clear()
        f=FunctionCode(0x1000,dict(index=3,name='main.work'),None,anchor_status='accepted')
        f.calls=[CallSite([0x1000,3],0x6000,'call','direct',0x7000,None,
                         dict(module_address=0x1000,index=9,name='os/exec.Command',entry_pc=0x7000),
                         'entry',0,'verified',0x6005,'resolved')]
        c.functions=[f]
        link_artifacts(r,c,out,i)
        self.assertEqual(out.artifacts[0]['kind'],'api_reference')
        self.assertEqual(out.artifacts[0]['value']['category'],'command')
        self.assertEqual(out.artifacts[0]['code_reference']['function'],'fn_1000_3')
        self.assertFalse(out.artifacts[0]['execution_proven'])
        self.assertIsNone(out.artifacts[0]['source_object'])
