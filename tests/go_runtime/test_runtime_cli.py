"""Public runtime pipeline contracts, with real input routing and controlled workers."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from dataclasses import replace
import importlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from go_runtime_analyzer.memory_input import prepare_input
from go_runtime_analyzer.memory_input.errors import InputChangedError
from go_runtime_analyzer.runtime_metadata.models import MetadataReport
import go_runtime_analyzer.runtime_state as api
from go_runtime_analyzer.runtime_state.models import (GoroutineRecord, GoroutineReport, HeapReport, ObjectGraph,
    ObjectView, PCMetadata, ReferenceEdge, RootReport, RuntimeLimits, RuntimeModule,
    RuntimeSliceCandidate, RuntimeStateReport, TypeCatalog, TypeRecord)
from tests.go_runtime.fixtures import build_blob, make_capture, resident_image
from tests.go_runtime import test_runtime_contract as contract


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(); self.addCleanup(self.directory.cleanup)
        mappings, chunks = resident_image(blob=build_blob('go1.26.10', contract.SETTINGS))
        self.core, self.manifest = make_capture(self.directory.name, mappings, chunks)
        self.prepared = self.enterContext(prepare_input(self.core, self.manifest))
        self.metadata = MetadataReport('go1.26.10', 'complete', image_id=self.prepared.routing.image_id)
        self.roots = RootReport(records=({'slot_address': 0x4000, 'value': 0x5000, 'completion': True},), status='complete', completion=True)
        self.results = dict(recover_metadata=self.metadata,
            extend_modules=(RuntimeModule(0x401000, status='valid'),),
            recover_types=TypeCatalog(enumeration_complete=True, status='complete'),
            recover_pc_metadata=PCMetadata(completion=True),
            recover_goroutines=GoroutineReport(status='complete', completion=True),
            recover_heap=HeapReport(status='complete', completion=True),
            recover_roots=self.roots, object_seeds=(), build_graph=ObjectGraph(completion=True))

    def run_pipeline(self, *, changes=None, limits=None, edit=None):
        recover = getattr(api, 'recover_runtime_state', None)
        self.assertTrue(callable(recover), 'public recover_runtime_state must exist')
        self.calls = {}
        with ExitStack() as stack:
            for name, result in {**self.results, **(changes or {})}.items():
                options = {'side_effect': result} if isinstance(result, BaseException) or callable(result) else {'return_value': result}
                self.calls[name] = stack.enter_context(patch.object(api, name, create=True, **options))
            return recover(edit(self.prepared) if edit else self.prepared, limits=limits)

    def test_metadata_once_same_input_image_and_one_budget(self):
        readers=[]
        def modules(reader, metadata, profile, *, image):
            readers.append(reader); self.assertIs(metadata, self.metadata)
            self.assertIs(image, next(i for i in self.prepared.images.images if i.image_id == self.prepared.routing.image_id))
            reader.budget.consume('decode_bytes', 3)
            return self.results['extend_modules']
        def types(reader, modules, profile):
            readers.append(reader); self.assertEqual(reader.budget.decode_bytes, 3)
            return self.results['recover_types']
        report=self.run_pipeline(changes={'extend_modules': modules, 'recover_types':types})
        self.calls['recover_metadata'].assert_called_once_with(self.prepared)
        self.assertIs(readers[0], readers[1]); self.assertIs(report.usage,readers[0].budget)
        self.assertIs(report.metadata,self.metadata); self.assertEqual(report.status,'complete')

    def test_unselected_versions_settings_and_search_never_decode_private(self):
        for version, settings, expected in [('go1.26.9',contract.SETTINGS,'unsupported'),
                ('go1.26.10', contract.SETTINGS.replace('CGO_ENABLED=0','CGO_ENABLED=1'),'unsupported')]:
            with self.subTest(version=version,settings=settings), tempfile.TemporaryDirectory() as directory:
                maps,chunks=resident_image(blob=build_blob(version,settings)); core,manifest=make_capture(directory,maps,chunks)
                with prepare_input(core,manifest) as prepared:
                    report=self.run_pipeline(edit=lambda _:prepared)
                self.assertEqual(report.status,expected); self.assertIs(report.metadata,self.metadata)
                self.assertEqual(report.threads,prepared.memory.threads)
                self.calls['extend_modules'].assert_not_called(); self.assertTrue(report.issues)
        report=self.run_pipeline(edit=lambda p:replace(p,buildinfo=replace(p.buildinfo,main_scan_complete=False)))
        self.assertEqual(report.status,'not_run'); self.calls['extend_modules'].assert_not_called()

    def test_independent_stage_failures_preserve_other_results_and_roots(self):
        for name in ('recover_types','recover_pc_metadata','recover_goroutines','recover_heap','build_graph'):
            with self.subTest(stage=name):
                report=self.run_pipeline(changes={name:RuntimeError('fixture stage failure')})
                self.assertEqual(report.status,'failed'); self.assertIs(report.roots,self.roots)
                self.assertTrue(any(name in issue and 'RuntimeError' in issue for issue in report.issues))
                for independent in ('recover_heap','recover_roots','build_graph'):
                    self.calls[independent].assert_called_once()
                if name!='recover_goroutines': self.assertIs(report.goroutines,self.results['recover_goroutines'])
                if name!='recover_heap': self.assertIs(report.heap,self.results['recover_heap'])

    def test_partial_stage_preserves_available_views_and_observations(self):
        view=ObjectView(0x5000,fields={'value':17})
        for name,result in [('recover_types',TypeCatalog(status='partial')),
                ('recover_heap',HeapReport(status='partial')),
                ('recover_goroutines',GoroutineReport(status='partial'))]:
            with self.subTest(stage=name):
                report=self.run_pipeline(changes={name:result,'build_graph':ObjectGraph((view,),completion=True)})
                self.assertEqual(report.status,'partial'); self.assertEqual(report.objects,(view,)); self.assertIs(report.roots,self.roots)

    def test_child_failure_and_ambiguous_membership_cannot_be_complete(self):
        for name,result in [('recover_types',TypeCatalog(records={(1,2):TypeRecord(status='invalid')},enumeration_complete=True,status='complete')),
                ('recover_goroutines',GoroutineReport((GoroutineRecord(completion=False),),status='complete',completion=True)),
                ('recover_goroutines',GoroutineReport(candidates=(RuntimeSliceCandidate(membership_status='ambiguous',completion=True,status='valid'),),status='complete',completion=True)),
                ('recover_roots',replace(self.roots,records=({'completion':False,'status':'partial'},))),
                ('build_graph',ObjectGraph((ObjectView(status='partial'),),completion=True))]:
            with self.subTest(stage=name): self.assertEqual(self.run_pipeline(changes={name:result}).status,'partial')

    def test_nested_frame_failure_and_module_check_stay_visible(self):
        frame={'completion':False,'status':'partial','issues':('missing return slot',)}
        g=GoroutineRecord(status='valid',completion=True,frames=(frame,))
        report=self.run_pipeline(changes={'recover_goroutines':GoroutineReport((g,),status='complete',completion=True)})
        self.assertEqual(report.status,'partial')
        self.assertTrue(any('missing return slot' in x for x in report.issues))
        module=RuntimeModule(status='valid',checks={'selected_image':'partial'})
        report=self.run_pipeline(changes={'extend_modules':(module,)})
        self.assertEqual(report.status,'partial')

    def test_shared_budget_refusal_cannot_be_complete(self):
        def types(reader,*args):
            self.assertTrue(reader.budget.consume('decode_bytes',2)); return self.results['recover_types']
        def heap(reader,*args):
            self.assertFalse(reader.budget.consume('decode_bytes',1)); return self.results['recover_heap']
        report=self.run_pipeline(changes={'recover_types':types,'recover_heap':heap},limits=RuntimeLimits(max_decode_bytes=2))
        self.assertEqual(report.status,'partial'); self.assertEqual(report.usage.decode_bytes,2)
        self.assertIn('decode_bytes budget exhausted',report.issues)

    def test_input_change_propagates_from_every_stage(self):
        for name in self.results:
            with self.subTest(stage=name),self.assertRaises(InputChangedError):
                self.run_pipeline(changes={name:InputChangedError('changed')})

    def test_post_stage_input_change_is_not_hidden(self):
        def graph(*args):
            with self.core.open('ab') as stream: stream.write(b'changed')
            return ObjectGraph(completion=True)
        with self.assertRaises(InputChangedError): self.run_pipeline(changes={'build_graph':graph})

    def test_metadata_failure_is_visible(self):
        report=self.run_pipeline(changes={'recover_metadata':RuntimeError('metadata broken')})
        self.assertEqual(report.status,'failed'); self.assertTrue(any('metadata broken' in x for x in report.issues))

    def test_graph_failure_leaves_unresolved_root_reference(self):
        report=self.run_pipeline(changes={'build_graph':RuntimeError('graph broken')})
        self.assertIs(report.roots,self.roots)
        self.assertTrue(any(e.source_address==0x4000 and e.target_address==0x5000 and e.target is None for e in report.references))

    def test_report_serialization_after_close_is_pure_and_keeps_values(self):
        view=ObjectView(0x5000,fields={'raw':0,'evidence':1,'native':2,'pc':123,'missing':None})
        edge=ReferenceEdge(source_address=0,target_address=None)
        report=self.run_pipeline(changes={'build_graph':ObjectGraph((view,),(edge,),True)})
        self.prepared.memory.close()
        with patch.object(self.prepared.memory,'verify_unchanged',side_effect=AssertionError('I/O after close')):
            payload=json.loads(json.dumps(report.to_dict()))
        self.assertEqual(set(payload),{'go_version','status','threads','goroutines','heap','objects','references','issues'})
        self.assertEqual(payload['objects'][0]['fields'],dict(view.fields))
        self.assertEqual(payload['objects'][0]['address'],'0x5000')
        self.assertEqual(payload['references'][0]['source_address'],'0x0'); self.assertIsNone(payload['references'][0]['target_address'])


class SerializationTests(unittest.TestCase):
    def test_native_mspan_addresses_are_hex_and_counters_are_integers(self):
        from go_runtime_analyzer.runtime_metadata.models import FieldObservation
        native={key:FieldObservation(value=value) for key,value in
            dict(startAddr=0x1000,allocBits=0,gcmarkBits=None,largeType=0x7000,limit=0x2000,
                 npages=2,nelems=8,freeindex=0,elemsize=128,sweepgen=3).items()}
        view=ObjectView(fields={'startAddr':17,'limit':18,'raw':0,'evidence':1,'pc':2,'native':3})
        report=RuntimeStateReport(None,'partial',heap=HeapReport(spans=({'address':0x9000,'fields':native},)),objects=(view,))
        value=report.to_dict()
        self.assertEqual(value['heap']['spans'][0]['fields'],dict(startAddr='0x1000',allocBits='0x0',gcmarkBits=None,
            largeType='0x7000',limit='0x2000',npages=2,nelems=8,freeindex=0,elemsize=128,sweepgen=3))
        self.assertEqual(value['objects'][0]['fields'],dict(view.fields))




if __name__=='__main__': unittest.main()
