import importlib
import unittest
from dataclasses import replace
from unittest.mock import patch

from go_runtime_analyzer.artifact_extraction.models import ArtifactReport
from go_runtime_analyzer.code_reconstruction.analysis import StageStatus
from go_runtime_analyzer.code_reconstruction.data_flow.models import DataFlowReport
from go_runtime_analyzer.code_reconstruction.go_pseudocode.models import GoFunction
from go_runtime_analyzer.code_reconstruction.instruction_ir.models import IRFunction
from go_runtime_analyzer.code_reconstruction.models import CodeRecoveryReport, FunctionCode, Instruction


def complete_function(module=0x2000, index=0):
    function = FunctionCode(module, dict(index=index, name='main.same', entry_pc=0x4000), None,
                            anchor_status='accepted', structured_complete=True,
                            processing_complete=True, cfg_closed=True)
    function.instructions = [Instruction(0x4000, 1, 'c3', 'ret', '', 1, [], [], [], [], {}, 'return', None, [])]
    status = StageStatus(processing=True, coverage=True)
    function.ir = IRFunction(function.key, function.function, None, status=replace(status))
    function.dataflow = DataFlowReport(function.key, None, status=replace(status), bindings_status=replace(status))
    function.pseudocode = GoFunction(function.key, None, 0, 'main.same', 0x4000,
                                     text='func same() {}', status=replace(status))
    function.expression_status = function.pseudocode.status
    return function


class DisplaySummaryTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.find_spec('go_runtime_analyzer.runtime_analyzer.summary')
        self.assertIsNotNone(spec, 'native display projection is missing')
        self.build = importlib.import_module('go_runtime_analyzer.runtime_analyzer.summary').build_display_summary

    def project(self, functions=(), artifacts=None):
        return self.build(CodeRecoveryReport('go1.26.10', 'partial', 'partial', functions=list(functions)),
                          artifacts if artifacts is not None else ArtifactReport('go1.26.10'))

    def test_restored_requires_accepted_anchor_and_instructions_without_name_deduplication(self):
        first, second = complete_function(), complete_function(0x3000)
        empty, rejected = complete_function(index=1), complete_function(index=2)
        empty.instructions = []
        rejected.anchor_status = 'rejected'
        result = self.project([first, empty, rejected, second])
        self.assertEqual(result['counts'], dict(restored_functions=2, pseudocode_functions=2, files=0, sockets=0))
        self.assertEqual([row['id'] for row in result['functions']], ['fn_2000_0', 'fn_3000_0'])
        self.assertEqual([row['name'] for row in result['functions']], ['main.same', 'main.same'])
        self.assertEqual(result['functions'][0]['entry'], '0x4000')
        self.assertEqual(result['functions'][0]['status'], 'complete')

    def test_each_incomplete_native_stage_prevents_complete_function_status(self):
        for field in ('structured_complete', 'processing_complete', 'cfg_closed', 'ir', 'dataflow',
                      'bindings', 'expression', 'issues', 'failures'):
            with self.subTest(field=field):
                function = complete_function()
                if field in ('structured_complete', 'processing_complete', 'cfg_closed'):
                    setattr(function, field, False)
                elif field in ('ir', 'dataflow'):
                    getattr(function, field).status.coverage = False
                elif field == 'bindings':
                    function.dataflow.bindings_status.processing = False
                elif field == 'expression':
                    function.expression_status.processing = False
                elif field == 'issues':
                    function.issues.append('unresolved boundary')
                else:
                    function.failures.append(dict(stage='expression', reason='worker failed'))
                self.assertEqual(self.project([function])['functions'][0]['status'],
                                 'failed' if field == 'failures' else 'partial')

    def test_expression_budget_placeholders_are_unavailable_while_real_fallback_is_counted(self):
        go, fallback, placeholder, empty = [complete_function(index=i) for i in range(4)]
        fallback.pseudocode.mode = 'machine_fallback'
        fallback.expression_status.coverage = False
        placeholder.pseudocode.mode = 'machine_fallback'
        placeholder.pseudocode.text = '// presentation incomplete\nmachineFunction(0x4000)'
        placeholder.source_map = dict(unprocessed=True)
        placeholder.pseudocode.source_map = placeholder.source_map
        empty.pseudocode.text = ''
        result = self.project([go, fallback, placeholder, empty])
        self.assertEqual(result['counts']['restored_functions'], 4)
        self.assertEqual(result['counts']['pseudocode_functions'], 2)
        self.assertEqual([row['expression'] for row in result['functions']],
                         ['go_like', 'machine_fallback', 'unavailable', 'unavailable'])
        self.assertEqual(result['functions'][2]['status'], 'partial')

    def test_duplicate_file_paths_keep_identity_fd_zero_negative_and_missing(self):
        artifacts = ArtifactReport('go1.27.3')
        for n, fd in enumerate((0, -1)):
            artifacts.add_artifact('file', dict(name='/same\x1b[2J\npath', fd=fd),
                                   source_object=f'object_{n}', status='observed')
        artifacts.add_artifact('file', {}, source_object='object_missing', status='partial')
        result = self.project(artifacts=artifacts)
        self.assertEqual(result['counts']['files'], 3)
        self.assertEqual([row['id'] for row in result['files']], ['artifact_0', 'artifact_1', 'artifact_2'])
        self.assertEqual([row['fd'] for row in result['files']], [0, -1, '미복원'])
        self.assertEqual(result['files'][0]['name'], '/same\x1b[2J\npath')
        self.assertEqual(result['files'][2]['name'], '미복원')
        self.assertEqual(result['files'][2]['status'], 'partial')

    def test_socket_joins_only_exact_object_identity_and_formats_ipv6_unix_and_nil(self):
        artifacts = ArtifactReport('go1.27.3')
        artifacts.add_artifact('network_address', dict(IP={'address':'fe80::1'}, Port=0, Zone='eth0'), source_object='v6')
        artifacts.add_artifact('network_address', dict(IP={'address':'192.0.2.1'}, Port=443, Zone=''), source_object='v4')
        artifacts.add_artifact('unix_address', dict(Name='@socket', Net='unix'), source_object='unix')
        artifacts.add_artifact('socket', dict(net='tcp', fd=0, isConnected=False,
            laddr={'object_id':'v6','type_name':'net.TCPAddr'},
            raddr={'object_id':'v4','type_name':'net.TCPAddr'}), source_object='socket_1')
        artifacts.add_artifact('socket', dict(net='unix', fd=-1, laddr={'object_id':'unix','type_name':'net.UnixAddr'},
                                             raddr={'nil':True}), source_object='socket_2')
        rows = self.project(artifacts=artifacts)['sockets']
        self.assertEqual((rows[0]['local'], rows[0]['remote']), ('[fe80::1%eth0]:0', '192.0.2.1:443'))
        self.assertEqual((rows[1]['local'], rows[1]['remote']), ('@socket', '-'))
        self.assertEqual([row['fd'] for row in rows], [0, -1])
        self.assertIs(rows[0]['connected'], False)
        self.assertEqual(rows[1]['connected'], '미복원')

    def test_missing_and_duplicate_endpoint_candidates_remain_explicit(self):
        artifacts = ArtifactReport('go1.26.10')
        for address in ('192.0.2.1', '192.0.2.2'):
            artifacts.add_artifact('network_address', dict(IP={'address':address}, Port=80, Zone=''), source_object='duplicate')
        artifacts.add_artifact('network_address', dict(IP={'address':'192.0.2.3'}, Zone=''), source_object='no_port')
        artifacts.add_artifact('socket', dict(laddr={'object_id':'absent','type_name':'net.TCPAddr'},
                                             raddr={'object_id':'duplicate','type_name':'net.TCPAddr'}))
        artifacts.add_artifact('socket', dict(laddr={'object_id':'no_port','type_name':'net.TCPAddr'}))
        rows = self.project(artifacts=artifacts)['sockets']
        self.assertEqual(rows[0]['local'], '미복원')
        self.assertIn('모호', rows[0]['remote'])
        self.assertEqual(rows[1]['local'], '192.0.2.3:미복원')
        self.assertEqual(rows[1]['remote'], '미복원')

    def test_projection_does_not_serialize_or_retain_mutable_native_models(self):
        function = complete_function()
        artifacts = ArtifactReport('go1.26.10')
        artifacts.add_artifact('file', {'name':'before', 'fd':0}, source_object='file')
        with (patch.object(CodeRecoveryReport, 'to_dict', side_effect=AssertionError('serialized code')),
              patch.object(ArtifactReport, 'to_dict', side_effect=AssertionError('serialized artifacts'))):
            result = self.project([function], artifacts)
        function.function['name'] = 'after'
        artifacts.artifacts[0]['value']['name'] = 'after'
        self.assertEqual(result['functions'][0]['name'], 'main.same')
        self.assertEqual(result['files'][0]['name'], 'before')

    def test_actual_native_expression_budget_does_not_inflate_pseudocode_count(self):
        import go_runtime_analyzer.code_reconstruction as cr
        from tests.go_runtime import test_code_decode
        fixture = test_code_decode.CodeDecodeTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        prepared, runtime = fixture.fixture(b'\xeb\xfe', chunks=[(0x4000, b'\xeb\xfe'), (0x4040, b'\xeb\xfe')])
        code = cr.recover_code(prepared, runtime, limits=cr.CodeLimits(max_expression_nodes=1))
        prepared.memory.close()
        result = self.build(code, ArtifactReport('go1.26.10'))
        self.assertEqual(result['counts']['restored_functions'], 2)
        self.assertEqual(result['counts']['pseudocode_functions'], 0)
        self.assertEqual([row['expression'] for row in result['functions']], ['unavailable', 'unavailable'])


if __name__ == '__main__':
    unittest.main()
