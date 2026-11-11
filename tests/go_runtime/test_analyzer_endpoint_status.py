"""Regression: a witnessed socket reference cannot promote address evidence."""
from dataclasses import replace
import unittest

from go_runtime_analyzer.artifact_extraction.models import ArtifactReport
from go_runtime_analyzer.artifact_extraction.rules import extract_objects
from go_runtime_analyzer.code_reconstruction.models import CodeRecoveryReport
from go_runtime_analyzer.runtime_analyzer.summary import build_display_summary
from tests.go_runtime.artifact_fixtures import GraphFixture


class EndpointStatusTests(unittest.TestCase):
    def test_observed_socket_retains_partial_and_candidate_address_status(self):
        for expected in ('partial', 'candidate'):
            with self.subTest(address_status=expected):
                graph = GraphFixture()
                ip = graph.sequence([graph.number(x, 'uint8', 8, 1) for x in (127, 0, 0, 1)], 'net.IP')
                port = 70000 if expected == 'partial' else 443
                address = graph.struct('net.TCPAddr', {
                    'IP': ip, 'Port': graph.number(port), 'Zone': graph.string('')})
                interface_type = graph.typ('net.Addr', 20, 16,
                    {'package_path': 'net', 'interface_methods': []})
                local = graph.view(interface_type, {
                    'nil': False, 'direct': False, 'data_address': hex(address.address),
                    'dynamic_value': {'view_id': address.id, 'address': hex(address.address)}})
                graph.edge(local, address, 'interface', local.address + 8)
                remote = graph.view(interface_type, {'nil': True})
                socket = graph.struct('net.netFD', {
                    'pfd': graph.struct('poll.FD', {'Sysfd': graph.number(3)}),
                    'net': graph.string('tcp'), 'family': graph.number(2), 'sotype': graph.number(1),
                    'isConnected': graph.number(True, 'bool', 1, 1), 'laddr': local, 'raddr': remote})
                for key, record in list(graph.types.items()):
                    package = ('net' if record.name.startswith('net.') else
                               'internal/poll' if record.name == 'poll.FD' else None)
                    if expected == 'candidate' and record.name == 'net.TCPAddr':
                        package = None  # Address package identity remains unconfirmed.
                    if package:
                        graph.types[key] = replace(record, fields={**record.fields, 'package_path': package})

                artifacts = ArtifactReport(graph.version)
                extract_objects(graph.runtime(), artifacts)
                native_address = next(item for item in artifacts.artifacts
                    if item['kind'] == 'network_address' and item['source_object'] == address.id)
                native_socket = next(item for item in artifacts.artifacts
                    if item['kind'] == 'socket' and item['source_object'] == socket.id)
                self.assertEqual(native_address['status'], expected)
                self.assertEqual(native_socket['status'], 'observed')
                if expected == 'partial':
                    self.assertIn('port outside 0..65535', native_address['field_evidence']['Port']['issues'])

                code = CodeRecoveryReport(graph.version, 'partial', 'partial')
                row = build_display_summary(code, artifacts)['sockets'][0]
                self.assertEqual(row['status'], 'observed')
                self.assertEqual(row['local'], f'127.0.0.1:{port}')
                self.assertEqual(row['local_status'], expected)
                self.assertEqual(row['remote'], '-')
                self.assertEqual(row['remote_status'], 'nil')


if __name__ == '__main__':
    unittest.main()
