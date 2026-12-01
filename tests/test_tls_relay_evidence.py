import os
import unittest
from struct import pack
from time import monotonic
from unittest.mock import Mock, patch

from gtksnitch.tls_relay_evidence import (
    parse_connect_record,
    valid_handshake,
    verify_connect_owner,
)


class TLSRelayEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.caller = (42, 1000, 2, 443, b'\xc0\x00\x02\x02' + bytes(12))
        self.task = (12_000_000_000, 200, 2, (8 << 20) | 1, 42)
        self.attempt = (1000, b'\xc0\x00\x02\x01' + bytes(12), 30000, 0)
        self.handshake = (1200, 123, 456)

    def record(self):
        return pack('=IIII16sQQQIIQ16sIIQII', *self.caller, *self.task, *self.attempt, *self.handshake)

    def test_decodes_kernel_records_and_compares_handshake_instance(self):
        evidence = parse_connect_record(self.record())
        self.assertEqual(evidence.caller, (42, 1000, 2, 443, '192.0.2.2'))
        self.assertEqual(evidence.source, ('192.0.2.1', 30000))
        self.assertEqual(evidence.grant, pack('=QQQIIQII', *self.task, 1000, 1000, 0))
        self.assertTrue(valid_handshake(evidence, (1300, 123, 456)))
        for incorrect in (None, (0, 123, 456), (1150, 123, 456), (1300, 124, 456)):
            self.assertFalse(valid_handshake(evidence, incorrect))

    def test_inconsistent_records_fail_closed(self):
        self.assertIsNone(parse_connect_record(None))
        self.assertIsNone(parse_connect_record(self.record()[:-1]))
        self.task = (*self.task[:-1], 43)
        self.assertIsNone(parse_connect_record(self.record()))
        self.task = (*self.task[:-1], 42)
        self.handshake = (999, 123, 456)
        self.assertIsNone(parse_connect_record(self.record()))

    def test_socket_and_process_have_to_stay_bound_to_the_same_attempt(self):
        evidence = parse_connect_record(self.record())
        anchor = f'42:{12 * os.sysconf("SC_CLK_TCK")}:{os.makedev(8, 1)}:200'
        socket_identity = (1000, 70, 200)
        reads = Mock()
        reads.task.return_value = evidence.task
        reads.connect.return_value = evidence
        reads.handshake.return_value = (1300, 123, 456)
        reads.grant.return_value = evidence.grant
        client = Mock()
        client.getpeername.return_value = evidence.source
        expected = (2, '192.0.2.2', 443)
        with (
            patch('gtksnitch.tls_relay_evidence.pidfd_handle') as pidfd,
            patch('gtksnitch.tls_relay_evidence.process_anchor', return_value=anchor),
            patch('gtksnitch.tls_relay_evidence.only_visible_owner', return_value=True),
            patch('gtksnitch.tls_relay_evidence.exact_tcp_identity', return_value=socket_identity) as exact,
        ):
            pidfd.return_value.__enter__.return_value = (7, lambda: True)

            def approved():
                return verify_connect_owner(client, expected, 1000, '/usr/bin/client', reads,
                                            deadline=monotonic() + 1)

            self.assertTrue(approved())
            launch_proof = ('/run/proof/observer.sock', '11' * 32, '22' * 32)
            deadline = monotonic() + 1
            with patch('gtksnitch.tls_relay_evidence.launch_matches', return_value=False) as launch:
                self.assertFalse(verify_connect_owner(client, expected, 1000, '/usr/bin/client', reads,
                                                      deadline=deadline, launch_proof=launch_proof))
                launch.assert_called_once_with(launch_proof, 7, 42, 1000, deadline)
            exact.side_effect = (socket_identity, (1000, 70, 201))
            self.assertFalse(approved())
            exact.side_effect = None
            reads.task.side_effect = (evidence.task, evidence.task._replace(exec_id=3))
            self.assertFalse(approved())
