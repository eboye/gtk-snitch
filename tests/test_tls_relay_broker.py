import os
import socket
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from struct import pack, unpack
from time import monotonic, monotonic_ns
from unittest.mock import Mock, patch

from gtksnitch.tls_relay_broker import reply_to_verifier_request, verify_relay_owner


class TLSRelayBrokerTests(unittest.TestCase):
    def test_server_accepts_only_the_live_relay_and_a_single_tcp_descriptor(self):
        relay = (os.getpid(), os.getuid(), os.getgid())
        with socket.socket(socket.AF_INET) as client:
            cases = ((relay, [client.fileno()], 'allow', True),
                     ((relay[0] + 1, *relay[1:]), [client.fileno()], 'deny', False),
                     (relay, [client.fileno(), client.fileno()], 'deny', False),
                     (relay, [], 'deny', False))
            for expected, fds, result, inspected in cases:
                with self.subTest(expected=expected, fds=fds), ThreadPoolExecutor(max_workers=1) as worker:
                    sender, request = socket.socketpair(type=socket.SOCK_SEQPACKET)
                    with sender, request:
                        sender.settimeout(2)
                        decide = Mock(return_value='allow')
                        pending = worker.submit(reply_to_verifier_request, request, expected, lambda: True, decide)
                        socket.send_fds(sender, [b'verify' + pack('!Q', monotonic_ns() + 1_000_000_000)], fds)
                        self.assertEqual(sender.recv(16), result.encode())
                        pending.result(timeout=2)
                        self.assertEqual(decide.called, inspected)

    def test_retry_keeps_the_same_deadline_and_transfers_the_live_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            address = str(Path(directory) / 'broker.sock')
            stream, peer = socket.socketpair()
            with stream, peer, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                listener.bind(address)
                listener.listen()
                listener.settimeout(2)

                def broker():
                    requests = []
                    for response in (b'pending', b'allow'):
                        request, _ = listener.accept()
                        with request:
                            request.settimeout(2)
                            message, fds, _, _ = socket.recv_fds(request, 16, 1, socket.MSG_CMSG_CLOEXEC)
                            requests.append(message)
                            self.assertEqual(len(fds), 1)
                            try:
                                self.assertEqual(os.fstat(fds[0]).st_ino, os.fstat(stream.fileno()).st_ino)
                            finally:
                                os.close(fds[0])
                            request.send(response)
                    return requests

                with ThreadPoolExecutor(max_workers=1) as worker, patch(
                    'gtksnitch.tls_relay_broker.broker_uid', return_value=0
                ):
                    requests = worker.submit(broker)
                    deadline = monotonic() + 2
                    self.assertTrue(verify_relay_owner(stream, address, deadline))
                    first, second = requests.result(timeout=2)
                self.assertEqual(first, second)
                self.assertEqual(first[:6], b'verify')
                self.assertAlmostEqual(unpack('!Q', first[6:])[0] / 1e9, deadline, places=6)

    def test_untrusted_broker_never_receives_a_descriptor(self):
        with tempfile.TemporaryDirectory() as directory:
            address = str(Path(directory) / 'broker.sock')
            stream, peer = socket.socketpair()
            with stream, peer, socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                listener.bind(address)
                listener.listen()
                listener.settimeout(2)
                with patch('gtksnitch.tls_relay_broker.broker_uid', return_value=1000):
                    self.assertFalse(verify_relay_owner(stream, address, monotonic() + 1))
                request, _ = listener.accept()
                with request:
                    self.assertEqual(request.recv(16), b'')

    def test_expired_or_unavailable_broker_never_approves(self):
        stream, peer = socket.socketpair()
        with stream, peer, tempfile.TemporaryDirectory() as directory:
            address = str(Path(directory) / 'missing.sock')
            self.assertFalse(verify_relay_owner(stream, address, monotonic() - 1))
            self.assertFalse(verify_relay_owner(stream, address, monotonic() + 1))
