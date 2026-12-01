import os
import socket
import sys
import unittest
from time import monotonic
from unittest.mock import Mock

from gtksnitch.tcp_socket_diagnostics import exact_tcp_identity


class TCPSocketDiagnosticsTests(unittest.TestCase):
    def test_exact_query_agrees_with_a_live_descriptor(self):
        for family, address in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
            with self.subTest(address=address), socket.socket(family) as listener, socket.socket(family) as client:
                listener.bind((address, 0))
                listener.listen()
                client.connect(listener.getsockname())
                accepted, _ = listener.accept()
                with accepted:
                    local, remote = client.getsockname()[:2], client.getpeername()[:2]
                    cookie = int.from_bytes(client.getsockopt(socket.SOL_SOCKET, 57, 8), sys.byteorder)
                    expected = (os.getuid(), os.fstat(client.fileno()).st_ino, cookie)
                    self.assertEqual(exact_tcp_identity(accepted, local, remote, monotonic() + 1), expected)
                    self.assertIsNone(exact_tcp_identity(accepted, local, remote, monotonic() - 1))
                    self.assertIsNone(exact_tcp_identity(accepted, local, (address, 0), monotonic() + 1))
                    unrelated = Mock(spec=socket.socket)
                    unrelated.getsockopt.return_value = bytes(8)
                    self.assertIsNone(exact_tcp_identity(unrelated, local, remote, monotonic() + 1))

