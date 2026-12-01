import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from struct import pack
from threading import Event
from unittest.mock import MagicMock, patch

from gtksnitch.tls_relay import (
    forward_tls_stream,
    redirected_tcp_destination,
    relay_redirected_tcp,
    serve_tls_connections,
)


class TLSRelayTests(unittest.TestCase):
    def test_listener_bounds_active_connections_and_can_stop_accepting(self):
        stopping = Event()
        first_admitted = Event()
        release_first = Event()
        calls = []

        def handle(stream):
            calls.append(stream.getpeername())
            first_admitted.set()
            release_first.wait(2)
            stream.sendall(b'finished')

        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as workers:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            server = workers.submit(serve_tls_connections, (listener,), handle, stopping, max_streams=1)
            with socket.create_connection(listener.getsockname(), timeout=1) as first:
                try:
                    self.assertTrue(first_admitted.wait(1))
                    with socket.create_connection(listener.getsockname(), timeout=1) as refused:
                        self.assertEqual(refused.recv(20), b'')
                    self.assertEqual(len(calls), 1)
                finally:
                    stopping.set()
                    release_first.set()
                self.assertEqual(first.recv(20), b'finished')
            server.result(timeout=2)

    def test_unconfigured_destination_never_asks_the_broker_or_opens_upstream(self):
        policy = {(socket.AF_INET, '192.0.2.40', 443): 'approved.example'}
        with socket.socket() as client, patch('gtksnitch.tls_relay.redirected_tcp_destination') as redirect, patch(
            'gtksnitch.tls_relay.open_verified_tls'
        ) as open_tls:
            for destination in (None, (socket.AF_INET, '192.0.2.40', 9443)):
                redirect.return_value = destination
                self.assertEqual(relay_redirected_tcp(client, policy, '/run/gtksnitch/test.sock'), 'unknown-destination')
            open_tls.assert_not_called()

    def test_admitted_socket_is_forwarded_and_closed_by_the_relay(self):
        destination = (socket.AF_INET, '192.0.2.40', 443)
        policy = {destination: 'approved.example'}
        with socket.socket() as client, socket.socket() as upstream, (
            patch('gtksnitch.tls_relay.redirected_tcp_destination', return_value=destination)
        ), patch('gtksnitch.tls_relay.open_verified_tls', return_value=('allowed', upstream)) as open_tls, patch(
            'gtksnitch.tls_relay.forward_tls_stream'
        ) as forward:
            self.assertEqual(relay_redirected_tcp(client, policy, '/run/gtksnitch/test.sock'), 'allowed')
            self.assertEqual(open_tls.call_args.args[:2], (client, 'approved.example'))
            self.assertEqual(upstream.fileno(), -1)
            self.assertGreaterEqual(client.fileno(), 0)
            forward.assert_called_once()

    def test_redirection_uses_the_kernel_original_endpoint_for_each_family(self):
        cases = (
            (socket.AF_INET, socket.SOL_IP, '192.0.2.40', '127.0.0.1', 16),
            (socket.AF_INET6, socket.IPPROTO_IPV6, '2001:db8::40', '::1', 28),
        )
        for family, level, address, local, length in cases:
            with self.subTest(address=address):
                ingress = MagicMock(spec=socket.socket)
                ingress.family = family
                ingress.getsockname.return_value = (local, 7443)
                record = pack('=H', family) + pack('!H', 443)
                if family == socket.AF_INET6:
                    record += bytes(4)
                record = (record + socket.inet_pton(family, address)).ljust(length, b'\0')
                ingress.getsockopt.side_effect = [socket.IPPROTO_TCP, record]
                self.assertEqual(redirected_tcp_destination(ingress), (family, address, 443))
                ingress.getsockopt.assert_called_with(level, 80, length)

    def test_direct_ambiguous_and_absent_redirects_are_rejected(self):
        record = pack('=H', socket.AF_INET) + pack('!H', 443) + socket.inet_aton('127.0.0.1') + bytes(8)
        ingress = MagicMock(spec=socket.socket)
        ingress.family = socket.AF_INET
        ingress.getsockname.return_value = ('127.0.0.1', 443)
        for kernel_result in (record, record[:8], OSError('no conntrack state')):
            with self.subTest(kernel_result=kernel_result):
                ingress.getsockopt.side_effect = [socket.IPPROTO_TCP, kernel_result]
                self.assertIsNone(redirected_tcp_destination(ingress))

    def test_client_half_close_preserves_the_upstream_reply(self):
        client, ingress = socket.socketpair()
        egress, server = socket.socketpair()
        with client, ingress, egress, server, ThreadPoolExecutor(max_workers=2) as workers:
            for endpoint in client, server:
                endpoint.settimeout(2)

            def reply():
                received = bytearray()
                while chunk := server.recv(4096):
                    received.extend(chunk)
                server.sendall(b'response after request EOF')
                server.shutdown(socket.SHUT_WR)
                return received

            relay = workers.submit(forward_tls_stream, ingress, egress, idle_timeout=2, buffer_size=4096)
            upstream = workers.submit(reply)
            request = b'request body' * 4096
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            received = bytearray()
            while chunk := client.recv(4096):
                received.extend(chunk)
            self.assertEqual(upstream.result(timeout=2), request)
            self.assertEqual(received, b'response after request EOF')
            self.assertTrue(relay.result(timeout=2))

    def test_idle_relay_returns_and_restores_socket_timeouts(self):
        client, ingress = socket.socketpair()
        egress, server = socket.socketpair()
        with client, ingress, egress, server:
            ingress.settimeout(2)
            egress.settimeout(None)
            self.assertFalse(forward_tls_stream(ingress, egress, idle_timeout=.02))
            self.assertEqual(ingress.gettimeout(), 2)
            self.assertIsNone(egress.gettimeout())
