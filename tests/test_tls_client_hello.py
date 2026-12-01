import socket
import ssl
import unittest
from time import monotonic
from unittest.mock import Mock, patch

from gtksnitch.tls_client_hello import inspect_client_hello, open_verified_tls


def vector(data, width=2):
    return len(data).to_bytes(width, 'big') + data


def extension(kind, data):
    return kind.to_bytes(2, 'big') + vector(data)


def server_name(name):
    return extension(0, vector(b'\0' + vector(name)))


def record(fragment):
    return b'\x16\x03\x01' + vector(fragment)


def handshake(*extensions):
    body = (b'\x03\x03' + b'\0' * 32 + b'\0' + b'\0\x02\x13\x01\x01\0'
            + vector(b''.join(extensions)))
    return b'\x01' + vector(body, 3)


class ClientHelloTests(unittest.TestCase):
    def inspect(self, payload, *, expired=False):
        sender, reader = socket.socketpair()
        with sender, reader:
            sender.sendall(payload)
            sender.shutdown(socket.SHUT_WR)
            reader.settimeout(.5)
            result = inspect_client_hello(reader, deadline=monotonic() + (-1 if expired else 1))
            self.assertEqual(reader.gettimeout(), .5)
        return result

    def test_inspects_an_openssl_client_hello(self):
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname='allowed.example')
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        wire = outgoing.read()
        result = self.inspect(wire)
        self.assertEqual((result.status, result.hostname, result.wire), ('hostname', 'allowed.example', wire))

    def test_reassembles_handshake_and_preserves_wire_records(self):
        message = handshake(server_name(b'Allowed.Example'))
        wire = record(message[:1]) + record(message[1:12]) + record(message[12:])
        result = self.inspect(wire)
        self.assertEqual((result.status, result.hostname, result.wire), ('hostname', 'allowed.example', wire))

    def test_encrypted_hello_does_not_report_outer_hostname(self):
        result = self.inspect(record(handshake(server_name(b'outer.example'), extension(65037, b'\0'))))
        self.assertEqual((result.status, result.hostname, result.wire), ('encrypted-name', '', b''))

    def test_missing_name(self):
        result = self.inspect(record(handshake(extension(16, b'\0\x03\x02h2'))))
        self.assertEqual((result.status, result.hostname, result.wire), ('missing-name', '', b''))

    def test_rejects_ambiguous_or_invalid_names_and_lengths(self):
        repeated = server_name(b'allowed.example')
        malformed = (
            handshake(repeated, repeated),
            handshake(extension(0, vector(b'\0' + vector(b'allowed.example') + b'\0' + vector(b'other.example')))),
            handshake(server_name(b'allowed.example\0')),
            handshake(server_name(b'allowed.example.')),
            handshake(server_name(b'203.0.113.24')),
            handshake(server_name(b'\xff.example')),
            handshake(extension(0, b'\0\x21\0\0\x12allowed.example')),
            handshake(repeated) + b'\x01',
        )
        for item in malformed:
            with self.subTest(item=item):
                result = self.inspect(record(item))
                self.assertEqual((result.status, result.hostname, result.wire), ('invalid', '', b''))

    def test_rejects_non_handshake_or_oversized_record(self):
        for wire in (b'GET /', b'\x16\x03\x03\x40\x01', record(b'\x01\xff\xff\xff')):
            with self.subTest(wire=wire):
                self.assertEqual(self.inspect(wire).status, 'invalid')

    def test_refuses_truncated_hello_and_expired_deadline(self):
        wire = record(handshake(server_name(b'allowed.example')))
        for result in (self.inspect(wire[:-1]), self.inspect(wire, expired=True)):
            self.assertEqual((result.status, result.hostname, result.wire), ('incomplete', '', b''))

    def open_verified(self, wire, verify, connect, *, timeouts=(1, 1, 1)):
        sender, reader = socket.socketpair()
        with sender, reader:
            sender.sendall(wire)
            sender.shutdown(socket.SHUT_WR)
            return open_verified_tls(reader, 'allowed.example', verify, connect, timeouts=timeouts)

    def test_relay_checks_hostname_and_owner_before_opening_upstream(self):
        connect = Mock()
        verify = Mock(return_value=False)
        wire = record(handshake(server_name(b'other.example')))
        self.assertEqual(self.open_verified(wire, verify, connect), ('different-name', None))
        verify.assert_not_called()
        connect.assert_not_called()

        wire = record(handshake(server_name(b'allowed.example')))
        self.assertEqual(self.open_verified(wire, verify, connect), ('owner-denied', None))
        verify.assert_called_once()
        connect.assert_not_called()

    def test_relay_forwards_original_bytes_after_both_checks(self):
        wire = record(handshake(server_name(b'allowed.example')))
        upstream, server = socket.socketpair()
        with upstream, server:
            verify = Mock(return_value=True)
            connect = Mock(return_value=upstream)
            self.assertEqual(self.open_verified(wire, verify, connect), ('allowed', upstream))
            verify.assert_called_once()
            connect.assert_called_once()
            self.assertEqual(server.recv(len(wire)), wire)

    def test_relay_closes_upstream_if_first_write_fails(self):
        wire = record(handshake(server_name(b'allowed.example')))
        upstream = Mock()
        upstream.sendall.side_effect = BrokenPipeError()
        result = self.open_verified(wire, Mock(return_value=True), Mock(return_value=upstream))
        self.assertEqual(result, ('upstream-failed', None))
        upstream.close.assert_called_once()

    def test_late_owner_proof_cannot_open_upstream(self):
        wire = record(handshake(server_name(b'allowed.example')))
        clock = Mock(side_effect=monotonic)
        connect = Mock()

        def verify(_client, deadline):
            clock.side_effect = None
            clock.return_value = deadline
            return True

        with patch('gtksnitch.tls_client_hello.monotonic', clock):
            self.assertEqual(self.open_verified(wire, verify, connect), ('owner-denied', None))
        connect.assert_not_called()

    def test_late_upstream_connection_is_closed_before_first_write(self):
        wire = record(handshake(server_name(b'allowed.example')))
        clock = Mock(side_effect=monotonic)
        upstream = Mock()

        def connect(deadline):
            clock.side_effect = None
            clock.return_value = deadline
            return upstream

        with patch('gtksnitch.tls_client_hello.monotonic', clock):
            result = self.open_verified(wire, Mock(return_value=True), connect)
        self.assertEqual(result, ('upstream-failed', None))
        upstream.sendall.assert_not_called()
        upstream.close.assert_called_once()
