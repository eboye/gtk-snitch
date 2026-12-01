import json
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.encrypted_dns import EncryptedDNS, ResolvedBackend


class ResolverSocket:
    def __init__(self, test, *handlers):
        directory = TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.address = str(Path(directory.name) / 'resolved')
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.address)
        self.listener.listen()
        self.listener.settimeout(3)
        self.error = None
        self.thread = Thread(target=self.run, args=handlers, daemon=True)
        self.thread.start()
        test.addCleanup(self.close)
        test.addCleanup(self.thread.join, 3)

    def run(self, *handlers):
        try:
            for handler in handlers:
                with self.listener.accept()[0] as client, client.makefile('rb') as reader:
                    client.settimeout(3)
                    handler(client, reader)
        except (AssertionError, OSError, TypeError, ValueError) as error:
            self.error = error

    def close(self):
        self.listener.close()
        if self.error:
            raise self.error


def request(client, method, *, interactive=False):
    data = bytearray()
    while (byte := client.read(1)) != b'\0':
        if not byte:
            raise AssertionError('Resolver client disconnected before making its request')
        data.extend(byte)
    message = json.loads(data)
    if message['method'] != f'io.systemd.Resolve.Monitor.{method}':
        raise AssertionError(message)
    if message['parameters'].get('allowInteractiveAuthentication', False) is not interactive:
        raise AssertionError(message)
    return message


def message(parameters, *, continues=True):
    reply = {'parameters': parameters}
    if continues:
        reply['continues'] = True
    return json.dumps(reply).encode() + b'\0'


class DNSDashboardTests(TestCase):
    def monitor_backend(self, handler):
        resolver = ResolverSocket(self, handler)
        dns = EncryptedDNS(ResolvedBackend(monitor_socket=resolver.address))
        self.addCleanup(dns.close_dns_monitors)
        return dns

    def poll_until(self, dns, session, predicate):
        deadline = monotonic() + 2
        while monotonic() < deadline:
            update = dns.poll_dns_monitor(session)
            if predicate(update):
                return update
            sleep(0.01)
        self.fail(f'No matching update from the DNS monitor: {update}')

    def test_opt_in_monitor_authenticates_only_on_start_and_closes_on_stop(self):
        disconnected = Event()

        def monitor(client, reader):
            self.assertTrue(request(reader, 'SubscribeQueryResults')['more'])
            client.sendall(b'{"error":"io.systemd.InteractiveAuthenticationRequired"}\0')
            request(reader, 'SubscribeQueryResults', interactive=True)
            payload = (message({'ready': True})
                       + message({'state': 'success', 'question': None, 'answer': [
                           {'rr': {'key': {'name': 'a.example', 'class': 1, 'type': 65}}}]}))
            client.sendall(payload[:83])
            client.sendall(payload[83:])
            self.assertEqual(reader.read(1), b'')
            disconnected.set()

        dns = self.monitor_backend(monitor)
        token = dns.start_dns_monitor()
        update = self.poll_until(dns, token, lambda update: bool(update['events']))
        self.assertTrue(update['active'])
        self.assertTrue(update['ready'])
        event, = update['events']
        self.assertEqual(event['name'], 'a.example')
        self.assertEqual(event['types'], ['HTTPS'])
        self.assertEqual(event['state'], 'success')
        self.assertEqual(event['answer_count'], 1)
        self.assertNotIn('milliseconds', event)
        self.assertIn('time', event)
        dns.stop_dns_monitor(token)
        self.assertTrue(disconnected.wait(1))
        self.assertFalse(dns.poll_dns_monitor(token)['active'])

    def test_monitor_cancels_when_client_stops_polling(self):
        disconnected = Event()

        def monitor(client, reader):
            request(reader, 'SubscribeQueryResults')
            client.sendall(message({'ready': True}))
            self.assertEqual(reader.read(1), b'')
            disconnected.set()

        with patch('gtksnitch.dns_monitor.MONITOR_LEASE_SECONDS', 0.2):
            dns = self.monitor_backend(monitor)
            token = dns.start_dns_monitor()
            self.assertTrue(disconnected.wait(1))
            update = dns.poll_dns_monitor(token)
        self.assertFalse(update['active'])
        self.assertEqual(update['events'], [])

    def test_monitor_only_keeps_the_most_recent_queries(self):
        disconnected = Event()

        def monitor(client, reader):
            request(reader, 'SubscribeQueryResults')
            client.sendall(message({'ready': True}))
            client.sendall(b''.join(
                message({'state': 'success', 'question': [{'name': f'q{index}.example', 'type': 1}]})
                for index in range(105)
            ))
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(reader.read(1), b'')
            disconnected.set()

        dns = self.monitor_backend(monitor)
        token = dns.start_dns_monitor()
        self.assertTrue(disconnected.wait(1))
        update = dns.poll_dns_monitor(token)
        self.assertEqual(len(update['events']), 100)
        self.assertEqual(update['events'][0]['name'], 'q5.example')
        self.assertEqual(update['events'][-1]['name'], 'q104.example')

    def test_extended_statistics_and_server_state_follow_explicit_authorization(self):
        def statistics(client, reader):
            request(reader, 'DumpStatistics')
            client.sendall(b'{"error":"io.systemd.InteractiveAuthenticationRequired"}\0')
            request(reader, 'DumpStatistics', interactive=True)
            client.sendall(message({'transactions': {'currentTransactions': 0, 'totalTimeouts': 4},
                                    'cache': {'hits': 10}, 'dnssec': {'secure': 0}}, continues=False))

        def servers(client, reader):
            request(reader, 'DumpServerState')
            client.sendall(message({'dump': [{'Server': '192.0.2.53', 'FailedUDPAttempts': 0}]}, continues=False))

        resolver = ResolverSocket(self, statistics, servers)
        output = EncryptedDNS(ResolvedBackend(monitor_socket=resolver.address)).read_dns_statistics(authenticated=True)
        self.assertEqual(output['transactions'], {'currentTransactions': 0, 'totalTimeouts': 4})
        self.assertEqual(output['servers'], [{'Server': '192.0.2.53', 'FailedUDPAttempts': 0}])
        self.assertFalse(output['authorization_required'])

    def test_unavailable_extended_statistics_fall_back_to_legacy_counters(self):
        backend = ResolvedBackend(monitor_socket='/nonexistent/resolve-monitor')
        with patch.object(backend, 'properties', return_value={
            'TransactionStatistics': (2, 90), 'CacheStatistics': (5, 10, 3), 'DNSSECStatistics': (7, 8, 9, 0),
        }):
            statistics = EncryptedDNS(backend).read_dns_statistics()
        self.assertEqual(statistics['transactions'], {'currentTransactions': 2, 'totalTransactions': 90})
        self.assertEqual(statistics['cache'], {'size': 5, 'hits': 10, 'misses': 3})
        self.assertEqual(statistics['dnssec'], {'secure': 7, 'insecure': 8, 'bogus': 9, 'indeterminate': 0})
        self.assertEqual(statistics['servers'], [])
        self.assertTrue(statistics['servers_error'])
