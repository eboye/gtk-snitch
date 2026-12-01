import socket
import unittest

from gtksnitch.tls_relay_worker import parse_relay_policy


class TLSRelayWorkerTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            'relay_uid': 1001, 'relay_gid': 1001, 'listen_port': 7443, 'broker_socket': '/run/gtksnitch/tls.sock',
            'routes': [{'address': '2001:0db8::40', 'port': 443, 'hostname': 'APPROVED.example', 'uid': 1000,
                        'executable': '/usr/bin/client'}],
        }

    def test_policy_canonicalizes_an_exact_numeric_route(self):
        policy = parse_relay_policy(self.data)
        route = policy.routes[(socket.AF_INET6, '2001:db8::40', 443)]
        self.assertEqual((route.hostname, route.uid, route.executable), ('approved.example', 1000, '/usr/bin/client'))

    def test_policy_rejects_ambiguous_routes_or_the_relay_account(self):
        original = self.data['routes'][0]
        for updated in ({'address': '::ffff:192.0.2.40'}, {'address': 'fe80::1%eth0'}, {'uid': 1001},
                        {'hostname': '*.example'}, {'executable': 'relative'}, {'port': False}):
            with self.subTest(updated=updated):
                self.data['routes'] = [{**original, **updated}]
                with self.assertRaises(ValueError):
                    parse_relay_policy(self.data)
        self.data['routes'] = [original, {**original, 'hostname': 'another.example'}]
        with self.assertRaises(ValueError):
            parse_relay_policy(self.data)
