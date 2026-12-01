from dataclasses import replace
from unittest import TestCase

from gtksnitch.connections import Place
from gtksnitch.filters import ConnectionFilters, exclude_domain
from gtksnitch.live import parse_sockets


class ConnectionFilterTest(TestCase):
    def test_excluding_domain_keeps_other_terms_and_replaces_matching_inclusion(self):
        query = 'process:"Example App" domain:EXAMPLE.CO.UK. -domain:other.example port:443'
        result = exclude_domain(query, 'example.co.uk')
        self.assertEqual(result, "'process:Example App' -domain:other.example port:443 -domain:example.co.uk")
        self.assertEqual(exclude_domain(result, 'example.co.uk'), result)

    def setUp(self):
        web, self.local, self.loopback, self.pending = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 [2606:4700::1111]:443 users:(("firefox",pid=42,fd=1))\n'
            'udp ESTAB 0 0 10.0.0.2:5001 10.0.0.1:53 users:(("resolver",pid=7,fd=1))\n'
            'tcp ESTAB 0 0 127.0.0.1:5002 [::ffff:127.0.0.1]:3000\n'
            'tcp SYN-SENT 0 0 10.0.0.2:5003 1.1.1.1:8443\n'
        )
        self.web = replace(web, host='edge.example', place=Place('New York', 'US', 40.71, -74))
        self.rows = [self.web, self.local, self.loopback, self.pending]

    def test_network_process_location_and_socket_filters_combine(self):
        filters = ConnectionFilters(scope='public', owner='known', protocol='TCP', family='IPv6',
                                    location='mapped', state='Connected')
        self.assertEqual(filters.apply(self.rows), [self.web])
        self.assertEqual(ConnectionFilters(scope='local').apply(self.rows), [self.local, self.loopback])
        self.assertEqual(ConnectionFilters(scope='loopback').apply(self.rows), [self.loopback])
        self.assertEqual(ConnectionFilters(owner='unknown', state='Connecting').apply(self.rows), [self.pending])
        self.assertEqual(ConnectionFilters(hidden=frozenset({'Firefox'})).apply(self.rows), self.rows[1:])
        self.assertEqual(ConnectionFilters(process='Firefox', hidden=frozenset({'Firefox'})).apply(self.rows), [])

    def test_map_locations_toggle_independently_and_combine_with_other_filters(self):
        boston = replace(self.pending, place=Place('Boston', 'US', 42.36, -71))
        paris = replace(self.pending, place=Place('Paris', 'FR', 48.85, 2.35))
        new_york = ('New York', 'US')
        france = ('', 'FR')
        rows = [self.web, boston, paris, self.local]
        filters = ConnectionFilters(scope='public').toggle_map_locations({new_york})
        self.assertEqual(filters.apply(rows), [self.web])
        filters = filters.toggle_map_locations({france})
        self.assertEqual(filters.apply(rows), [self.web, paris])
        filters = filters.toggle_map_locations({new_york})
        self.assertEqual(filters.apply(rows), [paris])
        self.assertEqual(filters.toggle_map_locations({france}).apply(rows), rows[:3])

    def test_search_includes_free_text_exact_ports_and_field_terms(self):
        query = 'firefox city:"New York" country:US port:443 pid:42 ip:2606:4700::/32 -host:other'
        self.assertEqual(ConnectionFilters(query=query).apply(self.rows), [self.web])
        self.assertEqual(ConnectionFilters(query='port:443').apply(self.rows), [self.web])
        self.assertEqual(ConnectionFilters(query='2606:4700::1111').apply(self.rows), [self.web])
        self.assertEqual(ConnectionFilters(query='"New York').apply(self.rows), [self.web])
        self.assertEqual(ConnectionFilters(query='local:5001').apply(self.rows), [self.local])

    def test_traced_filter_matches_exact_connections_and_combines_with_other_filters(self):
        traced = {self.web.key, self.local.key}
        same_peer = replace(self.web, key='other-socket')
        rows = [self.web, self.local, same_peer, self.pending]
        only_traced = ConnectionFilters(trace='traced')
        self.assertEqual(only_traced.apply(rows, traced_keys=traced), [self.web, self.local])
        self.assertEqual(replace(only_traced, scope='public').apply(rows, traced_keys=traced), [self.web])
        self.assertEqual(only_traced.apply(rows), [])
        self.assertEqual(ConnectionFilters().apply(rows, traced_keys=traced), rows)

    def test_domain_search_matches_attributed_subdomains_by_exact_base_domain(self):
        service = replace(self.web, service_host='media.example.co.uk.', host='cdn.other.test')
        sibling = replace(self.local, host='www.example.co.uk')
        lookalike = replace(self.pending, host='notexample.co.uk')
        observed = replace(self.loopback, observed_host='blocked.example.co.uk', observed_verdict='deny')
        rows = [service, sibling, lookalike, observed]
        self.assertEqual(ConnectionFilters(query='domain:EXAMPLE.CO.UK.').apply(rows), [service, sibling, observed])
        self.assertEqual(ConnectionFilters(query='-domain:example.co.uk').apply(rows), [lookalike])

    def test_traffic_filters_use_direction_and_expiration(self):
        traffic = {self.web.key: (400, 0), self.loopback.key: (0, 500)}
        self.assertEqual(ConnectionFilters(traffic='sending').apply(self.rows, traffic, 350), [self.web])
        self.assertEqual(ConnectionFilters(traffic='receiving').apply(self.rows, traffic, 450), [self.loopback])
        self.assertEqual(ConnectionFilters(traffic='active').apply(self.rows, traffic, 500), [])
