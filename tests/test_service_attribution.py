from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from gi.repository import Gio

from gtksnitch.connection_review import destination_scope
from gtksnitch.filters import ConnectionFilters
from gtksnitch.live import parse_sockets
from gtksnitch.service_attribution import (
    EVENT_LIFETIME,
    FLATHUB_HOST,
    DestinationAttribution,
    ObservedDestinations,
)


class FlathubAttributionTests(TestCase):
    def setUp(self):
        row, = parse_sockets(
            'tcp ESTAB 0 0 192.168.1.2:52000 151.101.65.91:443 users:(("gnome-software",pid=22,fd=3))',
        )
        self.row = replace(row, organization='Fastly, Inc.', asn=54113)
        self.attribution = DestinationAttribution()
        self.addCleanup(self.attribution.close)
        self.attribution.resolver = Mock()

    def test_enrichment_keeps_provider_and_reverse_dns_separate_and_searchable(self):
        clock = patch('gtksnitch.service_attribution.monotonic', return_value=1000)
        with clock:
            eligible = replace(self.row, host='dualstack.n.sni.global.fastly.net')
            self.assertEqual(self.attribution.enrich(eligible), eligible)
            self.assertEqual(self.attribution.enrich(eligible), eligible)
            self.attribution.resolver.lookup_by_name_async.assert_called_once()
            self.assertEqual(self.attribution.resolver.lookup_by_name_async.call_args.args[0], FLATHUB_HOST)
            self.attribution.resolver.lookup_by_name_finish.return_value = [
                Gio.InetAddress.new_from_string(eligible.ip),
            ]
            self.attribution.finished(self.attribution.resolver, None)
            row = self.attribution.enrich(eligible)
        self.assertEqual(row.destination, 'Flathub')
        self.assertEqual(row.service_host, FLATHUB_HOST)
        self.assertEqual((row.host, row.organization, row.asn), (eligible.host, eligible.organization, 54113))
        self.assertEqual(ConnectionFilters(query='destination:flathub org:fastly').apply([row]), [row])

    def test_shared_cdn_alone_or_an_unrelated_hostname_does_not_match(self):
        self.attribution.addresses = {self.row.ip}
        self.attribution.expires_at = float('inf')
        for row in (
            replace(self.row, app='Firefox', owners=()),
            replace(self.row, host='example.org'),
            replace(self.row, ip='151.101.65.92'),
            replace(self.row, port=80),
            replace(self.row, local=True),
        ):
            with self.subTest(row=row):
                self.assertEqual(self.attribution.enrich(row), row)
        self.attribution.resolver.lookup_by_name_async.assert_not_called()

    def test_stale_addresses_require_fresh_dns_before_assigning_a_service(self):
        self.attribution.addresses = {self.row.ip}
        self.attribution.expires_at = 1000
        with patch('gtksnitch.service_attribution.monotonic', return_value=1001):
            self.assertEqual(self.attribution.enrich(self.row), self.row)
            self.attribution.resolver.lookup_by_name_async.assert_called_once()


class ObservedDestinationTests(TestCase):
    def setUp(self):
        self.names = ObservedDestinations()
        row, = parse_sockets(
            'tcp ESTAB 0 0 192.168.1.2:52000 151.101.65.91:443 sk:ff users:(("curl",pid=22,fd=3))',
        )
        self.row = replace(row, organization='Fastly, Inc.', host='dualstack.n.sni.global.fastly.net', uid=1000)
        self.event = SimpleNamespace(
            unixnano=1_000_000_000_000,
            connection=SimpleNamespace(protocol='tcp', src_ip='192.168.1.2', src_port=52000,
                                       dst_ip='151.101.65.91', dst_port=443, dst_host='New.Example.org.',
                                       process_id=22, user_id=1000),
        )

    def test_shared_address_requires_matching_source_port_and_process(self):
        with patch('gtksnitch.service_attribution.time', return_value=1000):
            self.names.record([self.event])
            other_port = replace(self.row, key='other-port', local_endpoint='192.168.1.2:52001')
            other_process = replace(self.row, key='other-process', pid='23', owners=())
            other_user = replace(self.row, uid=1001)
            unmatched, wrong_owner, wrong_user, match = self.names.enrich([other_port, other_process, other_user, self.row])
            self.assertEqual((unmatched, wrong_owner, wrong_user), (other_port, other_process, other_user))
            self.assertEqual(match.observed_host, 'new.example.org')
        with patch('gtksnitch.service_attribution.time', return_value=1000 + EVENT_LIFETIME + 1):
            self.assertEqual(self.names.enrich([self.row]), [match])
            self.names.enrich([])
            reused = replace(self.row, key='new-cookie', cookie='aa')
            self.assertEqual(self.names.enrich([reused]), [reused])

    def test_stale_events_are_ignored_and_observed_names_only_affect_display(self):
        with patch('gtksnitch.service_attribution.time', return_value=1000 + EVENT_LIFETIME + 1):
            self.names.record([self.event])
            self.assertEqual(self.names.enrich([self.row]), [self.row])

        attribution = DestinationAttribution()
        self.addCleanup(attribution.close)
        enriched = attribution.enrich(replace(self.row, observed_host='new.example.org'))
        self.assertEqual(enriched.destination, 'new.example.org')
        self.assertEqual(enriched.service_host, 'new.example.org')
        self.assertEqual((enriched.host, enriched.organization), (self.row.host, 'Fastly, Inc.'))
        self.assertEqual(ConnectionFilters(query='destination:example.org org:fastly').apply([enriched]), [enriched])

    def test_conflicting_reports_for_one_socket_fall_back_to_an_ip_rule_scope(self):
        conflicting = SimpleNamespace(
            unixnano=self.event.unixnano,
            connection=SimpleNamespace(**{**vars(self.event.connection), 'dst_host': 'other.example.org'}),
        )
        with patch('gtksnitch.service_attribution.time', return_value=1000):
            self.names.record([self.event, conflicting])
            enriched, = self.names.enrich([self.row])
            self.assertFalse(enriched.observed_host)
            self.assertEqual(destination_scope(enriched), ('address', self.row.ip))
            self.names.enrich([])
            replacement = replace(self.row, key='new-cookie', cookie='aa')
            self.assertEqual(self.names.enrich([replacement]), [replacement])

    def test_late_conflict_retracts_the_cached_hostname_for_that_live_socket(self):
        with patch('gtksnitch.service_attribution.time', return_value=1000) as clock:
            self.names.record([self.event])
            self.assertEqual(self.names.enrich([self.row])[0].observed_host, 'new.example.org')
            clock.return_value = 1001
            conflicting = SimpleNamespace(
                unixnano=1_001_000_000_000,
                connection=SimpleNamespace(**{**vars(self.event.connection), 'dst_host': 'other.example.org'}),
            )
            self.names.record([conflicting])
            self.assertEqual(self.names.enrich([self.row]), [self.row])
            clock.return_value += EVENT_LIFETIME + 1
            self.assertEqual(self.names.enrich([self.row]), [self.row])
            self.names.enrich([])
            replacement = replace(self.row, key='new-cookie', cookie='aa')
            self.assertEqual(self.names.enrich([replacement]), [replacement])

    def test_only_recent_reports_count_when_first_matching_a_socket(self):
        with patch('gtksnitch.service_attribution.time', return_value=1000) as clock:
            self.names.record([self.event])
            clock.return_value += EVENT_LIFETIME + 1
            fresh = SimpleNamespace(
                unixnano=int(clock.return_value) * 1_000_000_000,
                connection=SimpleNamespace(**{**vars(self.event.connection), 'dst_host': 'other.example.org'}),
            )
            self.names.record([fresh])
            self.assertEqual(self.names.enrich([self.row])[0].observed_host, 'other.example.org')

    def test_report_shared_by_two_live_sockets_is_discarded(self):
        self.event.connection.protocol = 'udp'
        first = replace(self.row, protocol='UDP')
        second = replace(first, key='other-socket', cookie='aa')
        for reverse in (False, True):
            with (self.subTest(reverse=reverse),
                  patch('gtksnitch.service_attribution.time', return_value=1000) as clock):
                sockets = [second, first] if reverse else [first, second]
                names = ObservedDestinations()
                names.record([self.event])
                self.assertEqual(names.enrich(sockets), sockets)
                remaining, = names.enrich([first])
                self.assertEqual(destination_scope(remaining), ('address', first.ip))

                clock.return_value = 1001
                fresh = SimpleNamespace(unixnano=1_001_000_000_000, connection=self.event.connection)
                names.record([fresh])
                enriched, = names.enrich([first])
                self.assertEqual(enriched.observed_host, 'new.example.org')

    def test_dns_query_names_are_not_attached_to_live_resolver_sockets(self):
        with patch('gtksnitch.service_attribution.time', return_value=1000):
            for protocol in ('TCP', 'UDP'):
                with self.subTest(protocol=protocol):
                    self.event.connection.dst_port = 53
                    self.event.connection.protocol = protocol
                    row = replace(self.row, port=53, protocol=protocol)
                    self.names.record([self.event])
                    self.assertEqual(self.names.enrich([row]), [row])
