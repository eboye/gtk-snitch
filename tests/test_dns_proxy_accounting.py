from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from gtksnitch.dns_proxy_accounting import (
    confirmed_reply,
    read_lookup_count,
    read_resolver_outcomes,
    record_lookups,
    resolver_outcomes,
)


class LookupAccountingTests(TestCase):
    def test_lookup_outcomes_use_the_selected_resolver_and_skip_internal_attempts(self):
        stamp = b'2026/11/30 13:01:54.566065 DEBUG '
        events = {
            b'resolved prefix=dnsproxy upstream=https://dns.example/private src=upstream': ('primary_success',),
            b'using fallback prefix=dnsproxy err="one or more attempts failed"': ('primary_failure', 'fallback_started'),
            b'resolving err prefix=dnsproxy src=fallback err="timed out"': ('fallback_failure',),
            b'resolving err prefix=dnsproxy src=upstream err="timed out"': ('primary_failure',),
            b'resolved prefix=dnsproxy upstream=quic://dns.example:853 src=fallback': ('fallback_success',),
            b'resolved prefix=dnsproxy upstream=tls://dns.example:853 src=fallback': ('fallback_success',),
            b'response received addr=https://dns.example/private proto=tcp status=ok': (),
        }
        for event, expected in events.items():
            with self.subTest(event=event):
                self.assertEqual(resolver_outcomes(stamp + event), expected)

    def test_resolver_outcomes_are_windowed_and_scoped_to_one_proxy_configuration(self):
        database = Path(self.enterContext(TemporaryDirectory())) / 'lookups.sqlite3'
        now = 100_000
        self.assertIsNone(read_resolver_outcomes(database, 'old', now=now))
        record_lookups(database, {now: 2}, unit='old', outcomes={(now, 'primary_success'): 2})
        record_lookups(database, {}, unit='new', outcomes={
            (now - 86_400, 'primary_success'): 50, (now, 'primary_failure'): 3, (now, 'fallback_started'): 3,
        })
        record_lookups(database, {now: 1}, unit='new', outcomes={(now, 'fallback_success'): 1})
        self.assertEqual(read_lookup_count(database, now=now), 3)
        self.assertEqual(read_resolver_outcomes(database, 'new', now=now), {
            'primary_failure': 3, 'fallback_started': 3, 'fallback_success': 1,
        })
        self.assertEqual(read_resolver_outcomes(database, 'old', now=now), {'primary_success': 2})

    def test_only_selected_encrypted_upstream_replies_count(self):
        stamp = b'2026/11/30 13:01:54.566065 DEBUG '
        for upstream, source in ((b'https://dns.example/dns-query', b'upstream'),
                                 (b'quic://dns.example:853', b'fallback')):
            self.assertTrue(confirmed_reply(stamp + b'resolved prefix=dnsproxy upstream=' + upstream + b' src=' + source))
        for event in (
            b'response received addr=https://dns.example/dns-query proto=tcp status=ok',
            b'resolved prefix=dnsproxy upstream=udp://192.0.2.1:53 src=upstream',
            b'resolved prefix=dnsproxy upstream=http://dns.example/dns-query src=fallback',
            b'cache hit prefix=dnsproxy',
            b'resolving err src=upstream error="upstream failed"',
            b'sending request qname="resolved prefix=dnsproxy upstream=https://dns.example src=upstream"',
        ):
            with self.subTest(event=event):
                self.assertFalse(confirmed_reply(stamp + event))

    def test_counts_survive_reopening_and_age_out_at_the_rolling_boundary(self):
        folder = Path(self.enterContext(TemporaryDirectory()))
        database = folder / 'lookups.sqlite3'
        now = 172_800
        self.assertIsNone(read_lookup_count(database, now=now))
        record_lookups(database, {now - 86400: 20, now - 86399: 2, now: 1})
        record_lookups(database, {now: 2})
        self.assertEqual(read_lookup_count(database, now=now), 5)
        record_lookups(database, {now + 1: 10})
        self.assertEqual(read_lookup_count(database, now=now), 3)
        self.assertEqual(read_lookup_count(database, now=now + 1), 13)
        self.assertEqual(read_lookup_count(database, now=now + 86401), 0)
