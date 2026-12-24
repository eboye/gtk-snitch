from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gi.repository import Gio, GLib

from gtksnitch.dns_cache import MISS_LIFETIME, RETRY_DELAYS, ReverseDNS
from gtksnitch.live import parse_sockets


def resolver_error(code):
    return GLib.Error.new_literal(Gio.resolver_error_quark(), 'lookup failed', code)


class ReverseDNSCacheTests(TestCase):
    def test_single_request_reuses_success_and_miss_after_reopening(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.dns_cache.time', return_value=1000) as clock:
            path = Path(directory) / 'dns.json'
            names = ReverseDNS(path)
            names.resolver = Mock()
            self.assertEqual(names.lookup('1.1.1.1'), '')
            self.assertEqual(names.lookup('1.1.1.1'), '')
            names.resolver.lookup_by_address_async.assert_called_once()
            names.resolver.lookup_by_address_finish.return_value = 'one.one.one.one.'
            names.finished(names.resolver, None, '1.1.1.1')
            names.resolver.lookup_by_address_finish.return_value = ''
            names.finished(names.resolver, None, '8.8.8.8')
            names.close()

            reopened = ReverseDNS(path)
            self.addCleanup(reopened.close)
            reopened.resolver = Mock()
            self.assertEqual(reopened.lookup('1.1.1.1'), 'one.one.one.one')
            self.assertEqual(reopened.lookup('8.8.8.8'), '')
            reopened.resolver.lookup_by_address_async.assert_not_called()
            clock.return_value += MISS_LIFETIME + 1
            self.assertEqual(reopened.lookup('1.1.1.1'), 'one.one.one.one')
            reopened.lookup('8.8.8.8')
            reopened.resolver.lookup_by_address_async.assert_called_once()

    def test_temporary_failure_is_retried_soon_and_never_saved(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.dns_cache.time', return_value=1000) as clock:
            path = Path(directory) / 'dns.json'
            names = ReverseDNS(path)
            self.addCleanup(names.close)
            names.resolver = Mock()
            lookup, finish = names.resolver.lookup_by_address_async, names.resolver.lookup_by_address_finish
            finish.side_effect = resolver_error(Gio.ResolverError.TEMPORARY_FAILURE)
            for attempt, delay in enumerate((*RETRY_DELAYS, RETRY_DELAYS[-1]), 1):
                self.assertEqual(names.lookup('1.1.1.1'), '')
                self.assertEqual(lookup.call_count, attempt)
                names.finished(names.resolver, None, '1.1.1.1')
                clock.return_value += delay - 1
                names.lookup('1.1.1.1')
                self.assertEqual(lookup.call_count, attempt)
                clock.return_value += 1
            self.assertLess(max(RETRY_DELAYS), MISS_LIFETIME)
            names.lookup('1.1.1.1')
            finish.side_effect = None
            finish.return_value = 'one.one.one.one'
            names.finished(names.resolver, None, '1.1.1.1')
            self.assertEqual(names.lookup('1.1.1.1'), 'one.one.one.one')
            finish.side_effect = resolver_error(Gio.ResolverError.TEMPORARY_FAILURE)
            names.finished(names.resolver, None, '8.8.8.8')
            names.save()
            self.assertEqual(list(ReverseDNS(path).records), ['1.1.1.1'])

    def test_definite_miss_after_failures_uses_the_long_lifetime(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.dns_cache.time', return_value=1000):
            names = ReverseDNS(Path(directory) / 'dns.json')
            self.addCleanup(names.close)
            names.resolver = Mock()
            finish = names.resolver.lookup_by_address_finish
            finish.side_effect = resolver_error(Gio.ResolverError.TEMPORARY_FAILURE)
            names.finished(names.resolver, None, '1.1.1.1')
            names.finished(names.resolver, None, '1.1.1.1')
            finish.side_effect = resolver_error(Gio.ResolverError.NOT_FOUND)
            names.finished(names.resolver, None, '1.1.1.1')
            self.assertEqual(names.records['1.1.1.1'], ('', 1000 + MISS_LIFETIME))
            self.assertEqual(names.retries, {})

    def test_local_sockets_do_not_trigger_lookups(self):
        with TemporaryDirectory() as directory:
            names = ReverseDNS(Path(directory) / 'dns.json')
            self.addCleanup(names.close)
            names.resolver = Mock()
            rows = parse_sockets('tcp ESTAB 0 0 10.0.0.2:9000 10.0.0.3:80')
            self.assertEqual(names.enrich(rows), rows)
            names.resolver.lookup_by_address_async.assert_not_called()
