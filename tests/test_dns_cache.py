from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.dns_cache import MISS_LIFETIME, ReverseDNS
from gtksnitch.live import parse_sockets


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

    def test_local_sockets_do_not_trigger_lookups(self):
        with TemporaryDirectory() as directory:
            names = ReverseDNS(Path(directory) / 'dns.json')
            self.addCleanup(names.close)
            names.resolver = Mock()
            rows = parse_sockets('tcp ESTAB 0 0 10.0.0.2:9000 10.0.0.3:80')
            self.assertEqual(names.enrich(rows), rows)
            names.resolver.lookup_by_address_async.assert_not_called()
