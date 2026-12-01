from base64 import b64encode
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.favicons import FaviconCache, FaviconRequest, fetch_favicon, icon_path
from gtksnitch.preferences import write_settings


class FaviconTests(TestCase):
    def test_usage_counts_current_icons_and_measures_the_file(self):
        with TemporaryDirectory() as scratch:
            target = Path(scratch) / 'favicons.json'
            cache = FaviconCache(Mock(), target)
            self.addCleanup(cache.close)
            now = time()
            cache.store('cached.example', ('aWNvbg==', now + 60))
            cache.store('missing.example', ('', now + 60))
            cache.store('expired.example', ('aWNvbg==', now - 60))
            self.assertEqual(cache.usage(), (1, 0))
            cache.save()
            self.assertEqual(cache.usage(), (1, target.stat().st_size))
            cache.changed.assert_called_once_with(False)
            cache.clear()
            self.assertEqual(cache.usage(), (0, 0))

    def test_lowering_limit_keeps_the_most_recently_used_icons(self):
        with TemporaryDirectory() as scratch:
            target = Path(scratch) / 'favicons.json'
            cache = FaviconCache(Mock(), target)
            self.addCleanup(cache.close)
            record = ('aWNvbg==', time() + 60)
            for host in ('recent.example', 'oldest.example', 'newest.example'):
                cache.store(host, record)
            cache.lookup('oldest.example', '1.1.1.1')
            cache.lookup('newest.example', '1.1.1.1')
            cache.lookup('recent.example', '1.1.1.1')
            cache.save()

            expected = {'newest.example': record, 'recent.example': record}
            limit = len(json.dumps(expected))
            cache.set_max_bytes(limit)
            self.assertEqual(tuple(cache.records), tuple(expected))
            self.assertEqual(cache.usage(), (2, limit))
            self.assertEqual(target.read_text(), json.dumps(expected))
            self.assertNotIn('oldest.example', cache.icons)
            with patch.object(cache.worker, 'submit') as submit:
                self.assertIsNone(cache.lookup('oldest.example', '1.1.1.1'))
                submit.assert_not_called()

    def test_new_download_stays_within_the_cache_limit(self):
        with TemporaryDirectory() as scratch:
            target = Path(scratch) / 'favicons.json'
            cache = FaviconCache(Mock(), target)
            self.addCleanup(cache.close)
            cache.set_max_bytes(200)
            png = b'\x89PNG\r\n\x1a\n' + bytes(92)
            cache.store('cached.example', (b64encode(png).decode(), time() + 60))
            future = Mock(result=Mock(return_value=png))
            cache.pending['download.example'] = FaviconRequest(), future

            cache.complete('download.example', future)
            self.assertEqual(tuple(cache.records), ('download.example',))
            cache.close()
            self.assertLessEqual(target.stat().st_size, 200)
            self.assertEqual(cache.usage()[0], 1)

    def test_icon_larger_than_limit_does_not_evict_cached_icons(self):
        with TemporaryDirectory() as scratch:
            cache = FaviconCache(Mock(), Path(scratch) / 'favicons.json')
            self.addCleanup(cache.close)
            cache.set_max_bytes(1_000)
            cache.store('cached.example', ('aWNvbg==', time() + 60))
            future = Mock(result=Mock(return_value=bytes(1_000)))
            cache.pending['too-big.example'] = FaviconRequest(), future
            cache.complete('too-big.example', future)

            self.assertEqual(cache.usage()[0], 1)
            self.assertIsNotNone(cache.lookup('cached.example', '1.1.1.1', fetch=False))
            with patch.object(cache.worker, 'submit') as submit:
                self.assertIsNone(cache.lookup('too-big.example', '1.1.1.1'))
                submit.assert_not_called()

    def test_icon_links_and_redirects_stay_on_the_same_https_host(self):
        self.assertEqual(icon_path('site.example', '/docs/', '../icon.svg?color=blue'), '/icon.svg?color=blue')
        self.assertEqual(icon_path('site.example', '/', 'https://site.example:443/icon.png'), '/icon.png')
        for target in ('//other.example/icon.png', 'http://site.example/icon.png',
                       'https://site.example:8443/icon.png', 'https://a@site.example/icon.png'):
            self.assertIsNone(icon_path('site.example', '/', target))

    def test_private_addresses_are_rejected_before_any_request(self):
        with patch('gtksnitch.favicons.get_https') as request:
            for address in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', '::ffff:192.168.1.3'):
                self.assertIsNone(fetch_favicon('site.example', address))
            request.assert_not_called()

    def test_homepage_finds_declared_icon_and_skips_other_hosts(self):
        replies = [(None, '/favicon.ico'),
                   (b'<link rel="icon" href="//other.example/icon.png"><link rel="icon" href="/mark.svg">', '/'),
                   (b'icon', '/mark.svg')]
        with (patch('gtksnitch.favicons.get_https', side_effect=replies) as request,
              patch('gtksnitch.favicons.decode_icon', side_effect=(None, b'png'))):
            self.assertEqual(fetch_favicon('site.example', '1.1.1.1'), b'png')
        self.assertEqual([call.args[2] for call in request.call_args_list], ['/favicon.ico', '/', '/mark.svg'])

    def test_cache_survives_reopening(self):
        with TemporaryDirectory() as scratch:
            target = Path(scratch) / 'favicons.json'
            png = b'\x89PNG\r\n\x1a\n' + b'\x00' * 8 + (32).to_bytes(4) * 2
            saved = FaviconCache(Mock(), target)
            for host, data in (('site.example', png), ('missing.example', None)):
                future = Mock(result=Mock(return_value=data))
                saved.pending[host] = FaviconRequest(), future
                saved.complete(host, future)
            saved.close()
            reopened = FaviconCache(Mock(), target, enabled=False)
            self.addCleanup(reopened.close)
            self.assertEqual(reopened.lookup('site.example', '1.1.1.1').get_bytes().get_data(), png)
            self.assertIsNone(reopened.lookup('missing.example', '1.1.1.1'))
            self.assertFalse(reopened.pending)

    def test_large_custom_limit_keeps_icons_when_reopening(self):
        with TemporaryDirectory() as scratch:
            target = Path(scratch) / 'favicons.json'
            png = b'\x89PNG\r\n\x1a\n' + bytes(8184)
            record = (b64encode(png).decode(), time() + 60)
            write_settings(target, {f'site-{index}.example': record for index in range(400)})
            original_size = target.stat().st_size
            self.assertGreater(original_size, 4 * 1024 * 1024)

            cache = FaviconCache(Mock(), target, enabled=False)
            self.addCleanup(cache.close)
            cache.set_max_bytes(5_000_000)
            self.assertEqual(cache.usage(), (400, original_size))
            self.assertEqual(cache.lookup('site-0.example', '1.1.1.1').get_bytes().get_data(), png)

    def test_disable_cancels_active_socket_and_rejects_late_completion(self):
        with TemporaryDirectory() as scratch:
            cache = FaviconCache(Mock(), Path(scratch) / 'favicons.json')
            self.addCleanup(cache.close)
            future = Mock(result=Mock(return_value=b'unexpected icon'))
            request = FaviconRequest()
            peer = Mock()
            request.attach(peer)
            cache.pending['site.example'] = request, future

            cache.set_enabled(False)
            self.assertTrue(request.cancelled.is_set())
            peer.shutdown.assert_called_once()
            peer.close.assert_called_once()
            future.cancel.assert_called_once()
            with self.assertRaises(OSError):
                request.attach(Mock())

            replacement = Mock()
            cache.set_enabled(True)
            cache.pending['site.example'] = FaviconRequest(), replacement
            cache.complete('site.example', future)
            self.assertIs(cache.pending['site.example'][1], replacement)
            self.assertNotIn('site.example', cache.records)

    def test_disabled_cache_does_not_queue_a_fetch(self):
        with TemporaryDirectory() as scratch:
            cache = FaviconCache(Mock(), Path(scratch) / 'favicons.json', enabled=False)
            self.addCleanup(cache.close)
            with patch.object(cache.worker, 'submit') as submit:
                self.assertIsNone(cache.lookup('site.example', '1.1.1.1'))
                submit.assert_not_called()

    def test_clearing_removes_saved_icons_and_ignores_late_downloads(self):
        with TemporaryDirectory() as scratch:
            target = Path(scratch) / 'favicons.json'
            target.write_text('{}')
            cache = FaviconCache(Mock(), target)
            self.addCleanup(cache.close)
            finished = Mock(result=Mock(return_value=b'png'))
            cache.pending['cached.example'] = FaviconRequest(), finished
            cache.complete('cached.example', finished)
            self.assertIsNotNone(cache.lookup('cached.example', '1.1.1.1'))
            self.assertTrue(cache.save_source)
            request, late = FaviconRequest(), Mock(result=Mock(return_value=b'late icon'))
            cache.pending['late.example'] = request, late

            cache.clear()
            self.assertTrue(cache.enabled)
            self.assertTrue(request.cancelled.is_set())
            late.cancel.assert_called_once()
            self.assertFalse(cache.save_source)
            self.assertFalse(cache.records)
            self.assertFalse(cache.icons)
            self.assertFalse(target.exists())
            cache.complete('late.example', late)
            cache.close()
            self.assertFalse(cache.records)
            self.assertFalse(target.exists())
