import gzip
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha1
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

from gtksnitch.filters import ConnectionFilters
from gtksnitch.geoip_download import NoGeoIPRedirect, read_geoip_release
from gtksnitch.live import parse_sockets
from gtksnitch.reference_data import (
    FILTER_SOURCES,
    classify_host,
    download_filter,
    install_geoip,
    parse_host_rules,
    refresh_domain_lists,
    update_reference_data,
)


class ReferenceDataTests(TestCase):
    def test_only_unconditional_hostname_rules_match(self):
        source = FILTER_SOURCES[0]
        rules = parse_host_rules([
            '||ad.example^',
            '@@||safe.ad.example^',
            '||other.example^$third-party',
            '||site.example/tracker.js',
            'site.example##.ads',
            '!#if ext_ublock',
            '||conditional.example^',
            '!#endif',
            '||bücher.example^',
        ])
        self.assertEqual(classify_host('sub.AD.Example.', [(source, rules)]), ((source.category, source.name),))
        self.assertEqual(classify_host('xn--bcher-kva.example', [(source, rules)]), ((source.category, source.name),))
        for name in ('safe.ad.example', 'notad.example', 'other.example', 'site.example', 'ad.example.evil',
                     'conditional.example'):
            self.assertEqual(classify_host(name, [(source, rules)]), ())

    def test_invalid_download_keeps_last_good_copy_and_reload_replaces_rules(self):
        source = FILTER_SOURCES[0]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / f'{source.key}.txt'
            target.write_text('||old.example^\n', encoding='utf-8')
            cache = {}
            cached = refresh_domain_lists(root, cache)
            self.assertTrue(classify_host('old.example', cached))
            with patch('gtksnitch.reference_data.open_download', return_value=BytesIO(b'<html>Oops</html>')):
                with self.assertRaises(ValueError):
                    download_filter(root, source)
            self.assertTrue(classify_host('old.example', refresh_domain_lists(root, cache)))
            with patch('gtksnitch.reference_data.open_download', return_value=BytesIO(b'||new.example^\n')):
                download_filter(root, source)
            cached = refresh_domain_lists(root, cache)
            self.assertTrue(classify_host('new.example', cached))
            self.assertFalse(classify_host('old.example', cached))

    def test_connection_category_is_filterable(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.1:5001 1.1.1.1:443')
        tagged = replace(row, domain_matches=(('ads', 'EasyList'), ('tracker', 'EasyPrivacy')))
        self.assertEqual(ConnectionFilters(category='ads').apply([row, tagged]), [tagged])
        self.assertEqual(ConnectionFilters(category='tracker').apply([row, tagged]), [tagged])
        self.assertEqual(ConnectionFilters(category='unclassified').apply([row, tagged]), [row])
        self.assertEqual(ConnectionFilters(query='category:tracker').apply([row, tagged]), [tagged])

        ads = replace(row, domain_matches=(('ads', 'EasyList'),))
        tracker = replace(row, domain_matches=(('tracker', 'EasyPrivacy'),))
        rows = [row, ads, tracker, tagged]
        self.assertEqual(ConnectionFilters(category='classified').apply(rows), [ads, tracker, tagged])
        self.assertEqual(ConnectionFilters(query='category:classified').apply(rows), [ads, tracker, tagged])
        self.assertEqual(ConnectionFilters(query='-category:classified').apply(rows), [row])

    def test_geoip_rejects_an_invalid_candidate_before_replacement(self):
        now = datetime(2026, 11, 15, tzinfo=UTC).timestamp()
        build = int(datetime(2026, 11, 1, tzinfo=UTC).timestamp())
        with TemporaryDirectory() as directory:
            target = Path(directory) / 'city.mmdb'
            target.write_bytes(b'previous')
            metadata = SimpleNamespace(database_type='DBIP-City-Lite', build_epoch=build)
            library = self.geoip_library(target, metadata, build)
            with patch.dict('sys.modules', {'maxminddb': library}), patch('gtksnitch.geoip_download.time', return_value=now):
                for candidate, edition, epoch, error in (
                    (b'mutated', 'DBIP-City-Lite', build, 'checksum'),
                    (b'candidate', 'DBIP-ASN-Lite', build, 'edition'),
                    (b'candidate', 'DBIP-City-Lite', build - 86_400, 'release'),
                    (b'candidate', 'DBIP-City-Lite', int(now) + 1, 'build'),
                ):
                    with self.subTest(error=error):
                        metadata.database_type, metadata.build_epoch = edition, epoch
                        with patch('gtksnitch.geoip_download.open_geoip_download', side_effect=(
                            BytesIO(self.release_page()), BytesIO(gzip.compress(candidate)),
                        )), self.assertRaisesRegex(ValueError, error):
                            install_geoip(target)
                        self.assertEqual(target.read_bytes(), b'previous')
                metadata.build_epoch = build
                with patch('gtksnitch.geoip_download.open_geoip_download', side_effect=(
                    BytesIO(self.release_page()), BytesIO(gzip.compress(b'candidate')),
                )):
                    self.assertEqual(install_geoip(target), ('2026-11', target))
                self.assertEqual(target.read_bytes(), b'candidate')

    @staticmethod
    def release_page(edition='city', month='2026-11', digest=None):
        digest = sha1(b'candidate').hexdigest() if digest is None else digest
        root = 'https://download.db-ip.com/free'
        return f"""
            <div class="card"><dl><dt>Format</dt><dd>CSV</dd>
                <dt>SHA1SUM</dt><dd>{'f' * 40}</dd></dl>
                <div><a href="{root}/dbip-{edition}-lite-{month}.csv.gz">Download</a></div>
            </div>
            <div class="card"><dl><dt>Format</dt><dd>MMDB</dd>
                <dt>SHA1SUM</dt><dd class="small">{digest}</dd></dl>
                <div><a href="{root}/dbip-{edition}-lite-{month}.mmdb.gz">Download</a></div>
            </div>
        """.encode()

    @staticmethod
    def geoip_library(target, incoming, installed):
        def open_database(path):
            reader = MagicMock()
            reader.__enter__.return_value.metadata.return_value = (
                SimpleNamespace(database_type='DBIP-City-Lite', build_epoch=installed) if path == target else incoming
            )
            reader.__enter__.return_value.get.return_value = {'location': {'latitude': 0, 'longitude': 0}}
            return reader

        return SimpleNamespace(open_database=open_database)

    def test_publisher_checksums_are_scoped_to_the_exact_mmdb_link(self):
        release = read_geoip_release(self.release_page(), 'city')
        self.assertEqual(release.month, '2026-11')
        self.assertEqual(release.digest, sha1(b'candidate').hexdigest())
        for page in (self.release_page('asn'), self.release_page(digest='invalid'),
                     self.release_page().replace(b'download.db-ip.com', b'download.example.net')):
            with self.assertRaises(ValueError):
                read_geoip_release(page, 'city')

    def test_geoip_rejects_redirects_from_the_publisher_urls(self):
        with self.assertRaisesRegex(ValueError, 'unexpected redirect'):
            NoGeoIPRedirect().redirect_request(
                None, None, 302, '', {}, 'https://download.example.net/dbip-city-lite-2026-11.mmdb.gz',
            )

    def test_a_recent_previous_release_is_only_used_when_requested(self):
        now = datetime(2026, 12, 1, tzinfo=UTC).timestamp()
        build = int(datetime(2026, 11, 1, tzinfo=UTC).timestamp())
        with TemporaryDirectory() as directory:
            target = Path(directory) / 'city.mmdb'
            metadata = SimpleNamespace(database_type='DBIP-City-Lite', build_epoch=build)
            library = self.geoip_library(target, metadata, 0)
            with patch.dict('sys.modules', {'maxminddb': library}), patch(
                'gtksnitch.geoip_download.time', return_value=now,
            ):
                with patch('gtksnitch.geoip_download.open_geoip_download',
                           return_value=BytesIO(self.release_page())) as download:
                    with self.assertRaisesRegex(ValueError, 'update window'):
                        install_geoip(target, allow_previous=False)
                    download.assert_called_once()
                    self.assertFalse(target.exists())
                with patch('gtksnitch.geoip_download.open_geoip_download', side_effect=(
                    BytesIO(self.release_page()), BytesIO(gzip.compress(b'candidate')),
                )):
                    self.assertEqual(install_geoip(target, allow_previous=True), ('2026-11', target))

    def test_earlier_build_of_same_month_does_not_replace_installed_database(self):
        now = datetime(2026, 11, 15, tzinfo=UTC).timestamp()
        build = int(datetime(2026, 11, 1, tzinfo=UTC).timestamp())
        with TemporaryDirectory() as directory:
            target = Path(directory) / 'city.mmdb'
            target.write_bytes(b'newer')
            metadata = SimpleNamespace(database_type='DBIP-City-Lite', build_epoch=build)
            library = self.geoip_library(target, metadata, build + 3600)
            with patch.dict('sys.modules', {'maxminddb': library}), patch(
                'gtksnitch.geoip_download.time', return_value=now,
            ), patch('gtksnitch.geoip_download.open_geoip_download', side_effect=(
                BytesIO(self.release_page()), BytesIO(gzip.compress(b'candidate')),
            )), self.assertRaisesRegex(ValueError, 'downgrade'):
                install_geoip(target)
            self.assertEqual(target.read_bytes(), b'newer')

    def test_automatic_refresh_checks_build_month_and_keeps_user_databases(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            city, asn = root / 'city.mmdb', root / 'my-asn.mmdb'
            city.write_bytes(b'last month')
            previous_month = datetime.now(UTC).replace(day=1) - timedelta(days=1)
            with (patch.dict(os.environ, {'GTK_SNITCH_GEOIP_DATABASE': '', 'GTK_SNITCH_ASN_DATABASE': str(asn)}),
                  patch('gtksnitch.reference_data.database_path', return_value=city),
                  patch('gtksnitch.reference_data.domain_list_directory', return_value=root),
                  patch('gtksnitch.reference_data.installed_geoip_build', return_value=previous_month.timestamp()),
                  patch('gtksnitch.reference_data.download_filter') as download,
                  patch('gtksnitch.reference_data.install_geoip') as install):
                (root / f'{FILTER_SOURCES[0].key}.txt').write_text('||ad.example^', encoding='utf-8')
                update_reference_data(Event())
                self.assertEqual([call.args[1] for call in download.call_args_list], list(FILTER_SOURCES[1:]))
                install.assert_called_once_with(city, asn=False, allow_previous=False)

    def test_damaged_current_database_is_downloaded_again(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            city, asn = root / 'city.mmdb', root / 'asn.mmdb'
            with (patch.dict(os.environ, {'GTK_SNITCH_GEOIP_DATABASE': '', 'GTK_SNITCH_ASN_DATABASE': ''}),
                  patch('gtksnitch.reference_data.database_path', return_value=city),
                  patch('gtksnitch.reference_data.asn_database_path', return_value=asn),
                  patch('gtksnitch.reference_data.load_filter_sources', return_value=()),
                  patch('gtksnitch.reference_data.installed_geoip_build', return_value=datetime.now(UTC).timestamp()),
                  patch('gtksnitch.reference_data.install_geoip') as install):
                update_reference_data(Event())
                install.assert_not_called()
                update_reference_data(Event(), damaged={city})
                install.assert_called_once_with(city, asn=False, allow_previous=True)
