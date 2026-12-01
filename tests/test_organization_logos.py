from pathlib import Path
from unittest import TestCase

from gi.repository import Gio

from gtksnitch.organization_logos import destination_logo, organization_logo


class OrganizationLogoTests(TestCase):
    def test_database_names_resolve_to_bundled_logos(self):
        for organization, brand in (
            ('Cloudflare, Inc.', 'cloudflare'),
            ('CLOUDFLARENET', 'cloudflare'),
            (' Google LLC ', 'google'),
            ('Amazon.com, Inc.', 'amazon'),
            ('Amazon Web Services, Inc.', 'aws'),
            ('Microsoft Corporation', 'microsoft'),
            ('Facebook, Inc.', 'facebook'),
            ('Meta Platforms, Inc.', 'meta'),
            ('GitHub, Inc.', 'github'),
            ('Fastly, Inc.', 'fastly'),
            ('Zenlayer Inc', 'zenlayer'),
            ('Telegram Messenger Inc', 'telegram'),
            ('HAProxy Technologies, Inc.', 'haproxy'),
            ('NetActuate, Inc', 'netactuate'),
            ('Oracle Corporation', 'oracle'),
            ('Hetzner Online GmbH', 'hetzner'),
            ('Akamai International B.V.', 'akamai'),
            ('DigitalOcean, LLC', 'digitalocean'),
            ('OVH SAS', 'ovh'),
            ('Kancelarija za informacione tehnologije i elektronsku upravu', 'ite-serbia'),
        ):
            with self.subTest(organization=organization):
                file = organization_logo(organization).get_file()
                self.assertEqual(Path(file.get_basename()).stem, brand)
                self.assertTrue(file.query_exists())

    def test_catalogue_matches_names_without_custom_aliases(self):
        for organization in ('Dropbox Inc.', 'Netflix, Inc.', 'Scaleway SAS', 'Apple Inc.'):
            with self.subTest(organization=organization):
                logo = organization_logo(organization)
                self.assertIsInstance(logo, Gio.BytesIcon)
                self.assertIn(b'<path', logo.get_bytes().get_data())

    def test_unmatched_operators_get_initials_without_borrowing_a_brand(self):
        for organization, initials in (('Cloudflare Reseller Inc.', 'CR'), ('My Google LLC', 'MG'),
                                       ('North Example GmbH', 'NE'), ('Северна Мрежа', 'СМ')):
            with self.subTest(organization=organization):
                logo = organization_logo(organization)
                self.assertIsInstance(logo, Gio.BytesIcon)
                self.assertIn(f'>{initials}</text>'.encode(), logo.get_bytes().get_data())
        self.assertIsNone(organization_logo(''))
        self.assertIsNone(organization_logo('  '))

    def test_destination_logos_match_published_domains_and_subdomains(self):
        self.assertEqual(destination_logo('api.github.com.'), organization_logo('GitHub'))
        self.assertEqual(destination_logo('dl.flathub.org'), organization_logo('Flathub'))
        self.assertEqual(destination_logo('media.dropbox.com'), organization_logo('Dropbox'))
        self.assertEqual(destination_logo('docs.gtk.org').get_file().get_basename(), 'gtk.svg')

    def test_unrelated_domains_cannot_inherit_a_brand(self):
        for host in ('github.com.example.net', 'notgithub.com', 'example.github.io', 'invalid .github.com', '1.1.1.1', ''):
            with self.subTest(host=host):
                self.assertIsNone(destination_logo(host))
        self.assertIsInstance(destination_logo('unlisted.example', fallback=True), Gio.ThemedIcon)
