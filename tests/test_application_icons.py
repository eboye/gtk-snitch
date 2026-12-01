from pathlib import Path
from unittest import TestCase

from gtksnitch.application_icons import ApplicationIcons


class ApplicationIconTests(TestCase):
    def setUp(self):
        self.catalog = ApplicationIcons([
            ('firefox', 'Firefox Developer Edition', 'firefox', 'firefox-dev', [], '/opt/firefox/icon.png'),
            ('com.t3tools.T3Code', 'T3 Code', 't3code', 't3code', ['t3code'], ''),
            ('com.spotify.Client', 'Spotify', '', 'spotify', ['com.spotify.Client'], ''),
            ('org.example.Player', 'Player', 'unique-player', '', ['custom-player'], ''),
            ('org.example.Other', 'Player', 'other-player', '', ['other-app'], ''),
        ])

    def test_desktop_scope_identifies_a_helper_without_a_direct_match(self):
        candidates = self.catalog.candidates('utility-worker', desktop_ids=('com.spotify.Client',))
        self.assertEqual(candidates[0], ('theme', 'com.spotify.Client'))
        self.assertEqual(self.catalog.candidates('utility-worker', desktop_ids=('firefox', 'com.spotify.Client')), ())

    def test_browser_can_use_its_desktop_file_or_theme_fallback(self):
        candidates = self.catalog.candidates('Firefox', ['/opt/firefox/firefox-bin'])
        self.assertIn(('file', '/opt/firefox/icon.png'), candidates)
        self.assertIn(('theme', 'firefox'), candidates)

    def test_launched_apps_use_their_own_icon_inside_another_app_scope(self):
        scope = ('com.t3tools.T3Code',)
        for process, executables in (('Firefox', ()), ('worker', ('/opt/firefox/firefox-bin',))):
            with self.subTest(process=process):
                candidates = self.catalog.candidates(process, executables, scope)
                self.assertEqual(candidates, self.catalog.candidates(process, executables))
                self.assertIn(('theme', 'firefox'), candidates)
        self.assertEqual(self.catalog.candidates('worker', desktop_ids=scope)[0], ('theme', 't3code'))

    def test_verified_binary_can_resolve_an_ambiguous_display_name(self):
        self.assertEqual(self.catalog.candidates('Player'), ())
        self.assertEqual(self.catalog.candidates('Player', ['/usr/bin/unique-player'])[0], ('theme', 'custom-player'))
        self.assertEqual(self.catalog.candidates('not-firefox', ['/usr/bin/python']), ())

    def test_flatpak_metadata_can_offer_an_export_after_the_theme(self):
        catalog = ApplicationIcons([
            ('io.github.eboye.Chippy', 'Chippy', '', '', ['io.github.eboye.Chippy'], ''),
        ])
        candidates = catalog.candidates('chippy', ('/usr/bin/python3.14',), ('io.github.eboye.Chippy',))
        self.assertEqual(candidates[0], ('theme', 'io.github.eboye.Chippy'))
        self.assertEqual(candidates[-1], ('export', 'io.github.eboye.Chippy'))

    def test_new_flatpak_scope_can_be_resolved_without_catalogue_refresh(self):
        candidates = self.catalog.candidates('new-worker', desktop_ids=('org.example.New-App',))
        self.assertIn(('export', 'org.example.New-App'), candidates)

    def test_daemon_and_service_names_use_the_nordvpn_icon(self):
        self.assertEqual(self.catalog.candidates('nordvpnd')[0], ('theme', 'nordvpn'))
        self.assertEqual(self.catalog.candidates('nordvpnd.service')[0], ('theme', 'nordvpn'))
        self.assertEqual(
            self.catalog.candidates('worker', desktop_ids=('nordvpnd.service',))[0], ('theme', 'nordvpn'),
        )

    def test_runtime_logos_cover_versioned_processes_and_npm_node_launches(self):
        for name, executable, asset in (
            ('python3.13', '/opt/python3.13/bin/python3.13', 'python.svg'),
            ('php-fpm8.4', '/usr/bin/php-fpm8.4', 'php.svg'),
            ('php8.3-fpm', '/usr/bin/php8.3-fpm', 'php.svg'),
            ('npm run dev', '/usr/bin/node', 'npm.svg'),
            ('node', '/usr/bin/node', 'node-js.svg'),
        ):
            with self.subTest(name=name):
                candidates = self.catalog.candidates(name, (executable,), ('com.t3tools.T3Code',))
                icons = [Path(value) for kind, value in candidates if kind == 'file']
                self.assertEqual([icon.name for icon in icons], [asset])
                self.assertTrue(icons[0].is_file())
                self.assertNotIn(('theme', 't3code'), candidates)
