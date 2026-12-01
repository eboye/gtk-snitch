import sys
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from urllib.parse import parse_qs, urlsplit

import gi

gi.require_version('GioUnix', '2.0')
from gi.repository import GioUnix

from gtksnitch.connection_explanations import (
    connection_research,
    explain_connection,
    local_desktop_metadata,
)
from gtksnitch.connections import (
    UNKNOWN_PROCESS,
    Connection,
    ProcessAncestor,
    ProcessOwner,
)


class ConnectionExplanationTests(TestCase):
    def setUp(self):
        self.connection = Connection(
            'a', 'Example', '', '2001:db8::1', 443, 'TCP', None, '', '',
            state='Connected', direction='outgoing',
        )
        self.owner = ProcessOwner('110', 'Example', executable=str(Path('/bin/true').resolve()),
                                  ancestors=(ProcessAncestor('30', 'Launcher', '/usr/bin/launcher'),))

    def test_observed_hostname_and_parent_remain_distinct_from_dns_clues(self):
        connection = replace(
            self.connection, observed_host='api.example.test', host='cdn.example.test', owner_source='proc',
            owners=(self.owner,), organization='Some CDN', domain_matches=(('tracker', 'Tracker list'),),
        )
        explanation = explain_connection(connection)
        recorded, clues = dict(explanation.recorded), dict(explanation.clues)
        self.assertEqual(recorded['Peer endpoint'], '[2001:db8::1]:443')
        self.assertEqual(recorded['OpenSnitch-reported hostname'], 'api.example.test')
        self.assertEqual(recorded['Parent process'], 'Launcher (PID 30)\n/usr/bin/launcher')
        self.assertEqual(clues['Reverse DNS'], 'cdn.example.test')
        self.assertEqual(clues['Network provider'], 'Some CDN')
        self.assertEqual(clues['Domain list matches'], 'Tracker · Tracker list')
        self.assertNotIn('Reverse DNS', recorded)

    def test_open_snitch_verdict_is_recorded_without_guessing_direction(self):
        connection = replace(
            self.connection, owner_source='opensnitch', observed_verdict='reject',
            observed_rule='example.reject', direction='unknown', owners=(self.owner,),
        )
        recorded = dict(explain_connection(connection).recorded)
        self.assertEqual(recorded['OpenSnitch verdict'], 'Rejected · example.reject')
        self.assertIn('OpenSnitch-reported process', recorded)
        self.assertNotIn('Direction', recorded)

    def test_historical_owner_and_service_guess_are_only_clues(self):
        connection = replace(
            self.connection, owner_source='previous', owners=(self.owner,), service='Flathub',
            service_host='dl.flathub.org',
        )
        explanation = explain_connection(connection)
        self.assertNotIn('Socket owner', dict(explanation.recorded))
        self.assertIn('Last known socket owner', dict(explanation.clues))
        self.assertEqual(dict(explanation.clues)['Likely service'], 'Flathub · dl.flathub.org')

    def test_socket_creator_is_distinguished_from_the_socket_owner(self):
        creator = replace(self.connection, owner_source='udp-socket-create', owners=(self.owner,))
        explanation = explain_connection(creator)
        self.assertNotIn('Socket owner', dict(explanation.recorded))
        self.assertIn('Socket creator', dict(explanation.recorded))
        self.assertIn('Sender attribution', dict(explanation.clues))

    def test_missing_peer_and_app_do_not_produce_a_fake_endpoint_or_app(self):
        peerless = replace(self.connection, ip='', port=0, app=UNKNOWN_PROCESS, direction='unknown',
                           state='', uid=1000)
        explanation = explain_connection(peerless)
        self.assertNotIn('Peer endpoint', dict(explanation.recorded))
        self.assertNotIn('Application', dict(explanation.recorded))
        self.assertEqual(dict(explanation.recorded)['Socket UID'], '1000')

    def desktop(self, directory, name, command='/bin/true', declarations=None):
        desktop = Path(directory) / f'{name}.desktop'
        if declarations is None:
            declarations = 'X-GTKSnitch-Network-Purposes=api.example.test=Synchronize account settings;\n'
        desktop.write_text(
            f'[Desktop Entry]\nType=Application\nName={name}\nExec={command}\n'
            f'Comment=Example app description\n{declarations}',
            encoding='utf-8',
        )
        return GioUnix.DesktopAppInfo.new_from_filename(str(desktop))

    def test_local_metadata_requires_one_matching_executable(self):
        connection = replace(self.connection, owner_source='proc', owners=(self.owner,))
        with TemporaryDirectory() as directory:
            match = self.desktop(directory, 'Example')
            unrelated = self.desktop(directory, 'Other', '/bin/false')
            ambiguous = self.desktop(directory, 'Different app with the same binary')
            metadata = local_desktop_metadata(connection, (match, unrelated))
            self.assertEqual(metadata.description, 'Example app description')
            self.assertIsNone(local_desktop_metadata(connection, (match, ambiguous)))
            self.assertIsNone(local_desktop_metadata(replace(connection, owner_source='previous'), (match,)))

    def test_declared_purpose_matches_observed_hostname_only(self):
        connection = replace(self.connection, owner_source='proc', owners=(self.owner,),
                             host='api.example.test', service_host='api.example.test')
        with TemporaryDirectory() as directory:
            entries = (self.desktop(directory, 'Example'),)
            self.assertFalse(local_desktop_metadata(connection, entries).purpose)
            self.assertFalse(local_desktop_metadata(
                replace(connection, observed_host='child.api.example.test'), entries,
            ).purpose)
            confirmed = replace(connection, observed_host='api.example.test')
            self.assertEqual(local_desktop_metadata(confirmed, entries).purpose, 'Synchronize account settings')

    def test_a_shared_runtime_executable_cannot_identify_the_desktop_app(self):
        runtime = str(Path(sys.executable).resolve())
        connection = replace(self.connection, owner_source='proc',
                             owners=(replace(self.owner, executable=runtime),))
        with TemporaryDirectory() as directory:
            app = self.desktop(directory, 'An app using Python', runtime)
            self.assertIsNone(local_desktop_metadata(connection, (app,)))

    def test_declared_purpose_and_blocking_effect_use_the_most_specific_selector(self):
        connection = replace(self.connection, owner_source='proc', owners=(self.owner,),
                             observed_host='api.v2.example.test')
        entries = ('X-GTKSnitch-Network-Purposes=*.example.test=General traffic;'
                   '*.v2.example.test=Versioned API;api.v2.example.test=Account traffic;'
                   'api.v2.example.test:443/tcp=Synchronize settings;\n'
                   'X-GTKSnitch-Network-Block-Consequences=api.v2.example.test:443/tcp=Sync stops;\n')
        with TemporaryDirectory() as directory:
            apps = (self.desktop(directory, 'Example', declarations=entries),)
            data = local_desktop_metadata(connection, apps)
            self.assertEqual(data.purpose, 'Synchronize settings')
            self.assertEqual(data.block_consequences, 'Sync stops')
            self.assertEqual(local_desktop_metadata(replace(connection, protocol='UDP'), apps).purpose,
                             'Account traffic')
            self.assertEqual(local_desktop_metadata(replace(connection, observed_host='auth.v2.example.test'),
                                                    apps).purpose, 'Versioned API')
            self.assertFalse(local_desktop_metadata(replace(connection, direction='incoming'), apps).purpose)

    def test_ipv6_and_wildcard_selectors_match_only_recorded_endpoints(self):
        connection = replace(self.connection, owner_source='proc', owners=(self.owner,))
        entries = ('X-GTKSnitch-Network-Purposes=[2001:db8::1]:443/tcp=Metrics;'
                   '*.example.test=General traffic;\n')
        with TemporaryDirectory() as directory:
            apps = (self.desktop(directory, 'Example', declarations=entries),)
            self.assertEqual(local_desktop_metadata(connection, apps).purpose, 'Metrics')
            with_other_ip = replace(connection, ip='2001:db8::2', host='api.example.test',
                                    service_host='api.example.test')
            self.assertFalse(local_desktop_metadata(with_other_ip, apps).purpose)
            self.assertFalse(local_desktop_metadata(replace(with_other_ip, observed_host='example.test'), apps).purpose)
            self.assertEqual(local_desktop_metadata(
                replace(with_other_ip, observed_host='api.example.test'), apps).purpose, 'General traffic')

    def test_conflicting_best_declarations_do_not_fall_back_to_a_broader_claim(self):
        connection = replace(self.connection, owner_source='proc', owners=(self.owner,), observed_host='api.example.test')
        entries = ('X-GTKSnitch-Network-Purposes=*.example.test=General traffic;'
                   'api.example.test=Account sync;api.example.test=Updates;\n')
        with TemporaryDirectory() as directory:
            app = self.desktop(directory, 'Example', declarations=entries)
            self.assertFalse(local_desktop_metadata(connection, (app,)).purpose)

    def test_research_preview_contains_only_the_selected_public_identifier(self):
        connection = replace(self.connection, ip='1.1.1.1', observed_host='private-id.api.example.co.uk',
                             app='Local Application', port=8443, local_endpoint='192.168.1.7:55000',
                             pid='12345', owners=(self.owner,), organization='Inferred Org')
        domain, address = connection_research(connection)
        self.assertEqual(domain.identifier, 'example.co.uk')
        self.assertEqual(address.identifier, '1.1.1.1')
        for request in (domain, address):
            uri = urlsplit(request.url)
            self.assertEqual((uri.scheme, uri.netloc, uri.path), ('https', 'duckduckgo.com', '/'))
            self.assertEqual(parse_qs(uri.query), {'q': [request.query]})
            for private in ('private-id', 'Inferred Org', '192.168.1.7', 'Local Application', '8443', '12345'):
                self.assertNotIn(private, request.query)
        self.assertNotIn('1.1.1.1', domain.query)
        self.assertNotIn('example.co.uk', address.query)

    def test_research_omits_local_peers_and_special_names(self):
        for address in ('', '192.168.1.12', '::1', '224.0.0.1', '2001:db8::1'):
            self.assertEqual(connection_research(replace(self.connection, ip=address, host='example.com')), ())
        local = replace(self.connection, ip='1.1.1.1', local=True, observed_host='api.example.com')
        self.assertEqual(connection_research(local), ())
        for hostname in ('sub.home.arpa', 'service.onion', 'private.example', 'myhost.local'):
            public_ip = replace(self.connection, ip='1.1.1.1', observed_host=hostname)
            self.assertEqual([request.identifier for request in connection_research(public_ip)], ['1.1.1.1'])
