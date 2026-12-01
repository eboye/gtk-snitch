import socket
from copy import deepcopy
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.encrypted_dns import (
    EncryptedDNS,
    direct_dns_rules,
    resolver_socket_table_matches,
)
from gtksnitch.firewall import FirewallError, FirewallRules
from gtksnitch.managed_controls import ManagedControls


def server(ip, server_name=''):
    return [socket.AF_INET, [int(part) for part in ip.split('.')], 0, server_name]


def link(index, ip, domains=()):
    return {'index': index, 'dns': [server(ip)], 'domains': list(domains), 'tls': 'no',
            'scopes': 1, 'server': server(ip)}


class FakeResolved:
    def __init__(self):
        self.links = {
            'wlan0': link(3, '192.168.1.1'),
            'tun0': link(4, '10.0.0.53', [['vpn.example', True]]),
        }
        self.calls = []
        self.fail_on = None
        self.require_interaction = False

    def snapshot(self, include=()):
        return {'links': deepcopy(self.links), 'global_domains': [], 'mode': 'stub', 'stub_listener': 'yes',
                'stub_nameservers': frozenset({'127.0.0.53'}), 'stub_sockets_ready': True}

    def set_link(self, name, index, field, value, *, authenticated=True):
        if self.require_interaction and not authenticated:
            raise OSError('Authorization required')
        assert self.links[name]['index'] == index
        self.calls.append((name, field, value))
        if (name, field) == self.fail_on:
            self.fail_on = None
            raise OSError('Authorization failed')
        self.links[name][field] = deepcopy(value)

    def lookup(self, name):
        self.calls.append(('lookup', name))
        return ['tun0'] if name.endswith('.lan.example') else ['wlan0']


class EncryptedDNSTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name) / 'dns.json'
        self.backend = FakeResolved()
        self.dns = EncryptedDNS(self.backend, self.state)
        self.config = {'interface': 'wlan0', 'primary': 'cloudflare', 'fallback': 'quad9',
                       'allow_plaintext': False, 'exceptions': {'lan.example': 'tun0'}}

    def test_read_has_no_dns_side_effects_and_defaults_to_system_resolver(self):
        settings = self.dns.read_dns_settings()
        self.assertTrue(settings['available'])
        self.assertIsNone(settings['settings'])
        self.assertFalse(settings['active'])
        self.assertEqual(self.backend.calls, [])

    def test_dns_profile_overrides_restore_system_dns_and_keep_the_direct_filter(self):
        firewall = FirewallRules(path=self.state.with_name('rules.json'))
        office = firewall.create_profile('Office')
        dns = EncryptedDNS(self.backend, self.state, profile_policy=firewall.read_policy)
        firewall.profile_dns = dns
        dns.configure_dns(self.config)
        self.backend.calls.clear()
        dns.configure_profile_dns(office, 'system', None)
        self.assertEqual(self.backend.calls, [])
        with patch('gtksnitch.encrypted_dns.run_nft'):
            dns.configure_direct_dns(True)
        firewall.set_active_profile(office)
        report = dns.read_dns_settings()
        self.assertIsNone(report['settings'])
        self.assertEqual(report['direct_dns'], 'enabled')
        self.assertFalse(report['profile_dns']['needs_apply'])
        firewall.set_active_profile('')
        self.assertIn(['lan.example', True], self.backend.links['tun0']['domains'])
        self.assertEqual(dns.read_dns_settings()['settings'], self.config)

    def test_profile_dns_can_wait_for_manual_authorization_without_losing_its_settings(self):
        firewall = FirewallRules(path=self.state.with_name('rules.json'))
        office = firewall.create_profile('Office')
        dns = EncryptedDNS(self.backend, self.state, profile_policy=firewall.read_policy)
        dns.configure_profile_dns(office, 'custom', self.config)
        firewall.set_active_profile(office)
        self.backend.require_interaction = True
        dns.sync_profile_dns(authenticated=False)
        report = dns.read_dns_settings()
        self.assertIsNone(report['settings'])
        self.assertTrue(report['profile_dns']['needs_apply'])
        self.assertIn('Authorization required', report['profile_dns']['error'])
        self.assertTrue(dns.sync_profile_dns(authenticated=True)['active'])

    def test_wifi_switch_leaves_dns_pending_if_background_authorization_is_denied(self):
        firewall = FirewallRules(path=self.state.with_name('rules.json'))
        office = firewall.create_profile('Office')
        firewall.configure_wifi_profiles(True, office, {})
        dns = EncryptedDNS(self.backend, self.state, profile_policy=firewall.read_policy)
        firewall.profile_dns = dns
        dns.configure_profile_dns(office, 'custom', self.config)
        self.backend.require_interaction = True
        result = firewall.synchronize_wifi_profile('', firewall.read_policy().wifi)
        self.assertTrue(result.complete)
        self.assertEqual(firewall.read_policy().active_profile, office)
        self.assertEqual(self.backend.calls, [])
        report = dns.read_dns_settings()
        self.assertTrue(report['profile_dns']['needs_apply'])
        self.assertIn('Authorization required', report['profile_dns']['error'])

    def test_profile_dns_report_keeps_system_restore_available_when_preferences_are_invalid(self):
        firewall = FirewallRules(path=self.state.with_name('rules.json'))
        dns = EncryptedDNS(self.backend, self.state, profile_policy=firewall.read_policy)
        dns.configure_profile_dns('', 'custom', self.config)
        dns.profiles_path.write_text('{"default": false, "overrides": {}}')
        report = dns.read_dns_settings()
        self.assertTrue(report['active'])
        self.assertIn('invalid', report['profile_error'])
        self.assertFalse(dns.configure_dns(None)['managed'])

    def test_direct_dns_can_be_restored_without_resolved_running(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            enabled = self.dns.configure_direct_dns(True)
            self.assertEqual(enabled['direct_dns'], 'enabled')
            self.assertTrue(enabled['managed'])
            self.assertEqual(self.backend.calls, [])
            self.assertIn('th dport 53', nft.call_args.args[0])
            with patch.object(self.backend, 'snapshot', side_effect=OSError('resolved unavailable')):
                restored = EncryptedDNS(self.backend, self.state).configure_dns(None)
            self.assertEqual(restored['direct_dns'], '')
            self.assertFalse(restored['managed'])
            self.assertTrue(nft.call_args.args[0].startswith('destroy table inet gtksnitch_dns_'))
            self.assertNotIn('add table', nft.call_args.args[0])

    def test_direct_dns_rejects_non_stub_mode_and_managed_lock(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            with patch.object(self.backend, 'snapshot', return_value={'mode': 'foreign'}):
                with self.assertRaisesRegex(OSError, 'stub'):
                    self.dns.configure_direct_dns(True)
            with patch('gtksnitch.managed_controls.read_managed_controls',
                       return_value=ManagedControls(settings_locked=True)):
                with self.assertRaises(PermissionError):
                    self.dns.configure_direct_dns(True)
            nft.assert_not_called()

    def test_direct_dns_accepts_the_static_systemd_resolved_stub_file(self):
        snapshot = {**self.backend.snapshot(), 'mode': 'static'}
        with (patch.object(self.backend, 'snapshot', return_value=snapshot),
              patch('gtksnitch.encrypted_dns.binary', return_value='/usr/bin/tool'),
              patch('gtksnitch.encrypted_dns.run_nft') as nft):
            self.assertTrue(self.dns.read_dns_settings()['direct_dns_available'])
            status = self.dns.configure_direct_dns(True)
            self.assertEqual(status['direct_dns'], 'enabled')
            self.assertTrue(status['direct_dns_available'])
            self.assertEqual(status['direct_dns_issue'], '')
            nft.assert_called_once()

    def test_direct_dns_requires_the_stub_to_serve_tcp_and_udp(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            for mode in ('stub', 'static'):
                for listener in ('no', 'udp', 'tcp', ''):
                    with self.subTest(mode=mode, listener=listener):
                        snapshot = {**self.backend.snapshot(), 'mode': mode, 'stub_listener': listener}
                        with (patch.object(self.backend, 'snapshot', return_value=snapshot),
                              self.assertRaisesRegex(OSError, 'both UDP and TCP')):
                            self.dns.configure_direct_dns(True)
            nft.assert_not_called()

    def test_direct_dns_warns_when_the_stub_stops_serving_both_transports(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            self.dns.configure_direct_dns(True)
            snapshot = {**self.backend.snapshot(), 'stub_listener': 'tcp'}
            with patch.object(self.backend, 'snapshot', return_value=snapshot):
                status = self.dns.read_dns_settings()
                self.assertEqual(status['direct_dns'], 'enabled')
                self.assertIn('both UDP and TCP', status['direct_dns_issue'])
                self.assertFalse(status['direct_dns_available'])
                nft.assert_called_once()
                self.assertEqual(self.dns.configure_direct_dns(False)['direct_dns'], '')

    def test_direct_dns_checks_live_stub_even_when_both_transports_are_configured(self):
        snapshot = self.backend.snapshot()
        with (patch.object(self.backend, 'snapshot', return_value=snapshot),
              patch('gtksnitch.encrypted_dns.binary', return_value='/usr/bin/tool'),
              patch('gtksnitch.encrypted_dns.run_nft') as nft):
            self.dns.configure_direct_dns(True)
            for sockets_ready in (False, None):
                with self.subTest(sockets_ready=sockets_ready):
                    snapshot['stub_sockets_ready'] = sockets_ready
                    status = self.dns.read_dns_settings()
                    self.assertEqual(status['direct_dns'], 'enabled')
                    self.assertFalse(status['direct_dns_available'])
                    self.assertIn('live DNS listeners', status['direct_dns_issue'])
                    with self.assertRaisesRegex(OSError, 'live DNS listeners'):
                        self.dns.configure_direct_dns(True)
            nft.assert_called_once()
            self.assertEqual(self.dns.configure_direct_dns(False)['direct_dns'], '')
            status = self.dns.read_dns_settings()
            self.assertEqual(status['direct_dns_issue'], '')
            self.assertIn('live DNS listeners', status['direct_dns_unavailable_reason'])
            snapshot['stub_sockets_ready'] = True
            self.assertTrue(self.dns.read_dns_settings()['direct_dns_available'])

    def test_resolver_socket_inventory_requires_all_exact_listeners_under_the_bus_uid(self):
        def row(endpoint, state, uid):
            return f'0: {endpoint} 00000000:0000 {state} 0:0 0:0 0 {uid} 0 42'

        expected = {'3500007F:0035', '3600007F:0035'}
        for state in ('0A', '07'):
            with self.subTest(state=state):
                sockets = [row(endpoint, state, 977) for endpoint in sorted(expected)]
                self.assertTrue(resolver_socket_table_matches(sockets, expected, state, 977))
                self.assertFalse(resolver_socket_table_matches(sockets[:1], expected, state, 977))
                self.assertFalse(resolver_socket_table_matches(
                    [sockets[0], row('3600007F:0035', '01', 977)], expected, state, 977))
                self.assertFalse(resolver_socket_table_matches(
                    [*sockets, row('3600007F:0035', state, 0)], expected, state, 977))

    def test_direct_dns_rechecks_the_resolver_file_even_if_the_reported_mode_is_unchanged(self):
        for mode in ('stub', 'static'):
            with self.subTest(mode=mode):
                snapshot = {**self.backend.snapshot(), 'mode': mode}
                with (patch.object(self.backend, 'snapshot', return_value=snapshot),
                      patch('gtksnitch.encrypted_dns.binary', return_value='/usr/bin/tool'),
                      patch('gtksnitch.encrypted_dns.run_nft') as nft):
                    self.assertTrue(self.dns.configure_direct_dns(True)['direct_dns_available'])
                    snapshot['stub_nameservers'] = frozenset({'127.0.0.53', '10.44.0.53'})
                    status = self.dns.read_dns_settings()
                    self.assertEqual(status['direct_dns'], 'enabled')
                    self.assertIn('bypass the stub', status['direct_dns_issue'])
                    self.assertFalse(status['direct_dns_available'])
                    with self.assertRaisesRegex(OSError, 'nameserver'):
                        self.dns.configure_direct_dns(True)
                    nft.assert_called_once()
                    self.assertEqual(self.dns.configure_direct_dns(False)['direct_dns'], '')

    def test_direct_dns_requires_readable_resolver_contents_with_at_least_one_nameserver(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            for nameservers in (None, frozenset()):
                snapshot = {**self.backend.snapshot(), 'stub_nameservers': nameservers}
                with (patch.object(self.backend, 'snapshot', return_value=snapshot),
                      self.assertRaisesRegex(OSError, 'resolver file|nameserver')):
                    self.dns.configure_direct_dns(True)
            nft.assert_not_called()

    def test_direct_dns_reports_a_resolver_change_and_can_be_disabled(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            self.assertEqual(self.dns.configure_direct_dns(True)['direct_dns_issue'], '')
            with patch.object(self.backend, 'snapshot', return_value={'mode': 'foreign'}):
                status = self.dns.read_dns_settings()
                self.assertEqual(status['direct_dns'], 'enabled')
                self.assertIn('bypass the stub', status['direct_dns_issue'])
                self.assertFalse(status['direct_dns_available'])
                nft.assert_called_once()
                stopped = self.dns.configure_direct_dns(False)
                self.assertEqual((stopped['direct_dns'], stopped['direct_dns_issue']), ('', ''))
                self.assertNotIn('add table', nft.call_args.args[0])

    def test_direct_dns_reports_unknown_resolver_state_until_status_recovers(self):
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            self.dns.configure_direct_dns(True)
            with patch.object(self.backend, 'snapshot', side_effect=OSError('resolved unavailable')):
                status = self.dns.read_dns_settings()
                self.assertIn('verify the resolver', status['direct_dns_issue'])
                self.assertEqual(status['direct_dns'], 'enabled')
            self.assertEqual(self.dns.read_dns_settings()['direct_dns_issue'], '')
            nft.assert_called_once()

    def test_direct_dns_checks_the_original_port_after_destination_translation(self):
        stub, direct, redirected = direct_dns_rules(1000)
        self.assertIn('th dport 53 oifname "lo"', stub)
        self.assertTrue(stub.endswith('accept'))
        self.assertTrue(direct.endswith('th dport 53 reject'))
        self.assertEqual(redirected,
                         'meta skuid 1000 meta l4proto { 6, 17 } ct direction 0 '
                         'ct original proto-dst 53 reject')

    def test_verify_direct_dns_distinguishes_live_rules_from_the_saved_setting(self):
        redirected = ('meta skuid 1000 meta l4proto { 6, 17 } ct direction 0 '
                      'ct original proto-dst 53 reject')
        listing = '''table inet gtksnitch_dns_1000 {
            chain output {
                type filter hook output priority -5; policy accept;
                meta skuid 1000 meta l4proto { 6, 17 } th dport 53 oifname "lo" ip daddr { 127.0.0.53, 127.0.0.54 } accept
                meta skuid 1000 meta l4proto { 6, 17 } th dport 53 reject
                {redirected}
            }
        }
        '''.replace('{redirected}', redirected)
        with (patch('gtksnitch.encrypted_dns.os.getuid', return_value=1000),
              patch('gtksnitch.encrypted_dns.binary', return_value='/usr/bin/nft'),
              patch('gtksnitch.encrypted_dns.run_nft') as write,
              patch('gtksnitch.encrypted_dns.run_command') as command):
            self.assertTrue(self.dns.read_dns_settings()['direct_dns_check_available'])
            saved = self.dns.configure_direct_dns(True)
            original = self.state.read_bytes()
            self.assertEqual(saved.get('direct_dns_check'), '')
            command.assert_not_called()
            for result, expected in (
                (CompletedProcess([], 0, listing, ''), 'matched'),
                (CompletedProcess([], 1, '', 'Error: No such file or directory\n'
                                  'list table inet gtksnitch_dns_1000\n'), 'missing'),
                (CompletedProcess([], 0, listing.replace('53 reject', '53 accept'), ''), 'changed'),
                (CompletedProcess([], 0, listing.replace(redirected, ''), ''), 'changed'),
                (CompletedProcess([], 0, listing.replace('chain output', 'flags dormant\nchain output'), ''), 'changed'),
            ):
                with self.subTest(expected=expected):
                    command.return_value = result
                    checked = self.dns.verify_direct_dns()
                    self.assertEqual(checked['direct_dns_check'], expected)
                    self.assertEqual(checked['direct_dns'], 'enabled')
                    self.assertEqual(bool(checked['direct_dns_issue']), expected != 'matched')
            self.assertEqual(self.state.read_bytes(), original)
            write.assert_called_once()
            args = command.call_args.args[0]
            self.assertEqual(args[-4:], ['list', 'table', 'inet', 'gtksnitch_dns_1000'])

    def test_verify_and_remove_a_restored_table_when_direct_dns_is_off(self):
        uid = 1000
        table = 'gtksnitch_dns_1000'
        missing = CompletedProcess([], 1, '', f'Error: No such file or directory\nlist table inet {table}\n')
        restored = CompletedProcess([], 0, f'table inet {table} {{}}', '')
        with (patch('gtksnitch.encrypted_dns.os.getuid', return_value=uid),
              patch('gtksnitch.encrypted_dns.binary', return_value='/usr/bin/nft'),
              patch('gtksnitch.encrypted_dns.run_nft') as write,
              patch('gtksnitch.encrypted_dns.run_command', side_effect=(missing, restored, missing))):
            status = self.dns.verify_direct_dns()
            self.assertEqual((status['direct_dns'], status['direct_dns_check'], status['direct_dns_issue']),
                             ('', 'missing', ''))
            status = self.dns.verify_direct_dns()
            self.assertEqual(status['direct_dns'], '')
            self.assertEqual(status['direct_dns_check'], 'changed')
            self.assertIn('Remove Filter', status['direct_dns_issue'])
            write.assert_not_called()
            self.assertFalse(self.state.exists())

            with (patch('gtksnitch.managed_controls.read_managed_controls',
                        return_value=ManagedControls(settings_locked=True)),
                  self.assertRaises(PermissionError)):
                self.dns.configure_direct_dns(False)
            write.assert_not_called()

            # Removing the table only needs nftables, even if the VPN changed the resolver.
            with patch.object(self.backend, 'snapshot', side_effect=OSError('resolver unavailable')):
                status = self.dns.configure_direct_dns(False)
            self.assertEqual(status['direct_dns'], '')
            write.assert_called_once_with(f'destroy table inet {table}\n')
            self.assertEqual(self.dns.verify_direct_dns()['direct_dns_check'], 'missing')

    def test_verify_direct_dns_does_not_report_an_authorization_failure_as_a_missing_rule(self):
        with (patch('gtksnitch.encrypted_dns.binary', return_value='/usr/bin/nft'),
              patch('gtksnitch.encrypted_dns.run_nft'),
              patch('gtksnitch.encrypted_dns.run_command') as command):
            self.dns.configure_direct_dns(True)
            command.return_value = CompletedProcess([], 1, '', 'Error: Operation not permitted\n')
            with self.assertRaisesRegex(FirewallError, 'Operation not permitted'):
                self.dns.verify_direct_dns()
            self.assertEqual(self.dns.read_dns_settings()['direct_dns'], 'enabled')

    def test_failed_direct_dns_install_reports_previous_state(self):
        with patch('gtksnitch.encrypted_dns.run_nft', side_effect=FirewallError('Authorization denied')):
            with self.assertRaisesRegex(FirewallError, 'Authorization denied'):
                self.dns.configure_direct_dns(True)
        report = self.dns.read_dns_settings()
        self.assertEqual(report['direct_dns'], '')
        self.assertFalse(report['managed'])

    def test_interrupted_direct_dns_change_can_be_removed_after_restart(self):
        with (patch('gtksnitch.encrypted_dns.run_nft', side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt)):
            self.dns.configure_direct_dns(True)
        restarted = EncryptedDNS(self.backend, self.state)
        self.assertEqual(restarted.read_dns_settings()['direct_dns'], 'pending')
        with patch('gtksnitch.encrypted_dns.run_nft') as nft:
            self.assertFalse(restarted.configure_direct_dns(False)['managed'])
            nft.assert_called_once()

    def test_enable_sets_strict_tls_and_ordered_encrypted_fallback_then_restores(self):
        original = deepcopy(self.backend.links)
        result = self.dns.configure_dns(self.config)
        self.assertTrue(result['active'])
        managed = self.backend.links['wlan0']
        self.assertEqual(managed['tls'], 'yes')
        self.assertEqual(managed['domains'], [['.', True]])
        self.assertEqual(managed['dns'][0], server('1.1.1.1', 'one.one.one.one'))
        self.assertIn(server('9.9.9.9', 'dns.quad9.net'), managed['dns'])
        self.assertEqual(self.backend.links['tun0']['domains'], [['vpn.example', True], ['lan.example', True]])
        self.assertLess([call[:2] for call in self.backend.calls].index(('wlan0', 'tls')),
                        [call[:2] for call in self.backend.calls].index(('wlan0', 'dns')))
        self.assertFalse(EncryptedDNS(self.backend, self.state).configure_dns(None)['active'])
        self.assertEqual(self.backend.links, original)

    def test_configure_rejects_same_interface_and_root_conflicts_before_writing(self):
        match_on_public_link = {**self.config, 'exceptions': {'lan.example': 'wlan0'}}
        with self.assertRaisesRegex(ValueError, 'different interface'):
            self.dns.configure_dns(match_on_public_link)
        self.backend.links['tun0']['domains'].append(['.', True])
        with self.assertRaisesRegex(ValueError, 'all DNS'):
            self.dns.configure_dns(self.config)
        self.assertEqual(self.backend.calls, [])

    def test_status_explains_when_vpn_routes_prevent_encrypted_dns_before_apply(self):
        self.backend.links['tun0']['domains'].append(['.', True])
        report = self.dns.read_dns_settings()
        links = {link['name']: link for link in report['links']}
        self.assertIn('tun0 already routes all DNS queries', links['wlan0']['routing_issue'])
        self.assertIn('local DNS domains', links['tun0']['routing_issue'])
        self.assertEqual(self.backend.calls, [])

    def test_status_allows_reapplying_owned_dns_routes(self):
        self.dns.configure_dns(self.config)
        links = {link['name']: link for link in self.dns.read_dns_settings()['links']}
        self.assertEqual(links['wlan0']['routing_issue'], '')

    def test_exception_conflict_is_case_insensitive(self):
        self.backend.links['eth0'] = link(7, '192.168.9.1', [['LAN.Example', True]])
        with self.assertRaisesRegex(ValueError, 'already routed by eth0'):
            self.dns.configure_dns(self.config)
        self.assertEqual(self.backend.calls, [])

    def test_failed_change_rolls_back_and_does_not_drop_existing_opt_in(self):
        self.dns.configure_dns(self.config)
        original = deepcopy(self.backend.links)
        self.backend.fail_on = ('wlan0', 'dns')
        proposed = {**self.config, 'primary': 'google', 'allow_plaintext': True}
        with self.assertRaisesRegex(OSError, 'Authorization failed'):
            self.dns.configure_dns(proposed)
        self.assertEqual(self.backend.links, original)
        self.assertEqual(self.dns.read_dns_settings()['settings'], self.config)

    def test_interrupted_enable_can_be_rolled_back_by_next_process(self):
        original = deepcopy(self.backend.links)
        update = self.backend.set_link

        def interrupted(*args):
            update(*args)
            raise KeyboardInterrupt

        with patch.object(self.backend, 'set_link', side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            self.dns.configure_dns(self.config)
        restarted = EncryptedDNS(self.backend, self.state)
        self.assertTrue(restarted.read_dns_settings()['managed'])
        self.assertFalse(restarted.configure_dns(None)['managed'])
        self.assertEqual(self.backend.links, original)

    def test_another_boot_does_not_restore_stale_network_fields(self):
        original = deepcopy(self.backend.links)
        self.dns.configure_dns(self.config)
        self.backend.links = original
        self.backend.calls.clear()
        self.dns.boot_id = 'new-boot'
        self.assertFalse(self.dns.read_dns_settings()['managed'])
        self.assertIsNone(self.dns.configure_dns(None)['settings'])
        self.assertEqual(self.backend.calls, [])

    def test_disable_respects_external_dns_change(self):
        self.dns.configure_dns(self.config)
        self.backend.links['wlan0']['dns'] = [server('192.168.2.1')]
        self.assertFalse(self.dns.read_dns_settings()['active'])
        self.dns.configure_dns(None)
        self.assertEqual(self.backend.links['wlan0']['dns'], [server('192.168.2.1')])

    def test_local_test_is_not_sent_to_public_when_exception_disappears(self):
        self.dns.configure_dns(self.config)
        self.backend.links['tun0']['domains'] = []
        result = self.dns.test_dns('printer.lan.example')
        self.assertFalse(result['diagnostics'][0]['ok'])
        self.assertIsNone(result['diagnostics'][0]['milliseconds'])
        self.assertNotIn(('lookup', 'printer.lan.example'), self.backend.calls)

    def test_diagnostics_report_manual_resolution_route_and_can_be_cleared(self):
        self.dns.configure_dns(self.config)
        diagnostics = self.dns.test_dns('printer.lan.example')['diagnostics']
        test = diagnostics[0]
        self.assertTrue(test['ok'])
        self.assertEqual(test['name'], 'printer.lan.example')
        self.assertIn('tun0', test['detail'])
        self.assertGreaterEqual(test['milliseconds'], 0)
        self.assertEqual(self.dns.clear_dns_diagnostics()['diagnostics'], [])
