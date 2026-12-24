from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from unittest import TestCase
from unittest.mock import patch

from test_encrypted_dns import FakeResolved, link, server

from gtksnitch.dns_proxy_accounting import record_lookups
from gtksnitch.encrypted_dns import EncryptedDNS, ResolvedBackend, validate_settings
from gtksnitch.firewall import FirewallError
from gtksnitch.host_client import HostClient, UnsupportedHostMethod


class FakeDNSProxy:
    def __init__(self, events):
        self.events = events
        self.units = set()
        self.port = 41000
        self.fail_start = False
        self.fail_stop = False
        self.fail_linger = False
        self.lingers = False

    def lingering(self):
        return self.lingers

    def set_lingering(self, enabled):
        if self.fail_linger:
            raise OSError('Lingering is not permitted.')
        self.lingers = enabled

    def unavailable_reason(self):
        return ''

    def allocate(self):
        self.port += 1
        return {'unit': f'test-{self.port}.service', 'port': self.port}

    def start(self, instance, settings):
        self.events.append(('proxy-start', instance['port'], settings['transport']))
        self.units.add(instance['port'])
        if self.fail_start:
            raise OSError('Upstream unreachable')

    def stop(self, instance):
        self.events.append(('proxy-stop', instance['port']))
        if self.fail_stop:
            raise OSError('Stop failure')
        self.units.discard(instance['port'])

    def running(self, instance):
        return instance['port'] in self.units


class DNSProxyConfigurationTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name) / 'dns.json'
        self.backend = FakeResolved()
        self.proxy = FakeDNSProxy(self.backend.calls)
        self.config = {'transport': 'doh', 'interface': 'wlan0', 'primary': 'cloudflare', 'fallback': 'quad9',
                       'exceptions': {'lan.example': 'tun0'}}

    def dns(self):
        return EncryptedDNS(self.backend, self.state, proxy=self.proxy)

    def test_configure_doh_routes_local_dns_to_proxy_and_keep_local_domain_routes(self):
        result = self.dns().configure_dns(self.config)
        self.assertTrue(result['active'])
        self.assertEqual(self.backend.links['wlan0']['dns'], [[*server('127.0.0.1')[:2], 41001, '']])
        self.assertEqual(self.backend.links['wlan0']['domains'], [['.', True]])
        self.assertEqual(self.backend.links['tun0']['dns'], [server('10.0.0.53')])
        self.assertIn(['lan.example', True], self.backend.links['tun0']['domains'])
        self.assertEqual(self.backend.calls[0], ('proxy-start', 41001, 'doh'))
        self.assertTrue(self.dns().read_dns_settings()['active'])

    def test_dot_primary_and_doh_fallback_use_the_proxy_without_replacing_local_routes(self):
        settings = {**self.config, 'transport': 'dot', 'fallback_transport': 'doh'}
        result = self.dns().configure_dns(settings)
        self.assertTrue(result['active'])
        self.assertEqual(result['settings']['fallback_transport'], 'doh')
        self.assertEqual(self.backend.links['wlan0']['dns'], [[*server('127.0.0.1')[:2], 41001, '']])
        self.assertIn(['lan.example', True], self.backend.links['tun0']['domains'])
        self.assertTrue(self.dns().read_dns_settings()['active'])
        self.assertFalse(self.dns().configure_dns(None)['managed'])
        self.assertFalse(self.proxy.units)

    def test_fallback_transport_validates_its_own_providers_and_disallows_plaintext(self):
        settings = {**self.config, 'transport': 'dot', 'fallback_transport': 'doq', 'fallback': 'adguard'}
        self.assertEqual(validate_settings(settings)['fallback'], 'adguard')
        with self.assertRaisesRegex(ValueError, 'fallback resolver'):
            validate_settings({**settings, 'fallback': 'cloudflare'})
        with self.assertRaisesRegex(ValueError, 'plaintext'):
            validate_settings({**settings, 'allow_plaintext': True})
        self.assertNotIn('fallback_transport', validate_settings({**settings, 'fallback': ''}))
        self.assertEqual(validate_settings({**settings, 'fallback_transport': 'doh', 'fallback': 'cloudflare'})[
            'fallback'
        ], 'cloudflare')

    def test_flatpak_requires_a_helper_that_understands_independent_transports(self):
        host = HostClient()
        settings = {**self.config, 'fallback_transport': 'dot'}
        with patch.object(host, 'call', side_effect=UnsupportedHostMethod('unsupported')) as call:
            with self.assertRaisesRegex(FirewallError, 'Update the GTKSnitch host helper'):
                host.configure_dns(settings)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(call.call_args.args[0], 'ConfigureDNSWithFallbackTransport')

    def test_proxy_keeps_running_after_logout_until_system_dns_returns(self):
        self.assertEqual(self.dns().configure_dns(self.config)['reason'], '')
        self.assertTrue(self.proxy.lingers)
        self.dns().configure_dns({**self.config, 'primary': 'google'})
        self.assertTrue(self.proxy.lingers)
        self.dns().configure_dns(None)
        self.assertFalse(self.proxy.lingers)

    def test_built_in_tls_does_not_keep_user_services_running(self):
        self.dns().configure_dns({**self.config, 'transport': 'dot'})
        self.assertFalse(self.proxy.lingers)

    def test_switching_to_built_in_tls_releases_lingering(self):
        self.dns().configure_dns(self.config)
        self.dns().configure_dns({**self.config, 'transport': 'dot'})
        self.assertFalse(self.proxy.lingers)

    def test_lingering_the_user_enabled_is_left_alone(self):
        self.proxy.lingers = True
        self.dns().configure_dns(self.config)
        self.dns().configure_dns(None)
        self.assertTrue(self.proxy.lingers)

    def test_failed_proxy_start_does_not_leave_lingering_on(self):
        self.proxy.fail_start = True
        with self.assertRaises(OSError):
            self.dns().configure_dns(self.config)
        self.assertFalse(self.proxy.lingers)

    def test_failed_dns_change_releases_lingering(self):
        self.backend.fail_on = ('wlan0', 'dns')
        with self.assertRaises(OSError):
            self.dns().configure_dns(self.config)
        self.assertFalse(self.proxy.lingers)

    def test_dns_still_works_with_a_warning_if_lingering_is_unavailable(self):
        self.proxy.fail_linger = True
        status = self.dns().configure_dns(self.config)
        self.assertTrue(status['active'])
        self.assertIn('log out', status['reason'])
        self.assertFalse(self.dns().configure_dns(None)['managed'])

    def test_restart_releases_lingering_left_by_the_previous_boot(self):
        self.dns().configure_dns(self.config)
        restarted = self.dns()
        restarted.boot_id = 'next-boot'
        self.proxy.fail_linger = True
        restarted.read_dns_settings()
        self.assertTrue(self.proxy.lingers)
        self.assertEqual(len(restarted.read_dns_settings()['diagnostics']), 2)
        self.proxy.fail_linger = False
        restarted.configure_dns(None)
        self.assertFalse(self.proxy.lingers)
        self.proxy.lingers = True
        restarted.read_dns_settings()
        self.assertTrue(self.proxy.lingers)

    def test_proxy_start_failure_preserves_old_dns(self):
        self.proxy.fail_start = True
        with self.assertRaisesRegex(OSError, 'Upstream unreachable'):
            self.dns().configure_dns(self.config)
        self.assertEqual(self.backend.calls, [('proxy-start', 41001, 'doh'), ('proxy-stop', 41001)])
        self.assertEqual(self.backend.links['wlan0']['dns'], [server('192.168.1.1')])
        self.assertFalse(self.dns().read_dns_settings()['managed'])
        self.assertFalse(self.proxy.units)

    def test_performance_reports_the_current_proxy_and_roles(self):
        dns = self.dns()
        self.assertIsNone(dns.proxy_performance())
        dns.configure_dns(self.config)
        self.assertFalse(dns.proxy_performance()['available'])
        now = int(time())
        record_lookups(dns.lookup_counts_path, {now: 3}, unit='test-41001.service', outcomes={
            (now, 'primary_success'): 1, (now, 'primary_failure'): 2,
            (now, 'fallback_success'): 2, (now, 'fallback_started'): 2,
        })
        self.assertEqual(self.dns().proxy_performance(), {
            'available': True, 'fallback_started': 2,
            'resolvers': [
                {'role': 'primary', 'provider': 'cloudflare', 'transport': 'doh', 'succeeded': 1, 'failed': 2},
                {'role': 'fallback', 'provider': 'quad9', 'transport': 'doh', 'succeeded': 2, 'failed': 0},
            ],
        })
        dns.configure_dns({**self.config, 'primary': 'google'})
        self.assertFalse(dns.proxy_performance()['available'])

    def test_proxy_switch_rolls_back_to_old_listener_when_link_update_fails(self):
        self.dns().configure_dns(self.config)
        self.backend.fail_on = ('wlan0', 'dns')
        with self.assertRaisesRegex(OSError, 'Authorization failed'):
            self.dns().configure_dns({**self.config, 'transport': 'doq', 'primary': 'quad9', 'fallback': 'adguard'})
        self.assertEqual(self.proxy.units, {41001})
        self.assertEqual(self.backend.links['wlan0']['dns'][0][2], 41001)
        self.assertEqual(self.dns().read_dns_settings()['settings']['transport'], 'doh')

    def test_restore_switches_away_from_loopback_before_stopping_its_proxy(self):
        self.dns().configure_dns(self.config)
        self.backend.calls.clear()
        self.dns().configure_dns(None)
        self.assertEqual(self.backend.links['wlan0']['dns'], [server('192.168.1.1')])
        self.assertEqual(self.backend.calls[-1], ('proxy-stop', 41001))
        self.assertFalse(self.proxy.units)

    def test_dead_proxy_keeps_dns_routed_locally_and_blocks_public_diagnostic(self):
        self.dns().configure_dns(self.config)
        self.proxy.units.clear()
        report = self.dns().test_dns('www.example.com')
        self.assertFalse(report['active'])
        self.assertTrue(report['managed'])
        self.assertFalse(report['diagnostics'][0]['ok'])
        self.assertNotIn(('lookup', 'www.example.com'), self.backend.calls)
        self.assertEqual(self.backend.links['wlan0']['dns'][0][2], 41001)

    def test_move_installs_new_encrypted_root_before_releasing_old_route(self):
        self.backend.links['eth0'] = link(5, '192.168.2.1')
        self.dns().configure_dns(self.config)
        self.backend.calls.clear()
        self.dns().configure_dns({**self.config, 'interface': 'eth0'})
        calls = self.backend.calls
        new_root = calls.index(('eth0', 'domains', [['.', True]]))
        old_root = calls.index(('wlan0', 'domains', []))
        old_plaintext = calls.index(('wlan0', 'dns', [server('192.168.1.1')]))
        self.assertLess(new_root, old_root)
        self.assertLess(old_root, old_plaintext)

    def test_restore_is_possible_while_an_old_proxy_cannot_be_stopped(self):
        self.dns().configure_dns(self.config)
        self.proxy.fail_stop = True
        self.dns().configure_dns({**self.config, 'transport': 'doq', 'primary': 'quad9', 'fallback': 'adguard'})
        restored = self.dns().configure_dns(None)
        self.assertFalse(restored['active'])
        self.assertEqual(self.backend.links['wlan0']['dns'], [server('192.168.1.1')])
        self.assertTrue(restored['managed'])
        self.proxy.fail_stop = False
        self.assertFalse(self.dns().configure_dns(None)['managed'])
        self.assertFalse(self.proxy.units)

    def test_retry_restores_old_route_after_interrupted_proxy_activation(self):
        baseline = self.backend.set_link

        def interrupt(*arguments):
            baseline(*arguments)
            raise KeyboardInterrupt

        with patch.object(self.backend, 'set_link', side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.dns().configure_dns(self.config)
        self.assertEqual(self.proxy.units, {41001})
        self.assertTrue(self.dns().read_dns_settings()['managed'])
        self.assertFalse(self.dns().configure_dns(None)['managed'])
        self.assertFalse(self.proxy.units)
        self.assertNotIn(['lan.example', True], self.backend.links['tun0']['domains'])

    def test_snapshot_discovers_link_with_a_loopback_upstream(self):
        resolv_conf = self.state.with_name('resolv.conf')
        resolv_conf.write_text('# nameserver 10.44.0.1\nnameserver 127.0.0.53 # stub\n\tnameserver 127.0.0.54\n',
                               encoding='ascii')
        backend = ResolvedBackend(resolv_conf=resolv_conf)
        loopback = [*server('127.0.0.1')[:2], 53053, '']
        properties = {
            '/org/freedesktop/resolve1': {'DNSEx': [[1, *loopback]], 'Domains': [], 'ResolvConfMode': 'stub',
                                         'DNSStubListener': 'tcp'},
            '/links/1': {'DNSEx': [], 'Domains': [], 'DNSOverTLS': 'no', 'ScopesMask': 0},
            '/links/3': {'DNSEx': [loopback], 'Domains': [('.', True), ('lan.example', False)],
                         'DefaultRoute': True, 'DNSOverTLS': 'no', 'ScopesMask': 1},
            '/links/4': {'DNSEx': [], 'Domains': [], 'DefaultRoute': False, 'DNSOverTLS': 'no', 'ScopesMask': 0},
        }
        with (patch('gtksnitch.encrypted_dns.socket.if_nameindex',
                    return_value=[(1, 'lo'), (3, 'ether0'), (4, 'tun0')]),
              patch.object(backend, 'manager', side_effect=lambda _method, _signature, args: (f'/links/{args[0]}',)),
              patch.object(backend, 'properties', side_effect=lambda path, _interface: properties[path])):
            snapshot = backend.snapshot()
        self.assertEqual(snapshot['links']['ether0']['dns'], [loopback])
        self.assertNotIn('tun0', snapshot['links'])
        self.assertEqual(snapshot['resolver_links'], [
            {'name': 'ether0', 'servers': ['127.0.0.1:53053'], 'domains': ['~.', 'lan.example'],
             'default_route': True, 'dns_active': True},
            {'name': 'tun0', 'servers': [], 'domains': [], 'default_route': False, 'dns_active': False},
        ])
        self.assertEqual(snapshot['stub_listener'], 'tcp')
        self.assertEqual(snapshot['stub_nameservers'], frozenset({'127.0.0.53', '127.0.0.54'}))

    def test_proxy_transports_reject_plaintext_and_unavailable_provider(self):
        with self.assertRaisesRegex(ValueError, 'plaintext'):
            validate_settings({**self.config, 'allow_plaintext': True})
        with self.assertRaisesRegex(ValueError, 'resolver'):
            validate_settings({**self.config, 'transport': 'doq'})
