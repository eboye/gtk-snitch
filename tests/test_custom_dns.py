import base64
from pathlib import Path
from stat import S_IMODE
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from test_encrypted_dns import FakeResolved

from gtksnitch.dns_proxy import DNSProxy, dns_stamp
from gtksnitch.encrypted_dns import EncryptedDNS, provider_servers, validate_settings

CUSTOM = {'host': 'DNS.example.org.', 'addresses': ['192.0.2.53', '2001:0db8::53'], 'port': 5443}
CONFIG = {'interface': 'wlan0', 'primary': 'custom', 'fallback': 'quad9', 'custom_primary': CUSTOM}
PATH = '/dns-query/private-profile'


class CustomDNSTests(TestCase):
    def test_custom_dot_uses_configured_tls_name_addresses_and_port(self):
        settings = validate_settings(CONFIG)
        self.assertEqual(settings['custom_primary']['addresses'], ['192.0.2.53', '2001:db8::53'])
        self.assertEqual([server[2:] for server in provider_servers(settings)[:2]],
                         [[5443, 'dns.example.org'], [5443, 'dns.example.org']])

    def test_independent_custom_fallback_and_reload(self):
        directory = self.enterContext(TemporaryDirectory())
        dns = EncryptedDNS(FakeResolved(), Path(directory) / 'dns.json')
        config = {**CONFIG, 'fallback': 'custom',
                  'custom_fallback': {'host': 'backup.example.org', 'addresses': ['192.0.2.54']}}
        self.assertTrue(dns.configure_dns(config)['active'])
        current = dns.read_dns_settings()
        self.assertEqual(current['settings']['custom_fallback']['host'], 'backup.example.org')
        self.assertIn('Custom resolver', current['diagnostics'][0]['detail'])
        self.assertIsNone(dns.configure_dns(None)['settings'])

    def test_custom_resolvers_reject_ambiguous_or_unusable_endpoints(self):
        for custom in ({**CUSTOM, 'addresses': ['hostname.example.org']},
                       {**CUSTOM, 'addresses': ['ff02::1']}, {**CUSTOM, 'port': True},
                       {**CUSTOM, 'path': PATH}, {**CUSTOM, 'host': 'bad host'}):
            with self.subTest(custom=custom), self.assertRaises(ValueError):
                validate_settings({**CONFIG, 'custom_primary': custom})
        with self.assertRaises(ValueError):
            validate_settings({**CONFIG, 'allow_plaintext': True})
        with self.assertRaises(ValueError):
            validate_settings({**CONFIG, 'fallback': 'custom', 'custom_fallback': CUSTOM})
        with self.assertRaises(ValueError):
            validate_settings({**CONFIG, 'transport': 'doh', 'custom_primary': {**CUSTOM, 'path': '/token\nx'}})

    def test_custom_stamps_encode_the_tls_identity_port_and_doh_path(self):
        stamp = dns_stamp('doh', 'dns.example.org', '2001:db8::53', port=5443, path=PATH)
        wire = base64.urlsafe_b64decode(stamp.removeprefix('sdns://') + '===')
        value = lambda text: bytes([len(text)]) + text.encode()
        self.assertEqual(wire, b'\x02' + bytes(8) + value('[2001:db8::53]:5443') + b'\x00'
                         + value('dns.example.org:5443') + value(PATH))
        doq = dns_stamp('doq', 'dns.example.org', '192.0.2.53', port=8853)
        self.assertIn(b'dns.example.org:8853', base64.urlsafe_b64decode(doq.removeprefix('sdns://') + '==='))

    def test_tls_fallback_stamp_uses_its_own_transport_and_port(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        proxy = DNSProxy(directory, directory / 'counts.sqlite3')
        instance = {'unit': 'gtksnitch-dns-' + '1' * 32 + '.service', 'port': 41000}
        settings = validate_settings({'interface': 'wlan0', 'transport': 'doh', 'primary': 'cloudflare',
                                      'fallback_transport': 'dot', 'fallback': 'custom',
                                      'custom_fallback': {'host': 'backup.example.org', 'addresses': ['192.0.2.54']}})
        flags = proxy.resolver_arguments(instance, settings)
        file = Path(next(flag.removeprefix('--fallback=') for flag in flags if flag.startswith('--fallback=')))
        stamp = file.read_text().strip().removeprefix('sdns://')
        wire = base64.urlsafe_b64decode(stamp + '===')
        self.assertEqual(wire, b'\x03' + bytes(8) + b'\x0e192.0.2.54:853\x00\x16backup.example.org:853')
        self.assertTrue(any(flag.startswith('--upstream=sdns://Ag') for flag in flags))

    def test_authenticated_proxy_uses_private_files_and_cleans_them_up(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        proxy = DNSProxy(directory, directory / 'lookups.sqlite3')
        instance = {'unit': 'gtksnitch-dns-' + '1' * 32 + '.service', 'port': 41000}
        settings = validate_settings({**CONFIG, 'transport': 'doh', 'custom_primary': {**CUSTOM, 'path': PATH}})
        with (patch.object(proxy, 'unavailable_reason', return_value=''),
              patch('gtksnitch.dns_proxy.which', return_value='/usr/bin/dnsproxy'),
              patch.object(proxy, 'command', return_value=CompletedProcess([], 0, '', '')) as command,
              patch('gtksnitch.dns_proxy.local_dns_probe', return_value=True)):
            proxy.start(instance, settings)
            arguments = command.call_args_list[0].args
            self.assertIn('--property=StandardError=null', arguments)
            self.assertIn('--verbose', arguments)
            self.assertIn(str(proxy.counts_path), arguments)
            upstream = Path(next(arg.removeprefix('--upstream=') for arg in arguments if arg.startswith('--upstream=')))
            self.assertNotIn(PATH, ' '.join(arguments))
            self.assertTrue(upstream.is_relative_to(directory))
            self.assertEqual(S_IMODE(upstream.stat().st_mode), 0o600)
            stamp = upstream.read_text().splitlines()[0]
            self.assertIn(PATH.encode(), base64.urlsafe_b64decode(stamp.removeprefix('sdns://') + '==='))
            proxy.stop(instance)
            self.assertFalse(upstream.exists())
