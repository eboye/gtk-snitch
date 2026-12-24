import json
import socket
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from gtksnitch.tls_relay_control import (
    firewall_transaction,
    place_gate,
    read_guarded_policy,
)


class TLSRelayControlTests(unittest.TestCase):
    def setUp(self):
        self.protected = {(socket.AF_INET, '192.0.2.40', 443, 1000), (socket.AF_INET6, '2001:db8::40', 8443, 1001)}

    def test_gate_blocks_only_the_selected_endpoints_and_accounts(self):
        script = firewall_transaction(self.protected, mode='gate')
        self.assertIn('meta skuid 1000 ip daddr 192.0.2.40 tcp dport 443 reject with tcp reset', script)
        self.assertIn('meta skuid 1001 ip6 daddr 2001:db8::40 tcp dport 8443 reject with tcp reset', script)
        self.assertNotIn('redirect', script)
        self.assertIn('type filter hook output priority -151; policy accept;', script)

    def test_redirect_is_atomic_and_leaves_the_open_snitch_hook_first(self):
        script = firewall_transaction(self.protected, mode='relay', port=7443)
        self.assertTrue(script.startswith('destroy table inet gtksnitch_tls\n'))
        self.assertIn('type nat hook output priority -100; policy accept;', script)
        self.assertIn('meta skuid 1000 ip daddr 192.0.2.40 tcp dport 443 redirect to :7443', script)
        self.assertIn('meta skuid 1001 ip6 daddr 2001:db8::40 tcp dport 8443 redirect to :7443', script)

    def test_resuming_a_failed_policy_change_gates_both_generations(self):
        old, new = [{target} for target in sorted(self.protected)]
        calls = Mock()
        calls.install.side_effect = OSError('firewall unavailable')
        with (
            patch('gtksnitch.tls_relay_control.previous_targets', return_value=old),
            patch('gtksnitch.tls_relay_control.protected_targets', return_value=new),
            patch('gtksnitch.tls_relay_control.write_json', calls.write),
            patch('gtksnitch.tls_relay_control.install_firewall', calls.install),
            self.assertRaises(OSError),
        ):
            place_gate('policy', 'journal')
        self.assertEqual([item[0] for item in calls.mock_calls], ['write', 'install'])
        calls.write.assert_called_once_with('journal', sorted(self.protected))
        calls.install.assert_called_once_with(self.protected, mode='gate')


class DamagedRelayFilesTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.config, self.journal = (Path(scratch.name) / name for name in ('tls-relay.json', 'gate.json'))
        self.saved = {(socket.AF_INET, '192.0.2.40', 443, 1000)}
        self.journal.write_text(json.dumps(sorted(self.saved)))
        self.config.write_text(json.dumps({
            'relay_uid': 990, 'relay_gid': 990, 'listen_port': 18444, 'broker_socket': '/run/broker.sock',
            'routes': [{'address': '192.0.2.50', 'port': 443, 'hostname': 'service.example', 'uid': 1000,
                        'executable': '/usr/bin/client'}],
        }))
        self.current = {(socket.AF_INET, '192.0.2.50', 443, 1000)}
        self.install = self.enterContext(patch('gtksnitch.tls_relay_control.install_firewall'))
        for name in ('tls_relay_control', 'tls_relay_worker'):
            self.enterContext(patch(f'gtksnitch.{name}.trusted_path', Path.exists))

    def test_unusable_policy_blocks_the_endpoints_protected_before_the_restart(self):
        for damage in ('{"routes": [', '[' * 60_000, '{}', None):
            with self.subTest(damage=damage and damage[:12]):
                self.install.reset_mock()
                if damage is None:
                    self.config.unlink()
                else:
                    self.config.write_text(damage)
                with self.assertRaisesRegex(ValueError, 'stay blocked'):
                    read_guarded_policy(self.config, self.journal)
                self.install.assert_called_once_with(self.saved, mode='gate')

    def test_unusable_policy_without_earlier_protection_changes_no_firewall_rules(self):
        self.journal.unlink()
        self.config.write_text('{}')
        with self.assertRaises(ValueError):
            read_guarded_policy(self.config, self.journal)
        self.install.assert_not_called()

    def test_damaged_gate_record_still_blocks_the_current_endpoints(self):
        self.journal.write_text('[[2, "192.0')
        policy = read_guarded_policy(self.config, self.journal)
        with self.assertRaises(ValueError):
            place_gate(policy, self.journal)
        # The table can still block endpoints that the unreadable record used to name.
        self.install.assert_called_once_with(self.current, mode='gate', keep_existing=True)
        self.assertEqual(self.journal.read_text(), '[[2, "192.0')
        script = firewall_transaction(self.current, mode='gate', keep_existing=True)
        self.assertNotIn('destroy', script)
        self.assertIn('meta skuid 1000 ip daddr 192.0.2.50 tcp dport 443 reject with tcp reset', script)

    def test_gate_is_placed_when_its_record_cannot_be_saved(self):
        with (patch('gtksnitch.tls_relay_control.write_json', side_effect=OSError('No space left')),
              self.assertRaisesRegex(OSError, 'No space left')):
            place_gate(read_guarded_policy(self.config, self.journal), self.journal)
        self.install.assert_called_once_with(self.saved | self.current, mode='gate')
