import socket
import unittest
from unittest.mock import Mock, patch

from gtksnitch.tls_relay_control import firewall_transaction, place_gate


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

