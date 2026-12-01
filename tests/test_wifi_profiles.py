from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.firewall import FirewallError, FirewallRules, Rule
from gtksnitch.wifi_profiles import (
    WifiNetwork,
    WifiProfileMonitor,
    active_profile_network,
    active_wifi_network,
)

HOME = 'dc62527c-186f-4556-b8a0-da814b5936c0'
OTHER = 'af4e982d-beaf-4593-912a-72ee19613221'


class WifiProfileTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.firewall = FirewallRules(path=Path(directory.name) / 'rules.json')
        self.home = self.firewall.create_profile('Home')
        self.public = self.firewall.create_profile('Public Wi-Fi')
        self.current_network = Mock(return_value=WifiNetwork(HOME, 'Wi-Fi'))
        self.notify = Mock()
        self.monitor = WifiProfileMonitor(self.firewall, self.current_network, notify=self.notify)

    def active(self):
        return self.firewall.read_policy().active_profile

    def test_profile_network_prefers_active_vpn_then_primary_ethernet(self):
        ethernet = {'Uuid': HOME, 'Id': 'Ethernet', 'Type': '802-3-ethernet', 'State': 2, 'Default': True}
        vpn = {'Uuid': OTHER, 'Id': 'Work VPN', 'Type': 'vpn', 'State': 2}
        self.assertEqual(active_profile_network([ethernet, vpn]), WifiNetwork(OTHER, 'Work VPN'))
        self.assertEqual(active_profile_network([ethernet, {**vpn, 'State': 1}]), WifiNetwork(HOME, 'Ethernet'))

    def test_disabled_by_default_and_bindings_survive_restart(self):
        self.monitor.check()
        self.current_network.assert_not_called()
        self.firewall.configure_wifi_profiles(True, self.public, {HOME: self.home})
        restarted = FirewallRules(path=self.firewall.path)
        WifiProfileMonitor(restarted, self.current_network, notify=self.notify).check()
        self.assertEqual(restarted.read_policy().active_profile, self.home)

    def test_notifies_once_per_completed_automatic_switch_including_fallback(self):
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home})
        self.monitor.check()
        self.monitor.check()
        self.notify.assert_called_once_with('Home', self.current_network.return_value)
        self.current_network.return_value = None
        self.monitor.check()
        self.assertEqual(self.notify.call_count, 2)
        self.notify.assert_called_with('Shared rules only', None)

    def test_notification_preference_persists_and_only_controls_delivery(self):
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home}, False)
        reopened = FirewallRules(path=self.firewall.path)
        self.assertFalse(reopened.read_policy().wifi.show_notifications)
        reopened.configure_wifi_profiles(True, '', {HOME: self.home})
        monitor = WifiProfileMonitor(reopened, self.current_network, notify=self.notify)
        monitor.check()
        self.assertEqual(self.active(), self.home)
        self.notify.assert_not_called()
        monitor.configure_wifi_profiles(True, '', {HOME: self.home}, True)
        self.current_network.return_value = None
        monitor.check()
        self.assertEqual(self.active(), '')
        self.notify.assert_called_once_with('Shared rules only', None)

    def test_notification_only_changes_preserve_a_manual_override(self):
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home})
        self.monitor.check()
        self.firewall.set_active_profile(self.public)
        self.notify.reset_mock()
        self.monitor.configure_wifi_profiles(True, '', {HOME: self.home}, False)
        self.assertFalse(self.monitor.wake.is_set())
        self.monitor.check()
        self.assertEqual(self.active(), self.public)
        self.notify.assert_not_called()

    def test_manual_switch_and_network_change_to_the_same_profile_do_not_notify(self):
        self.firewall.set_active_profile(self.home)
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home, OTHER: self.home})
        self.monitor.check()
        self.current_network.return_value = WifiNetwork(OTHER, 'Another network')
        self.monitor.check()
        self.firewall.set_active_profile(self.public)
        self.monitor.check()
        self.notify.assert_not_called()

    def test_manual_override_sticks_until_network_changes(self):
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home, OTHER: self.public})
        self.monitor.check()
        self.assertEqual(self.active(), self.home)
        self.firewall.set_active_profile('')
        self.monitor.check()
        self.assertEqual(self.active(), '')
        self.current_network.return_value = WifiNetwork(OTHER, 'Wi-Fi')
        self.monitor.check()
        self.assertEqual(self.active(), self.public)
        self.current_network.return_value = None
        self.monitor.check()
        self.assertEqual(self.active(), '')

    def test_unassigned_network_uses_fallback_but_detection_failure_keeps_active(self):
        self.firewall.configure_wifi_profiles(True, self.public, {HOME: self.home})
        self.monitor.check()
        self.current_network.side_effect = FirewallError('NetworkManager is unavailable.')
        self.monitor.check()
        self.assertEqual(self.active(), self.home)
        self.assertIn('unavailable', self.monitor.status.error)
        self.current_network.side_effect = None
        self.current_network.return_value = WifiNetwork(OTHER, 'Wi-Fi')
        self.monitor.check()
        self.assertEqual(self.active(), self.public)
        self.assertEqual(self.monitor.status.error, '')

    def test_waits_for_opensnitch_without_changing_policy(self):
        bridge = self.firewall.opensnitch = Mock()
        bridge.available.return_value = False
        rule = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1', profile=self.home))
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home})
        self.monitor.check()
        self.assertEqual(self.active(), '')
        bridge.change.assert_not_called()
        self.notify.assert_not_called()
        bridge.available.return_value = True
        self.monitor.check()
        self.assertEqual(self.active(), self.home)
        bridge.change.assert_called_once_with(rule, enabled=True, seconds=None)
        self.notify.assert_called_once_with('Home', self.current_network.return_value)

    def test_failed_application_is_reported_without_repeating_authorization(self):
        bridge = self.firewall.opensnitch = Mock()
        bridge.change.side_effect = FirewallError('Operation rejected.')
        self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1', profile=self.home))
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home})
        self.monitor.check()
        self.monitor.check()
        bridge.change.assert_called_once()
        self.assertEqual(self.active(), '')
        self.assertIn('rejected', self.monitor.status.error)
        self.notify.assert_not_called()

    def test_deleting_profile_clears_bindings_and_fallback_and_reset_disables_automation(self):
        self.firewall.configure_wifi_profiles(True, self.public, {HOME: self.home, OTHER: self.public})
        self.firewall.delete_profile(self.public)
        current = self.firewall.read_policy().wifi
        self.assertEqual(current.bindings, {HOME: self.home})
        self.assertEqual(current.fallback, '')
        self.firewall.reset()
        self.assertFalse(self.firewall.read_policy().wifi.enabled)

    def test_invalid_settings_do_not_replace_saved_configuration(self):
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home})
        for enabled, fallback, bindings in ((True, 'missing', {}), (1, '', {}), (True, '', {'Wi-Fi': self.home})):
            with self.assertRaises(ValueError):
                self.firewall.configure_wifi_profiles(enabled, fallback, bindings)
        self.assertEqual(self.firewall.read_policy().wifi.bindings, {HOME: self.home})

    def test_networkmanager_ignores_vpn_and_selects_default_wifi_when_multiple_are_active(self):
        home = {'Type': '802-11-wireless', 'Uuid': HOME, 'State': 2, 'Id': 'Wi-Fi'}
        public = {**home, 'Uuid': OTHER, 'Default6': True}
        vpn = {**home, 'Type': 'vpn', 'Default': True}
        self.assertEqual(active_wifi_network([home, vpn]), WifiNetwork(HOME, 'Wi-Fi'))
        self.assertEqual(active_wifi_network([home, public, vpn]), WifiNetwork(OTHER, 'Wi-Fi'))
        self.assertIsNone(active_wifi_network([vpn, {**home, 'State': 1}]))
        with self.assertRaises(FirewallError):
            active_wifi_network([home, {**public, 'Default6': False}])

    def test_history_tracks_each_active_network_without_enabling_switching(self):
        wifi = {'Type': '802-11-wireless', 'Uuid': HOME, 'State': 2, 'Id': 'Wi-Fi', 'Activation': ':1.2/10'}
        vpn = {'Type': 'vpn', 'Uuid': OTHER, 'State': 2, 'Id': 'Work VPN', 'Activation': ':1.2/11'}
        monitor = WifiProfileMonitor(self.firewall, read_active=lambda: [wifi, vpn])
        monitor.poll()
        monitor.poll()
        restarted = WifiProfileMonitor(self.firewall, read_active=lambda: [wifi, vpn])
        restarted.poll()
        with patch('gtksnitch.wifi_profiles.saved_network_records', return_value=[]):
            rows = {row['uuid']: row for row in restarted.read_known_networks()['networks']}
        self.assertEqual(set(rows), {HOME, OTHER})
        self.assertEqual([len(row['visits']) for row in rows.values()], [1, 1])
        self.assertTrue(all(row['active'] for row in rows.values()))
        self.assertEqual(rows[OTHER]['kind'], 'VPN')
        self.assertEqual(self.active(), '')

    def test_new_activation_and_removed_saved_networks_remain_in_history(self):
        network = {'Type': '802-11-wireless', 'Uuid': HOME, 'State': 2, 'Id': 'Wi-Fi', 'Activation': ':1.2/10'}
        read_active = Mock(return_value=[network])
        monitor = WifiProfileMonitor(self.firewall, read_active=read_active)
        monitor.poll()
        read_active.side_effect = FirewallError('Unavailable')
        monitor.poll()
        read_active.side_effect = None
        monitor.poll()
        read_active.return_value = [{**network, 'Activation': ':1.2/12'}]
        monitor.poll()
        read_active.return_value = []
        with patch('gtksnitch.wifi_profiles.saved_network_records', return_value=[]):
            row, = monitor.read_known_networks()['networks']
        self.assertEqual(len(row['visits']), 2)
        self.assertFalse(row['active'])
        self.assertFalse(row['saved'])
        self.firewall.reset()
        with patch('gtksnitch.wifi_profiles.saved_network_records', return_value=[]):
            self.assertEqual(monitor.read_known_networks()['networks'], [])

    def test_editing_one_assignment_preserves_every_other_network_and_setting(self):
        self.firewall.configure_wifi_profiles(True, self.public, {HOME: self.home}, False)
        self.monitor.assign_known_network(OTHER, self.public)
        state = self.firewall.read_policy().wifi
        self.assertEqual(state.bindings, {HOME: self.home, OTHER: self.public})
        self.assertTrue(state.enabled)
        self.assertFalse(state.show_notifications)
        self.assertEqual(state.fallback, self.public)
        self.monitor.assign_known_network(HOME, '')
        self.assertEqual(self.firewall.read_policy().wifi.bindings, {OTHER: self.public})

    def test_inactive_assignment_does_not_undo_a_manual_profile_choice(self):
        self.firewall.configure_wifi_profiles(True, '', {HOME: self.home})
        self.monitor.check()
        self.firewall.set_active_profile(self.public)
        self.monitor.assign_known_network(OTHER, self.home)
        self.monitor.check()
        self.assertEqual(self.active(), self.public)
        self.monitor.assign_known_network(HOME, '')
        self.monitor.check()
        self.assertEqual(self.active(), '')
