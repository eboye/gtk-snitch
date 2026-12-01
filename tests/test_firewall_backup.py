from dataclasses import replace
import json
from pathlib import Path
from time import time
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.firewall import FirewallError, FirewallRules, FirewallState, Rule, WifiProfileSettings


class FirewallBackupTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bridge = Mock()
        self.firewall = FirewallRules(self.bridge, Path(folder.name) / 'rules.json')

    def test_restore_replaces_rules_and_profiles_and_saves_an_undo_copy(self):
        home = self.firewall.create_profile('Home')
        self.firewall.configure_wifi_profiles(True, home, {}, False)
        self.firewall.set_active_profile(home)
        rule = self.firewall.change(Rule('opensnitch', 'deny', 'hour', address='192.0.2.1', profile=home))
        original = self.firewall.read_policy()
        backup = self.firewall.export_backup()
        self.firewall.set_active_profile('')
        different = self.firewall.change(Rule('opensnitch', 'allow', 'always', address='192.0.2.2'))
        previous = self.firewall.read_policy()
        self.bridge.reset_mock()
        preview = self.firewall.preview_backup(backup)
        self.assertEqual(preview['profiles'], ['Home'])
        self.assertEqual(preview['rules'], 1)
        self.bridge.change.assert_not_called()
        self.firewall.restore_backup(backup)
        restored = self.firewall.read_policy()
        self.assertEqual(restored, original)
        self.assertEqual(restored.rules[0].expires_at, rule.expires_at)
        self.bridge.change.assert_any_call(different, remove=True)
        self.firewall.restore_backup(self.firewall.read_undo_backup())
        self.assertEqual(self.firewall.read_policy(), previous)

    def test_rejected_apply_keeps_current_policy_and_restores_old_backend_rule(self):
        old = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1'))
        original = self.firewall.export_backup()
        self.firewall.change(old, remove=True)
        current = self.firewall.change(Rule('opensnitch', 'allow', 'always', address='192.0.2.2'))
        current_policy = self.firewall.read_policy()
        self.bridge.reset_mock()
        self.bridge.change.side_effect = (None, FirewallError('rejected'), None)
        with self.assertRaisesRegex(FirewallError, 'rejected'):
            self.firewall.restore_backup(original)
        self.assertEqual(self.firewall.read_policy(), current_policy)
        self.bridge.change.assert_called_with(current, enabled=True, seconds=None)
        with self.assertRaisesRegex(FirewallError, 'no previous restore'):
            self.firewall.read_undo_backup()

    def test_invalid_version_cannot_change_state(self):
        profile = self.firewall.create_profile('Home')
        self.firewall.set_active_profile(profile)
        with self.assertRaises(ValueError):
            self.firewall.restore_backup('{"format":"gtksnitch-firewall","version":99}')
        self.assertEqual(self.firewall.read_policy().active_profile, profile)
        self.bridge.change.assert_not_called()

    def test_legacy_backup_guards_broad_hostname_allows_and_preserves_explicit_dns(self):
        broad = Rule('opensnitch', 'allow', 'always', hostname='api.example.org', id='a' * 32)
        dns = replace(broad, id='b' * 32, hostname='query.example.org', protocol='udp', port=53)
        deny = replace(broad, id='c' * 32, hostname='blocked.example.org', action='deny')
        backup = self.firewall.backup_text(FirewallState(rules=(broad, dns, deny)))
        self.firewall.restore_backup(backup)
        guarded = replace(broad, exclude_dns_questions=True)
        self.assertEqual(self.firewall.read_policy().rules, (guarded, dns, deny))
        self.bridge.change.assert_any_call(guarded, enabled=True, seconds=None)
        self.bridge.change.assert_any_call(dns, enabled=True, seconds=None)

    def test_preview_flags_unrecognized_wifi_and_rules_that_have_expired(self):
        profile = self.firewall.create_profile('Home')
        wifi = WifiProfileSettings(True, profile, {'af4e982d-beaf-4593-912a-72ee19613221': profile})
        expired = Rule('nftables', 'deny', 'hour', address='192.0.2.5', id='1' * 32, created=time() - 4000)
        another_boot = replace(expired, id='2' * 32, duration='boot', address='192.0.2.6', boot='old')
        still_current = replace(expired, id='3' * 32, address='192.0.2.7', created=time(), boot='old')
        current = self.firewall.read_policy()
        backup = self.firewall.backup_text(replace(current, wifi=wifi, rules=(expired, another_boot, still_current)))
        with patch('gtksnitch.wifi_profiles.saved_wifi_networks', return_value=[]):
            preview = self.firewall.preview_backup(backup)
        self.assertEqual((preview['rules'], preview['skipped'], preview['missing_wifi']), (1, 2, 1))
        state, _ = self.firewall.decode_backup(backup)
        self.assertEqual(state.rules[0], replace(still_current, boot=self.firewall.boot_id))

    def test_subscribed_blocklists_stay_out_of_exports_and_in_the_current_policy(self):
        blocklist = Rule('opensnitch', 'deny', 'always', id='1' * 32, blocklist='example', blocklist_name='Example')
        with self.firewall.stage_state(FirewallState(rules=(blocklist,))):
            pass
        exported = self.firewall.export_backup()
        self.assertEqual(json.loads(exported)['rules'], [])
        self.firewall.restore_backup(exported)
        self.assertEqual(self.firewall.list_rules(), [blocklist])
        self.bridge.change.assert_not_called()
