import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.encrypted_dns import EncryptedDNS
from gtksnitch.firewall import FirewallRules, Rule, WifiProfileSettings
from gtksnitch.managed_controls import ManagedControls, read_managed_controls


class ManagedControlsTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.policy = self.root / 'managed-accounts.json'

    def controls(self, uid=1000):
        return read_managed_controls(self.policy, uid=uid, owner=os.getuid())

    def test_locks_apply_only_to_selected_accounts(self):
        self.assertEqual(self.controls(), ManagedControls())
        self.policy.write_text(json.dumps({'accounts': {'1000': {'lock_rules': True}}}))
        self.assertEqual(self.controls(), ManagedControls(rules_locked=True))
        self.assertEqual(self.controls(uid=1001), ManagedControls())

    def test_untrusted_or_invalid_policy_locks_edits(self):
        target = self.root / 'outside.json'
        target.write_text('{"accounts": {}}')
        self.policy.symlink_to(target)
        self.assertTrue(self.controls().rules_locked)
        self.policy.unlink()
        self.policy.write_text('{"accounts":{"1000":{"lock_rules":"yes"}}}')
        self.assertTrue(self.controls().settings_locked)
        self.policy.write_text('{"accounts":{}}')
        self.policy.chmod(0o666)
        self.assertTrue(self.controls().rules_locked)

    def test_rule_mutations_are_blocked_but_configured_automation_still_runs(self):
        firewall = FirewallRules(path=self.root / 'rules.json')
        profile = firewall.create_profile('Work')
        firewall.configure_wifi_profiles(True, profile, {})
        with patch('gtksnitch.managed_controls.read_managed_controls', return_value=ManagedControls(rules_locked=True)):
            with self.assertRaisesRegex(PermissionError, 'administrator'):
                firewall.change(Rule('opensnitch', 'ask', 'always', executable='/usr/bin/example'))
            with self.assertRaises(PermissionError):
                firewall.set_enabled(False)
            with self.assertRaises(PermissionError):
                firewall.reset()
            self.assertTrue(firewall.synchronize_wifi_profile('', WifiProfileSettings(True, profile)).complete)
            self.assertEqual(firewall.read_policy_with_usage()[0].active_profile, profile)

    def test_settings_lock_protects_dns_and_switching_but_allows_rules(self):
        firewall = FirewallRules(path=self.root / 'rules.json')
        with patch('gtksnitch.managed_controls.read_managed_controls', return_value=ManagedControls(settings_locked=True)):
            with self.assertRaises(PermissionError):
                EncryptedDNS(path=self.root / 'dns.json').configure_dns(None)
            with self.assertRaises(PermissionError):
                firewall.configure_wifi_profiles(True, '', {})
            rule = firewall.change(Rule('opensnitch', 'ask', 'always', executable='/usr/bin/example'))
            self.assertEqual(firewall.read_policy().rules, (rule,))
            exported = json.loads(firewall.export_backup())
            self.assertNotIn('management', exported)

    def test_managed_prompt_requests_use_admin_mode_and_can_only_answer_once(self):
        bridge = Mock()
        bridge.prompts.poll_all.return_value = [{'identifier': 'request'}]
        firewall = FirewallRules(bridge, self.root / 'rules.json')
        controls = ManagedControls(rules_locked=True, connection_mode='alert')
        with patch('gtksnitch.managed_controls.read_managed_controls', return_value=controls):
            response = firewall.poll_connection_mode('silent-allow')
            self.assertTrue(response['prompt']['managed_once'])
            bridge.prompts.poll_all.assert_called_once_with('alert')
            with self.assertRaises(PermissionError):
                firewall.answer_connection_prompt('request', 'allow', 'always')
            firewall.answer_connection_prompt('request', 'allow', 'once')
            self.assertEqual(bridge.prompts.answer.call_args.args[:3], ('request', 'allow', 'once'))
