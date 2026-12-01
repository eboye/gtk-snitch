from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import call, patch

from gtksnitch.firewall import FirewallError, FirewallRules, Rule, nft_profile_commands


class FirewallProfileTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.firewall = FirewallRules(path=Path(temporary.name) / 'rules.json')
        self.home = self.firewall.create_profile('Home')
        self.hotspot = self.firewall.create_profile('Hotspot')
        mock = patch.object(self.firewall, 'apply')
        self.addCleanup(mock.stop)
        self.apply = mock.start()

    def test_switches_only_scoped_rules_and_restores_selection_from_disk(self):
        shared = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1'))
        scoped = Rule('opensnitch', 'deny', 'always', address='192.0.2.2', profile=self.home)
        home = self.firewall.change(scoped)
        hotspot = self.firewall.change(replace(scoped, profile=self.hotspot, action='allow'))
        self.apply.assert_called_once()
        self.assertEqual(self.apply.call_args.args[0].id, shared.id)
        with patch.object(self.firewall, 'set_rule_enabled') as operation:
            self.firewall.set_active_profile(self.home)
            self.firewall.set_active_profile(self.hotspot)
            self.assertEqual(operation.call_args_list, [call(home, True), call(home, False), call(hotspot, True)])
        reopened = FirewallRules(path=self.firewall.path)
        self.assertEqual(reopened.read_policy().active_profile, self.hotspot)
        self.assertEqual(reopened.read_policy().profile_rules, (shared, hotspot))

    def test_failed_switch_rolls_backend_back_and_keeps_old_profile(self):
        first = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.2', profile=self.home))
        second = self.firewall.change(replace(first, id='', address='192.0.2.3', profile=self.hotspot))
        with patch.object(self.firewall, 'set_rule_enabled', side_effect=(None, None, FirewallError('rejected'), None)) as op:
            self.firewall.set_active_profile(self.home)
            with self.assertRaisesRegex(FirewallError, 'rejected'):
                self.firewall.set_active_profile(self.hotspot)
            self.assertEqual(op.call_args_list, [call(first, True), call(first, False), call(second, True), call(first, True)])
        self.assertEqual(self.firewall.read_policy().active_profile, self.home)

    def test_paused_switch_and_move_keep_rule_lifetime_and_do_not_apply_traffic_policy(self):
        rule = self.firewall.change(Rule('opensnitch', 'deny', 'day', address='192.0.2.2', profile=self.home))
        with patch.object(self.firewall, 'set_rule_enabled') as operation:
            self.firewall.set_enabled(False)
            self.firewall.set_active_profile(self.hotspot)
            moved = self.firewall.move_rule(rule.id, self.hotspot)
            operation.assert_not_called()
            self.assertEqual((moved.id, moved.expires_at), (rule.id, rule.expires_at))
            self.firewall.set_enabled(True)
            operation.assert_called_once_with(moved, True)
        with self.assertRaises(FirewallError):
            self.firewall.delete_profile(self.hotspot)
        self.assertEqual(self.firewall.read_policy().active_profile, self.hotspot)

    def test_nft_profile_transaction_preserves_remaining_timeout(self):
        rule = Rule('nftables', 'deny', 'hour', address='2001:db8::1', protocol='tcp', port=443, created=100)
        script = nft_profile_commands(1000, (rule,), now=200)
        self.assertTrue(script.startswith('destroy table inet gtksnitch_1000\n'))
        self.assertIn('2001:db8::1 . 443 timeout 3500s', script)

    def test_nft_profile_entries_are_replaced_when_switching_or_resuming(self):
        shared = self.firewall.change(Rule('nftables', 'deny', 'day', address='192.0.2.1'))
        home = self.firewall.change(replace(shared, address='192.0.2.2', profile=self.home))
        hotspot = self.firewall.change(replace(shared, address='192.0.2.3', profile=self.hotspot))
        with patch('gtksnitch.firewall.run_nft') as nft:
            self.firewall.set_active_profile(self.home)
            self.assertIn(home.address, nft.call_args.args[0])
            self.assertNotIn(hotspot.address, nft.call_args.args[0])
            self.firewall.set_enabled(False)
            self.assertNotIn('add element', nft.call_args.args[0])
            self.assertNotIn('add rule', nft.call_args.args[0])
            self.firewall.set_active_profile(self.hotspot)
            self.assertEqual(nft.call_count, 2)
            self.firewall.set_enabled(True)
            resumed = nft.call_args.args[0]
            self.assertIn(hotspot.address, resumed)
            self.assertNotIn(home.address, resumed)
            self.assertIn(shared.address, resumed)
    def test_firewalld_only_applies_the_selected_profile_with_remaining_duration(self):
        with patch('gtksnitch.firewall.time', return_value=1_800_000_000):
            home = self.firewall.change(Rule('firewalld', 'deny', 'hour', address='192.0.2.2',
                                             profile=self.home, policy='egress'))
            hotspot = self.firewall.change(replace(home, address='192.0.2.3', profile=self.hotspot))
        now = home.created + 305
        with (patch('gtksnitch.firewall.update_firewalld') as update,
              patch('gtksnitch.firewall.time', return_value=now)):
            self.firewall.set_active_profile(self.home)
            self.firewall.set_active_profile(self.hotspot)
        self.assertEqual(update.call_args_list, [call(home, False, seconds=3295), call(home, True, seconds=3295),
                                                 call(hotspot, False, seconds=3295)])

    def test_two_firewall_instances_preserve_concurrent_profile_updates(self):
        peer = FirewallRules(path=self.firewall.path)
        with ThreadPoolExecutor(max_workers=4) as workers:
            futures = [workers.submit((self.firewall if index % 2 else peer).create_profile, f'Profile {index}')
                       for index in range(8)]
            identifiers = {future.result() for future in futures}
        self.assertEqual(set(self.firewall.read_policy().profiles), identifiers | {self.home, self.hotspot})

    def test_shared_group_enablement_applies_across_profiles_and_survives_backup(self):
        group = self.firewall.configure_rule_group('', 'Travel essentials', True)
        rule = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.2', group=group))
        self.firewall.set_active_profile(self.home)
        self.assertEqual(self.firewall.read_policy().profile_rules, (rule,))
        with patch.object(self.firewall, 'set_rule_enabled') as operation:
            self.firewall.configure_rule_group(group, 'Travel essentials', False)
            self.firewall.set_active_profile(self.hotspot)
            operation.assert_called_once_with(rule, False)
        saved, _ = self.firewall.decode_backup(self.firewall.export_backup())
        self.assertFalse(saved.rule_groups[group].enabled)
        self.assertEqual(saved.profile_rules, ())

    def test_profiles_can_override_the_workspace_prompt_mode(self):
        self.firewall.set_profile_mode(self.home, 'silent-deny')
        self.firewall.set_active_profile(self.home)
        self.assertEqual(self.firewall.read_policy().effective_mode('alert'), 'silent-deny')
        saved, _ = self.firewall.decode_backup(self.firewall.export_backup())
        self.assertEqual(saved.effective_mode('alert'), 'silent-deny')
        self.firewall.set_active_profile(self.hotspot)
        self.assertEqual(self.firewall.read_policy().effective_mode('alert'), 'alert')

    def test_five_minute_exception_keeps_the_existing_opensnitch_rule(self):
        block = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.2'))
        temporary = self.firewall.change(replace(block, action='allow', duration='five-minutes', priority=1))
        self.assertEqual(self.firewall.list_rules(), [block, temporary])
        restored, skipped = self.firewall.decode_backup(self.firewall.export_backup())
        self.assertEqual(restored.rules, (block, temporary))
        self.assertEqual(skipped, 0)
