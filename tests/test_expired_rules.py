import json
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from gtksnitch.firewall import FirewallRules, FirewallState, Rule


class ExpiredRulesTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.firewall = FirewallRules(path=Path(directory.name) / 'rules.json')
        self.timer = Rule('opensnitch', 'ask', 'hour', executable='/usr/bin/browser',
                          id='1' * 32, created=100, boot=self.firewall.boot_id)
        self.clock = self.enterContext(patch('gtksnitch.firewall.time', return_value=3700))

    def save_rules(self, *rules, **policy_fields):
        with self.firewall.stage_state(FirewallState(rules=rules, **policy_fields)):
            pass

    def test_timer_moves_out_of_active_policy_at_expiry(self):
        self.save_rules(self.timer)
        self.clock.return_value = 3699
        self.assertEqual(self.firewall.read_policy().profile_rules, (self.timer,))
        self.assertEqual(self.firewall.read_policy().expired_rules, ())

        self.clock.return_value = 3700
        state = self.firewall.read_policy()
        self.assertEqual(state.profile_rules, ())
        self.assertEqual(len(state.expired_rules), 1)
        archived = state.expired_rules[0]
        self.assertEqual((archived.target, archived.reason, archived.expires_at),
                         ('/usr/bin/browser → Any destination', 'timer', 3700))

    def test_archive_survives_later_save_and_reopen(self):
        profile_id = 'a' * 32
        self.save_rules(replace(self.timer, profile=profile_id), profiles={profile_id: 'Office'})
        before = self.firewall.read_policy()
        self.firewall.rename_profile(profile_id, 'Work')

        reopened = FirewallRules(path=self.firewall.path)
        self.assertEqual(reopened.read_policy().expired_rules, before.expired_rules)
        self.assertEqual(reopened.read_policy().expired_rules[0].profile, 'Office')
        saved = json.loads(reopened.path.read_text())
        self.assertEqual(saved['rules'], [])
        self.assertEqual(FirewallRules.decode_policy(saved).expired_rules, before.expired_rules)

    def test_reboot_process_exit_and_logout_have_distinct_reasons(self):
        self.save_rules(
            replace(self.timer, boot='previous-boot', created=3500),
            replace(self.timer, id='2' * 32, action='allow', duration='app-exit', lifetime_anchor='42:1000:5:10'),
            replace(self.timer, id='3' * 32, action='allow', duration='logout', lifetime_anchor='_34:123456'),
        )
        with patch('gtksnitch.firewall.process_anchor', return_value=''), patch(
                'gtksnitch.firewall.session_anchor', return_value=''):
            state = self.firewall.read_policy()
        self.assertEqual(state.rules, ())
        self.assertEqual({rule.id: (rule.reason, rule.expires_at) for rule in state.expired_rules},
                         {'1' * 32: ('boot', None), '2' * 32: ('process', None), '3' * 32: ('session', None)})

    def test_backups_leave_archive_on_the_device(self):
        empty_backup = self.firewall.export_backup()
        self.save_rules(self.timer)
        archive = self.firewall.read_policy().expired_rules
        exported = json.loads(self.firewall.export_backup())
        self.assertNotIn('expired_rules', exported)
        self.assertEqual(exported['rules'], [])
        self.firewall.restore_backup(empty_backup)
        self.assertEqual(len(archive), 1)
        self.assertEqual(self.firewall.read_policy().expired_rules, archive)

    def test_reset_clears_archive_even_when_no_rules_remain(self):
        self.save_rules(self.timer)
        self.assertEqual(len(self.firewall.read_policy().expired_rules), 1)
        self.firewall.reset()
        self.assertEqual(self.firewall.read_policy().expired_rules, ())

    def test_malformed_archive_does_not_hide_active_rules(self):
        active = replace(self.timer, duration='always')
        payload = FirewallState(rules=(active,)).to_record()
        payload['expired_rules'] = [None, {'target': 'missing required fields'}]
        policy = FirewallRules.decode_policy(payload)
        self.assertEqual(policy.profile_rules, (active,))
        self.assertEqual(policy.expired_rules, ())

    def test_archive_limit_keeps_more_recent_scheduled_expiries(self):
        self.save_rules(*(replace(self.timer, id=f'{index:032x}', created=index) for index in range(201)))
        self.clock.return_value = 4000
        state = self.firewall.read_policy()
        self.assertEqual(len(state.expired_rules), 200)
        self.assertEqual(state.expired_rules[0].expires_at, 3800)
        self.assertEqual(state.expired_rules[-1].expires_at, 3601)
