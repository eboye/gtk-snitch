import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from unittest import TestCase
from unittest.mock import Mock

from gtksnitch.firewall import (
    FirewallError,
    FirewallRules,
    FirewallState,
    Rule,
    RuleGroup,
    WifiProfileSettings,
)
from gtksnitch.rule_transfer import TRANSFER_FORMAT

HOME = '1' * 32
OFFICE = '2' * 32
GROUP = '3' * 32
LOCAL_GROUP = '4' * 32
ALLOW = Rule('opensnitch', 'allow', 'always', address='192.0.2.10', id='a' * 32, profile=HOME, group=GROUP)
DENY = Rule('opensnitch', 'deny', 'always', address='192.0.2.11', id='b' * 32)
OTHER = Rule('opensnitch', 'notify', 'always', address='192.0.2.12', id='c' * 32)
SUBSCRIPTION = Rule('opensnitch', 'deny', 'always', id='d' * 32, blocklist='example', blocklist_name='Example')


class RuleTransferTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bridge = Mock()
        self.source = FirewallRules(path=Path(folder.name) / 'source.json')
        self.destination = FirewallRules(self.bridge, Path(folder.name) / 'destination.json')
        self.original = FirewallState(rules=(ALLOW, DENY, SUBSCRIPTION), profiles={HOME: 'Home', OFFICE: 'Office'},
                                      active_profile=HOME, rule_groups={GROUP: RuleGroup('Work apps', True)})
        with self.source.stage_state(self.original):
            pass

    def write_destination(self, state):
        with self.destination.stage_state(state):
            pass

    def test_export_contains_only_chosen_rules_and_referenced_profile_group_metadata(self):
        data = json.loads(self.source.export_selected_rules([ALLOW.id]))
        self.assertEqual(set(data), {'format', 'version', 'profiles', 'rule_groups', 'rules'})
        self.assertEqual(data['format'], TRANSFER_FORMAT)
        self.assertEqual(data['profiles'], {HOME: 'Home'})
        self.assertEqual(data['rule_groups'], {GROUP: {'name': 'Work apps', 'enabled': True}})
        self.assertEqual([rule['id'] for rule in data['rules']], [ALLOW.id])
        with self.assertRaises(FirewallError):
            self.source.export_selected_rules([ALLOW.id, SUBSCRIPTION.id])

    def test_reviewed_selection_is_added_disabled_and_existing_policy_is_preserved(self):
        before = FirewallState(rules=(OTHER, SUBSCRIPTION), profiles={OFFICE: 'home'}, active_profile=OFFICE,
                               wifi=WifiProfileSettings(True, OFFICE),
                               rule_groups={LOCAL_GROUP: RuleGroup('Work Apps', False)},
                               profile_modes={OFFICE: 'alert'})
        self.write_destination(before)
        payload = self.source.export_selected_rules([ALLOW.id, DENY.id])
        review = self.destination.preview_rule_import(payload)
        self.assertEqual([row['rule']['id'] for row in review], [ALLOW.id, DENY.id])
        self.assertTrue(all(row['available'] for row in review))
        self.assertEqual(self.destination.read_policy(), before)
        self.assertEqual(self.destination.import_selected_rules(payload, [ALLOW.id]), 1)
        after = self.destination.read_policy()
        imported = after.rules[-1]
        self.assertEqual(replace(after, rules=after.rules[:-1]), before)
        self.assertEqual(imported, replace(ALLOW, id=imported.id, profile=OFFICE, group=LOCAL_GROUP, disabled=True,
                                           boot=self.destination.boot_id))
        self.assertNotEqual(imported.id, ALLOW.id)
        self.assertEqual(after.profile_rules, before.profile_rules)
        self.bridge.change.assert_not_called()

    def test_only_selected_missing_profiles_and_groups_are_created(self):
        payload = self.source.export_selected_rules([ALLOW.id, DENY.id])
        self.assertEqual(self.destination.import_selected_rules(payload, [DENY.id]), 1)
        after_deny = self.destination.read_policy()
        self.assertEqual(after_deny.profiles, {})
        self.assertEqual(after_deny.rule_groups, {})
        self.assertEqual(self.destination.import_selected_rules(payload, [ALLOW.id]), 1)
        after_allow = self.destination.read_policy()
        imported = after_allow.rules[-1]
        self.assertEqual(after_allow.profiles, {imported.profile: 'Home'})
        self.assertEqual(after_allow.rule_groups, {imported.group: RuleGroup('Work apps')})
        self.assertEqual(after_allow.active_profile, '')
        self.assertTrue(all(rule.disabled for rule in after_allow.rules))

    def test_legacy_domain_allow_keeps_the_dns_guard_when_an_import_is_enabled(self):
        legacy = replace(ALLOW, profile='', group='', address='', domain='example.org')
        with self.source.stage_state(FirewallState(rules=(legacy,))):
            pass
        payload = self.source.export_selected_rules([legacy.id])
        review, = self.destination.preview_rule_import(payload)
        self.assertTrue(review['rule']['exclude_dns_questions'])
        self.destination.import_selected_rules(payload, [legacy.id])
        imported, = self.destination.read_policy().rules
        self.assertTrue(imported.disabled and imported.exclude_dns_questions)
        self.bridge.change.assert_not_called()
        self.destination.bulk_update_rules((imported,), enabled=True)
        enabled, = self.destination.read_policy().rules
        self.assertTrue(enabled.exclude_dns_questions and not enabled.disabled)
        self.bridge.change.assert_called_once_with(enabled, enabled=True, seconds=None)

    def test_enabling_an_already_imported_legacy_rule_adds_the_dns_guard(self):
        legacy = replace(ALLOW, profile='', group='', address='', domain='example.org', disabled=True)
        self.write_destination(FirewallState(rules=(legacy,)))
        self.destination.bulk_update_rules((legacy,), enabled=True)
        enabled, = self.destination.read_policy().rules
        self.assertTrue(enabled.exclude_dns_questions)
        self.bridge.change.assert_called_once_with(enabled, enabled=True, seconds=None)

    def test_conflict_after_review_rejects_whole_selection(self):
        payload = self.source.export_selected_rules([ALLOW.id, DENY.id])
        self.assertTrue(all(row['available'] for row in self.destination.preview_rule_import(payload)))
        conflicting = replace(DENY, id='e' * 32, action='allow')
        latest = FirewallState(rules=(conflicting,))
        self.write_destination(latest)
        after_review = self.destination.preview_rule_import(payload)
        self.assertEqual([row['available'] for row in after_review], [True, False])
        with self.assertRaisesRegex(FirewallError, 'review the file again'):
            self.destination.import_selected_rules(payload, [ALLOW.id, DENY.id])
        self.assertEqual(self.destination.read_policy(), latest)
        self.bridge.change.assert_not_called()

    def test_full_backup_and_expired_rule_cannot_activate_or_merge(self):
        with self.assertRaises(ValueError):
            self.destination.preview_rule_import(self.source.export_backup())
        selected = json.loads(self.source.export_selected_rules([DENY.id]))
        selected['rules'][0].update(duration='hour', created=time() - 7200)
        payload = json.dumps(selected)
        self.assertFalse(self.destination.preview_rule_import(payload)[0]['available'])
        with self.assertRaises(FirewallError):
            self.destination.import_selected_rules(payload, [DENY.id])
        self.assertEqual(self.destination.list_rules(), [])

    def test_verified_executable_keeps_exported_digest_and_requires_one_on_import(self):
        verified = replace(ALLOW, executable='/usr/bin/example', verify_executable=True, executable_sha256='a' * 64)
        with self.source.stage_state(replace(self.original, rules=(verified,))):
            pass
        payload = self.source.export_selected_rules([verified.id])
        review = self.destination.preview_rule_import(payload)
        self.assertEqual(review[0]['rule']['executable_sha256'], 'a' * 64)
        self.destination.import_selected_rules(payload, [verified.id])
        saved = self.destination.list_rules()[0]
        self.assertTrue(saved.verify_executable and saved.disabled)
        self.assertEqual(saved.executable_sha256, 'a' * 64)
        invalid = json.loads(payload)
        del invalid['rules'][0]['executable_sha256']
        with self.assertRaisesRegex(ValueError, 'executable SHA-256'):
            self.destination.preview_rule_import(json.dumps(invalid))
