import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from gtksnitch.firewall import (
    FirewallError,
    FirewallRules,
    FirewallState,
    Rule,
)
from gtksnitch.rule_transfer import TRANSFER_FORMAT

GROUP = 'a' * 32
FIRST = 'b' * 32
SECOND = 'c' * 32
URL = 'https://example.com/rules.json'
NAME = 'Work apps'
ALLOW = Rule('opensnitch', 'allow', 'always', address='192.0.2.10', id=FIRST, group=GROUP)
BLOCK = Rule('opensnitch', 'deny', 'always', address='192.0.2.11', id=SECOND, group=GROUP)


def feed(*rules):
    return json.dumps({'format': TRANSFER_FORMAT, 'version': 1, 'profiles': {},
                       'rule_groups': {GROUP: {'name': NAME, 'enabled': True}},
                       'rules': [rule.to_record() for rule in rules]})


class RuleSubscriptionTests(TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.firewall = FirewallRules(path=Path(directory) / 'rules.json')

    def preview(self, payload, group=''):
        return self.firewall.preview_rule_subscription(group, URL, NAME, payload)

    def apply(self, payload, approvals, group='', review=None):
        review = self.preview(payload, group) if review is None else review
        return self.firewall.apply_rule_subscription(group, URL, NAME, payload, approvals, review['revision'])

    def test_preview_and_selectively_follow_a_group(self):
        payload = feed(ALLOW, BLOCK)
        review = self.preview(payload)
        self.assertFalse(self.firewall.path.exists())
        self.assertEqual([row['change'] for row in review['changes']], ['new', 'new'])
        group = self.apply(payload, [FIRST], review=review)
        policy = FirewallRules(path=self.firewall.path).read_policy()
        local, = policy.rules
        self.assertEqual((local.group, local.address, local.disabled), (group, ALLOW.address, True))
        self.assertNotEqual(local.id, FIRST)
        self.assertEqual(policy.profile_rules, ())
        pending, = self.preview(payload, group)['changes']
        self.assertEqual(pending['id'], SECOND)
        self.assertEqual(policy.rule_subscriptions[group].url, URL)

    def test_updated_and_removed_rules_require_explicit_approval(self):
        group = self.apply(feed(ALLOW, BLOCK), [FIRST, SECOND])
        original = self.firewall.read_policy()
        updated = replace(ALLOW, action='deny')
        review = self.preview(feed(updated), group)
        self.assertEqual(self.firewall.read_policy(), original)
        changes = {row['change']: row for row in review['changes']}
        self.assertEqual(changes['updated']['before']['action'], 'allow')
        self.assertEqual(changes['updated']['after']['action'], 'deny')
        self.assertEqual(changes['removed']['id'], SECOND)
        self.apply(feed(updated), [FIRST], group, review)
        self.assertEqual({rule.address: rule.action for rule in self.firewall.read_policy().rules},
                         {ALLOW.address: 'deny', BLOCK.address: 'deny'})
        self.apply(feed(updated), [SECOND], group)
        self.assertEqual([rule.address for rule in self.firewall.read_policy().rules], [ALLOW.address])
        self.assertEqual(self.preview(feed(updated), group)['changes'], [])

    def test_rejected_backend_update_keeps_the_previous_active_rule_and_revision(self):
        installed = {}
        reject_update = True

        def change(rule, remove=False, *, enabled=True, seconds=None):
            if remove:
                installed.pop(rule.id, None)
            elif reject_update and rule.action == 'deny':
                raise FirewallError('Backend rejected update.')
            elif enabled:
                installed[rule.id] = rule

        self.firewall = FirewallRules(Mock(change=change), path=self.firewall.path)
        group = self.apply(feed(ALLOW), [FIRST])
        self.firewall.bulk_update_rules(self.firewall.read_policy().rules, enabled=True)
        original = self.firewall.read_policy()
        updated_feed = feed(replace(ALLOW, action='deny'))

        with self.assertRaisesRegex(FirewallError, 'Backend rejected update'):
            self.apply(updated_feed, [FIRST], group)
        self.assertEqual(self.firewall.read_policy(), original)
        self.assertEqual(tuple(installed.values()), original.profile_rules)
        self.assertEqual(self.preview(updated_feed, group)['changes'][0]['change'], 'updated')

        reject_update = False
        self.apply(updated_feed, [FIRST], group)
        saved, = self.firewall.read_policy().profile_rules
        self.assertEqual((saved.id, saved.action), (original.rules[0].id, 'deny'))
        self.assertEqual(tuple(installed.values()), (saved,))

    def test_approved_active_update_guards_a_broad_hostname_allow(self):
        bridge = Mock()
        self.firewall = FirewallRules(bridge, path=self.firewall.path)
        group = self.apply(feed(ALLOW), [FIRST])
        self.firewall.bulk_update_rules(self.firewall.read_policy().rules, enabled=True)
        incoming = replace(ALLOW, address='', hostname='api.example.org', protocol='tcp', port=52, port_end=54)
        payload = feed(incoming)
        review = self.preview(payload, group)
        self.assertTrue(review['changes'][0]['after']['exclude_dns_questions'])
        self.apply(payload, [FIRST], group, review)
        saved, = self.firewall.read_policy().rules
        self.assertTrue(saved.exclude_dns_questions)
        self.assertFalse(saved.matches_port(53, 'tcp'))
        self.assertTrue(saved.matches_port(54, 'tcp'))
        bridge.change.assert_called_with(saved, enabled=True, seconds=None)
        self.assertEqual(self.preview(payload, group)['changes'], [])

    def test_changed_policy_or_feed_requires_review_again(self):
        review = self.preview(feed(ALLOW))
        self.firewall.create_profile('Office')
        with self.assertRaisesRegex(FirewallError, 'review'):
            self.apply(feed(ALLOW), [FIRST], review=review)
        review = self.preview(feed(ALLOW))
        with self.assertRaisesRegex(FirewallError, 'review'):
            self.apply(feed(replace(ALLOW, action='deny')), [FIRST], review=review)
        self.assertEqual(self.firewall.read_policy().rules, ())

    def test_conflicts_are_unavailable_and_unsubscribe_keeps_local_rules(self):
        other = replace(ALLOW, group='')
        with self.firewall.stage_state(FirewallState(rules=(other,))):
            pass
        payload = feed(ALLOW, BLOCK)
        review = self.preview(payload)
        self.assertFalse(review['changes'][0]['available'])
        with self.assertRaises(FirewallError):
            self.apply(payload, [FIRST], review=review)
        group = self.apply(payload, [SECOND], review=review)
        before = self.firewall.read_policy().rules
        self.firewall.stop_rule_subscription(group)
        policy = self.firewall.read_policy()
        self.assertEqual(policy.rules, before)
        self.assertIn(group, policy.rule_groups)
        self.assertEqual(policy.rule_subscriptions, {})

    def test_group_export_excludes_subscription_metadata_and_accepts_empty_group(self):
        group = self.apply(feed(), [])
        record = json.loads(self.firewall.export_rule_group(group))
        self.assertEqual(record['rule_groups'], {group: {'name': NAME, 'enabled': True}})
        self.assertEqual(record['rules'], [])
        self.assertNotIn('rule_subscriptions', json.loads(self.firewall.export_backup()))
        with self.assertRaises(ValueError):
            self.preview(feed(replace(ALLOW, group='')))
        with self.assertRaises(ValueError):
            self.firewall.preview_rule_subscription('', 'http://example.com/rules.json', 'Other', feed(ALLOW))
