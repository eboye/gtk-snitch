from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase

from gtksnitch.connections import Connection
from gtksnitch.firewall import Rule
from gtksnitch.rule_evidence import RuleUsage, explain_block


class RuleEvidenceTests(TestCase):
    def setUp(self):
        self.local = Rule('nftables', 'deny', 'hour', address='192.0.2.2', id='a' * 32)
        self.managed = Rule('opensnitch', 'deny', 'always', address='192.0.2.2', id='b' * 32)
        self.row = Connection('socket', 'Firefox', '', '192.0.2.2', 443, 'TCP', None, '', '')

    def test_named_daemon_rule_uses_id_even_when_another_rule_has_the_same_target(self):
        row = replace(self.row, observed_verdict='deny', observed_rule=f'gtksnitch-{self.managed.id}',
                      last_seen=100, firewall_rule=self.local)
        other = replace(self.managed, id='c' * 32)
        reason = explain_block(row, (self.local, other, self.managed))
        self.assertEqual(reason.rule, self.managed)
        self.assertEqual(reason.saved_rule_id, self.managed.id)
        self.assertEqual(reason.reported_at, 100)
        self.assertIn('OpenSnitch', reason.summary)

    def test_external_missing_and_silent_verdicts_have_their_own_explanations(self):
        row = replace(self.row, observed_verdict='reject', observed_rule='administrator rule', firewall_rule=self.local)
        reason = explain_block(row, (self.local,))
        self.assertIsNone(reason.rule)
        self.assertEqual(reason.saved_rule_id, '')
        self.assertIn('rejected', reason.summary)
        self.assertEqual(reason.reported_rule, 'administrator rule')
        missing = explain_block(replace(row, observed_rule=f'gtksnitch-{self.managed.id}'), ())
        self.assertEqual(missing.saved_rule_id, '')
        silent = explain_block(replace(row, observed_verdict='deny', observed_rule='gtksnitch-silent-deny'), ())
        self.assertIn('Silent Deny', silent.summary)
        fallback = explain_block(replace(row, observed_verdict='deny', observed_rule='gtksnitch-daemon-default'), ())
        self.assertIn('default', fallback.summary)
        prompt = explain_block(replace(row, observed_verdict='deny', observed_rule='gtksnitch-connection-prompt'), ())
        self.assertIn('one-time choice', prompt.summary)
        self.assertEqual(prompt.saved_rule_id, '')

    def test_policy_match_does_not_invent_a_packet_verdict_or_reported_time(self):
        row = replace(self.row, firewall_rule=replace(self.local, snoozed=True), last_seen=100)
        reason = explain_block(row, (self.local,))
        self.assertEqual(reason.rule, row.firewall_rule)
        self.assertEqual(reason.saved_rule_id, self.local.id)
        self.assertIn('snooze', reason.summary)
        self.assertIsNone(reason.reported_at)
        self.assertIsNone(explain_block(self.row, (self.local,)))

    def test_hostname_review_block_explains_the_conflict_and_links_the_allowance(self):
        saved = Rule('opensnitch', 'allow', 'always', hostname='api.example.org', id='b' * 32)
        row = replace(self.row, observed_verdict='deny', observed_rule=f'gtksnitch-hostname-review-{saved.id}')
        reason = explain_block(row, (saved,))
        self.assertIn('hostnames', reason.summary)
        self.assertIn('one-time Allow', reason.summary)
        self.assertEqual(reason.saved_rule_id, saved.id)

    def test_unverified_hostname_review_links_the_allowance_without_claiming_a_conflict(self):
        saved = Rule('opensnitch', 'allow', 'always', hostname='api.example.org', id='b' * 32)
        row = replace(self.row, observed_verdict='deny', observed_rule=f'gtksnitch-unverified-hostname-review-{saved.id}')
        reason = explain_block(row, (saved,))
        self.assertIn('hostname could not be verified for this connection', reason.summary)
        self.assertIn('one-time Allow', reason.summary)
        self.assertEqual(reason.saved_rule_id, saved.id)

    def test_dns_question_review_explains_the_block_and_links_the_allowance(self):
        saved = Rule('opensnitch', 'allow', 'always', domain='example.org', id='b' * 32)
        row = replace(self.row, observed_verdict='deny', observed_rule=f'gtksnitch-dns-question-review-{saved.id}')
        reason = explain_block(row, (saved,))
        self.assertIn('DNS question', reason.summary)
        self.assertIn('one-time Allow', reason.summary)
        self.assertEqual(reason.saved_rule_id, saved.id)

    def test_helper_socket_block_explains_ownership_and_links_the_allowance(self):
        saved = Rule('opensnitch', 'allow', 'always', executable='/usr/bin/helper', id='b' * 32)
        row = replace(self.row, observed_verdict='deny', observed_rule=f'gtksnitch-identity-socket-mismatch-{saved.id}')
        reason = explain_block(row, (saved,))
        self.assertIn('TCP socket', reason.summary)
        self.assertEqual(reason.saved_rule_id, saved.id)

    def test_usage_counts_distinct_reports_in_order_and_excludes_external_rules(self):
        def event(name, action, when):
            return SimpleNamespace(rule=SimpleNamespace(name=name, action=action), unixnano=when * 10**9)

        usage = RuleUsage()
        identifier = f'gtksnitch-{self.managed.id}'
        events = [
            event(identifier, 'allow', 80),
            event(identifier, 'deny', 70),
            event(identifier, '', 90),
            event(identifier, 'deny', 110),
            event('another-rule', 'deny', 98),
            event('gtksnitch-silent-deny', 'deny', 99),
        ]
        usage.record(events, now=100)
        usage.record(events, now=100)
        self.assertEqual(usage.snapshot(), ({self.managed.id: 80.0}, {self.managed.id: 2}))
