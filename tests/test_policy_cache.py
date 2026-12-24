import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.firewall import (
    POLICY_CACHE_SETTLE_NS,
    FirewallError,
    FirewallRules,
    FirewallState,
    Rule,
)
from gtksnitch.host_client import HostClient


class PolicyCacheTests(TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / 'rules.json'
        self.firewall = FirewallRules(Mock(), self.path)

    @staticmethod
    def age_file():
        # A freshly written file is read again until its timestamps are old enough to trust.
        sleep(POLICY_CACHE_SETTLE_NS / 1e9 + .01)

    def test_unchanged_rules_are_decoded_once(self):
        self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1'))
        self.age_file()
        first = self.firewall.read_policy()
        with patch.object(FirewallRules, 'decode_policy') as decode:
            self.assertEqual(self.firewall.read_policy(), first)
            decode.assert_not_called()

    def test_changes_from_another_process_are_read(self):
        self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1'))
        self.age_file()
        self.firewall.read_policy()
        FirewallRules(Mock(), self.path).change(Rule('opensnitch', 'deny', 'always', address='192.0.2.2'))
        self.assertEqual([rule.address for rule in self.firewall.read_policy().rules], ['192.0.2.1', '192.0.2.2'])
        self.path.unlink()
        self.assertEqual(self.firewall.read_policy(), FirewallState())

    def test_a_recent_file_is_not_trusted_after_an_edit_with_the_same_timestamp(self):
        rule = Rule('opensnitch', 'deny', 'always', address='192.0.2.1', id='a' * 32)
        record = json.dumps(FirewallState(rules=(rule,)).to_record())
        self.path.write_text(record)
        info = self.path.stat()
        self.firewall.read_policy()
        self.path.write_text(record.replace('192.0.2.1', '192.0.2.9'))
        os.utime(self.path, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertEqual(self.firewall.read_policy().rules[0].address, '192.0.2.9')

    def test_a_cached_timed_rule_still_expires(self):
        saved = self.firewall.change(Rule('opensnitch', 'deny', 'hour', address='192.0.2.1'))
        self.age_file()
        self.assertEqual(self.firewall.read_policy().rules, (saved,))
        with patch('gtksnitch.firewall.time', return_value=saved.expires_at):
            policy = self.firewall.read_policy()
        self.assertEqual((policy.rules, policy.expired_rules[0].id), ((), saved.id))

    def test_damaged_rules_are_reported_after_a_cached_read(self):
        self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.1'))
        self.age_file()
        self.firewall.read_policy()
        self.path.write_text('{')
        for _ in range(2):
            with self.assertRaises(FirewallError):
                self.firewall.read_policy()

    def test_host_client_decodes_only_changed_policies(self):
        rule = Rule('opensnitch', 'deny', 'always', address='192.0.2.1', id='a' * 32)
        client = HostClient()

        def reply(state, count):
            client.call = lambda *_args, **_options: json.loads(json.dumps(
                [{**state.to_record(), 'recorded_match_counts': {rule.id: count}}, {rule.id: count}]))

        reply(FirewallState(rules=(rule,)), 1)
        client.read_policy_with_usage()
        reply(FirewallState(rules=(rule,)), 2)
        with patch('gtksnitch.host_client.FirewallRules.decode_policy') as decode:
            policy, last_used = client.read_policy_with_usage()
            decode.assert_not_called()
        self.assertEqual((policy.rules, policy.recorded_match_counts, last_used), ((rule,), {rule.id: 2}, {rule.id: 2}))
        reply(FirewallState(enabled=False, rules=(rule,)), 2)
        self.assertFalse(client.read_policy_with_usage()[0].enabled)
