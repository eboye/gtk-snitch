from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import call, patch

from gtksnitch.connections import Connection, ProcessOwner
from gtksnitch.firewall import (
    FirewallError,
    FirewallRules,
    FirewallState,
    Rule,
    rich_rule,
)
from gtksnitch.firewall_activity import RuleMatcher, rule_priority_category
from gtksnitch.opensnitch import rule_message
from gtksnitch.rule_evidence import applicable_rules
from gtksnitch.rule_insights import inspect_rules


class ApplicableRuleTests(TestCase):
    def setUp(self):
        self.connection = Connection('socket', 'Firefox', 'cdn.example.org', '192.0.2.2', 443, 'TCP', None, '', '')
        self.deny = Rule('opensnitch', 'deny', 'always', address=self.connection.ip, id='a' * 32)

    def test_reported_rule_is_evidence_even_when_current_matches_differ(self):
        connection = replace(self.connection, observed_verdict='reject', observed_rule='external-firewall', last_seen=120)
        report = applicable_rules(connection, FirewallState(rules=(self.deny,)), now=200)
        self.assertIn('rejected', report.evidence)
        self.assertIn('external-firewall', report.evidence)
        self.assertEqual(report.reported_at, 120)
        self.assertEqual([(item.rule.id, item.status) for item in report.matches], [(self.deny.id, 'First managed match')])

    def test_outbound_rules_are_not_shown_as_matching_inbound_flows(self):
        incoming = replace(self.connection, direction='incoming')
        self.assertFalse(applicable_rules(incoming, FirewallState(rules=(self.deny,))).matches)

    def test_hostname_rule_keeps_reported_name_and_verdict_as_separate_evidence(self):
        hostname_rule = Rule('opensnitch', 'deny', 'always', hostname='api.example.org', id='b' * 32)
        current = replace(self.connection, host='api.example.org', observed_host='API.Example.Org.')
        policy = FirewallState(rules=(hostname_rule,))
        expected, = applicable_rules(current, policy).matches
        self.assertEqual(expected.reported_hostname, 'api.example.org')
        self.assertEqual(applicable_rules(current, policy).reported_rule_id, '')
        recorded = replace(current, observed_verdict='deny', observed_rule=f'gtksnitch-{hostname_rule.id}')
        result = applicable_rules(recorded, policy, recorded=True)
        self.assertEqual(result.reported_rule_id, hostname_rule.id)
        self.assertEqual(result.matches[0].reported_hostname, 'api.example.org')
        inferred, = applicable_rules(replace(current, observed_host=''), policy).matches
        self.assertEqual((inferred.status, inferred.reported_hostname), ('Possible hostname match', ''))
        endpoint, = applicable_rules(current, FirewallState(rules=(self.deny,))).matches
        self.assertEqual(endpoint.reported_hostname, '')

    def test_disabled_inactive_and_possible_rules_do_not_win(self):
        switched = replace(self.deny, id='b' * 32, profile='1' * 32)
        disabled = replace(self.deny, id='c' * 32, disabled=True, port=443, protocol='tcp')
        domain = Rule('opensnitch', 'deny', 'always', domain='example.org', id='d' * 32)
        wrong_port = replace(disabled, id='e' * 32, port=80)
        policy = FirewallState(rules=(disabled, switched, domain, wrong_port, self.deny), profiles={switched.profile: 'Office'})
        report = applicable_rules(self.connection, policy)
        self.assertEqual([(item.rule.id, item.status) for item in report.matches], [
            (self.deny.id, 'First managed match'), (domain.id, 'Possible hostname match'),
            (switched.id, 'Inactive profile'), (disabled.id, 'Disabled'),
        ])
        self.assertTrue(all(not item.precedence_reason for item in report.matches))

    def test_reported_process_matches_and_backend_order_are_independent(self):
        process = ProcessOwner('12', 'Firefox', executable='/usr/bin/firefox')
        connection = replace(self.connection, observed_verdict='deny', observed_rule=f'gtksnitch-{self.deny.id}',
                             observed_host='cdn.example.org', owners=(process,), owner_source='opensnitch')
        other = Rule('opensnitch', 'deny', 'always', executable=process.executable, id='f' * 32)
        net = Rule('nftables', 'allow', 'boot', address=connection.ip, id='d' * 32)
        report = applicable_rules(connection, FirewallState(rules=(other, net, self.deny)))
        self.assertEqual(report.reported_rule_id, self.deny.id)
        self.assertEqual({item.rule.id: item.status for item in report.matches},
                         {self.deny.id: 'First managed match', other.id: 'Also matches', net.id: 'First managed match'})

    def test_expired_and_paused_rules_do_not_claim_enforcement(self):
        expired = replace(self.deny, id='c' * 32, duration='hour', created=100)
        policy = FirewallState(enabled=False, rules=(self.deny, expired))
        report = applicable_rules(self.connection, policy, now=3700)
        self.assertEqual([(item.rule.id, item.status) for item in report.matches],
                         [(self.deny.id, 'Rules paused'), (expired.id, 'Expired')])

    def test_opensnitch_explains_action_before_rule_name_order(self):
        later_block = replace(self.deny, id='b' * 32, port=443, protocol='tcp')
        allow = replace(later_block, id='c' * 32, action='allow')
        report = applicable_rules(self.connection, FirewallState(rules=(later_block, allow, self.deny)))
        self.assertEqual(report.matches[0].rule, self.deny)
        self.assertEqual([(item.rule.id, item.precedence_reason) for item in report.matches[1:]], [
            (later_block.id, 'OpenSnitch takes the first matching Block in rule-name order.'),
            (allow.id, 'OpenSnitch gives matching Block rules precedence over Allow rules.'),
        ])

    def test_opensnitch_explains_last_allow_with_no_block(self):
        earlier = replace(self.deny, action='allow')
        later = replace(earlier, id='b' * 32, port=443, protocol='tcp')
        report = applicable_rules(self.connection, FirewallState(rules=(earlier, later)))
        self.assertEqual(report.matches[0].rule, later)
        self.assertEqual(report.matches[1].precedence_reason,
                         'OpenSnitch takes the last matching Allow in rule-name order.')

    def test_nftables_explains_endpoint_scope_and_same_scope_exception(self):
        address = Rule('nftables', 'deny', 'boot', address=self.connection.ip, id='a' * 32)
        block = replace(address, id='b' * 32, port=443, protocol='tcp')
        allow = replace(block, id='c' * 32, action='allow')
        report = applicable_rules(self.connection, FirewallState(rules=(address, allow, block)))
        self.assertEqual(report.matches[0].rule, allow)
        self.assertEqual([(item.rule.id, item.precedence_reason) for item in report.matches[1:]], [
            (block.id, 'Allow exceptions are checked before Block rules of the same scope.'),
            (address.id, 'An exact IP, port, and protocol match is checked before a destination-only rule.'),
        ])

    def test_nftables_orders_overlapping_company_networks_by_asn(self):
        connection = replace(self.connection, ip='8.8.8.8')
        first = Rule('nftables', 'deny', 'boot', asn=111, prefixes=('8.8.8.0/24',), id='a' * 32)
        second = replace(first, asn=222, id='b' * 32)
        report = applicable_rules(connection, FirewallState(rules=(second, first)))
        self.assertEqual(report.matches[0].rule, first)
        self.assertEqual(report.matches[1].precedence_reason,
                         'Matching company networks are checked in ascending ASN order.')

    def test_firewalld_explains_drops_without_claiming_a_specific_tied_rule_won(self):
        address = Rule('firewalld', 'deny', 'always', address=self.connection.ip, policy='egress', id='a' * 32)
        port = replace(address, id='b' * 32, port=443, protocol='tcp')
        allow = replace(port, id='c' * 32, action='allow')
        other_policy = replace(allow, id='d' * 32, policy='other')
        report = applicable_rules(self.connection, FirewallState(rules=(address, port, allow, other_policy)))
        matches = {item.rule.id: item for item in report.matches}
        self.assertEqual(matches[address.id].status, 'Same top precedence')
        self.assertEqual(matches[port.id].status, 'Same top precedence')
        self.assertIn('same action and priority', matches[port.id].precedence_reason)
        self.assertEqual(matches[allow.id].precedence_reason,
                         'firewalld checks Block rules before Allow rules in this policy.')
        self.assertEqual(matches[other_policy.id].precedence_reason, '')

    def test_high_opensnitch_allow_runs_before_the_normal_block(self):
        allow = replace(self.deny, id='f' * 32, action='allow', port=443, protocol='tcp', priority=1)
        rules = (self.deny, allow)
        messages = {'Rule': dict, 'Operator': dict}
        native = rule_message(allow, messages)
        self.assertTrue(native['precedence'])
        self.assertLess(native['name'], rule_message(self.deny, messages)['name'])
        connection = replace(self.connection, observed_verdict='allow', observed_rule=native['name'])
        report = applicable_rules(connection, FirewallState(rules=rules))
        self.assertEqual(report.reported_rule_id, allow.id)
        self.assertEqual(report.matches[0].rule, allow)
        self.assertIn('High priority', report.matches[1].precedence_reason)
        self.assertEqual(RuleMatcher(rules).match(self.connection), allow)
        self.assertEqual(inspect_rules(rules, {}, now=100)[0], ())

    def test_same_high_opensnitch_priority_uses_first_rule_name_for_either_action(self):
        deny = replace(self.deny, priority=1)
        allow = replace(deny, id='1' * 32, action='allow', port=443, protocol='tcp')
        report = applicable_rules(self.connection, FirewallState(rules=(deny, allow)))
        self.assertEqual(report.matches[0].rule, allow)
        self.assertIn('first matching High-priority rule', report.matches[1].precedence_reason)

    def test_firewalld_compares_numeric_priority_before_action(self):
        block = Rule('firewalld', 'deny', 'always', address=self.connection.ip, policy='egress', id='a' * 32)
        allow = replace(block, id='b' * 32, action='allow', port=443, protocol='tcp', priority=-10)
        self.assertIn('priority="-10"', rich_rule(allow))
        self.assertNotIn('priority=', rich_rule(block))
        report = applicable_rules(self.connection, FirewallState(rules=(block, allow)))
        self.assertEqual(report.matches[0].rule, allow)
        self.assertIn('-10 before 0', report.matches[1].precedence_reason)
        tied = replace(block, priority=-10)
        report = applicable_rules(self.connection, FirewallState(rules=(tied, allow)))
        self.assertTrue(all(item.status == 'Same top precedence' for item in report.matches))
        self.assertIsNone(RuleMatcher((tied, allow)).match(self.connection))

    def test_rule_validation_and_legacy_records(self):
        self.assertNotIn('priority', self.deny.to_record())
        self.assertEqual(Rule(**self.deny.to_record()).priority, 0)
        self.assertEqual(Rule(**replace(self.deny, priority=1).to_record()).priority, 1)
        for value in (-1, 2, True):
            with self.subTest(priority=value), self.assertRaises(ValueError):
                replace(self.deny, priority=value)
        with self.assertRaises(ValueError):
            Rule('nftables', 'deny', 'boot', address=self.connection.ip, priority=1)
        with self.assertRaises(ValueError):
            Rule('firewalld', 'allow', 'always', address=self.connection.ip, policy='egress', priority=-32769)

    def test_priority_filter_categories_follow_backend_semantics(self):
        firewalld = Rule('firewalld', 'deny', 'always', address=self.connection.ip, policy='egress')
        cases = (
            (self.deny, 'normal'),
            (replace(self.deny, priority=1), 'high'),
            (firewalld, 'normal'),
            (replace(firewalld, priority=-100), 'high'),
            (replace(firewalld, priority=100), 'low'),
            (Rule('nftables', 'deny', 'boot', address=self.connection.ip), 'fixed'),
        )
        for rule, category in cases:
            with self.subTest(backend=rule.backend, priority=rule.priority):
                self.assertEqual(rule_priority_category(rule), category)


class UpdateRuleTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.firewall = FirewallRules(path=Path(temp.name) / 'rules.json')
        patcher = patch.object(self.firewall, 'apply')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_disable_and_enable_keep_identity_and_remaining_lifetime(self):
        original = self.firewall.change(Rule('nftables', 'deny', 'hour', address='192.0.2.2'))
        with (patch('gtksnitch.firewall.run_nft') as nft,
              patch('gtksnitch.firewall.time', return_value=original.created + 10) as clock):
            disabled = self.firewall.update_rule(original, replace(original, disabled=True))
            self.assertNotIn(original.address, nft.call_args.args[0])
            self.assertEqual(self.firewall.read_policy().profile_rules, ())
            clock.return_value = original.created + 20
            restored = self.firewall.update_rule(disabled, replace(disabled, disabled=False))
            self.assertIn(original.address, nft.call_args.args[0])
        self.assertEqual(restored, replace(original, modified_at=original.created + 20))
        self.assertEqual(disabled.expires_at, original.expires_at)

    def test_edits_replace_the_scope_without_adding_a_second_record(self):
        original = self.firewall.change(Rule('nftables', 'deny', 'hour', address='192.0.2.2'))
        with patch('gtksnitch.firewall.run_nft') as nft:
            changed = self.firewall.update_rule(original, replace(original, address='192.0.2.5', action='allow'))
            self.assertIn('allow4', nft.call_args.args[0])
            self.assertIn(changed.address, nft.call_args.args[0])
            self.assertNotIn(original.address, nft.call_args.args[0])
            self.assertEqual(nft.call_count, 1)
        self.assertEqual((changed.id, changed.expires_at), (original.id, original.expires_at))
        self.assertEqual(self.firewall.read_policy().rules, (changed,))
        with self.assertRaisesRegex(FirewallError, 'changed'):
            self.firewall.update_rule(original, replace(original, disabled=True))

    def test_backend_failure_restores_the_pre_edit_rule(self):
        original = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.2'))
        changed = replace(original, address='192.0.2.3', modified_at=original.created + 30)
        with (patch.object(self.firewall, 'remove_backup_rule') as remove,
              patch('gtksnitch.firewall.time', return_value=original.created + 30),
              patch.object(self.firewall, 'set_rule_enabled', side_effect=[FirewallError('failed to apply'), None]) as enable):
            with self.assertRaisesRegex(FirewallError, 'failed to apply'):
                self.firewall.update_rule(original, changed)
            remove.assert_called_once_with(original)
            self.assertEqual(enable.call_args_list, [call(changed, True), call(original, True)])
        self.assertEqual(self.firewall.read_policy().rules, (original,))

    def test_firewalld_priority_change_replaces_the_rich_rule_and_survives_backup(self):
        original = self.firewall.change(Rule('firewalld', 'allow', 'hour', address='192.0.2.2', policy='egress'))
        raised = replace(original, priority=-100, modified_at=original.created + 30)
        with (patch('gtksnitch.firewall.update_firewalld') as update,
              patch('gtksnitch.firewall.time', return_value=original.created + 30)):
            self.assertEqual(self.firewall.update_rule(original, raised), raised)
        self.assertEqual(update.call_args_list, [call(original, True, seconds=3570), call(raised, False, seconds=3570)])
        imported, skipped = self.firewall.decode_backup(self.firewall.export_backup())
        self.assertEqual((imported.rules, skipped), ((raised,), 0))

    def test_disabled_rule_stays_disabled_through_profile_changes_and_restore(self):
        home = self.firewall.create_profile('Home')
        original = self.firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.2', profile=home))
        with (patch.object(self.firewall, 'set_rule_enabled') as enable,
              patch.object(self.firewall, 'remove_backup_rule') as remove):
            self.firewall.set_active_profile(home)
            disabled = self.firewall.update_rule(original, replace(original, disabled=True))
            enable.reset_mock()
            remove.reset_mock()
            backup = self.firewall.export_backup()
            self.firewall.set_enabled(False)
            self.firewall.set_active_profile('')
            self.firewall.set_enabled(True)
            self.firewall.restore_backup(backup)
            enable.assert_not_called()
            remove.assert_not_called()
        policy = self.firewall.read_policy()
        self.assertEqual(policy.rules, (disabled,))
        self.assertEqual(policy.profile_rules, ())


class ProcessRuleTests(TestCase):
    def setUp(self):
        self.firefox = '/usr/bin/firefox'
        self.row = Connection('socket', 'Firefox', 'cdn.example.org', '192.0.2.2', 443, 'TCP', None, '', '',
                              owners=(ProcessOwner('10', 'Firefox', executable=self.firefox),),
                              owner_source='ss', direction='outgoing', uid=1000)

    def test_direct_rules_remain_visible_without_observed_destination_or_active_profile(self):
        from gtksnitch.rule_evidence import process_rule_matches

        direct = Rule('opensnitch', 'allow', 'always', executable=self.firefox, address='192.0.2.50',
                      id='1' * 32, disabled=True, profile='f' * 32)
        other = replace(direct, id='2' * 32, executable='/tmp/firefox')
        self.assertEqual(process_rule_matches('Firefox', (other, direct), (), known_executables={self.firefox}),
                         {direct.id: 'executable'})

    def test_shared_rules_use_direction_endpoint_account_and_hostname_evidence(self):
        from gtksnitch.rule_evidence import process_rule_matches

        address = Rule('nftables', 'deny', 'boot', address=self.row.ip, id='1' * 32)
        system = replace(address, account_scope='system', id='2' * 32)
        wrong_port = replace(address, port=80, protocol='tcp', id='3' * 32)
        hostname = Rule('opensnitch', 'deny', 'always', hostname=self.row.host, id='4' * 32)
        inbound = Rule('nftables', 'deny', 'boot', direction='incoming', port=443, protocol='tcp', id='5' * 32)
        rules = (address, system, wrong_port, hostname, inbound)
        self.assertEqual(process_rule_matches('Firefox', rules, (self.row,)),
                         {address.id: 'endpoint', hostname.id: 'possible-hostname'})
        incoming = replace(self.row, direction='incoming', local_endpoint='127.0.0.1:443')
        self.assertEqual(process_rule_matches('Firefox', rules, (incoming,)), {inbound.id: 'endpoint'})

    def test_reported_match_and_other_apps_do_not_cross_scope(self):
        from gtksnitch.rule_evidence import process_rule_matches

        reported = Rule('opensnitch', 'deny', 'always', hostname='known.example', id='1' * 32)
        unrelated = Rule('nftables', 'deny', 'boot', address='192.0.2.9', id='2' * 32)
        event = replace(self.row, observed_verdict='deny', observed_rule=f'gtksnitch-{reported.id}')
        other_app = replace(self.row, app='Other', owners=(), ip=unrelated.address)
        self.assertEqual(process_rule_matches('Firefox', (reported, unrelated), (event, other_app)),
                         {reported.id: 'reported'})
