import os
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock

from gtksnitch.connections import Connection
from gtksnitch.firewall import FirewallState, Rule, nft_profile_commands
from gtksnitch.firewall_activity import RuleMatcher
from gtksnitch.rule_evidence import applicable_rules, process_rule_matches


class InboundRuleTests(TestCase):
    def test_input_interface_is_only_a_possible_match_without_packet_ingress(self):
        base = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    id='a' * 32)
        exception = replace(base, action='allow', local_interface='eth0', id='b' * 32)
        connection = Connection('x', 'example', '', 'fe80::8', 51842, 'TCP', None, '', '',
                                direction='incoming', local_endpoint='[fe80::1]%eth0:8443')
        policy = FirewallState(rules=(base, exception))
        matcher = RuleMatcher(policy.rules)
        self.assertIsNone(matcher.match(connection))
        self.assertIsNone(matcher.match(replace(connection, local_endpoint='[fe80::1]:8443')))
        self.assertEqual(RuleMatcher((base,)).match(connection), base)
        matches = {entry.rule.id: entry for entry in applicable_rules(connection, policy, matcher=matcher).matches}
        self.assertEqual(matches[exception.id].status, 'Possible interface match')
        self.assertEqual(matches[base.id].status, 'Conditional precedence')
        self.assertIn('ingress', matches[exception.id].precedence_reason)
        self.assertEqual(process_rule_matches(connection.app, policy.rules, (connection,)),
                         {base.id: 'endpoint', exception.id: 'possible-interface'})

        more_specific = replace(base, source_network='fe80::/64')
        self.assertEqual(RuleMatcher((more_specific, exception)).match(connection), more_specific)

    def test_wildcard_listener_match_uses_the_saved_ip_family_and_specific_addresses(self):
        cgroup = '/system.slice/example.service'
        legacy = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                      listener_cgroup=cgroup, listener_cgroup_id=1234, listener_wildcard=True)
        connection = Connection('x', 'example', '', '192.0.2.8', 51842, 'TCP', None, '', '',
                                direction='incoming', local_endpoint='192.0.2.1:8443', cgroup=cgroup)
        self.assertEqual(RuleMatcher((legacy,)).match(connection), legacy)
        scoped = replace(legacy, listener_wildcard_families=(6,), listener_addresses=('192.0.2.2',))
        matcher = RuleMatcher((scoped,))
        self.assertIsNone(matcher.match(connection))
        self.assertEqual(matcher.match(replace(connection, local_endpoint='[2001:db8::1]:8443')), scoped)
        self.assertEqual(matcher.match(replace(connection, local_endpoint='[::ffff:192.0.2.2]:8443')), scoped)
        self.assertIsNone(matcher.match(replace(connection, local_endpoint='[::ffff:192.0.2.1]:8443')))

    def test_service_match_and_inspector_require_the_observed_cgroup(self):
        cgroup = '/system.slice/example.service'
        general = Rule('nftables', 'allow', 'boot', direction='incoming', protocol='udp',
                       port=8443, id='a' * 32)
        scoped = replace(general, action='deny', id='b' * 32, listener_cgroup=cgroup, listener_cgroup_id=1234)
        connection = Connection('x', 'example', '', '192.0.2.8', 51842, 'UDP', None, '', '',
                                direction='incoming', local_endpoint='192.0.2.1:8443', cgroup=cgroup)
        policy = FirewallState(rules=(general, scoped))
        matcher = RuleMatcher(policy.rules)
        self.assertEqual(matcher.match(connection), scoped)
        self.assertEqual(matcher.match(replace(connection, cgroup=cgroup + '/worker')), scoped)
        self.assertEqual(matcher.match(replace(connection, cgroup=cgroup + '-other')), general)
        self.assertEqual(matcher.match(replace(connection, cgroup='')), general)
        matches = applicable_rules(connection, policy, matcher=matcher).matches
        self.assertEqual([entry.rule for entry in matches], [scoped, general])
        self.assertIn('listener scope', matches[1].precedence_reason)

        pinned = replace(scoped, listener_addresses=('192.0.2.1',))
        matcher = RuleMatcher((general, pinned))
        self.assertEqual(matcher.match(connection), pinned)
        self.assertEqual(matcher.match(replace(connection, local_endpoint='[::ffff:192.0.2.1]:8443')), pinned)
        self.assertEqual(matcher.match(replace(connection, local_endpoint='192.0.2.2:8443')), general)

    def test_input_policy_scopes_source_and_local_port_and_ignores_replies(self):
        permit = Rule('nftables', 'allow', 'boot', direction='incoming', source_network='192.168.1.10/24',
                      protocol='tcp', port=22, id='a' * 32)
        block = Rule('nftables', 'deny', 'hour', direction='incoming', protocol='tcp', port=22,
                     created=100, id='b' * 32)
        self.assertEqual(permit.source_network, '192.168.1.0/24')
        commands = nft_profile_commands(1000, (block, permit), now=200)
        exact = 'ct direction original ip saddr 192.168.1.0/24 tcp dport @in_' + permit.id + ' accept'
        broad = 'ct direction original tcp dport @in_' + block.id + ' drop'
        self.assertLess(commands.index(exact), commands.index(broad))
        self.assertIn('22 timeout 3500s', commands)
        connection = Connection('x', 'sshd', '', '192.168.1.8', 51842, 'TCP', None, '', '',
                                direction='incoming', local_endpoint='192.168.1.1:22')
        matcher = RuleMatcher((block, permit))
        self.assertEqual(matcher.match(connection), permit)
        self.assertEqual(matcher.match(replace(connection, ip='203.0.113.3')), block)
        self.assertIsNone(matcher.match(replace(connection, direction='outgoing')))


class ExecutablePinTests(TestCase):
    def test_live_hash_abandons_an_incomplete_digest_when_the_budget_expires(self):
        from gtksnitch.executable_identity import digest_open_executable, open_executable

        with TemporaryDirectory() as directory:
            path = Path(directory) / 'client'
            data = b'fixture executable\0' * 100_000
            path.write_bytes(data)
            path.chmod(0o700)
            budget = Mock(return_value=.1)

            with open_executable(path) as stream:
                tracked = Mock(wraps=stream)

                def expire_after_read(size):
                    result = stream.read(size)
                    budget.return_value = 0
                    return result

                tracked.read.side_effect = expire_after_read
                with self.assertRaises(TimeoutError):
                    digest_open_executable(tracked, verification_budget=budget)
                tracked.read.assert_called_once()
                self.assertLess(stream.tell(), len(data))

            budget.return_value = .1
            with open_executable(path) as stream:
                _, digest = digest_open_executable(stream, verification_budget=budget)
                self.assertEqual(digest, sha256(data).hexdigest())
                self.assertEqual(stream.tell(), len(data))

            budget.return_value = 0
            with open_executable(path) as stream, self.assertRaises(TimeoutError):
                digest_open_executable(stream, verification_budget=budget)
            budget.return_value = .1
            with open_executable(path) as stream:
                self.assertEqual(digest_open_executable(stream, verification_budget=budget)[1], digest)
                self.assertEqual(stream.tell(), 0)

    def test_digest_checks_the_open_executable_and_detects_replacement(self):
        from gtksnitch.executable_identity import (
            executable_digest,
            matches_running_executable,
        )

        with TemporaryDirectory() as directory:
            path = Path(directory) / 'client'
            path.write_bytes(b'first executable')
            path.chmod(0o700)
            digest = executable_digest(str(path))
            process = Path(directory) / '123'
            process.mkdir()
            (process / 'exe').symlink_to(path)
            self.assertTrue(matches_running_executable(str(path), digest, 123, os.getuid(), proc=Path(directory)))
            path.write_bytes(b'new executable')
            self.assertFalse(matches_running_executable(str(path), digest, 123, os.getuid(), proc=Path(directory)))
            self.assertFalse(matches_running_executable(str(path), digest, 123, os.getuid() + 1, proc=Path(directory)))


class OutboundAccountScopeTests(TestCase):
    def test_older_rules_keep_their_scope_and_scoped_rules_round_trip(self):
        base = Rule('nftables', 'deny', 'boot', address='192.0.2.5')
        self.assertNotIn('account_scope', base.to_record())
        self.assertEqual(Rule(**base.to_record()).account_scope, 'all')
        current_user = replace(base, account_scope='user')
        self.assertEqual(Rule(**current_user.to_record()), current_user)
        self.assertNotEqual(base.signature, current_user.signature)

    def test_only_supported_outbound_backends_accept_account_scope(self):
        cases = (
            dict(backend='opensnitch', duration='always', address='192.0.2.5', account_scope='user'),
            dict(backend='nftables', duration='boot', port=443, protocol='tcp',
                 direction='incoming', account_scope='system'),
            dict(backend='nftables', duration='boot', address='192.0.2.5', account_scope='0-999 drop'),
        )
        for fields in cases:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                Rule(action='deny', **fields)

    def test_nft_keeps_uid_predicates_order_and_timeouts_across_rebuilds(self):
        from gtksnitch.firewall import nft_commands

        shared = Rule('nftables', 'deny', 'boot', address='192.0.2.5')
        current_user = replace(shared, action='allow', account_scope='user', duration='hour', created=100)
        company = Rule('nftables', 'deny', 'boot', asn=13335, prefixes=('1.0.0.0/24',), account_scope='system')
        incremental = nft_commands(1000, current_user, organizations=((13335, 'system'),))
        rebuilt = nft_profile_commands(1000, (shared, current_user, company), now=200)
        user_rule = 'meta skuid 1000 ip daddr @user_allow4 accept'
        shared_rule = 'ip daddr @deny4 drop'
        company_rule = 'meta skuid { 0-999, 61184-65519 } ip daddr @system_asn13335_4 drop'
        for script in (incremental, rebuilt):
            self.assertLess(script.index(user_rule), script.index(shared_rule))
            self.assertLess(script.index(shared_rule), script.index(company_rule))
        self.assertIn('user_allow4 { 192.0.2.5 timeout 3500s }', rebuilt)
        self.assertIn('system_asn13335_4 { 1.0.0.0/24 }', rebuilt)
        disabled = nft_profile_commands(1000, (company,), enabled=False)
        self.assertIn('add set inet gtksnitch_1000 system_asn13335_4', disabled)
        self.assertNotIn(company_rule, disabled)

    def test_matcher_checks_socket_owner_and_account_precedence(self):
        from unittest.mock import patch

        shared = Rule('nftables', 'allow', 'boot', address='192.0.2.5')
        system = replace(shared, action='deny', account_scope='system')
        user = replace(system, account_scope='user')
        row = Connection('x', 'client', '', shared.address, 443, 'TCP', None, '', '')
        matcher = RuleMatcher((user, shared, system))
        with patch('gtksnitch.firewall_activity.getuid', return_value=1000):
            for uid, winner in ((1000, user), (0, system), (61184, system), (65519, system),
                                (65520, shared), (1001, shared), (None, shared)):
                with self.subTest(uid=uid):
                    self.assertEqual(matcher.match(replace(row, uid=uid)), winner)

    def test_insights_does_not_suggest_removing_user_block_covered_only_by_global_allow(self):
        from gtksnitch.rule_insights import inspect_rules

        block = Rule('nftables', 'deny', 'boot', address='192.0.2.5', account_scope='user', id='1' * 32)
        shared = replace(block, action='allow', account_scope='all', id='2' * 32)
        scoped = replace(shared, account_scope='user', id='3' * 32)
        self.assertEqual(inspect_rules((block, shared), {})[0], ())
        coverage = inspect_rules((block, scoped), {})[0]
        self.assertEqual([(item.rule, item.covering_rule) for item in coverage], [(block, scoped)])
