import json
import os
import re
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from time import time
from unittest.mock import call, patch

from gtksnitch.connections import Connection, ProcessOwner
from gtksnitch.filters import ConnectionFilters
from gtksnitch.firewall import (
    FirewallError,
    FirewallRules,
    Rule,
    bind_listener_rule,
    nft_commands,
    nft_profile_commands,
    rich_rule,
    update_firewalld,
)
from gtksnitch.firewall_activity import (
    FirewallActivity,
    RuleMatcher,
    connection_status,
    process_firewall_statuses,
    rules_by_executable,
    verified_programs,
)
from gtksnitch.live import parse_sockets
from gtksnitch.opensnitch import rule_message


class RuleTests(unittest.TestCase):
    def test_incoming_local_address_limits_exact_ports_and_ranges(self):
        broad = Rule('nftables', 'allow', 'boot', direction='incoming', protocol='tcp',
                     port=8443, id='a' * 32)
        scoped = replace(broad, action='deny', local_address='192.0.2.10', id='b' * 32)
        ranged = replace(scoped, local_address='2001:db8::10', port=8440, port_end=8450, id='c' * 32)
        script = nft_profile_commands(1000, [broad, scoped, ranged])
        exact_match = f'ip daddr 192.0.2.10 tcp dport @in_{scoped.id} drop'
        self.assertIn(f'ip6 daddr 2001:db8::10 tcp dport @in_{ranged.id} drop', script)
        self.assertLess(script.index(exact_match), script.index(f'tcp dport @in_{broad.id} accept'))
        self.assertIn('192.0.2.10:8443', scoped.target)
        self.assertIn('[2001:db8::10]:8440-8450', ranged.target)
        self.assertNotEqual(scoped.signature, broad.signature)
        self.assertEqual(Rule(**scoped.to_record()), scoped)

        matcher = RuleMatcher([broad, scoped, ranged])
        connection = Connection('socket', 'Server', '', '198.51.100.2', 54321, 'TCP', None, '', '',
                                direction='incoming')
        for endpoint, expected in (
            ('192.0.2.10:8443', (broad, scoped)),
            ('[::ffff:192.0.2.10]:8443', (broad, scoped)),
            ('192.0.2.11:8443', (broad,)),
            ('[2001:db8::10]:8444', (ranged,)),
            ('[2001:db8::11]:8444', ()),
            ('[2001:db8::10]:9000', ()),
        ):
            with self.subTest(endpoint=endpoint):
                self.assertEqual(set(matcher.matches(replace(connection, local_endpoint=endpoint))), set(expected))

    def test_incoming_local_address_rejects_mixed_or_ambiguous_scopes(self):
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='udp', port=8443)
        for changes in (
            {'local_address': '0.0.0.0'},
            {'local_address': 'fe80::1%enp1s0'},
            {'local_address': '192.0.2.10/24'},
            {'local_address': '192.0.2.10', 'source_network': '2001:db8::/64'},
            {'local_address': '192.0.2.10', 'listener_cgroup': '/system.slice/example.service'},
            {'local_address': '192.0.2.10', 'direction': 'outgoing', 'address': '198.51.100.1'},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(rule, **changes)

    def test_incoming_interface_scopes_rules_and_takes_precedence_at_the_same_address(self):
        for protocol, address, source in (('tcp', '192.0.2.10', '192.0.2.0/24'),
                                          ('udp', 'fe80::10', 'fe80::/64')):
            with self.subTest(protocol=protocol):
                broad = Rule('nftables', 'allow', 'boot', direction='incoming', protocol=protocol,
                             port=8440, port_end=8450, local_address=address, source_network=source, id='a' * 32)
                scoped = replace(broad, action='deny', local_interface='enp3s0.4', id='b' * 32)
                other = replace(scoped, local_interface='enp3s0.5', id='c' * 32)
                script = nft_profile_commands(1000, [broad, scoped, other])
                family = 'ip6' if ':' in address else 'ip'
                rule = f'ct direction original iifname "enp3s0.4" {family} saddr {source} {family} daddr {address}'
                self.assertIn(f'{rule} {protocol} dport @in_{scoped.id} drop', script)
                self.assertLess(script.index(rule), script.index(f'{protocol} dport @in_{broad.id} accept'))
                self.assertNotEqual(scoped.signature, other.signature)
                self.assertNotEqual(scoped.signature, broad.signature)
                self.assertIn('enp3s0.4', scoped.target)
                self.assertEqual(Rule(**scoped.to_record()), scoped)
                self.assertNotIn('local_interface', broad.to_record())

    def test_incoming_interface_rejects_inexact_names_and_unsupported_scopes(self):
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='udp', port=8443)
        for name in ('eth*', 'eth0/1', 'eth 0', '..', 'abcdefghijklmnop', 'eth"0', 'eth0\n'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                replace(rule, local_interface=name)
        with self.assertRaises(ValueError):
            replace(rule, local_interface='eth0', listener_cgroup='/system.slice/example.socket')
        with self.assertRaises(ValueError):
            replace(rule, local_interface='eth0', direction='outgoing', address='198.51.100.1')

    def test_incoming_listener_enforces_the_socket_cgroup_before_an_unscoped_rule(self):
        general = Rule('nftables', 'allow', 'boot', direction='incoming', protocol='tcp',
                       port=8443, id='a' * 32)
        listener = replace(general, action='deny', listener_cgroup='/system.slice/example.service',
                           listener_cgroup_id=1234, id='b' * 32)
        script = nft_profile_commands(1000, [general, listener])
        scoped = f'tcp dport @in_{listener.id} socket wildcard 0 socket cgroupv2 level 2 1234 drop'
        self.assertLess(script.index(scoped), script.index(f'tcp dport @in_{general.id} accept'))
        self.assertNotEqual(listener.signature, general.signature)
        self.assertEqual(Rule(**listener.to_record()), listener)
        with self.assertRaisesRegex(ValueError, 'Verify the listener'):
            nft_profile_commands(1000, [replace(listener, listener_cgroup_id=0)])

    def test_incoming_listener_rejects_ambiguous_scope(self):
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443)
        for cgroup in ('/system.slice/../example.service', '/user.slice/user@1000.service', '/init.scope',
                       '/system.slice/app-session.scope',
                       '/system.slice/example.service/example.socket',
                       '/user.slice/user-1000.slice/user@1000.service/app.slice/example.socket',
                       '/user.slice/user-1000.slice/user@1001.service/app.slice/app-example.scope',
                       '/user.slice/user-1000.slice/user@1000.service/app.slice/session-1.scope'):
            with self.subTest(cgroup=cgroup), self.assertRaises(ValueError):
                replace(draft, listener_cgroup=cgroup)
        with self.assertRaises(ValueError):
            replace(draft, port_end=8444, listener_cgroup='/system.slice/example.service')

    def test_nft_profile_groups_ipv4_and_ipv6_in_a_timed_outgoing_range(self):
        rule = Rule('nftables', 'deny', 'hour', address='192.0.2.9,2001:db8::9', protocol='tcp',
                    port=800, port_end=900, id='a' * 32, created=100)
        draft = nft_profile_commands(1000, [rule], now=200)
        for family, address in ((4, '192.0.2.9'), (6, '2001:db8::9')):
            name = f'out_{rule.id}_{family}'
            self.assertIn(f'{name} {{ type ipv{family}_addr . inet_service; flags interval,timeout;', draft)
            self.assertIn(f'{name} {{ {address} . 800-900 timeout 3500s }}', draft)
            self.assertIn(f'tcp dport @{name} drop', draft)
        self.assertLess(draft.index('@allow4tcp accept'), draft.index(f'@out_{rule.id}_4 drop'))
        self.assertLess(draft.index(f'@out_{rule.id}_4 drop'), draft.index('@allow4 accept'))

    def test_grouped_firewalld_add_rolls_back_each_successful_member(self):
        rule = Rule('firewalld', 'deny', 'always', address='192.0.2.9,2001:db8::9', policy='egress')
        mutations = []

        def run(args, **kwargs):
            if '--query-rich-rule=' in args[-1]:
                return CompletedProcess(args, 1)
            if args[-1].startswith('--add-rich-rule=') and '2001:db8::9' in args[-1]:
                raise FirewallError('second address failed')
            mutations.append(('--permanent' in args, args[-1].partition('=')[0]))

        with (patch('gtksnitch.firewall.firewalld_policies', return_value=('egress',)),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/firewall-cmd'),
              patch('gtksnitch.firewall.run_command', side_effect=run)):
            with self.assertRaisesRegex(FirewallError, 'second address failed'):
                update_firewalld(rule, remove=False)
        self.assertEqual(mutations, [
            (True, '--add-rich-rule'), (False, '--add-rich-rule'),
            (False, '--remove-rich-rule'), (True, '--remove-rich-rule'),
        ])

    def test_grouped_firewalld_remove_restores_remaining_timeout_after_partial_failure(self):
        rule = Rule('firewalld', 'deny', 'hour', address='192.0.2.8,192.0.2.9,2001:db8::9',
                    policy='egress', created=100)
        mutations = []

        def run(args, **kwargs):
            if '--query-rich-rule=' in args[-1]:
                return CompletedProcess(args, int('192.0.2.8' in args[-1]))
            if args[-1].startswith('--remove-rich-rule=') and '2001:db8::9' in args[-1]:
                raise FirewallError('IPv6 address could not be removed')
            mutations.append(args)

        with (patch('gtksnitch.firewall.firewalld_policies', return_value=('egress',)),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/firewall-cmd'),
              patch('gtksnitch.firewall.time', return_value=200),
              patch('gtksnitch.firewall.run_command', side_effect=run)):
            with self.assertRaisesRegex(FirewallError, 'could not be removed'):
                update_firewalld(rule, remove=True)
        removed, restored = mutations
        self.assertTrue(removed[-1].startswith('--remove-rich-rule='))
        self.assertIn('192.0.2.9', removed[-1])
        self.assertTrue(restored[-1].startswith('--add-rich-rule='))
        self.assertIn('192.0.2.9', restored[-1])
        self.assertIn('--timeout=3500', restored)

    def test_opensnitch_multiple_addresses_and_inclusive_range_round_trip(self):
        rule = Rule('opensnitch', 'deny', 'hour', address='2001:0db8::1, 192.0.2.9, 192.0.2.9',
                    protocol='tcp', port=800, port_end=1234)
        self.assertEqual(rule.address, '192.0.2.9,2001:db8::1')
        self.assertEqual(Rule(**rule.to_record()), rule)
        message = rule_message(rule, {'Operator': dict, 'Rule': dict})
        operators = {item['operand']: item for item in message['operator']['list']}
        for endpoint in ('192.0.2.9', '2001:db8::1'):
            self.assertRegex(endpoint, operators['dest.ip']['data'])
        self.assertNotRegex('192.0.2.90', operators['dest.ip']['data'])
        for port in range(65536):
            self.assertEqual(bool(re.fullmatch(operators['dest.port']['data'], str(port))), 800 <= port <= 1234)
        self.assertRegex('tcp6', operators['protocol']['data'])
        self.assertNotRegex('udp', operators['protocol']['data'])
        matcher = RuleMatcher((rule,))
        for endpoint in rule.addresses:
            self.assertEqual(tuple(matcher.endpoint_matches(endpoint, 1234, 'TCP', ())), (rule,))
            self.assertEqual(tuple(matcher.endpoint_matches(endpoint, 1235, 'TCP', ())), ())

    def test_native_port_ranges_keep_their_protocol_and_nft_timeout(self):
        firewalld = Rule('firewalld', 'allow', 'always', address='192.0.2.9', protocol='tcp',
                        port=800, port_end=900, policy='egress')
        self.assertIn('port port="800-900" protocol="tcp"', rich_rule(firewalld))
        incoming = Rule('nftables', 'deny', 'hour', direction='incoming', protocol='udp',
                        port=800, port_end=900, id='a' * 32, created=100)
        draft = nft_profile_commands(1000, [incoming], now=200)
        self.assertIn('type inet_service; flags interval,timeout;', draft)
        self.assertIn('{ 800-900 timeout 3500s }', draft)
        self.assertIn('udp dport @in_', draft)

    def test_opensnitch_hostname_lists_and_domain_lists_keep_distinct_scopes(self):
        for kind in ('hostname', 'domain'):
            rule = Rule('opensnitch', 'deny', 'always', **{kind: 'api.example.org, test.example.org'},
                        protocol='udp', port=53)
            message = rule_message(rule, {'Operator': dict, 'Rule': dict})
            host_pattern = message['operator']['list'][0]['data']
            self.assertRegex('api.example.org.', host_pattern)
            self.assertNotRegex('not-api.example.org', host_pattern)
            different_depth = 'child.api.example.org'
            matcher = RuleMatcher((rule,))
            match = tuple(matcher.endpoint_matches('192.0.2.1', 53, 'UDP', (), observed=different_depth))
            self.assertEqual((bool(re.search(host_pattern, different_depth)), bool(match)),
                             (kind == 'domain', kind == 'domain'))
            self.assertEqual(tuple(matcher.endpoint_matches('192.0.2.1', 54, 'UDP', (), observed='api.example.org')), ())

    def test_rejects_unsupported_or_ambiguous_rules(self):
        defaults = dict(backend='nftables', action='deny', duration='hour', address='2001:db8::1')
        for fields in (
            {'address': '1.2.3.4\nflush ruleset'},
            {'address': 'fe80::1%eth0'},
            {'address': '0.0.0.0'},
            {'duration': 'always'},
            {'executable': '/usr/lib/firefox/firefox'},
            {'protocol': 'tcp', 'port': 65536},
            {'address': '192.0.2.1,invalid'},
            {'protocol': 'tcp', 'port': 900, 'port_end': 800},
            {'protocol': 'tcp', 'port': True},
            {'protocol': 'icmp', 'port': 443},
            {'policy': 'external'},
            {'duration': 'boot', 'snoozed': True},
            {'action': 'allow', 'snoozed': True},
            {'created': float('nan')},
            {'modified_at': float('nan')},
            {'notes': 'x' * 2001},
            {'notes': 'bad\x00text'},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                Rule(**(defaults | fields))

    def test_nft_uses_own_table_and_kernel_timeout(self):
        rule = Rule('nftables', 'deny', 'day', address='2001:0db8::1', protocol='tcp', port=443)
        script = nft_commands(1000, rule)
        self.assertIn('add element inet gtksnitch_1000 deny6tcp { 2001:db8::1 . 443 timeout 86400s }', script)
        self.assertTrue(all('inet gtksnitch_1000 ' in row or row == 'add table inet gtksnitch_1000'
                            for row in script.splitlines()))
        self.assertLess(script.index('daddr . tcp dport @allow6tcp'), script.index('daddr @deny6'))
        self.assertNotIn('add element', nft_commands(1000, rule, remove=True))

    def test_company_uses_public_ranges_and_keeps_exact_exceptions_first(self):
        rule = Rule('nftables', 'deny', 'hour', asn=13335, organization='Example Network',
                    prefixes=['1.0.0.0/24', '2606:4700::/32'])
        script = nft_commands(1000, rule, organizations=((15169, 'all'),))
        self.assertEqual(rule.target, 'Example Network · AS13335')
        self.assertIn('asn13335_4 { 1.0.0.0/24 timeout 3600s }', script)
        self.assertIn('asn13335_6 { 2606:4700::/32 timeout 3600s }', script)
        self.assertLess(script.index('daddr @allow4'), script.index('daddr @asn13335_4 drop'))
        removed = nft_commands(1000, rule, remove=True, organizations=((13335, 'all'), (15169, 'all')))
        self.assertNotIn('daddr @asn13335', removed)
        self.assertIn('daddr @asn15169_6 drop', removed)
        self.assertNotIn('daddr @asn13335', nft_commands(1000, enabled=False, organizations=((13335, 'all'),)))
        for prefix in ('0.0.0.0/0', '::/0', '10.0.0.0/8', '224.0.0.0/4'):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                replace(rule, prefixes=(prefix,))

    def test_domain_rule_normalizes_idna_and_validates_literal_hostname(self):
        rule = Rule('opensnitch', 'deny', 'always', domain='Bücher.Example.')
        self.assertEqual(rule.domain, 'xn--bcher-kva.example')
        for name in ('*.example.com', '192.0.2.1', 'https://example.com', 'a..example.com', 'example'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                replace(rule, domain=name)

    def test_hostname_rule_stores_an_anchored_opensnitch_match(self):
        rule = Rule('opensnitch', 'allow', 'hour', executable='/usr/bin/browser', hostname='API.Example.org.')
        self.assertEqual(Rule(**rule.to_record()), rule)
        self.assertEqual(rule.target, '/usr/bin/browser → api.example.org')
        message = rule_message(rule, {'Operator': dict, 'Rule': dict})
        self.assertEqual(message['operator']['list'][0]['data'], '/usr/bin/browser')
        host = message['operator']['list'][1]
        self.assertEqual(host['operand'], 'dest.host')
        self.assertTrue(re.search(host['data'], 'api.example.org.'))
        self.assertFalse(re.search(host['data'], 'sub.api.example.org'))
        with self.assertRaises(ValueError):
            replace(rule, domain='example.org')

    def test_firewalld_checks_and_updates_runtime_and_persistent(self):
        rule = Rule('firewalld', 'deny', 'always', address='192.0.2.9', policy='egress')
        with (patch('gtksnitch.firewall.firewalld_policies', return_value=('egress',)),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/firewall-cmd'),
              patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 1)) as command):
            update_firewalld(rule, remove=False)
            args = [call.args[0] for call in command.call_args_list]
            self.assertEqual(len(args), 4)
            self.assertIn('--permanent', args[2])
            self.assertNotIn('--permanent', args[3])
            self.assertEqual(args[2][-1], '--add-rich-rule=rule family="ipv4" destination address="192.0.2.9" drop')
            command.reset_mock()
            update_firewalld(replace(rule, duration='hour'), remove=False)
            self.assertIn('--timeout=3600', command.call_args.args[0])
            update_firewalld(replace(rule, duration='hour'), remove=False, seconds=120)
            self.assertIn('--timeout=120', command.call_args.args[0])


class RuleHistoryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.rules = FirewallRules(path=Path(directory.name) / 'rules.json')
        self.block = Rule('nftables', 'deny', 'hour', address='192.0.2.9')
        mock = patch.object(self.rules, 'apply')
        self.addCleanup(mock.stop)
        self.apply = mock.start()

    def test_shared_listener_rule_pins_once_and_uses_normal_pause_resume_and_remove(self):
        draft = Rule('listener-guard', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_unit='sample.socket', listener_user=True)
        token = 'a' * 64
        with (patch('gtksnitch.firewall.verify_guard_snapshot', return_value=token) as verify,
              patch('gtksnitch.firewall.update_listener_guard') as guard):
            saved = self.rules.change(draft)
            self.assertEqual(saved.listener_snapshot, token)
            self.assertEqual(self.rules.list_rules(), [saved])
            self.assertEqual(json.loads(self.rules.export_backup())['rules'], [])
            self.rules.set_enabled(False)
            self.rules.set_enabled(True)
            self.rules.change(saved, remove=True)
        verify.assert_called_once_with(draft)
        self.assertEqual(guard.call_args_list, [call(saved, True), call(saved, False),
                                               call(saved, True), call(saved, False)])
        self.assertEqual(self.rules.list_rules(), [])

    def test_save_listener_scope_pins_current_instance_and_expires_on_replacement(self):
        cgroup = '/system.slice/example.service'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='udp', port=8443,
                     listener_cgroup=cgroup, listener_cgroup_id=999)
        listed = CompletedProcess([], 0, f'UNCONN 0 0 127.0.0.1:8443 0.0.0.0:* cgroup:{cgroup}\n')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234) as instance,
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=listed)):
            saved = self.rules.change(draft)
            self.assertEqual(saved.listener_cgroup_id, 1234)
            self.assertEqual(saved.listener_addresses, ('127.0.0.1',))
            script = nft_profile_commands(1000, [saved])
            self.assertIn('ip daddr { 127.0.0.1 } udp dport', script)
            self.assertIn('socket cgroupv2 level 2 1234 drop', script)
            self.assertEqual(self.rules.list_rules(), [saved])
            self.assertEqual(json.loads(self.rules.export_backup())['rules'], [])
            instance.return_value = 4567
            self.assertEqual(self.rules.list_rules(), [])
            self.assertEqual(self.rules.read_policy().expired_rules[0].reason, 'listener')

    def test_desktop_listener_wildcard_is_verified_and_persists_through_rule_editing(self):
        cgroup = '/user.slice/user-1000.slice/user@1000.service/app.slice/app-example-12.scope'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=cgroup)
        listed = CompletedProcess([], 0, f'LISTEN 0 5 *:8443 *:* cgroup:{cgroup} v6only:0\n')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=listed)):
            saved = self.rules.change(draft)
            self.assertTrue(saved.listener_wildcard)
            self.assertEqual(saved.listener_wildcard_families, (4, 6))
            self.assertNotIn('socket wildcard 0', nft_profile_commands(1000, [saved]))
            self.assertIn('socket cgroupv2 level 5 1234 drop', nft_profile_commands(1000, [saved]))
            revised = self.rules.update_rule(saved, replace(draft, notes='Same verified listener'))
            self.assertTrue(revised.listener_wildcard)
            self.assertEqual(revised.listener_wildcard_families, (4, 6))
            self.assertEqual(self.rules.list_rules(), [revised])

    def test_ambiguous_or_unverified_listener_never_reaches_enforcement(self):
        cgroup = '/system.slice/example.service'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=cgroup)
        listener = f'LISTEN 0 5 127.0.0.1:8443 0.0.0.0:* cgroup:{cgroup}\n'
        wildcard = f'LISTEN 0 5 [::]:8443 [::]:* cgroup:{cgroup}'
        for output in (listener + 'LISTEN 0 5 127.0.0.2:8443 0.0.0.0:*\n',
                       listener.replace('127.0.0.1', 'invalid'), wildcard + '\n',
                       wildcard + ' v6only:0 v6only:1\n', ''):
            with (self.subTest(output=output),
                  patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                  patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
                  patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 0, output))):
                with self.assertRaises(FirewallError):
                    self.rules.change(draft)
        self.apply.assert_not_called()

    def test_listener_rules_require_a_source_family_covered_by_the_verified_binding(self):
        cgroup = '/system.slice/example.service'
        ipv4 = '192.0.2.0/24'
        ipv6 = '2001:db8::/64'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=cgroup)
        sockets = f'LISTEN 0 5 127.0.0.1:8443 0.0.0.0:* cgroup:{cgroup}\n'
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 0, sockets)),
              patch.object(self.rules, 'replace_nft_profile') as rebuild):
            with self.assertRaisesRegex(FirewallError, 'IPv6'):
                self.rules.change(replace(draft, source_network=ipv6))
            self.assertEqual(self.rules.list_rules(), [])
            self.apply.assert_not_called()

            saved = self.rules.change(replace(draft, source_network=ipv4))
            self.assertIn(f'ip saddr {ipv4} ip daddr {{ 127.0.0.1 }}', nft_profile_commands(1000, [saved]))
            with self.assertRaisesRegex(FirewallError, 'IPv6'):
                self.rules.update_rule(saved, replace(draft, source_network=ipv6))
            self.assertEqual(self.rules.list_rules(), [saved])
            rebuild.assert_not_called()

    def test_shared_port_pins_distinct_verified_local_addresses(self):
        app = '/system.slice/example.service'
        other = '/system.slice/other.service'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=app)
        lines = (f'LISTEN 0 5 127.0.0.1:8443 0.0.0.0:* cgroup:{app}\n'
                 f'LISTEN 0 5 [::1]:8443 [::]:* cgroup:{app}\n'
                 f'LISTEN 0 5 127.0.0.2:8443 0.0.0.0:* cgroup:{other}\n')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 0, lines))):
            saved = self.rules.change(draft)
            self.assertEqual(saved.listener_addresses, ('127.0.0.1', '::1'))
            self.assertEqual(self.rules.list_rules(), [saved])
            updated = self.rules.update_rule(saved, replace(draft, notes='Updated notes'))
            self.assertEqual(updated.listener_addresses, saved.listener_addresses)
        script = nft_profile_commands(1000, [updated])
        self.assertIn('ip daddr { 127.0.0.1 }', script)
        self.assertIn('ip6 daddr { ::1 }', script)
        self.assertNotIn('127.0.0.2', script)
        limited = nft_profile_commands(1000, [replace(updated, source_network='192.0.2.0/24')])
        self.assertNotIn('ip6 daddr { ::1 }', limited)

    def test_shared_port_accepts_wildcards_on_disjoint_families(self):
        app = '/system.slice/example.service'
        other = '/system.slice/other.service'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=app)
        for binding, details, neighbour, neighbour_details, families, addresses in (
            ('[::]', 'v6only:1', '0.0.0.0', '', (6,), ()),
            ('0.0.0.0', '', '[::]', 'v6only:1', (4,), ()),
            ('127.0.0.1', '', '[::]', 'v6only:1', (), ('127.0.0.1',)),
            ('[::]', 'v6only:1', '127.0.0.1', '', (6,), ()),
        ):
            listed = (f'LISTEN 0 5 {binding}:8443 *:* cgroup:{app} {details}\n'
                      f'LISTEN 0 5 {neighbour}:8443 *:* cgroup:{other} {neighbour_details}\n')
            with (self.subTest(binding=binding, neighbour=neighbour),
                  patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                  patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
                  patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 0, listed))):
                saved = bind_listener_rule(draft)
                self.assertEqual((saved.listener_wildcard_families, saved.listener_addresses), (families, addresses))

    def test_shared_port_refuses_wildcard_and_mapped_address_overlap(self):
        app = '/system.slice/example.service'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='udp', port=8443,
                     listener_cgroup=app)
        for selected, details, peer, peer_details in (
            ('127.0.0.1', '', '[::ffff:127.0.0.1]', 'v6only:0'),
            ('127.0.0.1', '', '*', ''),
            ('127.0.0.1', '', '*', 'v6only:0'),
            ('[::]', '', '0.0.0.0', ''),
            ('[::]', 'v6only:1', '[::1]', ''),
            ('0.0.0.0', '', '127.0.0.2', ''),
        ):
            listed = (f'UNCONN 0 0 {selected}:8443 *:* cgroup:{app} {details}\n'
                      f'UNCONN 0 0 {peer}:8443 *:* cgroup:/system.slice/other.service {peer_details}\n')
            with (self.subTest(selected=selected, peer=peer, peer_details=peer_details),
                  patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                  patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
                  patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 0, listed))):
                with self.assertRaisesRegex(FirewallError, 'overlap'):
                    self.rules.change(draft)
        self.apply.assert_not_called()

    def test_systemd_manager_socket_is_not_claimed_by_the_service_cgroup(self):
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup='/system.slice/example.service')
        listed = CompletedProcess([], 0, 'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:/init.scope\n')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=listed)):
            with self.assertRaisesRegex(FirewallError, 'systemd manager socket'):
                self.rules.change(rule)
        self.apply.assert_not_called()

    def test_socket_unit_rule_verifies_the_manager_and_pins_the_kernel_cgroup(self):
        cgroup = '/system.slice/example.socket'
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup=cgroup)
        unit = f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\nControlGroupId=1234\nInvocationID={"a" * 32}\n'
        sockets = f'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:{cgroup}\n'

        def show(args, **_kwargs):
            return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.trusted_path', return_value=True),
              patch('gtksnitch.firewall.systemd_socket_listeners', return_value=(('Stream', '127.0.0.1:8443'),)),
              patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
              patch('gtksnitch.firewall.run_command', side_effect=show) as command):
            saved = self.rules.change(rule)
            self.assertEqual(command.call_args_list[0].args[0][1:3], ['--system', 'show'])
            self.assertEqual(saved.listener_cgroup_id, 1234)
            self.assertEqual(saved.listener_invocation, 'a' * 32)
            self.assertEqual(self.rules.list_rules(), [saved])
            self.assertEqual(saved.listener_addresses, ('127.0.0.1',))
            script = nft_profile_commands(1000, [saved])
            self.assertIn('ip daddr { 127.0.0.1 } tcp dport', script)
            self.assertIn('socket cgroupv2 level 2 1234 drop', script)
            self.rules.boot_id = 'different-boot'
            self.assertEqual(self.rules.list_rules(), [])

    def test_socket_unit_rule_rechecks_invocation_before_changing_or_resuming_packet_policy(self):
        cgroup = '/system.slice/example.socket'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=cgroup)
        invocation = 'a' * 32
        sockets = f'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:{cgroup}\n'

        def show(args, **_kwargs):
            unit = (f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\n'
                    f'ControlGroupId=1234\nInvocationID={invocation}\n')
            return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.trusted_path', return_value=True),
              patch('gtksnitch.firewall.systemd_socket_listeners', return_value=(('Stream', '127.0.0.1:8443'),)),
              patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
              patch('gtksnitch.firewall.run_command', side_effect=show),
              patch.object(self.rules, 'replace_nft_profile') as nft):
            saved = self.rules.change(draft)
            edited = self.rules.update_rule(saved, replace(draft, action='allow'))
            self.assertEqual(edited.listener_invocation, 'a' * 32)
            nft.assert_called_once()
            nft.reset_mock()

            invocation = 'b' * 32
            with self.assertRaisesRegex(FirewallError, 'socket unit restarted'):
                self.rules.update_rule(edited, draft)
            nft.assert_not_called()
            self.assertEqual(self.rules.list_rules(), [edited])

            self.rules.set_enabled(False)
            nft.assert_called_once_with((), enabled=False)
            nft.reset_mock()
            with self.assertRaisesRegex(FirewallError, 'socket unit restarted'):
                self.rules.set_enabled(True)
            nft.assert_not_called()
            self.assertFalse(self.rules.read_policy().enabled)
            self.rules.change(edited, remove=True)
            self.assertEqual(self.rules.list_rules(), [])
            self.assertTrue(self.rules.set_enabled(True))

    def test_saved_socket_unit_rule_cannot_resume_with_changed_bindings(self):
        cgroup = '/system.slice/example.socket'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=cgroup)
        unit = (f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\n'
                f'ControlGroupId=1234\nInvocationID={"a" * 32}\n')
        address = '127.0.0.1'

        def show(args, **_kwargs):
            sockets = f'LISTEN 0 5 {address}:8443 *:* cgroup:{cgroup}\n'
            return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.trusted_path', return_value=True),
              patch('gtksnitch.firewall.systemd_socket_listeners') as configured,
              patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
              patch('gtksnitch.firewall.run_command', side_effect=show),
              patch.object(self.rules, 'replace_nft_profile') as nft):
            configured.return_value = (('Stream', f'{address}:8443'),)
            saved = self.rules.change(draft)
            self.rules.set_enabled(False)
            nft.reset_mock()

            # A reload can change configuration without changing the live socket or invocation.
            configured.return_value = (('Stream', '127.0.0.2:8443'),)
            with self.assertRaisesRegex(FirewallError, 'kernel listener does not match'):
                self.rules.set_enabled(True)
            nft.assert_not_called()
            self.assertFalse(self.rules.read_policy().enabled)

            # Even agreement between the manager and the kernel cannot change a saved scope.
            address = '127.0.0.2'
            with self.assertRaisesRegex(FirewallError, 'listener bindings changed'):
                self.rules.set_enabled(True)
            nft.assert_not_called()
            self.assertEqual(self.rules.list_rules(), [saved])

            self.rules.change(saved, remove=True)
            self.assertEqual(self.rules.list_rules(), [])

    def test_listener_scope_cannot_drop_an_interface_restriction(self):
        for protocol, kind, state, local, device_bound in (
            ('tcp', 'Stream', 'LISTEN', '127.0.0.1:8443', '127.0.0.1%lo:8443'),
            ('udp', 'Datagram', 'UNCONN', '[fe80::42]:8443', '[fe80::42%eth0]:8443'),
        ):
            for suffix, binding, configured in (
                ('service', device_bound, local), ('socket', device_bound, local), ('socket', local, device_bound),
            ):
                with self.subTest(protocol=protocol, suffix=suffix, binding=binding, configured=configured):
                    cgroup = f'/system.slice/example.{suffix}'
                    unit = (f'Id=example.{suffix}\nActiveState=active\nControlGroup={cgroup}\n'
                            f'ControlGroupId=1234\nInvocationID={"a" * 32}\n')
                    sockets = f'{state} 0 0 {binding} *:* cgroup:{cgroup}\n'
                    rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol=protocol, port=8443,
                                listener_cgroup=cgroup)

                    def show(args, **_kwargs):
                        return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

                    with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                          patch('gtksnitch.firewall.trusted_path', return_value=True),
                          patch('gtksnitch.firewall.systemd_socket_listeners', return_value=((kind, configured),)),
                          patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
                          patch('gtksnitch.firewall.run_command', side_effect=show),
                          self.assertRaisesRegex(FirewallError, 'bound to a network interface')):
                        self.rules.change(rule)
        self.assertEqual(self.rules.list_rules(), [])
        self.apply.assert_not_called()

    def test_socket_unit_requires_the_active_manager_and_kernel_to_agree(self):
        cgroup = '/system.slice/example.socket'
        rule = Rule('nftables', 'allow', 'boot', direction='incoming', protocol='udp', port=8443,
                    listener_cgroup=cgroup)
        manager = {'Id': 'example.socket', 'ActiveState': 'active', 'ControlGroup': cgroup, 'ControlGroupId': '1234',
                   'InvocationID': 'a' * 32}
        for different, owner in (
            ({'Id': 'different.socket'}, cgroup), ({'ActiveState': 'inactive'}, cgroup),
            ({'ControlGroup': '/system.slice/other.socket'}, cgroup), ({'ControlGroupId': '4321'}, cgroup),
            ({'InvocationID': ''}, cgroup), ({'InvocationID': '0' * 32}, cgroup),
            ({}, '/init.scope'),
        ):
            with self.subTest(different=different, owner=owner):
                output = '\n'.join(f'{key}={value}' for key, value in (manager | different).items())

                def show(args, **_kwargs):
                    return CompletedProcess(args, 0, output if args[0] == '/usr/bin/systemctl'
                                            else f'UNCONN 0 0 127.0.0.1:8443 *:* cgroup:{owner}\n')

                with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                      patch('gtksnitch.firewall.trusted_path', return_value=True),
                      patch('gtksnitch.firewall.systemd_socket_listeners',
                            return_value=(('Datagram', '127.0.0.1:8443'),)),
                      patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
                      patch('gtksnitch.firewall.run_command', side_effect=show)):
                    with self.assertRaises(FirewallError):
                        self.rules.change(rule)
        self.apply.assert_not_called()

    def test_socket_unit_requires_the_kernel_listener_to_match_the_configured_endpoint(self):
        cgroup = '/system.slice/example.socket'
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup=cgroup)
        unit = f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\nControlGroupId=1234\nInvocationID={"a" * 32}\n'
        sockets = f'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:{cgroup}\n'

        def show(args, **_kwargs):
            return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.trusted_path', return_value=True),
              patch('gtksnitch.firewall.systemd_socket_listeners') as listeners,
              patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
              patch('gtksnitch.firewall.run_command', side_effect=show)):
            for configured in ((('Stream', '127.0.0.2:8443'),), (('Stream', '127.0.0.1:8888'),),
                               (('Datagram', '127.0.0.1:8443'),), (('Stream', '/run/example.sock'),),
                               (('Stream', '0.0.0.0:8443'),)):
                with self.subTest(configured=configured):
                    listeners.return_value = configured
                    with self.assertRaisesRegex(FirewallError, 'configured listener'):
                        self.rules.change(rule)
        self.apply.assert_not_called()

    def test_socket_unit_requires_all_configured_bindings_for_the_selected_protocol_and_port(self):
        cgroup = '/system.slice/example.socket'
        unit = f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\nControlGroupId=1234\nInvocationID={"a" * 32}\n'
        for protocol, kind, state in (('tcp', 'Stream', 'LISTEN'), ('udp', 'Datagram', 'UNCONN')):
            rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol=protocol, port=8443,
                        listener_cgroup=cgroup)
            configured = ((kind, '127.0.0.1:8443'), (kind, '127.0.0.2:8443'),
                          (kind, '127.0.0.1:8444'), (kind, '/run/example.sock'))
            first = f'{state} 0 0 127.0.0.1:8443 *:* cgroup:{cgroup}\n'
            for owner in ('', '/system.slice/other.service', cgroup):
                sockets = first + (f'{state} 0 0 127.0.0.2:8443 *:* cgroup:{owner}\n' if owner else '')

                def show(args, **_kwargs):
                    return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

                self.apply.reset_mock()
                with (self.subTest(protocol=protocol, owner=owner),
                      patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                      patch('gtksnitch.firewall.trusted_path', return_value=True),
                      patch('gtksnitch.firewall.systemd_socket_listeners', return_value=configured),
                      patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
                      patch('gtksnitch.firewall.run_command', side_effect=show)):
                    if owner == cgroup:
                        saved = self.rules.change(rule)
                        self.assertEqual(saved.listener_addresses, ('127.0.0.1', '127.0.0.2'))
                        self.rules.change(saved, remove=True)
                    else:
                        with self.assertRaisesRegex(FirewallError, 'configured bindings are missing'):
                            self.rules.change(rule)
                        self.assertEqual(self.rules.list_rules(), [])
                        self.apply.assert_not_called()

    def test_socket_unit_accepts_a_dual_stack_wildcard_only_with_its_configured_address_family(self):
        cgroup = '/system.slice/example.socket'
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup=cgroup)
        unit = f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\nControlGroupId=1234\nInvocationID={"a" * 32}\n'
        sockets = f'LISTEN 0 5 *:8443 *:* cgroup:{cgroup} v6only:0\n'

        def show(args, **_kwargs):
            return CompletedProcess(args, 0, unit if args[0] == '/usr/bin/systemctl' else sockets)

        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.trusted_path', return_value=True),
              patch('gtksnitch.firewall.systemd_socket_listeners') as listeners,
              patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
              patch('gtksnitch.firewall.run_command', side_effect=show)):
            listeners.return_value = (('Stream', '0.0.0.0:8443'),)
            with self.assertRaisesRegex(FirewallError, 'configured listener'):
                self.rules.change(rule)
            listeners.return_value = (('Stream', '[::]:8443'),)
            saved = self.rules.change(rule)
            self.assertTrue(saved.listener_wildcard)
            self.assertEqual(saved.listener_wildcard_families, (4, 6))
            self.assertEqual(saved.listener_addresses, ())

    def test_socket_unit_rejects_a_changed_invocation_or_binding_during_verification(self):
        cgroup = '/system.slice/example.socket'
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup=cgroup)
        details = f'Id=example.socket\nActiveState=active\nControlGroup={cgroup}\nControlGroupId=1234\n'
        unit = f'{details}InvocationID={"a" * 32}\n'
        sockets = f'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:{cgroup}\n'
        configured = (('Stream', '127.0.0.1:8443'),)
        for last_unit, last_bindings in ((f'{details}InvocationID={"b" * 32}\n', configured),
                                         (unit, (*configured, ('Stream', '127.0.0.2:8443')))):
            with (self.subTest(last_unit=last_unit, last_bindings=last_bindings),
                  patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
                  patch('gtksnitch.firewall.trusted_path', return_value=True),
                  patch('gtksnitch.firewall.systemd_socket_listeners', side_effect=(configured, last_bindings)),
                  patch('gtksnitch.firewall.binary', side_effect=lambda name: f'/usr/bin/{name}'),
                  patch('gtksnitch.firewall.run_command',
                        side_effect=[CompletedProcess([], 0, output) for output in (unit, sockets, last_unit)]),
                  self.assertRaisesRegex(FirewallError, 'socket unit changed')):
                self.rules.change(rule)
        self.assertEqual(self.rules.list_rules(), [])
        self.apply.assert_not_called()

    def test_listener_save_pins_v6_only_wildcard_and_the_separate_ipv4_binding(self):
        cgroup = '/system.slice/example.service'
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup=cgroup)
        sockets = (f'LISTEN 0 5 [::]:8443 [::]:* cgroup:{cgroup} v6only:1\n'
                   f'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:{cgroup}\n')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=CompletedProcess([], 0, sockets)) as command):
            saved = self.rules.change(rule)
            self.assertEqual(saved.listener_wildcard_families, (6,))
            self.assertEqual(saved.listener_addresses, ('127.0.0.1',))
            self.assertEqual(Rule(**json.loads(json.dumps(saved.to_record()))), saved)
            script = nft_profile_commands(1000, [saved])
            self.assertIn('meta nfproto ipv6 tcp dport', script)
            self.assertNotIn('meta nfproto ipv4 tcp dport', script)
            self.assertIn('ip daddr { 127.0.0.1 } tcp dport', script)
            self.assertIn('socket wildcard 0 socket cgroupv2', script)

            command.return_value = CompletedProcess([], 0, f'LISTEN 0 5 0.0.0.0:8443 *:* cgroup:{cgroup}\n')
            ipv4_only = bind_listener_rule(rule)
            self.assertEqual(ipv4_only.listener_wildcard_families, (4,))
            self.assertIn('meta nfproto ipv4 tcp dport', nft_profile_commands(1000, [ipv4_only]))
            self.assertNotIn('meta nfproto ipv6 tcp dport', nft_profile_commands(1000, [ipv4_only]))

    def test_socket_unit_rejects_cgroups_that_allow_unprivileged_processes_to_join(self):
        rule = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                    listener_cgroup='/system.slice/example.socket')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234),
              patch('gtksnitch.firewall.trusted_path', side_effect=[True, False]),
              patch('gtksnitch.firewall.run_command') as command,
              self.assertRaisesRegex(FirewallError, 'root-managed')):
            self.rules.change(rule)
        command.assert_not_called()
        self.apply.assert_not_called()

    def test_grouped_nft_change_restores_previous_policy_if_saving_fails(self):
        existing = self.rules.change(self.block)
        grouped = replace(self.block, address='192.0.2.10,192.0.2.11', protocol='udp', port=800, port_end=810)
        with (patch('gtksnitch.firewall.run_nft') as nft,
              patch('gtksnitch.firewall.os.replace', side_effect=OSError('disk full'))):
            with self.assertRaisesRegex(FirewallError, 'could not be recorded'):
                self.rules.change(grouped)
        self.assertEqual(self.rules.list_rules(), [existing])
        requested, restored = [call.args[0] for call in nft.call_args_list]
        self.assertIn('192.0.2.10 . 800-810', requested)
        self.assertIn(existing.address, restored)
        self.assertNotIn('192.0.2.10', restored)

    def test_notes_update_preserves_timed_expiry_and_does_not_touch_the_firewall(self):
        now = time()
        with patch('gtksnitch.firewall.time', return_value=now):
            old = self.rules.change(replace(self.block, notes='Required for updates'))
        self.assertNotIn('modified_at', old.to_record())
        self.apply.reset_mock()
        with (patch('gtksnitch.firewall.time', return_value=now + 100),
              patch.object(self.rules, 'restore_policy') as enforcement):
            updated = self.rules.update_rule(old, replace(old, notes='Required for updates\nReview in December'))
            self.assertEqual(updated.modified_at, now + 100)
            self.assertEqual(updated.created, old.created)
            self.assertEqual(updated.expires_at, old.expires_at)
            self.assertEqual(self.rules.update_rule(updated, updated), updated)
        self.apply.assert_not_called()
        enforcement.assert_not_called()
        saved, = self.rules.read_policy().rules
        self.assertEqual(saved, updated)
        restored, _ = self.rules.decode_backup(self.rules.export_backup())
        self.assertEqual(restored.rules, (updated,))
        destination = FirewallRules(path=self.rules.path.with_name('destination.json'))
        self.assertEqual(destination.import_selected_rules(self.rules.export_selected_rules([updated.id]), [updated.id]), 1)
        imported, = destination.read_policy().rules
        self.assertEqual((imported.notes, imported.modified_at, imported.expires_at),
                         (updated.notes, updated.modified_at, updated.expires_at))

    def test_failed_apply_leaves_rule_history_unchanged(self):
        record = self.rules.change(self.block)
        self.apply.side_effect = FirewallError('cancelled')
        with self.assertRaisesRegex(FirewallError, 'cancelled'):
            self.rules.change(record, remove=True)
        self.assertEqual(self.rules.list_rules(), [record])
        self.apply.side_effect = None
        self.rules.change(record, remove=True)
        self.assertEqual(self.rules.list_rules(), [])

    def test_one_hour_from_successful_apply(self):
        with patch('gtksnitch.firewall.time', side_effect=[10, 30]):
            record = self.rules.change(self.block)
        with patch('gtksnitch.firewall.time', return_value=3615):
            self.assertEqual(self.rules.list_rules(), [record])
        with patch('gtksnitch.firewall.time', return_value=3630):
            self.assertEqual(self.rules.list_rules(), [])

    def test_open_snitch_disallows_conflicting_owned_rules(self):
        program = Rule('opensnitch', 'deny', 'always', executable='/usr/lib/firefox/firefox')
        self.rules.change(program)
        with self.assertRaisesRegex(FirewallError, 'Remove the existing'):
            self.rules.change(replace(program, action='allow'))
        self.apply.assert_called_once()

    def test_master_switch_preserves_records_across_restarts_and_removal(self):
        block = self.rules.change(self.block)
        self.rules.path.write_text(json.dumps([asdict(block)]), encoding='utf-8')
        with patch.object(self.rules, 'replace_nft_profile') as nft:
            self.assertFalse(self.rules.set_enabled(False))
            reloaded = FirewallRules(path=self.rules.path)
            self.assertEqual(reloaded.read_state(), (False, [block]))
            with self.assertRaisesRegex(FirewallError, 'Enable firewall rules'):
                self.rules.change(replace(self.block, action='allow'))
            self.rules.change(block, remove=True)
            self.assertEqual(self.rules.read_state(), (False, []))
            self.rules.set_enabled(True)
            nft.assert_called_once_with((), enabled=False)
        self.apply.assert_called_with(block, True, enabled=False)

    def test_master_switch_rolls_back_when_a_second_backend_fails(self):
        firewalld = self.rules.change(Rule('firewalld', 'deny', 'always', address='192.0.2.3', policy='outgoing'))
        nft = self.rules.change(self.block)
        effects = [None, FirewallError('not authorized'), None]
        with patch.object(self.rules, 'set_rule_enabled', side_effect=effects) as update:
            with self.assertRaisesRegex(FirewallError, 'not authorized'):
                self.rules.set_enabled(False)
            self.assertEqual(update.call_args_list, [call(firewalld, False), call(None, False), call(firewalld, True)])
        self.assertEqual(self.rules.read_state(), (True, [firewalld, nft]))

    def test_resume_uses_remaining_time_instead_of_starting_timer_over(self):
        rule = self.rules.change(Rule('firewalld', 'deny', 'hour', address='192.0.2.3', policy='outgoing'))
        with (patch('gtksnitch.firewall.time', return_value=rule.created + 300) as clock,
              patch('gtksnitch.firewall.update_firewalld') as update):
            self.rules.set_enabled(False)
            clock.return_value += 300
            self.rules.set_enabled(True)
            self.assertEqual(update.call_args_list, [call(rule, True, seconds=3300), call(rule, False, seconds=3000)])

    def test_reset_removes_paused_rules_and_restores_default_switch(self):
        program = self.rules.change(Rule('opensnitch', 'deny', 'always', executable='/usr/bin/curl'))
        self.rules.change(self.block)
        with patch.object(self.rules, 'set_rule_enabled'):
            self.rules.set_enabled(False)
        self.apply.reset_mock()
        with patch('gtksnitch.firewall.run_nft') as nft:
            self.assertEqual(self.rules.reset(), 2)
            nft.assert_called_once_with(f'destroy table inet gtksnitch_{os.getuid()}\n')
        self.apply.assert_called_once_with(program, True, enabled=False)
        self.assertEqual(self.rules.read_state(), (True, []))

    def test_reset_removes_the_nftables_table_after_the_last_listener_expires(self):
        cgroup = '/system.slice/example.service'
        draft = Rule('nftables', 'deny', 'boot', direction='incoming', protocol='tcp', port=8443,
                     listener_cgroup=cgroup)
        sockets = CompletedProcess([], 0, f'LISTEN 0 5 127.0.0.1:8443 *:* cgroup:{cgroup}\n')
        with (patch('gtksnitch.firewall.listener_instance_id', return_value=1234) as instance,
              patch('gtksnitch.firewall.binary', return_value='/usr/bin/ss'),
              patch('gtksnitch.firewall.run_command', return_value=sockets),
              patch('gtksnitch.firewall.run_nft') as nft):
            saved = self.rules.change(draft)
            instance.return_value = None
            expired = self.rules.read_policy()
            self.assertEqual(expired.rules, ())
            self.assertEqual(expired.expired_rules[0].id, saved.id)
            with self.rules.stage_state(expired):
                pass

            nft.side_effect = FirewallError('Authorization cancelled')
            with self.assertRaisesRegex(FirewallError, 'Authorization cancelled'):
                self.rules.reset()
            self.assertEqual(self.rules.read_policy(), expired)

            nft.reset_mock(side_effect=True)
            self.assertEqual(self.rules.reset(), 0)
            nft.assert_called_once_with(f'destroy table inet gtksnitch_{os.getuid()}\n')
            self.assertEqual(self.rules.read_policy().expired_rules, ())

    def test_reset_with_only_expired_opensnitch_rules_does_not_touch_nftables(self):
        saved = self.rules.change(Rule('opensnitch', 'deny', 'hour', executable='/usr/bin/curl'))
        with (patch('gtksnitch.firewall.time', return_value=saved.expires_at),
              patch('gtksnitch.firewall.run_nft') as nft):
            self.assertEqual(self.rules.read_policy().expired_rules[0].id, saved.id)
            self.assertEqual(self.rules.reset(), 0)
            nft.assert_not_called()

    def test_reset_keeps_records_for_rules_that_could_not_be_removed(self):
        self.rules.change(Rule('opensnitch', 'deny', 'always', executable='/usr/bin/curl'))
        block = self.rules.change(self.block)
        with patch('gtksnitch.firewall.run_nft', side_effect=FirewallError('Authorization cancelled')):
            with self.assertRaisesRegex(FirewallError, 'after removing 1 rules'):
                self.rules.reset()
        self.assertEqual(self.rules.read_state(), (True, [block]))


class FirewallActivityTests(unittest.TestCase):
    def test_connection_snooze_countdown_preserves_block_status_for_filters(self):
        row = replace(self.socket, firewall_rule=replace(self.deny, snoozed=True, created=100))
        self.assertEqual(connection_status(row, now=3691), ('Snoozed', 'Snoozed · 9s'))
        self.assertEqual(connection_status(row, now=3700), ('Blocked', 'Blocked'))
        self.assertEqual(ConnectionFilters(query='firewall:blocked').apply([row]), [row])
        self.assertEqual(connection_status(self.socket, now=3700), ('Connected', 'Connected'))

    def test_unsnooze_offers_only_active_snoozes_for_exact_executables(self):
        program = '/usr/bin/browser'
        whole = Rule('opensnitch', 'deny', 'hour', executable=program, snoozed=True, created=10)
        scoped = replace(whole, address='1.2.3.4')
        other = replace(whole, executable='/opt/browser')
        timed_block = replace(whole, snoozed=False)
        everyone = Rule('nftables', 'deny', 'hour', address='1.2.3.4', snoozed=True, created=10)
        expired = replace(whole, address='1.2.3.5', created=0)
        allow = replace(whole, action='allow', snoozed=False)
        rules = (whole, scoped, other, timed_block, everyone, expired, allow)
        self.assertEqual(rules_by_executable(rules, {program}, action='deny', snoozed=True, now=3605),
                         {program: [whole, scoped]})
        self.assertEqual(rules_by_executable(rules, {program}, action='deny', now=3605), {program: [timed_block]})

    def test_remove_allow_targets_only_active_rules_for_the_chosen_executable(self):
        allow = Rule('opensnitch', 'allow', 'hour', executable='/usr/bin/browser', created=10)
        scoped = replace(allow, address='1.2.3.4')
        rules = (allow, scoped, replace(allow, executable='/opt/browser'),
                 replace(allow, address='1.2.3.5', created=0), replace(allow, action='deny'),
                 Rule('nftables', 'allow', 'hour', address='1.2.3.4', created=10))
        self.assertEqual(rules_by_executable(rules, {allow.executable}, action='allow', now=3605),
                         {allow.executable: [allow, scoped]})

    def test_process_badges_distinguish_wide_partial_and_mixed_rules(self):
        known = {'Firefox': {'/usr/lib/firefox/firefox'}, 'Code': {'/usr/bin/code'},
                 'Shared': {'/usr/bin/shared', '/opt/shared'}, 'Snoozed app': {'/usr/bin/snoozed'}}
        allowed = Rule('opensnitch', 'allow', 'always', executable='/usr/lib/firefox/firefox')
        blocked = Rule('opensnitch', 'deny', 'always', executable='/usr/bin/code')
        shared = replace(blocked, executable='/usr/bin/shared')
        snoozed = Rule('opensnitch', 'deny', 'hour', executable='/usr/bin/snoozed', snoozed=True)
        endpoint = replace(self.deny, snoozed=True)
        matched = replace(self.socket, app='Firefox', owners=(), firewall_rule=endpoint)
        rules = (allowed, blocked, shared, snoozed, endpoint)
        states = process_firewall_statuses([matched], rules, known, now=0)
        self.assertEqual({name: badge[0] for name, badge in states.items()}, {
            'Firefox': 'Mixed · 1h', 'Code': 'Blocked', 'Shared': 'Some blocked', 'Snoozed app': 'Snoozed · 1h',
        })
        self.assertEqual(process_firewall_statuses([], rules, known, now=0)['Firefox'][0], 'Allowed')
        self.assertEqual(process_firewall_statuses([matched], (endpoint,), known, now=0)['Firefox'][0],
                         'Some snoozed · 1h')
        self.assertFalse(process_firewall_statuses([matched], (), known))

    def test_process_badge_does_not_copy_an_executable_rule_to_a_co_owner(self):
        rule = Rule('opensnitch', 'deny', 'day', executable='/usr/lib/firefox/firefox', address=self.socket.ip)
        row = replace(self.socket, app='Firefox', firewall_rule=rule, owners=(
            ProcessOwner('1', 'Firefox', executable=rule.executable),
            ProcessOwner('2', 'Helper', executable='/usr/bin/helper'),
        ))
        states = process_firewall_statuses([row], (rule,), {}, now=0)
        self.assertEqual({name: badge[0] for name, badge in states.items()}, {'Firefox': 'Some blocked'})

    def test_process_countdown_shows_next_expiry_and_advances_to_the_next_snooze(self):
        first = Rule('opensnitch', 'deny', 'hour', executable='/usr/bin/browser', snoozed=True, created=100)
        second = replace(first, executable='/opt/browser', created=220)
        known = {'Browser': {first.executable, second.executable}}
        rules = (first, second)
        badge = process_firewall_statuses([], rules, known, now=3690)['Browser']
        self.assertEqual(badge[0], 'Snoozed · 10s')
        self.assertIn('Next snooze ends in 10s', badge[2])
        self.assertIn('Last snooze ends in 2m', badge[2])
        self.assertEqual(process_firewall_statuses([], rules, known, now=3700)['Browser'][0], 'Some snoozed · 2m')
        self.assertFalse(process_firewall_statuses([], rules, known, now=3820))

    def test_named_process_only_uses_its_own_verified_executables(self):
        row, = parse_sockets('tcp ESTAB 0 0 192.168.1.2:5000 1.1.1.1:443')
        row = replace(row, owner_source='ss', owners=(
            ProcessOwner('1', 'Firefox', executable='/usr/lib/firefox/firefox'),
            ProcessOwner('2', 'Helper', executable='/usr/bin/helper'),
            ProcessOwner('3', 'Firefox', executable='/tmp/firefox (deleted)'),
        ))
        self.assertEqual(verified_programs(row, owner_name='Firefox'), ('/usr/lib/firefox/firefox',))
        self.assertEqual(verified_programs(replace(row, owner_source='previous'), owner_name='Firefox'), ())

    def setUp(self):
        web, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 192.0.2.9:443 users:(("firefox",pid=42,fd=1))')
        self.socket = replace(web, owners=(ProcessOwner('42', 'firefox', '1', '/usr/lib/firefox/firefox'),))
        self.deny = Rule('nftables', 'deny', 'hour', address=self.socket.ip)

    def test_nft_endpoint_exception_and_different_backend_block(self):
        allow = replace(self.deny, action='allow', protocol='tcp', port=443)
        allow_address = replace(self.deny, action='allow')
        block_port = replace(self.deny, protocol='tcp', port=443)
        process = Rule('opensnitch', 'deny', 'always', executable=self.socket.owners[0].executable)
        self.assertEqual(RuleMatcher([self.deny, allow]).match(self.socket), allow)
        self.assertEqual(RuleMatcher([allow_address, block_port]).match(self.socket), block_port)
        self.assertEqual(RuleMatcher([self.deny, allow, process]).match(self.socket), process)
        self.assertIsNone(RuleMatcher([process]).match(replace(self.socket, owner_source='previous')))

    def test_domain_status_matches_exact_name_and_subdomains(self):
        rule = Rule('opensnitch', 'deny', 'always', domain='example.com')
        matcher = RuleMatcher((rule,))
        for host in ('example.com', 'WWW.EXAMPLE.COM.'):
            self.assertEqual(matcher.match(replace(self.socket, host=host)), rule)
        for host in ('anotherexample.com', 'example.com.net', ''):
            self.assertIsNone(matcher.match(replace(self.socket, host=host)))

    def test_app_hostname_and_domain_rules_use_the_observed_name(self):
        rule = Rule('opensnitch', 'deny', 'always', executable=self.socket.owners[0].executable,
                    hostname='api.example.org')
        scoped_domain = replace(rule, hostname='', domain='example.org')
        row = replace(self.socket, observed_host='API.Example.org.', host='unrelated.example.net')
        self.assertEqual(RuleMatcher([rule, scoped_domain]).match(row), rule)
        child = replace(row, observed_host='sub.api.example.org')
        self.assertIsNone(RuleMatcher([rule]).match(child))
        self.assertEqual(RuleMatcher([scoped_domain]).match(child), scoped_domain)
        inferred = replace(row, observed_host='', host='api.example.org')
        self.assertIsNone(RuleMatcher([rule, scoped_domain]).match(inferred))

    def test_company_status_uses_saved_prefixes_and_exact_allow_exceptions(self):
        rule = Rule('nftables', 'deny', 'hour', asn=13335, prefixes=('1.0.0.0/24', '2606:4700::/32'))
        matched = replace(self.socket, ip='1.0.0.9', asn=15169)
        allow = replace(self.deny, action='allow', address=matched.ip)
        matcher = RuleMatcher((rule, allow))
        self.assertEqual(matcher.match(matched), allow)
        self.assertEqual(matcher.match(replace(self.socket, ip='2606:4700::1234')), rule)
        self.assertIsNone(matcher.match(replace(self.socket, asn=13335)))

    def test_closed_blocks_remain_filterable_until_the_rule_goes(self):
        activity = FirewallActivity()
        activity.matcher = RuleMatcher([self.deny])
        live, = activity.update([self.socket], 60)
        self.assertEqual((live.status, live.display_status), ('Connected', 'Blocked'))
        closed, = activity.update([], 62)
        self.assertEqual((closed.status, closed.display_status, closed.last_seen), ('Closed', 'Blocked', 60))
        self.assertEqual(ConnectionFilters(firewall='deny', query='firewall:blocked').apply([closed]), [closed])
        activity.matcher = RuleMatcher([])
        self.assertFalse(activity.update([], 65))
        activity.matcher = RuleMatcher([self.deny])
        self.assertFalse(activity.update([], 67))

    def test_history_does_not_duplicate_a_live_socket_when_process_identity_changes(self):
        activity = FirewallActivity()
        process = Rule('opensnitch', 'deny', 'always', executable=self.socket.owners[0].executable)
        activity.matcher = RuleMatcher([process])
        activity.update([self.socket], 50)
        current = replace(self.socket, owner_source='previous')
        self.assertEqual(activity.update([current], 52), [current])


if __name__ == '__main__':
    unittest.main()
