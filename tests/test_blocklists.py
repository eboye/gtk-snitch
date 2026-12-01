import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.blocklist_entries import BlocklistUsage, read_entries
from gtksnitch.firewall import FirewallRules, Rule, edit_blocklist_hostname
from gtksnitch.firewall_activity import RuleMatcher
from gtksnitch.live import parse_sockets
from gtksnitch.opensnitch import rule_message
from gtksnitch.reference_data import (
    FILTER_SOURCES,
    FilterSource,
    blocking_domains,
    load_filter_sources,
    parse_host_rules,
    save_filter_sources,
    update_reference_data,
)


class BlocklistTests(TestCase):
    def test_refresh_flags_new_entries_until_reviewed_without_changing_enforcement(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            bridge = Mock()
            bridge.blocklist_usage.entries.return_value = {'old.example': (2, 100)}
            with patch('gtksnitch.firewall.blocklist_directory', side_effect=lambda key: root / key):
                firewall = FirewallRules(bridge, root / 'rules.json')
                firewall.change_blocklist('easylist', 'EasyList', ['old.example'], 'enable')
                firewall.change_blocklist('easyprivacy', 'EasyPrivacy', ['new.example'], 'enable')
                self.assertFalse(firewall.read_combined_blocklist_entries(entry_filter='unreviewed')['entries'])
                firewall.set_blocklist_hostname_disabled('old.example', True)
                firewall.change_blocklist('easylist', 'EasyList', ['old.example', 'new.example'], 'refresh')
                reopened = FirewallRules(bridge, root / 'rules.json')
                pending, = reopened.read_combined_blocklist_entries(entry_filter='unreviewed')['entries']
                self.assertEqual((pending['hostname'], pending['sources']), ('new.example', ['EasyList', 'EasyPrivacy']))
                self.assertIn('0.0.0.0 new.example', (root / 'easylist/hosts.txt').read_text())
                for entry_filter, host in (('used', 'old.example'), ('disabled', 'old.example'), ('enabled', 'new.example')):
                    row, = reopened.read_combined_blocklist_entries(entry_filter=entry_filter)['entries']
                    self.assertEqual(row['hostname'], host)
                reopened.set_blocklist_hostname_disabled('new.example', True)
                reopened.approve_blocklist_hostname('new.example')
                reopened.change_blocklist('easylist', 'EasyList', ['old.example', 'new.example'], 'refresh')
                self.assertFalse(reopened.read_combined_blocklist_entries(entry_filter='unreviewed')['entries'])
                self.assertTrue(reopened.read_combined_blocklist_entries('new.example')['entries'][0]['disabled'])
                self.assertTrue(reopened.read_combined_blocklist_entries('old.example')['entries'][0]['disabled'])

    def test_disabled_hostname_stays_visible_and_applies_to_all_lists_and_refreshes(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            bridge = Mock()
            bridge.blocklist_usage.entries.return_value = {}
            with patch('gtksnitch.firewall.blocklist_directory', side_effect=lambda key: root / key):
                firewall = FirewallRules(bridge, root / 'rules.json')
                firewall.change_blocklist('easylist', 'EasyList', ['ad.example', 'sub.ad.example'], 'enable')
                firewall.change_blocklist('easyprivacy', 'EasyPrivacy', ['ad.example'], 'enable')
                bridge.change.reset_mock()
                firewall.set_blocklist_hostname_disabled('AD.EXAMPLE.', True)
                bridge.change.assert_not_called()
                self.assertIn('0.0.0.0 sub.ad.example', (root / 'easylist' / 'hosts.txt').read_text().splitlines())
                firewall = FirewallRules(bridge, root / 'rules.json')
                self.assertEqual(firewall.read_policy().blocklist_exclusions, frozenset({'ad.example'}))
                firewall.change_blocklist('easylist', 'EasyList', ['ad.example', 'new.example'], 'refresh')
                firewall.change_blocklist('third', 'Third', ['ad.example'], 'enable')
                for source in ('easylist', 'easyprivacy', 'third'):
                    hosts = (root / source / 'hosts.txt').read_text().splitlines()
                    self.assertNotIn('0.0.0.0 ad.example', hosts)
                    self.assertIn('# gtksnitch-disabled ad.example', hosts)
                page = firewall.read_combined_blocklist_entries('ad.example')
                self.assertEqual(page['entries'][0]['sources'], ['EasyList', 'EasyPrivacy', 'Third'])
                self.assertTrue(page['entries'][0]['disabled'])
                firewall.set_blocklist_hostname_disabled('ad.example', False)
                for source in ('easylist', 'easyprivacy', 'third'):
                    self.assertIn('0.0.0.0 ad.example', (root / source / 'hosts.txt').read_text().splitlines())
                self.assertFalse(firewall.read_combined_blocklist_entries('ad.example')['entries'][0]['disabled'])

    def test_partial_list_write_failure_restores_the_first_list_and_policy(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            firewall = FirewallRules(Mock(), root / 'rules.json')

            def fail_on_second(path, hostname, disabled):
                if path.parent.name == 'easyprivacy':
                    raise OSError('No space available')
                return edit_blocklist_hostname(path, hostname, disabled)

            with patch('gtksnitch.firewall.blocklist_directory', side_effect=lambda key: root / key):
                firewall.change_blocklist('easylist', 'EasyList', ['ad.example'], 'enable')
                firewall.change_blocklist('easyprivacy', 'EasyPrivacy', ['ad.example'], 'enable')
                with patch('gtksnitch.firewall.edit_blocklist_hostname', side_effect=fail_on_second):
                    with self.assertRaisesRegex(OSError, 'No space available'):
                        firewall.set_blocklist_hostname_disabled('ad.example', True)

            self.assertEqual(firewall.read_policy().blocklist_exclusions, frozenset())
            for source in ('easylist', 'easyprivacy'):
                self.assertEqual((root / source / 'hosts.txt').read_text(), '0.0.0.0 ad.example\n')

    def test_combined_entries_group_overlapping_lists_and_page_unique_hosts(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            bridge = Mock()
            firewall = FirewallRules(bridge, root / 'rules.json')
            with patch('gtksnitch.firewall.blocklist_directory', side_effect=lambda key: root / key):
                self.assertEqual(firewall.read_combined_blocklist_entries(), {'entries': [], 'more': False, 'offset': 0})
                first = ['ads.example', 'unrelated.test', *(f'tracker-{i:03}.example' for i in range(101))]
                firewall.change_blocklist('easylist', 'EasyList', first, 'enable')
                firewall.change_blocklist('easyprivacy', 'EasyPrivacy', ['ads.example', 'tracker-100.example'], 'enable')
                rules = {rule.blocklist: rule.id for rule in firewall.list_rules()}
                bridge.blocklist_usage.entries.side_effect = {
                    rules['easylist']: {'ads.example': (2, 100.0)},
                    rules['easyprivacy']: {'ads.example': (3, 200.0)},
                }.__getitem__
                page = firewall.read_combined_blocklist_entries(' EXAMPLE ')
                self.assertEqual(page['entries'][0], {
                    'hostname': 'ads.example', 'hits': 5, 'last_used': 200.0, 'sources': ['EasyList', 'EasyPrivacy'],
                    'disabled': False,
                })
                self.assertEqual(len(page['entries']), 100)
                self.assertTrue(page['more'])
                last_page = firewall.read_combined_blocklist_entries('example', 100)
                self.assertEqual([row['hostname'] for row in last_page['entries']], [
                    'tracker-099.example', 'tracker-100.example',
                ])
                self.assertEqual(last_page['entries'][1]['sources'], ['EasyList', 'EasyPrivacy'])
                self.assertFalse(last_page['more'])
                firewall.change_blocklist('easyprivacy', 'EasyPrivacy', [], 'disable')
                page = firewall.read_combined_blocklist_entries('ads.example')
                self.assertEqual(page['entries'][0]['sources'], ['EasyList'])

    def test_reported_entry_usage_is_counted_once_and_survives_reopen(self):
        identifier = 'a' * 32
        with TemporaryDirectory() as folder:
            root = Path(folder)
            usage = BlocklistUsage(root / 'entry-usage.json')
            match = SimpleNamespace(rule=SimpleNamespace(name=f'gtksnitch-{identifier}', action='deny'),
                                    connection=SimpleNamespace(dst_host='AD.EXAMPLE.'),
                                    unixnano=100 * 10**9)
            usage.record([match, match, replace_event(match, unixnano=101 * 10**9)], now=105)
            usage.flush()
            (root / 'hosts.txt').write_text('0.0.0.0 another-ad.example\n0.0.0.0 ad.example\n')
            reopened = BlocklistUsage(root / 'entry-usage.json')
            reopened.record([match], now=105)
            page = read_entries(root / 'hosts.txt', reopened.entries(identifier), 'ad.example', 0)
            self.assertEqual(page['entries'][0], {'hostname': 'ad.example', 'hits': 2, 'last_used': 101.0,
                                                 'disabled': False})
            self.assertEqual(page['entries'][1]['hits'], 0)

    def test_subscriptions_round_trip_and_builtin_urls_are_fixed(self):
        with TemporaryDirectory() as folder, patch(
            'gtksnitch.reference_data.filter_settings_path', return_value=Path(folder) / 'lists.json',
        ):
            custom = FilterSource('custom-1', 'My hosts', 'tracker', 'https://example.com/hosts', 'hosts')
            first = replace(FILTER_SOURCES[0], enabled=False)
            save_filter_sources((first, *FILTER_SOURCES[1:], custom))
            self.assertEqual(load_filter_sources(), (first, *FILTER_SOURCES[1:], custom))
            self.assertFalse(load_filter_sources()[0].enabled)

    def test_hosts_and_suffix_exceptions_for_enforcement(self):
        hosts = parse_host_rules(['0.0.0.0 ads.example # comment', 'tracker.example', '8.8.8.8 other.example'], 'hosts')
        self.assertEqual(blocking_domains(hosts), {'ads.example', 'tracker.example'})
        adblock = parse_host_rules(['||ad.example^', '||safe.ad.example^', '@@||safe.ad.example^'])
        self.assertEqual(blocking_domains(adblock), {'ad.example'})

    def test_rule_is_explicit_and_uses_global_switch_and_reset(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            bridge = Mock()
            firewall = FirewallRules(bridge, root / 'rules.json')
            with patch('gtksnitch.firewall.blocklist_directory', side_effect=lambda key: root / key):
                firewall.change_blocklist('easylist', 'EasyList', ['ad.example'], 'refresh')
                self.assertEqual(firewall.list_rules(), [])
                firewall.change_blocklist('easylist', 'EasyList', ['ad.example'], 'enable')
                rule, = firewall.list_rules()
                self.assertEqual(rule.blocklist, 'easylist')
                hosts = root / 'easylist' / 'hosts.txt'
                self.assertEqual(hosts.read_text(), '0.0.0.0 ad.example\n')
                firewall.change_blocklist('easylist', 'EasyList', ['new.example'], 'refresh')
                expected = '# gtksnitch-unreviewed new.example\n0.0.0.0 new.example\n'
                self.assertEqual(hosts.read_text(), expected)
                with self.assertRaises(ValueError):
                    firewall.change_blocklist('easylist', 'EasyList', ['bad.example\n*'], 'refresh')
                self.assertEqual(hosts.read_text(), expected)
                firewall.set_enabled(False)
                self.assertFalse(bridge.change.call_args.kwargs['enabled'])
                firewall.set_enabled(True)
                self.assertTrue(bridge.change.call_args.kwargs['enabled'])
                self.assertEqual(firewall.reset(), 1)
                self.assertEqual(firewall.list_rules(), [])

    def test_policy_only_matches_the_active_source_key(self):
        rule = Rule('opensnitch', 'deny', 'always', blocklist='easylist', blocklist_name='EasyList')
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.1:5001 1.1.1.1:443')
        matcher = RuleMatcher([rule])
        self.assertIsNone(matcher.match(row))
        self.assertEqual(matcher.match(replace(row, blocklist_keys=('easylist',))), rule)

    def test_disabled_hostname_skips_blocklists_but_keeps_separate_rules(self):
        subscription = Rule('opensnitch', 'deny', 'always', blocklist='easylist', blocklist_name='EasyList')
        explicit = Rule('opensnitch', 'deny', 'always', hostname='ad.example')
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.1:5001 1.1.1.1:443')
        row = replace(row, observed_host='ad.example', blocklist_keys=('easylist',))
        matcher = RuleMatcher([subscription, explicit], blocklist_exclusions=frozenset({'ad.example'}))
        self.assertEqual(tuple(matcher.matches(row)), (explicit,))

    def test_opensnitch_uses_the_hosts_list_operator(self):
        rule = Rule('opensnitch', 'deny', 'always', blocklist='easylist', blocklist_name='EasyList')
        with patch('gtksnitch.opensnitch.blocklist_directory', return_value=Path('/state/lists/easylist')):
            message = rule_message(rule, {'Operator': dict, 'Rule': dict})
        self.assertEqual(message['operator'], {
            'type': 'lists', 'operand': 'lists.domains', 'data': '/state/lists/easylist',
        })
        self.assertEqual(message['action'], 'deny')

    def test_paused_list_rule_still_receives_updates_with_labeling_off(self):
        source = replace(FILTER_SOURCES[0], enabled=False)
        rule = Rule('opensnitch', 'deny', 'always', blocklist=source.key, blocklist_name=source.name)
        firewall = Mock()
        firewall.read_state.return_value = False, [rule]
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / f'{source.key}.txt').write_text('||ad.example^\n', encoding='utf-8')
            with (patch('gtksnitch.reference_data.load_filter_sources', return_value=(source,)),
                  patch('gtksnitch.reference_data.domain_list_directory', return_value=root),
                  patch.dict(os.environ, {'GTK_SNITCH_GEOIP_DATABASE': 'skip', 'GTK_SNITCH_ASN_DATABASE': 'skip'})):
                update_reference_data(Event(), firewall)
        firewall.change_blocklist.assert_called_once_with(source.key, source.name, ['ad.example'], 'refresh')


def replace_event(event, **fields):
    return SimpleNamespace(**(vars(event) | fields))
