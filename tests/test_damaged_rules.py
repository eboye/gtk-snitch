import json
import os
from dataclasses import replace
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from time import time
from unittest import TestCase
from unittest.mock import Mock, call, patch

from gtksnitch.firewall import (
    FirewallError,
    FirewallRules,
    FirewallState,
    Rule,
    opensnitch_rule_name,
)

PROFILE = 'e' * 32


class DamagedRulesTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bridge = Mock()
        self.bridge.available.return_value = True
        self.firewall = FirewallRules(self.bridge, Path(folder.name) / 'rules.json')
        self.copy = self.firewall.damaged_policy_path
        self.first = Rule('opensnitch', 'deny', 'always', address='192.0.2.1', id='1' * 32)
        self.second = Rule('opensnitch', 'allow', 'always', address='192.0.2.2', id='2' * 32)
        self.installed = {'nft', 'pkexec', 'systemctl', 'opensnitchd'}
        self.guards = ''
        for name, replacement in (
            ('binary', lambda name: f'/usr/bin/{name}' if name in self.installed else ''),
            ('run_command', lambda *_args, **_options: CompletedProcess((), 0, self.guards, '')),
        ):
            patcher = patch(f'gtksnitch.firewall.{name}', side_effect=replacement)
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)
        nft = patch('gtksnitch.firewall.run_nft')
        self.nft = nft.start()
        self.addCleanup(nft.stop)

    def damage(self, *rules, **state):
        text = json.dumps(FirewallState(rules=rules, **state).to_record(), indent=2)
        # Keep the first rule whole and cut the file inside the second one.
        self.firewall.path.write_text(text[:text.index('2' * 32)] if len(rules) > 1 else text)

    def write_records(self, *records, **sections):
        self.firewall.path.write_text(json.dumps({'enabled': True, 'rules': records, **sections}))

    def test_reset_clears_a_truncated_file_and_the_rules_it_can_find(self):
        self.damage(self.first, self.second)
        with self.assertRaises(FirewallError):
            self.firewall.read_policy()
        self.firewall.reset()
        self.assertEqual(self.firewall.read_policy(), FirewallState())
        self.bridge.remove_unlisted.assert_called_once_with({opensnitch_rule_name(self.first)})
        self.bridge.change.assert_called_once_with(self.first, True)
        self.nft.assert_called_once_with(f'destroy table inet gtksnitch_{os.getuid()}\n')
        self.assertFalse(self.copy.exists())

    def test_empty_and_binary_files_can_be_reset(self):
        for content in (b'', b'\0' * 64, b'\xff\xfe{', b'[' * 200000, b'null', b'{"enabled": true, "rules": 3}'):
            with self.subTest(content=content[:20]):
                self.firewall.path.write_bytes(content)
                self.firewall.reset()
                self.assertEqual(self.firewall.read_policy(), FirewallState())

    def test_restore_replaces_a_damaged_file_and_keeps_a_copy(self):
        backup = FirewallRules.backup_text(FirewallState(rules=(self.second,)))
        self.firewall.path.write_text('{"enabled": tr')
        self.firewall.restore_backup(backup)
        self.assertEqual(self.firewall.list_rules(), [self.second])
        self.assertEqual(self.copy.read_text(), '{"enabled": tr')

    def test_failed_cleanup_leaves_the_damaged_file_for_another_try(self):
        self.damage(self.first, self.second)
        saved = self.firewall.path.read_bytes()
        self.nft.side_effect = FirewallError('cancelled')
        for operation in (self.firewall.reset,
                          lambda: self.firewall.restore_backup(FirewallRules.backup_text(FirewallState()))):
            with self.assertRaisesRegex(FirewallError, 'cancelled'):
                operation()
            self.assertEqual(self.firewall.path.read_bytes(), saved)

    def test_invalid_backup_leaves_a_damaged_file_alone(self):
        self.firewall.path.write_text('{')
        with self.assertRaises(ValueError):
            self.firewall.restore_backup('{}')
        self.assertEqual(self.firewall.path.read_text(), '{')
        self.bridge.remove_unlisted.assert_not_called()

    def test_disconnected_daemon_is_required_only_when_installed(self):
        self.firewall.path.write_text('')
        self.bridge.available.return_value = False
        with self.assertRaisesRegex(FirewallError, 'OpenSnitch'):
            self.firewall.reset()
        self.installed.discard('opensnitchd')
        self.firewall.reset()
        self.assertEqual(self.firewall.read_policy(), FirewallState())

    def test_one_unknown_rule_only_touches_its_own_backend(self):
        broken = {**self.second.to_record(), 'from_a_newer_release': True}
        blocklist = Rule('opensnitch', 'deny', 'always', id='3' * 32, blocklist='example', blocklist_name='Example')
        self.write_records(self.first.to_record(), broken, blocklist.to_record(), profiles={PROFILE: 'Home'})
        self.firewall.restore_backup(FirewallRules.backup_text(FirewallState()))
        self.assertEqual(self.firewall.list_rules(), [blocklist])
        self.bridge.remove_unlisted.assert_called_once_with({opensnitch_rule_name(self.first),
                                                             opensnitch_rule_name(blocklist)})
        self.bridge.change.assert_called_once_with(self.first, remove=True)
        self.nft.assert_not_called()

    def test_rules_from_an_unreadable_profile_are_still_removed(self):
        scoped = replace(self.first, profile=PROFILE)
        self.write_records(scoped.to_record(), profiles='broken')
        self.firewall.reset()
        self.bridge.remove_unlisted.assert_called_once_with(set())
        self.assertEqual(self.firewall.read_policy(), FirewallState())

    def test_listener_blocks_missing_from_the_file_are_stopped(self):
        self.firewall.path.write_text('')
        self.guards = f'gtksnitch-listener-{os.getuid()}-{"4" * 32}.service loaded active running GTKSnitch\n'
        self.firewall.reset()
        stopped = [entry.args[0] for entry in self.run_command.call_args_list if 'stop' in entry.args[0]]
        self.assertEqual(stopped, [['/usr/bin/systemctl', '--system', 'stop', '--',
                                    f'gtksnitch-listener-{os.getuid()}-{"4" * 32}.service']])

    def test_unreadable_permissions_are_not_treated_as_damage(self):
        with (patch.object(self.firewall, 'load_policy', side_effect=PermissionError('denied')),
              self.assertRaisesRegex(FirewallError, 'denied')):
            self.firewall.reset()
        self.assertFalse(self.firewall.path.exists())

    def test_undo_after_recovery_returns_the_readable_rules(self):
        kept = replace(self.first, created=time())
        self.damage(kept, self.second)
        self.firewall.restore_backup(FirewallRules.backup_text(FirewallState()))
        self.firewall.restore_backup(self.firewall.read_undo_backup())
        self.assertEqual(self.firewall.list_rules(), [kept])
        self.assertEqual(self.bridge.change.call_args, call(kept, enabled=True, seconds=None))
