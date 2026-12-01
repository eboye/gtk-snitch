from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.firewall import FirewallError, FirewallRules, Rule


class BulkRuleTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.firewall = FirewallRules(path=Path(directory.name) / 'rules.json')
        self.office = self.firewall.create_profile('Office')
        self.rules = tuple(
            self.firewall.change(Rule('opensnitch', 'ask', 'always', executable=f'/usr/bin/{name}'))
            for name in ('browser', 'mail')
        )

    def test_applies_one_policy_transition_for_multiple_rules(self):
        now = self.rules[-1].created + 30
        with (patch.object(self.firewall, 'restore_policy', wraps=self.firewall.restore_policy) as apply,
              patch('gtksnitch.firewall.time', return_value=now)):
            changed = self.firewall.bulk_update_rules(self.rules, enabled=False, profile=self.office)
        self.assertEqual(changed, 2)
        self.assertEqual(apply.call_count, 1)
        self.assertEqual(self.firewall.read_policy().rules,
                         tuple(replace(rule, disabled=True, profile=self.office, modified_at=now) for rule in self.rules))

    def test_stale_selection_aborts_the_whole_batch(self):
        self.firewall.update_rule(self.rules[0], replace(self.rules[0], disabled=True))
        before = self.firewall.read_policy()
        with patch.object(self.firewall, 'restore_policy') as apply:
            with self.assertRaises(FirewallError):
                self.firewall.bulk_update_rules(self.rules, enabled=False)
        apply.assert_not_called()
        self.assertEqual(self.firewall.read_policy(), before)

    def test_rejects_scope_conflict_before_backend_changes(self):
        home = self.firewall.create_profile('Home')
        original = Rule('opensnitch', 'ask', 'always', executable='/usr/bin/editor')
        moved = self.firewall.change(replace(original, profile=home))
        fixed = self.firewall.change(replace(original, profile=self.office))
        before = self.firewall.read_policy()
        with patch.object(self.firewall, 'restore_policy') as apply:
            with self.assertRaisesRegex(FirewallError, 'scope'):
                self.firewall.bulk_update_rules((moved, self.rules[1]), profile=self.office)
        apply.assert_not_called()
        self.assertEqual(self.firewall.read_policy(), before)
        self.assertIn(fixed, before.rules)

    def test_backend_failure_restores_successfully_changed_daemon_rules(self):
        from unittest.mock import Mock

        daemon = Mock()
        self.firewall.opensnitch = daemon
        rules = tuple(self.firewall.change(Rule('opensnitch', 'deny', 'always', executable=f'/usr/bin/{name}'))
                      for name in ('editor', 'terminal'))
        before = self.firewall.read_policy()
        daemon.change.reset_mock()
        daemon.change.side_effect = (None, FirewallError('backend change failed'), None)
        with self.assertRaisesRegex(FirewallError, 'backend change failed'):
            self.firewall.bulk_update_rules(rules, enabled=False)
        self.assertEqual(self.firewall.read_policy(), before)
        daemon.change.assert_any_call(rules[0], enabled=True, seconds=None)

    def test_flatpak_client_and_host_transfer_the_expected_selection(self):
        from gtksnitch.host import HostService
        from gtksnitch.host_client import HostClient

        service = HostService.__new__(HostService)
        service.firewall = self.firewall
        client = HostClient()

        def request(name, signature, args, **_kwargs):
            self.assertEqual((name, signature), ('BulkUpdateRules', '(s)'))
            return service.bulk_update_rules(*args)

        now = self.rules[-1].created + 30
        with (patch.object(client, 'call', side_effect=request),
              patch('gtksnitch.firewall.time', return_value=now)):
            self.assertEqual(client.bulk_update_rules(self.rules, enabled=False, profile=self.office), 2)
        self.assertEqual(self.firewall.read_policy().rules,
                         tuple(replace(rule, disabled=True, profile=self.office, modified_at=now) for rule in self.rules))
