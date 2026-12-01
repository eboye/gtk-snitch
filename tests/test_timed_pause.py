from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.firewall import FirewallError, FirewallRules, Rule


class TimedPauseTests(TestCase):
    def test_pause_survives_restart_and_resumes_only_after_deadline(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.firewall.time') as clock:
            clock.return_value = 1000
            bridge = Mock()
            path = directory + '/rules.json'
            firewall = FirewallRules(bridge, path)
            rule = firewall.change(Rule('opensnitch', 'deny', 'always', address='203.0.113.10'))
            self.assertEqual(firewall.pause_rules_for_five_minutes(), 1300)
            self.assertFalse(firewall.read_policy().enabled)
            bridge.change.assert_called_with(rule, enabled=False, seconds=None)
            reopened = FirewallRules(bridge, path)
            clock.return_value = 1299
            self.assertFalse(reopened.resume_paused_rules())
            clock.return_value = 1300
            self.assertTrue(reopened.resume_paused_rules())
            self.assertTrue(reopened.read_policy().enabled)
            self.assertEqual(reopened.read_policy().pause_until, 0)
            bridge.change.assert_called_with(rule, enabled=True, seconds=None)

    def test_failed_resume_keeps_deadline_for_retry(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.firewall.time') as clock:
            clock.return_value = 2000
            bridge = Mock()
            firewall = FirewallRules(bridge, directory + '/rules.json')
            firewall.change(Rule('opensnitch', 'deny', 'always', address='203.0.113.10'))
            firewall.pause_rules_for_five_minutes()
            clock.return_value = 2300
            bridge.change.side_effect = FirewallError('Daemon unavailable')
            with self.assertRaises(FirewallError):
                firewall.resume_paused_rules()
            self.assertEqual(firewall.read_policy().pause_until, 2300)
            bridge.change.side_effect = None
            self.assertTrue(firewall.resume_paused_rules())
