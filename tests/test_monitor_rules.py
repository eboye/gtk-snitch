from dataclasses import replace
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.connections import Connection
from gtksnitch.connection_log import log_page
from gtksnitch.filters import ConnectionFilters
from gtksnitch.firewall import FirewallRules, Rule
from gtksnitch.live import TrafficBucket
from gtksnitch.opensnitch import protocol_messages
from gtksnitch.traffic_store import decode_sample, encode_sample


class MonitorRuleTests(TestCase):
    def test_notify_reports_only_matching_verdict_and_does_not_change_daemon_rules(self):
        try:
            report = protocol_messages()['ConnectionEvent']
        except ImportError:
            self.skipTest('OpenSnitch protobuf dependency is unavailable.')
        import os

        bridge = Mock()
        with TemporaryDirectory() as directory:
            firewall = FirewallRules(bridge, directory + '/rules.json')
            with patch('gtksnitch.firewall.time', return_value=1000):
                notify = firewall.change(Rule('opensnitch', 'notify', 'always', domain='example.org',
                                              notify_on='blocked', notify_sound=True))
                bridge.change.assert_not_called()
                allow = firewall.change(Rule('opensnitch', 'allow', 'always', domain='example.org'))
                bridge.change.assert_called_once_with(allow, False)
            event = report(unixnano=1001 * 10**9)
            event.connection.user_id = os.getuid()
            event.connection.process_path = '/usr/bin/firefox'
            event.connection.dst_host = 'api.example.org'
            event.connection.dst_ip = '203.0.113.10'
            event.connection.dst_port = 443
            event.connection.protocol = 'tcp'
            with patch('gtksnitch.rule_notifications.time', return_value=1001):
                event.rule.action = 'allow'
                firewall.record_rule_notifications((event,))
                self.assertEqual(firewall.take_rule_notifications(), [])
                event.rule.action = 'reject'
                firewall.record_rule_notifications((event, event))
                alert, = firewall.take_rule_notifications()
                self.assertEqual((alert['rule_id'], alert['connection']['observed_verdict']), (notify.id, 'reject'))
                self.assertTrue(alert['sound'])
                firewall.record_rule_notifications((event,))
                self.assertEqual(firewall.take_rule_notifications(), [])

    def test_hidden_traffic_preserves_bytes_without_endpoint_metadata(self):
        hidden = Connection('sensitive', 'Firefox', 'private.example.org', '203.0.113.4', 443, 'TCP',
                            None, '', '', sent=12, received=24)
        visible = replace(hidden, key='visible', host='example.org')
        before = (replace(hidden, sent=2, received=4), replace(visible, sent=5, received=6))
        bucket = TrafficBucket.capture(before, (hidden, visible), {'sensitive': (10, 10)}, 10,
                                       started_at=100, ended_at=102)
        result = bucket.with_hidden({'sensitive'})
        self.assertEqual(result.deltas, {'visible': (7, 18), 'hidden-connections': (10, 20)})
        self.assertEqual({row.app for row in result.rows}, {'Firefox', 'Hidden Connections'})
        self.assertNotIn('private.example.org', repr(result))
        self.assertNotIn('sensitive', repr(result))
        restored = decode_sample(encode_sample(result), 'old-boot/', 10, result.ended_at)
        self.assertEqual(restored.deltas['hidden-connections'], (10, 20))
        self.assertEqual([entry.connection.key for entry in log_page((restored,), ConnectionFilters())[0]],
                         ['old-boot/visible'])
