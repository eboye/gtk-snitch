import csv
from dataclasses import replace
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from gtksnitch import cli
from gtksnitch.firewall import FirewallRules, Rule
from gtksnitch.live import HIDDEN_CONNECTION, TrafficBucket, parse_sockets
from gtksnitch.managed_controls import ManagedControls
from gtksnitch.traffic_store import TrafficStore


class CommandLineTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.out, self.err = StringIO(), StringIO()
        self.store = TrafficStore(self.directory / 'traffic.sqlite3', key_provider=lambda *, create: b'k' * 32)

    def invoke(self, *arguments):
        return cli.main(arguments, stdout=self.out, stderr=self.err)

    def traffic(self):
        connection, = parse_sockets('tcp ESTAB 0 0 192.168.1.2:4050 8.8.8.8:443 bytes_sent:10 bytes_received:20')
        earlier = replace(connection, app='Browser', host='example.org')
        later = replace(earlier, sent=40, received=80)
        sample = TrafficBucket.capture([earlier], [later], {}, 20, started_at=1000, ended_at=1002)
        hidden = replace(HIDDEN_CONNECTION, uid=0)
        return replace(sample, rows=(*sample.rows, hidden), deltas={**sample.deltas, hidden.key: (1000, 500)})

    def test_export_keeps_interval_counts_and_omits_hidden_records(self):
        sample = self.traffic()
        self.store.write([sample, replace(sample, ended_at=1004)], now=1004)
        with patch.object(cli, 'TrafficStore', return_value=self.store):
            self.assertEqual(self.invoke('traffic', 'export', '--until', '1970-01-01T00:16:42Z'), 0)
        records = list(csv.DictReader(StringIO(self.out.getvalue())))
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]['destination'], records[0]['uploaded_bytes'], records[0]['downloaded_bytes']),
                         ('example.org', '30', '60'))

    def test_follow_outputs_only_new_samples_and_headers_once(self):
        sample = self.traffic()
        self.store.write([sample], now=sample.ended_at)

        def next_poll(_seconds):
            if next_poll.count:
                raise KeyboardInterrupt
            next_poll.count += 1
            self.store.write([replace(sample, started_at=1002, ended_at=1004)], now=1004)

        next_poll.count = 0
        with (patch.object(cli, 'TrafficStore', return_value=self.store),
              patch.object(cli, 'time', side_effect=(1002, 1003, 1004)),
              patch.object(cli, 'sleep', next_poll)):
            self.assertEqual(self.invoke('traffic', 'stream'), 130)
        records = list(csv.DictReader(StringIO(self.out.getvalue())))
        self.assertEqual([row['range_end_utc'] for row in records], ['1970-01-01T00:16:44Z'])

    def test_profile_activation_and_rule_moves_use_existing_policy(self):
        firewall = FirewallRules(path=self.directory / 'firewall-rules.json')
        profile = firewall.create_profile('Office')
        rule = firewall.change(Rule(address='8.8.8.8', action='hide', backend='opensnitch', duration='always'))
        with patch.object(cli, 'HostClient', return_value=firewall):
            self.assertEqual(self.invoke('profiles', 'activate', profile), 0)
            self.assertEqual(self.invoke('rules', 'move', rule.id, profile), 0)
            self.assertEqual(self.invoke('rules', 'disable', rule.id), 0)
        self.assertEqual(firewall.read_policy().active_profile, profile)
        updated, = firewall.read_policy().rules
        self.assertEqual(updated.profile, profile)
        self.assertTrue(updated.disabled)

    def test_managed_policy_rejects_profile_mutation(self):
        firewall = FirewallRules(path=self.directory / 'firewall-rules.json')
        profile = firewall.create_profile('Office')
        with (patch.object(cli, 'HostClient', return_value=firewall),
              patch('gtksnitch.managed_controls.read_managed_controls', return_value=ManagedControls(rules_locked=True))):
            self.assertEqual(self.invoke('profiles', 'activate', profile), 1)
        self.assertIn('administrator', self.err.getvalue())
        self.assertEqual(firewall.read_policy().active_profile, '')
