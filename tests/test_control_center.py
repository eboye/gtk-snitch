import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import gi

gi.require_version('Adw', '1')
gi.require_version('Gtk', '4.0')

from gtksnitch.connections import Connection, ProcessOwner
from gtksnitch.control_center import (
    WidgetLayout,
    active_processes,
    clear_control_center_layout,
    historical_processes,
    load_control_center_layout,
    save_control_center_layout,
    temporary_endpoint_rule,
)
from gtksnitch.control_center_history import recent_intervals
from gtksnitch.connection_log import denial_totals, log_page
from gtksnitch.control_center_widgets import dns_widget_status, traffic_volume
from gtksnitch.filters import ConnectionFilters
from gtksnitch.live import HIDDEN_CONNECTION, TrafficBucket


class ControlCenterTests(TestCase):
    def setUp(self):
        self.connection = Connection('a', 'Example', '', '192.0.2.1', 443, 'TCP', None, '', '',
                                     state='Connected', uid=os.getuid(), owner_source='proc',
                                     owners=(ProcessOwner('12', 'Example', executable='/usr/bin/example'),))

    def test_temporary_allow_uses_the_reported_executable_and_only_one_endpoint(self):
        profile = '0123456789abcdef0123456789abcdef'
        blocked = replace(self.connection, owner_source='opensnitch', observed_verdict='deny', last_seen=42)
        rule = temporary_endpoint_rule(blocked, 'allow', profile)
        self.assertEqual((rule.backend, rule.action, rule.duration, rule.executable, rule.address, rule.protocol,
                          rule.port, rule.profile, rule.priority),
                         ('opensnitch', 'allow', 'five-minutes', '/usr/bin/example', '192.0.2.1', 'tcp', 443, profile, 1))

    def test_quick_rules_reject_ambiguous_or_unsupported_endpoints(self):
        for change in ({'uid': os.getuid() + 1}, {'direction': 'incoming'}, {'protocol': 'ICMP', 'port': 0}, {'owners': ()},
                       {'owners': (*self.connection.owners, ProcessOwner('34', 'Other', executable='/usr/bin/other'))}):
            with self.subTest(change=change):
                self.assertIsNone(temporary_endpoint_rule(replace(self.connection, **change), 'deny', ''))

    def test_live_processes_rank_by_measured_rates_and_ignore_reported_blocks(self):
        live = self.connection
        idle = replace(live, key='b', app='Idle')
        reported_block = replace(live, key='c', app='Blocked', observed_verdict='reject', last_seen=42)
        closed = replace(live, key='d', app='Exited', last_seen=42)
        unknown_rates = replace(live, key='e', app='Without counters')
        rows = (idle, reported_block, live, closed, unknown_rates)
        rates = {'a': (5, 7), 'b': (0, 0), 'e': None}
        self.assertEqual(active_processes(rows, lambda group: rates[group[0].key]),
                         [('Example', (5, 7), [live]), ('Idle', (0, 0), [idle]),
                          ('Without counters', None, [unknown_rates])])

    @staticmethod
    def sample(ended_at, rows=(), deltas=None, events=()):
        return TrafficBucket(tuple(rows), deltas or {}, {}, ended_at * 1_000_000,
                             ended_at - 2, ended_at, events)

    def test_last_day_denials_count_only_distinct_retained_verdicts_and_match_log(self):
        now = 100_000
        denied = replace(self.connection, observed_verdict='deny', last_seen=now - 30)
        blocked = replace(denied, last_seen=now - 20, observed_blocklist=True)
        hidden = replace(blocked, key='hidden')
        expired = replace(blocked, last_seen=now - 86_400)
        future = replace(blocked, last_seen=now + 1)
        allowed = replace(blocked, observed_verdict='allow')
        samples = (self.sample(now - 12, events=(denied, blocked, hidden, expired)),
                   self.sample(now, events=(blocked, future, allowed)))
        hide = lambda row: row.key == 'hidden'
        self.assertEqual(denial_totals(samples, through=now, hide=hide), (2, 1))
        for scope, expected in (('denied', [denied, blocked]), ('blocked', [blocked])):
            entries, more = log_page(samples, ConnectionFilters(), denials=(scope, now), hide=hide)
            self.assertEqual([entry.connection for entry in entries], expected)
            self.assertFalse(more)

    def test_recent_timeline_preserves_empty_intervals_and_places_late_blocks_at_the_event_time(self):
        denial = replace(self.connection, key='denied', last_seen=306, observed_verdict='deny')
        later = replace(denial, last_seen=308)
        intervals = recent_intervals((
            self.sample(30), self.sample(300, [self.connection], {'a': (3, 4)}),
            self.sample(325, [self.connection], {'a': (5, 0)}, (denial, later)),
        ), now=327)
        self.assertEqual((len(intervals), intervals[0].start, intervals[-1].end), (30, 30, 330))
        self.assertEqual(intervals[-4].totals, (3, 4))
        self.assertEqual(intervals[-3].blocks, (later,))
        self.assertIsNone(intervals[-2].totals)
        self.assertEqual(intervals[-1].totals, (5, 0))
        self.assertEqual(len(intervals[-1].blocks), 0)

    def test_historical_processes_rank_transferred_bytes_and_omit_hidden_endpoints(self):
        shared_name = replace(self.connection, key='b', ip='192.0.2.2')
        exited = replace(self.connection, key='c', app='Exited', state='Closed', last_seen=42)
        private = replace(self.connection, key='d', app='Private')
        updated = replace(self.connection, observed_host='example.org')
        samples = (
            self.sample(42, [self.connection, shared_name, HIDDEN_CONNECTION],
                        {'a': (5, 4), 'b': (0, 2), HIDDEN_CONNECTION.key: (3, 4)}),
            self.sample(44, [updated, exited, private], {'a': (1, 1), 'c': (0, 20), 'd': (100, 0)}),
        )
        self.assertEqual(historical_processes(samples, hide=lambda row: row == private),
                         [('Exited', (0, 20), [exited]), ('Example', (6, 7), [updated, shared_name])])

    def test_24_hour_volume_includes_retained_archives_and_estimates_the_boundary_sample(self):
        cutoff = 100_000
        archived = replace(
            self.sample(cutoff + 60, [self.connection], {'a': (600, 400)}),
            started_at=cutoff - 60, archived=True, resolution_seconds=900,
        )
        samples = (
            self.sample(cutoff, [self.connection], {'a': (150, 250)}),
            archived, self.sample(cutoff + 900, [HIDDEN_CONNECTION], {HIDDEN_CONNECTION.key: (20, 4)}),
            self.sample(cutoff + 86_401, [self.connection], {'a': (300, 720)}),
        )
        volume = traffic_volume(samples, now=cutoff + 86_400)
        self.assertEqual(volume.transfers, (320, 204))
        self.assertEqual(volume.started_at, cutoff)
        self.assertTrue(volume.estimated)

    def test_24_hour_volume_distinguishes_missing_history_and_a_recorded_idle_interval(self):
        self.assertIsNone(traffic_volume((self.sample(1000),), now=100_000))
        volume = traffic_volume((self.sample(99_999),), now=100_000)
        self.assertEqual(volume.transfers, (0, 0))
        self.assertEqual(volume.started_at, 99_997)
        self.assertFalse(volume.estimated)

    def test_dns_widget_shows_fallback_and_does_not_display_custom_paths(self):
        state = dns_widget_status({
            'active': True, 'available': True, 'current_server': 'dns.quad9.net (9.9.9.9)',
            'settings': {'transport': 'dot', 'primary': 'quad9', 'fallback': 'cloudflare',
                         'allow_plaintext': True, 'interface': 'eth0', 'exceptions': {'home.arpa': 'tun0'}},
        })
        self.assertEqual(state.title, 'DNS over TLS')
        self.assertIn('Quad9', state.subtitle)
        self.assertIn('Unencrypted fallback', state.notice)
        self.assertIn('Cloudflare', state.details)
        self.assertIn('1 local DNS route', state.details)
        custom = dns_widget_status({'available': True, 'active': True, 'settings': {
            'transport': 'doh', 'primary': 'custom', 'interface': 'eth0',
            'custom_primary': {'host': 'dns.example.org', 'path': '/private/id'},
        }})
        self.assertEqual(custom.title, 'DNS over HTTPS')
        self.assertIn('Custom resolver', custom.subtitle)
        self.assertNotIn('/private/id', repr(custom))

    def test_dns_widget_distinguishes_system_dns_inactive_settings_and_an_unavailable_backend(self):
        self.assertEqual(dns_widget_status({'available': True}).title, 'System DNS')
        self.assertEqual(dns_widget_status({'available': True, 'managed': True}).title, 'Inactive')
        offline = dns_widget_status({'available': False, 'reason': 'No resolver'})
        self.assertEqual((offline.title, offline.notice), ('Status unavailable', 'No resolver'))
        self.assertEqual(dns_widget_status(None, error='Helper unavailable').notice, 'Helper unavailable')

    def test_dns_widget_exposes_direct_dns_compatibility_issue(self):
        status = {'available': False, 'direct_dns': 'enabled', 'direct_dns_issue': 'Direct DNS can block lookups.'}
        state = dns_widget_status(status)
        self.assertEqual(state.title, 'Direct DNS needs attention')
        self.assertEqual(state.notice, status['direct_dns_issue'])

    def test_dns_widget_distinguishes_no_accounting_data_from_zero_confirmed_lookups(self):
        base = {'available': True, 'active': True, 'settings': {'transport': 'doh', 'primary': 'quad9'}}
        self.assertIn('unavailable', dns_widget_status(base | {'encrypted_lookups_24h': None}).lookups)
        self.assertTrue(dns_widget_status(base | {'encrypted_lookups_24h': 0}).lookups.endswith(' · 0'))
        self.assertTrue(dns_widget_status(base | {'encrypted_lookups_24h': 1200}).lookups.endswith(' · 1,200'))


class ControlCenterLayoutTests(TestCase):
    def setUp(self):
        self.settings_root = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {'XDG_CONFIG_HOME': self.settings_root}))
        self.settings_file = Path(self.settings_root) / 'gtksnitch' / 'control-center.json'

    def test_round_trip_preserves_order_and_hidden_widgets(self):
        layout = WidgetLayout(('top-processes', 'live-traffic'), {'top-processes': 'expanded', 'recent-blocks': 'compact'})
        save_control_center_layout(layout)
        self.assertEqual(load_control_center_layout(), layout)

    def test_new_widgets_can_be_reordered_and_resized(self):
        layout = WidgetLayout(('encrypted-dns', 'traffic-24h'), {'traffic-24h': 'expanded', 'encrypted-dns': 'compact'})
        save_control_center_layout(layout)
        self.assertEqual(load_control_center_layout(), layout)

    def test_empty_layout_is_preserved_until_reset(self):
        save_control_center_layout(WidgetLayout((), {'live-traffic': 'expanded'}))
        self.assertEqual(load_control_center_layout().order, ())
        clear_control_center_layout()
        self.assertEqual(load_control_center_layout(), WidgetLayout())

    def test_layout_ignores_unknown_invalid_and_repeated_entries(self):
        self.settings_file.parent.mkdir()
        self.settings_file.write_text(
            '["recent-blocks","future-widget",{},"recent-blocks","live-traffic"]', encoding='utf-8',
        )
        self.assertEqual(load_control_center_layout(), WidgetLayout(('recent-blocks', 'live-traffic')))

    def test_invalid_sizes_use_standard_without_losing_widget_order(self):
        self.settings_file.parent.mkdir()
        self.settings_file.write_text(
            '{"order":["recent-blocks"],"sizes":{"recent-blocks":[],"top-processes":"compact","future":"expanded"}}',
            encoding='utf-8',
        )
        layout = load_control_center_layout()
        self.assertEqual(layout.order, ('recent-blocks',))
        self.assertEqual(layout.size('recent-blocks'), 'standard')
        self.assertEqual(layout.size('top-processes'), 'compact')

    def test_unreadable_or_unknown_only_layout_uses_defaults(self):
        self.settings_file.parent.mkdir()
        for invalid in ('{', '["future-widget"]', '{"live-traffic": false}'):
            with self.subTest(invalid=invalid):
                self.settings_file.write_text(invalid, encoding='utf-8')
                self.assertEqual(load_control_center_layout(), WidgetLayout())
