from dataclasses import replace
from unittest import TestCase

from gtksnitch.connection_history import ConnectionHistory
from gtksnitch.filters import ConnectionFilters
from gtksnitch.firewall import Rule
from gtksnitch.firewall_activity import RuleMatcher
from gtksnitch.live import parse_sockets


class ConnectionHistoryTests(TestCase):
    def setUp(self):
        self.public, self.local, self.other = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 bytes_sent:30 bytes_received:21\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 10.0.0.1:443\n'
            'udp ESTAB 0 0 10.0.0.2:5002 8.8.8.8:53\n'
        )
        self.history = ConnectionHistory(limit=2)

    def test_archives_disappeared_sockets_with_last_captured_totals_and_time(self):
        self.history.capture([self.public, self.local], [self.local], 60)
        current, closed = self.history.with_current([self.local])
        self.assertEqual(current, self.local)
        self.assertEqual((closed.key, closed.last_seen, closed.status), (self.public.key, 60, 'Closed'))
        self.assertEqual((closed.sent, closed.received), (30, 21))
        self.assertEqual(ConnectionFilters(scope='public', state='Closed').apply([current, closed]), [closed])

    def test_reopened_keys_leave_history_and_newest_closed_entries_are_kept(self):
        self.history.capture([self.public], [], 60)
        self.history.capture([], [self.public], 62)
        self.assertEqual(self.history.with_current([self.public]), [self.public])
        self.assertEqual(self.history.with_current([]), [])
        for row, stamp in ((self.public, 64), (self.local, 66), (self.other, 68)):
            self.history.capture([row], [], stamp)
        self.assertEqual([row.key for row in self.history.with_current([])], [self.other.key, self.local.key])

    def test_policy_rows_take_precedence_and_rule_removal_keeps_the_archive(self):
        self.history.capture([self.public], [], 60)
        block = Rule('nftables', 'deny', 'boot', address=self.public.ip)
        closed, = self.history.with_current([], RuleMatcher([block]).match)
        self.assertTrue(closed.blocked)
        self.assertEqual(self.history.with_current([closed]), [closed])
        closed, = self.history.with_current([])
        self.assertEqual(closed.status, 'Closed')
        self.assertFalse(closed.blocked)

    def test_retained_trace_supplies_closed_row_until_live_or_newer_history_is_available(self):
        saved = replace(self.public, state='Closed', last_seen=50)
        self.assertEqual(self.history.with_current([], retained=[saved]), [saved])
        self.assertEqual(self.history.with_current([self.public], retained=[saved]), [self.public])
        self.history.capture([self.public], [], 60)
        closed, = self.history.with_current([], retained=[saved])
        self.assertEqual((closed.key, closed.last_seen), (saved.key, 60))

    def test_socket_event_stays_in_closed_history_after_its_capture(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa')
        event = replace(row, state='Closed', captured_at=102, last_seen=102, capture_source='socket-event')
        history = ConnectionHistory()
        history.capture([], [event], 100)
        history.capture([event], [], 102)
        self.assertEqual(history.with_current([]), [event])
