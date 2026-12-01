from dataclasses import replace
from unittest import TestCase

from gtksnitch.connection_history import ConnectionHistory, mark_first_seen
from gtksnitch.filters import ConnectionFilters, FromNow
from gtksnitch.live import TrafficBucket, parse_sockets


class FromNowTests(TestCase):
    def setUp(self):
        self.old, self.new = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa bytes_sent:100 bytes_received:20\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 1.1.1.1:443 sk:bb bytes_sent:50 bytes_received:10',
        )
        self.window = FromNow(200, 1000)

    def test_new_socket_stays_visible_when_it_closes_but_baseline_stays_hidden(self):
        before = mark_first_seen((), [self.old], 0)
        current = mark_first_seen(before, [self.old, self.new], 250)
        updated = mark_first_seen(current, [self.old, self.new], 300)
        self.assertEqual([row.key for row in self.window.apply(updated)], [self.new.key])
        history = ConnectionHistory()
        history.capture(updated, [], 1002)
        closed, = self.window.apply(history.with_current([]))
        self.assertEqual((closed.key, closed.status), (self.new.key, 'Closed'))

    def test_grouped_open_snitch_retry_qualifies_with_its_new_event_timestamp(self):
        event = replace(self.old, key='blocked', observed_verdict='deny', last_seen=999)
        self.assertEqual(self.window.apply([event]), [])
        retry = replace(event, last_seen=1001)
        self.assertEqual(self.window.apply([retry]), [retry])

    def test_chart_counts_only_new_socket_traffic_during_capture(self):
        current = mark_first_seen(mark_first_seen((), [self.old], 0), [self.old, self.new], 250)
        updated = mark_first_seen(current, [
            replace(self.old, sent=120, received=28),
            replace(self.new, sent=70, received=15),
        ], 300)
        bucket = TrafficBucket.capture(current, updated, {}, 300)
        filters = ConnectionFilters(protocol='TCP')
        self.assertEqual(bucket.totals(filters, self.window), (20, 5))
        self.assertEqual(bucket.totals(filters), (40, 13))
