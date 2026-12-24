from dataclasses import replace
from unittest import TestCase

from gtksnitch.connection_log import LogReader, log_page
from gtksnitch.filters import ConnectionFilters, FromNow
from gtksnitch.live import TrafficBucket, parse_sockets
from gtksnitch.traffic_range import TrafficRange


class ConnectionLogTests(TestCase):
    def setUp(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 bytes_sent:10 bytes_received:20')
        self.row = replace(row, app='Browser', first_seen_at=10)
        blocked = replace(row, key='blocked', app='Sync', observed_verdict='reject', observed_rule='rule-22',
                          last_seen=102.5)
        later = replace(self.row, sent=55, received=95)
        self.first = TrafficBucket.capture([], [self.row], {}, 10, started_at=100, ended_at=102)
        self.second = TrafficBucket.capture([self.row], [later], {}, 20, started_at=102, ended_at=104)
        self.third = TrafficBucket.capture([later], [later, blocked], {}, 30, started_at=104, ended_at=106)
        self.samples = [self.first, self.second, self.third]

    def test_log_orders_reported_verdicts_by_event_time(self):
        entries, more = log_page(self.samples, ConnectionFilters())
        self.assertFalse(more)
        self.assertEqual([(entry.timestamp, entry.kind) for entry in entries],
                         [(102, 'observed'), (102.5, 'reject'), (104, 'transfer')])
        self.assertEqual((entries[-1].upload, entries[-1].download), (45, 75))
        self.assertEqual(entries[1].connection.observed_rule, 'rule-22')

    def test_log_filters_delayed_events_in_a_frozen_range(self):
        selected = TrafficRange.capture(self.samples[:2], 1, 1)
        entries, _ = log_page(self.samples, ConnectionFilters(process='Sync'), selection=selected)
        self.assertEqual([entry.kind for entry in entries], ['reject'])
        entries, _ = log_page(self.samples, ConnectionFilters(), from_now=FromNow(15, 102))
        self.assertEqual([entry.kind for entry in entries], ['reject'])

    def test_older_pages_do_not_repeat_events_at_the_cursor(self):
        entries, more = log_page(self.samples, ConnectionFilters(), limit=2)
        self.assertTrue(more)
        previous, more = log_page(self.samples, ConnectionFilters(), before=entries[0].order, limit=2)
        self.assertEqual([entry.kind for entry in previous], ['observed'])
        self.assertFalse(more)

    def test_traced_filter_restricts_recorded_events_and_transfers(self):
        filters = ConnectionFilters(trace='traced')
        entries, more = log_page(self.samples, filters, traced_keys={self.row.key})
        self.assertFalse(more)
        self.assertEqual([entry.kind for entry in entries], ['observed', 'transfer'])
        self.assertEqual(log_page(self.samples, filters), ([], False))

    def test_archived_transfers_keep_their_interval_and_zero_deltas_are_omitted(self):
        archived = replace(self.second, archived=True, started_at=60)
        entries, _ = log_page([archived, self.third], ConnectionFilters(process='Browser'))
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0].archived)
        self.assertEqual((entries[0].started_at, entries[0].timestamp), (60, 104))

    def test_connection_scope_matches_the_exact_socket_and_keeps_other_filters(self):
        other = replace(self.row, key='another-socket')
        simultaneous = replace(self.first, events=(*self.first.events, other))
        history = [simultaneous, self.second, self.third]
        entries, _ = log_page(history, ConnectionFilters(), connection_key=self.row.key)
        self.assertEqual([entry.kind for entry in entries], ['observed', 'transfer'])
        self.assertTrue(all(entry.connection.key == self.row.key for entry in entries))
        entries, _ = log_page(history, ConnectionFilters(process='Sync'), connection_key=self.row.key)
        self.assertFalse(entries)

    def test_socket_close_keeps_notification_time_when_delivered_in_next_sample(self):
        closed = replace(self.row, state='Closed', captured_at=103.25, last_seen=103.25,
                         direction='incoming', capture_source='socket-event')
        delivery = TrafficBucket.capture([], [closed], {}, 30, started_at=104, ended_at=106)
        selected = TrafficRange.capture(self.samples[:2], 1, 1, reports=[delivery])
        entries, _ = log_page([*self.samples[:2], delivery], ConnectionFilters(direction='incoming'),
                              selection=selected)
        self.assertEqual([(entry.timestamp, entry.kind) for entry in entries], [(103.25, 'closed')])
        self.assertEqual(selected.connections[closed.key][1], 103.25)

    def test_log_search_combines_with_shared_search_and_connection_scope(self):
        entries, _ = log_page(self.samples, ConnectionFilters(), query='process:Sync')
        self.assertEqual([entry.kind for entry in entries], ['reject'])

        shared = ConnectionFilters(query='process:Browser')
        entries, _ = log_page(self.samples, shared, query='ip:8.8.8.8', connection_key=self.row.key)
        self.assertEqual([entry.kind for entry in entries], ['observed', 'transfer'])
        self.assertFalse(log_page(self.samples, shared, query='process:Sync')[0])
        self.assertFalse(log_page(self.samples, ConnectionFilters(), query='process:Sync',
                                  connection_key=self.row.key)[0])

    def test_hostname_shortcut_matches_exact_recorded_hostname(self):
        entry = replace(self.row, host='edge.provider.example', service_host='Media.Example.')
        sibling = replace(entry, key='sibling', service_host='other.media.example')
        ip_only = replace(entry, key='ip-only', service_host='', host='8.8.8.8')
        sample = replace(self.first, events=(entry, sibling, ip_only))
        query = ConnectionFilters(query='hostname:media.example')
        events, _ = log_page([sample], query)
        self.assertEqual([event.connection.key for event in events], [entry.key])
        self.assertEqual(query.apply((entry, sibling, ip_only)), [entry])
        self.assertEqual(ConnectionFilters(query='hostname:8.8.8.8').apply((ip_only,)), [])
        self.assertEqual(ConnectionFilters(query='hostname:.').apply((ip_only,)), [])

    def test_hostname_shortcut_uses_reported_hostname_before_attribution(self):
        reported = replace(self.row, observed_host='recorded.example', service_host='service.example',
                           host='reverse.example', observed_verdict='deny')
        for hostname in ('service.example', 'reverse.example'):
            self.assertEqual(ConnectionFilters(query=f'hostname:{hostname}').apply((reported,)), [])
        self.assertEqual(ConnectionFilters(query='hostname:recorded.example').apply((reported,)), [reported])

    def scan(self, reader, history, query):
        steps = reader.steps(history, ConnectionFilters(), query=query)
        examined = 0
        while True:
            try:
                next(steps)
            except StopIteration as finished:
                return examined, finished.value
            examined += 1

    def test_repeated_search_only_reads_new_samples(self):
        reader = LogReader()
        examined, page = self.scan(reader, self.samples, 'nothing-matches')
        self.assertEqual((examined, page), (3, ([], False)))
        fresh = replace(self.second, sampled_at=40, ended_at=108)
        self.assertEqual(self.scan(reader, [*self.samples, fresh], 'nothing-matches'), (1, ([], False)))
        # A different search has to look at every sample again.
        examined, (entries, _) = self.scan(reader, [*self.samples, fresh], 'process:Sync')
        self.assertEqual((examined, [entry.kind for entry in entries]), (4, ['reject']))
        self.assertEqual(self.scan(reader, [*self.samples, fresh], 'process:Sync')[1][0], entries)

    def test_paging_back_does_not_mark_newer_samples_as_empty(self):
        reader = LogReader()
        _, (newest, _) = self.scan(reader, self.samples, '')
        steps = reader.steps(self.samples, ConnectionFilters(), before=newest[-1].order)
        while next(steps, 'done') != 'done':
            pass
        self.assertEqual(self.scan(reader, self.samples, '')[1][0], newest)
