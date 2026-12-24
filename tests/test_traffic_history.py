from dataclasses import replace
from unittest import TestCase

from gtksnitch.connections import Place
from gtksnitch.live import TrafficBucket, parse_sockets
from gtksnitch.traffic_history import TrafficHistory, archive_samples, column_start
from gtksnitch.traffic_range import TrafficRange


class TrafficHistoryTests(TestCase):
    def test_pages_stay_anchored_when_a_new_sample_arrives(self):
        history = TrafficHistory()
        for index in range(1, 9):
            history.append(TrafficBucket((), {}, {}, index))
        recent = history.page(3)
        earlier = history.page(3, end=recent.older)
        self.assertEqual([sample.sampled_at for sample in earlier.samples], [3, 4, 5])
        history.append(TrafficBucket((), {}, {}, 9))
        self.assertEqual(history.page(3, end=5).samples, earlier.samples)
        self.assertEqual(history.page(3, end=5).newer, 8)
        self.assertIsNone(history.page(3, end=8).newer)
        self.assertFalse(history.page(3, end=9).can_go_newer)
        self.assertIsNone(history.page(3, end=5, after=2).older)

    def test_history_retains_activity_and_discards_idle_rows(self):
        active, idle = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa bytes_sent:10\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 1.1.1.1:443 sk:bb bytes_sent:20',
        )
        updated = replace(active, sent=99)
        history = TrafficHistory(record_limit=1)
        sample = TrafficBucket.capture([active, idle], [updated, idle], {}, 10, started_at=100, ended_at=102)
        history.append(sample)
        old_screen = history.page(24).samples
        self.assertEqual(old_screen[0].rows, (updated,))
        self.assertEqual(TrafficRange.capture(old_screen, 0, 0).entries([updated, idle]), [updated])
        history.append(replace(sample, sampled_at=11))
        self.assertEqual([entry.sampled_at for entry in history.samples], [11])
        self.assertEqual(old_screen[0].sampled_at, 10)

    def test_retention_is_bounded_by_time_even_if_samples_are_sparse(self):
        history = TrafficHistory()
        history.append(TrafficBucket((), {}, {}, 2_000_000))
        history.append(TrafficBucket((), {}, {}, 3_603_000_000))
        self.assertEqual([entry.sampled_at for entry in history.samples], [3_603_000_000])

    def test_longer_retention_preserves_old_samples_and_shortening_evicts_them(self):
        history = TrafficHistory(retention_seconds=21_600)
        history.append(TrafficBucket((), {}, {}, 1_000_000))
        history.append(TrafficBucket((), {}, {}, 7_201_000_000))
        self.assertEqual(len(history.samples), 2)
        history.set_retention(900, now=7_201_000_000)
        self.assertEqual([entry.sampled_at for entry in history.samples], [7_201_000_000])

    def test_busy_day_is_summarized_instead_of_dropping_its_oldest_traffic(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 bytes_sent:10 users:(("firefox",pid=42,fd=1))')
        history = TrafficHistory(retention_seconds=86_400, record_limit=200)
        ends = range(90_010, 90_000 + 6 * 3600, 10)
        for end in ends:
            history.append(TrafficBucket.capture([row], [replace(row, sent=15)], {}, end * 1_000_000,
                                                 started_at=end - 10, ended_at=end))
        samples = history.samples
        self.assertLess(samples[0].ended_at, 90_000 + 1800)
        self.assertEqual(sum(up for sample in samples for up, _ in sample.deltas.values()), 5 * len(ends))
        self.assertEqual([s.ended_at for s in samples], sorted(s.ended_at for s in samples))
        self.assertLessEqual(history.record_count, 200)
        self.assertEqual(history.record_count, sum(len(s.rows) + len(s.events) for s in samples))
        self.assertTrue(all(not sample.archived for sample in samples[-60:]))

    def test_quiet_day_keeps_every_detailed_sample(self):
        history = TrafficHistory(retention_seconds=86_400)
        for end in range(90_010, 100_000, 100):
            history.append(TrafficBucket((), {}, {}, end * 1_000_000, end - 10, end))
        self.assertFalse(any(sample.archived for sample in history.samples))

    def test_summary_keeps_the_latest_row_and_earliest_sighting(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 bytes_sent:10 users:(("firefox",pid=42,fd=1))')
        samples = [TrafficBucket.capture([row], [replace(row, sent=15, first_seen_at=seen, place=Place(name, 'DE', 1, 2))], {},
                                         end * 1_000_000, started_at=end - 2, ended_at=end)
                   for end, seen, name in ((90_002, 5, 'old'), (90_004, 9, 'new'))]
        summary = archive_samples(samples)
        kept, = summary.rows
        self.assertEqual((kept.first_seen_at, kept.place.city, kept.pid, kept.sent), (5, 'new', '', None))
        self.assertEqual(kept.owners[0].pid, '')
        self.assertEqual(summary.deltas, {kept.key: (10, 0)})

    def test_partial_oldest_column_resolves_to_the_correct_samples(self):
        self.assertEqual([column_start(11, 5, column) for column in range(4)], [0, 1, 6, 11])

    def test_multi_day_history_groups_older_sockets_by_application_and_endpoint(self):
        first, second = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 bytes_sent:10 users:(("firefox",pid=42,fd=1))\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 8.8.8.8:443 bytes_sent:20 users:(("firefox",pid=42,fd=2))',
        )
        history = TrafficHistory(retention_seconds=604_800)
        for index, row in enumerate((first, second), start=1):
            end = 90_000 + index * 2
            sample = TrafficBucket.capture([row], [replace(row, sent=row.sent + 15)], {}, end * 1_000_000,
                                           started_at=end - 2, ended_at=end)
            history.append(sample)
        history.append(TrafficBucket((), {}, {}, 270_000_000_000, 269_998, 270_000))
        archived, recent = history.samples
        self.assertTrue(archived.archived)
        self.assertFalse(recent.archived)
        archived_row, = archived.rows
        self.assertEqual(archived.deltas[archived_row.key], (30, 0))
        self.assertIsNone(archived_row.sent)
        self.assertEqual(archived_row.app, 'Firefox')
        older = history.page(24, bin_us=2_000_000).older
        page = history.page(24, end=older, bin_us=2_000_000)
        self.assertEqual(page.bin_us, 900_000_000)
        self.assertEqual(page.samples, (archived,))

    def test_year_retention_rolls_old_samples_into_hourly_directional_summaries(self):
        outgoing, = parse_sockets(
            'tcp SYN-SENT 0 0 10.0.0.2:5000 8.8.8.8:443 bytes_sent:10 users:(("firefox",pid=42,fd=1))'
        )
        incoming = replace(outgoing, direction='incoming', key='incoming')
        history = TrafficHistory(retention_seconds=31_536_000)
        for ended, row in ((90_002, outgoing), (90_904, outgoing), (91_808, incoming)):
            sample = TrafficBucket.capture([row], [replace(row, sent=25)], {}, ended * 1_000_000,
                                           started_at=ended - 2, ended_at=ended)
            history.append(sample)
        now = 700_000
        history.append(TrafficBucket((), {}, {}, now * 1_000_000, now - 2, now))
        archived, _recent = history.samples
        self.assertEqual(archived.resolution_seconds, 3600)
        self.assertEqual({row.direction: archived.deltas[row.key] for row in archived.rows},
                         {'outgoing': (30, 0), 'incoming': (15, 0)})
        page = history.page(24, end=archived.sampled_at, bin_us=2_000_000)
        self.assertEqual(page.bin_us, 3_600_000_000)
