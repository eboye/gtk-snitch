import csv
from dataclasses import replace
from io import StringIO
from unittest import TestCase

from gtksnitch.live import TrafficBucket, parse_sockets
from gtksnitch.traffic_range import TrafficRange


class TrafficRangeTests(TestCase):
    def setUp(self):
        self.active, self.idle, self.new = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa bytes_sent:10 bytes_received:2\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 1.1.1.1:443 sk:bb bytes_sent:20 bytes_received:3\n'
            'udp ESTAB 0 0 10.0.0.2:5002 9.9.9.9:53 sk:cc',
        )

    def test_range_matches_new_and_active_connections_but_skips_idle_ones(self):
        active = replace(self.active, sent=50)
        sample = TrafficBucket.capture([self.active, self.idle], [active, self.idle, self.new], {}, 20,
                                       started_at=100, ended_at=102)
        selection = TrafficRange.capture([sample], 0, 0)
        self.assertEqual(set(selection.connections), {active.key, self.new.key})
        self.assertEqual(selection.activity, {active.key: (1, 0)})
        self.assertEqual((selection.start, selection.end), (100, 102))

    def test_csv_exports_visible_range_totals_and_distinguishes_unmeasured_connections(self):
        active = replace(self.active, app='=external', sent=50, received=7)
        later = replace(active, sent=500)
        first = TrafficBucket.capture([self.active, self.idle], [active, self.new, self.idle], {}, 40,
                                      started_at=100, ended_at=102)
        after = TrafficBucket.capture([active, self.new, self.idle], [later, self.new], {}, 60,
                                      started_at=102, ended_at=104)
        selected = TrafficRange.capture([first, after], 0, 0)
        output = StringIO()
        selected.write_csv([later, self.new, self.new], output)
        records = list(csv.DictReader(StringIO(output.getvalue())))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['application'], "'=external")
        self.assertEqual(records[0]['range_start_utc'], '1970-01-01T00:01:40Z')
        self.assertEqual(records[0]['range_end_utc'], '1970-01-01T00:01:42Z')
        self.assertEqual((records[0]['uploaded_bytes'], records[0]['downloaded_bytes']), ('40', '5'))
        self.assertEqual((records[1]['uploaded_bytes'], records[1]['downloaded_bytes']), ('', ''))

    def test_delayed_and_retried_denials_use_their_actual_timestamps(self):
        event = replace(self.active, key='denied', observed_verdict='deny', last_seen=101, sent=None, received=None)
        retry = replace(event, last_seen=105)
        before = TrafficBucket.capture([], [], {}, 20, started_at=100, ended_at=102)
        after = TrafficBucket.capture([], [event], {}, 40, started_at=102, ended_at=104)
        later = TrafficBucket.capture([event], [retry], {}, 60, started_at=104, ended_at=106)
        captures = [before, after, later]
        selected = TrafficRange.capture(captures, 0, 0)
        self.assertEqual(selected.entries([retry]), [event])
        self.assertFalse(TrafficRange.capture(captures, 1, 1).connections)
        self.assertEqual(TrafficRange.capture(captures, 2, 2).entries([retry]), [retry])

    def test_totals_use_only_selected_byte_deltas_and_keep_unmeasured_events_distinct(self):
        active = replace(self.active, sent=50, received=7)
        later = replace(active, sent=66, received=10)
        before = TrafficBucket.capture([], [self.active], {}, 20, started_at=98, ended_at=100)
        first = TrafficBucket.capture([self.active], [active, self.new], {}, 40, started_at=100, ended_at=102)
        last = TrafficBucket.capture([active, self.new], [later, self.new], {}, 60, started_at=102, ended_at=104)
        after = TrafficBucket.capture([later], [replace(later, sent=500)], {}, 80, started_at=104, ended_at=106)

        selected = TrafficRange.capture([before, first, last, after], 1, 2)
        restored = selected.entries([replace(later, sent=500), self.new])
        self.assertEqual(selected.totals(restored), (56, 8))
        self.assertEqual(selected.transferred, {self.active.key: (56, 8)})
        self.assertIsNone(selected.totals([self.new]))

    def test_peak_rates_sum_visible_connections_within_each_selected_sample(self):
        early_active = replace(self.active, sent=50, received=6)
        early_other = replace(self.idle, sent=80, received=9)
        late_active = replace(early_active, sent=110, received=126)
        late_other = replace(early_other, sent=80, received=49)
        early = TrafficBucket.capture([self.active, self.idle], [early_active, early_other], {}, 20,
                                      started_at=100, ended_at=102)
        late = TrafficBucket.capture([early_active, early_other], [late_active, late_other, self.new], {}, 40,
                                     started_at=102, ended_at=106)
        outside = TrafficBucket.capture([late_active], [replace(late_active, sent=999)], {}, 60,
                                        started_at=106, ended_at=108)
        selected = TrafficRange.capture([early, late, outside], 0, 1)

        upload, download = selected.peak_rates([late_active, late_other])
        self.assertEqual((upload.rate, upload.started_at, upload.ended_at), (50, 100, 102))
        self.assertEqual((download.rate, download.started_at, download.ended_at), (40, 102, 106))
        self.assertEqual((upload.sampled_at, download.sampled_at), (20, 40))
        upload, download = selected.peak_rates([late_active, late_active])
        self.assertEqual((upload.rate, download.rate), (20, 30))
        self.assertIsNone(selected.peak_rates([self.new]))

    def test_peak_rates_use_archive_duration_and_skip_samples_without_elapsed_time(self):
        active = replace(self.active, sent=18010)
        sample = TrafficBucket.capture([self.active], [active], {}, 20, started_at=100, ended_at=1000)
        archived = replace(sample, archived=True)
        zero_duration = replace(sample, started_at=1000)

        selected = TrafficRange.capture([archived, zero_duration], 0, 1)
        upload, download = selected.peak_rates([active])
        self.assertEqual((upload.rate, upload.started_at, upload.ended_at, upload.archived), (20, 100, 1000, True))
        self.assertEqual(download.rate, 0)
        self.assertIsNone(TrafficRange.capture([zero_duration], 0, 0).peak_rates([active]))

    def test_peak_timestamp_uses_the_first_sample_when_rates_tie(self):
        active = replace(self.active, sent=50)
        first = TrafficBucket.capture([self.active], [active], {}, 20, started_at=100, ended_at=102)
        second = replace(first, sampled_at=40, started_at=102, ended_at=104)

        upload, _ = TrafficRange.capture([first, second], 0, 1).peak_rates([active])
        self.assertEqual(upload.ended_at, 102)

    def test_peak_contributors_are_ranked_from_only_the_peak_sample_and_visible_rows(self):
        browser = replace(self.active, app='Browser', observed_host='cdn.example.org')
        sync = replace(self.idle, app='Sync', observed_host='files.example.net')
        early = TrafficBucket.capture([browser, sync], [replace(browser, sent=60), replace(sync, sent=50)],
                                      {}, 20, started_at=100, ended_at=101)
        late = TrafficBucket.capture([browser, sync], [replace(browser, received=902), replace(sync, received=203)],
                                     {}, 40, started_at=101, ended_at=104)
        selected = TrafficRange.capture([early, late], 0, 1)
        upload, download = selected.peak_rates([browser, sync])
        self.assertEqual(selected.peak_contributors(upload, 0, [browser, sync]),
                         [('Browser', 50, [('example.org', 50)]), ('Sync', 30, [('example.net', 30)])])
        self.assertEqual(selected.peak_contributors(download, 1, [sync, sync]),
                         [('Sync', 200, [('example.net', 200)])])

    def test_destination_totals_keep_unresolved_endpoints_separate(self):
        active = replace(self.active, organization='Shared provider', sent=50)
        other = replace(self.idle, organization='Shared provider', sent=90)
        sample = TrafficBucket.capture([self.active, self.idle], [active, other], {}, 20,
                                       started_at=100, ended_at=102)
        selected = TrafficRange.capture([sample], 0, 0)
        self.assertEqual(selected.destination_totals(active, [active, other]), (40, 0))
        named = replace(active, host='example.org')
        alias = replace(other, observed_host='EXAMPLE.ORG.')
        self.assertEqual(selected.destination_totals(named, [named, alias]), (110, 0))
