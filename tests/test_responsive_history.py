import gc
import sys
from dataclasses import replace
from time import monotonic, sleep
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Adw, GLib, Gtk

from gtksnitch.connection_log import LogEntry
from gtksnitch.connection_log_ui import ConnectionLog
from gtksnitch.filters import ConnectionFilters
from gtksnitch.idle_work import IdleWork
from gtksnitch.live import TrafficBucket, parse_sockets
from gtksnitch.traffic_chart import TrafficChart
from gtksnitch.traffic_history import HistoryDeletion
from gtksnitch.traffic_store import load_history


def run_until(condition, limit=5):
    context, deadline = GLib.MainContext.default(), monotonic() + limit
    while not condition() and monotonic() < deadline:
        context.iteration(False)
    return condition()


class IdleWorkTests(TestCase):
    def test_other_events_run_between_slices(self):
        events, finished = [], []

        def steps():
            for _ in range(20):
                sleep(.005)
                events.append('work')
                yield
            return 'result'

        GLib.timeout_add(10, lambda: events.append('input') or len(finished) == 0)
        IdleWork(steps(), finished.append)
        self.assertTrue(run_until(lambda: finished))
        self.assertEqual(finished, ['result'])
        self.assertGreater(events[:-1].count('input'), 2)

    def test_short_work_can_finish_immediately(self):
        finished = []
        work = IdleWork(iter(()), finished.append, immediate=True)
        self.assertEqual((finished, work.running), ([None], False))

    def test_cancelled_work_stops_and_does_not_report(self):
        closed, finished = [], []

        def steps():
            try:
                while True:
                    yield
            finally:
                closed.append(True)

        work = IdleWork(steps(), finished.append, immediate=True)
        self.assertTrue(work.running)
        work.cancel()
        self.assertEqual((closed, finished, work.running), ([True], [], False))


class LoadHistoryTests(TestCase):
    def test_loading_defers_collection_and_restores_thread_settings(self):
        interval = sys.getswitchinterval()
        seen = []

        def load(**options):
            seen.append((gc.isenabled(), sys.getswitchinterval() < interval, options))
            return ['sample']

        with patch('gtksnitch.traffic_store.gc.freeze') as freeze:
            self.assertEqual(load_history(Mock(load=load), now=3), ['sample'])
            freeze.assert_called_once_with()
            with self.assertRaises(OSError):
                load_history(Mock(load=Mock(side_effect=OSError)))
            freeze.assert_called_once_with()
        self.assertEqual(seen, [(False, True, {'now': 3})])
        self.assertTrue(gc.isenabled())
        self.assertAlmostEqual(sys.getswitchinterval(), interval)


@skipUnless(Gtk.init_check(), 'Requires a display')
class RestoreTests(TestCase):
    def setUp(self):
        Adw.init()
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa bytes_sent:10 bytes_received:20')
        self.row = replace(row, app='Browser')
        self.tick = GLib.get_monotonic_time()

    def sample(self, ago):
        later = replace(self.row, sent=60, received=95)
        return TrafficBucket.capture([self.row], [later], {}, self.tick - ago * 1_000_000,
                                     started_at=1_000_000 - ago - 2, ended_at=1_000_000 - ago)

    def test_chart_keeps_samples_recorded_while_history_is_restored(self):
        chart = TrafficChart(False, Mock(), Mock(), Mock(), Mock(), retention_seconds=3600)
        chart.history.append(self.sample(4))
        steps = chart.restore_steps([self.sample(ago) for ago in (60, 40, 20)])
        next(steps)
        self.assertEqual(len(chart.history.samples), 1)
        chart.history.append(self.sample(2))
        for _ in steps:
            pass
        self.assertEqual([round((self.tick - sample.sampled_at) / 1_000_000) for sample in chart.history.samples],
                         [60, 40, 20, 4, 2])

    def test_retention_shortened_during_restore_is_applied(self):
        chart = TrafficChart(False, Mock(), Mock(), Mock(), Mock(), retention_seconds=3600)
        steps = chart.restore_steps([self.sample(ago) for ago in (600, 400, 20)])
        next(steps)
        chart.set_retention(60)
        for _ in steps:
            pass
        self.assertEqual((len(chart.history.samples), chart.history.retention_seconds), (1, 60))


@skipUnless(Gtk.init_check(), 'Requires a display')
class LogSearchTests(TestCase):
    def setUp(self):
        Adw.init()
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa')
        self.entries = [LogEntry(replace(row, app=f'app{index}'), 100 + index, 'observed', 0, 100, False)
                        for index in range(3)]
        self.reads = []
        self.held = {'slow'}
        self.save = Mock()
        self.log = ConnectionLog(self.read, Mock(), Mock(), self.save, context_menu=Mock(), delete_selected=Mock())

    def read(self, before, query):
        self.reads.append((before, query))
        while query in self.held:
            sleep(.001)
            yield
        return [entry for entry in self.entries if query in entry.connection.app or query == 'slow'], False

    def search(self, text):
        self.log.search_query = text
        self.log.reload_filtered_page()

    def test_short_search_is_shown_at_once(self):
        self.search('app1')
        self.assertEqual([entry.connection.app for entry in self.log.entries], ['app1'])
        self.assertFalse(self.log.spinner.get_visible())

    def test_long_search_shows_progress_and_a_newer_search_replaces_it(self):
        self.search('app')
        self.search('slow')
        self.assertEqual(len(self.log.entries), 3)
        self.assertFalse(self.log.older.get_sensitive())
        self.assertTrue(run_until(self.log.spinner.get_visible))
        self.search('app2')
        self.assertFalse(self.log.spinner.get_visible())
        self.held.clear()
        run_until(lambda: False, limit=.1)
        self.assertEqual([entry.connection.app for entry in self.log.entries], ['app2'])

    def test_periodic_refresh_does_not_restart_a_running_search(self):
        self.log.refresh('context', filters_active=False)
        self.search('slow')
        count = len(self.reads)
        self.log.refresh('context', filters_active=False)
        self.assertEqual(len(self.reads), count)
        self.log.refresh('changed', filters_active=True)
        self.assertEqual(len(self.reads), count + 1)
        self.held.clear()
        self.assertTrue(run_until(lambda: len(self.log.entries) == 3 and not self.log.spinner.get_visible()))

    def test_periodic_refresh_does_not_show_search_progress(self):
        self.log.refresh('context', filters_active=False)
        self.log.search_query = 'slow'
        self.log.older.set_sensitive(True)
        self.log.refresh('context', filters_active=False)
        self.assertIsNotNone(self.log.reading)
        self.assertTrue(self.log.older.get_sensitive())
        self.assertFalse(run_until(self.log.spinner.get_visible, limit=.4))
        self.log.cancel_reading()

    def test_empty_long_search_forgets_the_saved_position_when_it_finishes(self):
        self.entries = []
        self.search('slow')
        self.save.assert_not_called()
        self.held.clear()
        self.assertTrue(run_until(lambda: self.save.called))
        self.save.assert_called_once_with(None)


class DeletionTests(TestCase):
    def test_deleted_rows_stay_out_of_a_repeated_search(self):
        from gtksnitch.connection_log import LogReader

        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa bytes_sent:10 bytes_received:20')
        sample = TrafficBucket.capture([], [replace(row, app='Browser')], {}, 10, started_at=100, ended_at=102)
        reader = LogReader()

        def page(history):
            steps = reader.steps(history, ConnectionFilters(), query='browser')
            while True:
                try:
                    next(steps)
                except StopIteration as finished:
                    return finished.value[0]

        self.assertEqual(len(page([sample])), 1)
        removed = HistoryDeletion.capture([row], through=200).apply(sample)
        self.assertEqual(page([removed]), [])
