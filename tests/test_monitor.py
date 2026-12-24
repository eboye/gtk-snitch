from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.monitor import SocketMonitor


class MonitorTests(TestCase):
    def setUp(self):
        self.monitor = SocketMonitor.__new__(SocketMonitor)
        self.monitor.closed = False
        self.monitor.pending = True
        self.monitor.host = None
        self.monitor.firewall = None
        self.monitor.callback = Mock()

    def test_unexpected_capture_error_is_shown_and_polling_continues(self):
        future = Future()
        future.set_exception(TypeError('unexpected record'))
        with self.assertLogs('gtksnitch.monitor', 'ERROR'):
            self.monitor.on_main_thread(future)
        self.monitor.callback.assert_called_once_with(None, 'Socket capture failed. Retrying…')
        self.assertFalse(self.monitor.pending)

    def test_damaged_database_is_replaced_only_until_its_file_changes(self):
        monitor = self.monitor
        monitor.reference_stop = Mock()
        monitor.reference_thread = None
        monitor.damaged_stamps = {}
        monitor.reference_stamps = {'geo': (1, 2, 3), 'networks': (4, 5, 6)}
        monitor.geo, monitor.networks = SimpleNamespace(damaged=True), SimpleNamespace(damaged=False)
        city = Path('/data/city.mmdb')
        with patch('gtksnitch.monitor.database_path', return_value=city), patch('gtksnitch.monitor.Thread') as thread:
            thread.return_value.is_alive.return_value = True
            monitor.reference_thread = thread.return_value
            monitor.repair_reference_data()
            thread.assert_not_called()
            thread.return_value.is_alive.return_value = False
            monitor.repair_reference_data()
            self.assertEqual(thread.call_args.kwargs['args'][2], {city})
            monitor.repair_reference_data()
            thread.assert_called_once()
            monitor.refresh_reference_data()
            self.assertEqual(thread.call_args.kwargs['args'][2], {city})
            monitor.reference_stamps['geo'] = (7, 8, 9)
            monitor.repair_reference_data()
            self.assertEqual(thread.call_count, 2)
            monitor.refresh_reference_data()
            self.assertEqual(thread.call_args.kwargs['args'][2], set())
