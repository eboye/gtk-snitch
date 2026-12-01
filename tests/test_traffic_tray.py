from unittest import TestCase

import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Gdk', '4.0')

from gtksnitch.traffic_tray import traffic_indicator


class TrafficIndicatorTests(TestCase):
    def test_unavailable_traffic_is_distinct_from_idle(self):
        self.assertEqual(traffic_indicator(None), ('io.github.gtksnitch.Monitor', 'Traffic rates unavailable'))
        self.assertEqual(traffic_indicator((0, 0)), ('network-idle-symbolic', '↑ 0 B/s   ↓ 0 B/s'))

    def test_direction_and_rates_are_independent(self):
        self.assertEqual(traffic_indicator((100, 0)), ('network-transmit-symbolic', '↑ 100 B/s   ↓ 0 B/s'))
        self.assertEqual(traffic_indicator((0, 42)), ('network-receive-symbolic', '↑ 0 B/s   ↓ 42 B/s'))
        self.assertEqual(traffic_indicator((100, 42)),
                         ('network-transmit-receive-symbolic', '↑ 100 B/s   ↓ 42 B/s'))
