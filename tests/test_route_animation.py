from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock

import cairo
import gi

gi.require_version('Gtk', '4.0')

from gtksnitch.live import parse_sockets
from gtksnitch.atlas import Atlas, DestinationPin, longitude_extent
from gtksnitch.connections import Place
from gtksnitch.route_animation import (
    ACTIVITY_WINDOW_US, GlobeRoutePath, RoutePath, draw_globe_stripes, is_open, stripe_phases, track_activity,
)


class RouteAnimationTest(TestCase):
    def test_fullscreen_stripes_move_without_leaving_the_route(self):
        route = GlobeRoutePath(((5, 10), (110, 10)), 2_000_000, 0, selected=False, dimmed=False)
        frames = []
        for timestamp in (0, 500_000):
            surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, 116, 20)
            cr = cairo.Context(surface)
            cr.move_to(*route.points[0])
            cr.line_to(*route.points[1])
            draw_globe_stripes(cr, route, (1, 1, 1), timestamp)
            self.assertFalse(cr.has_current_point())
            surface.flush()
            stride = surface.get_stride()
            self.assertFalse(any(surface.get_data()[:8 * stride]))
            frames.append(bytes(surface.get_data()[9 * stride:11 * stride]))
        self.assertTrue(all(any(frame) for frame in frames))
        self.assertNotEqual(*frames)
        self.assertEqual(list(stripe_phases(route, 2_000_000, 2)), [(64, False)])

    def test_tracks_observed_directions_and_drops_closed_routes(self):
        row, = parse_sockets(
            'tcp ESTAB 0 0 192.168.1.2:5000 1.1.1.1:443 bytes_sent:21 bytes_received:35'
        )
        sent = replace(row, sent=24)
        now = 10_000_000
        up_deadline = now + ACTIVITY_WINDOW_US
        active = track_activity([row], [sent], {}, now)
        self.assertEqual(active, {row.key: (up_deadline, 0)})
        self.assertEqual(track_activity([sent], [sent], active, now + 1000), active)

        received = replace(sent, received=52)
        self.assertEqual(track_activity([sent], [received], active, now + 1000),
                         {row.key: (up_deadline, up_deadline + 1000)})
        self.assertEqual(track_activity([sent], [sent], active, up_deadline), {})
        self.assertEqual(track_activity([sent], [replace(sent, state='Closing')], active, now), {})
        self.assertEqual(track_activity([sent], [], active, now), {})
        self.assertFalse(is_open(replace(sent, state='Connecting')))

    def test_offscreen_spans_and_arc_positions(self):
        route = RoutePath(-1000, 100, 1000, 100, 40, 0, 0, False)
        start, end = route.visible_span(500, 300)
        self.assertAlmostEqual(start, .496)
        self.assertAlmostEqual(end, .754)
        self.assertEqual(route.point(0.5), (0, 70))
        self.assertIsNone(replace(route, y=-20, end_y=-20).visible_span(500, 300))

    def test_fit_longitudes_uses_the_short_arc_across_the_dateline(self):
        center, span = longitude_extent([178, -176])
        self.assertEqual((center % 360, span), (181, 6))
        center, span = longitude_extent([20.5])
        self.assertEqual((center % 360, span), (20.5, 0))

    def test_route_hit_follows_the_curve_and_has_a_small_pointer_tolerance(self):
        path = RoutePath(0, 100, 200, 100, 80, 0, 0, False)
        atlas = SimpleNamespace(route_targets=[(path, 'connection')])
        self.assertEqual(Atlas.route_at(atlas, 100, 40), 'connection')
        self.assertEqual(Atlas.route_at(atlas, 100, 45), 'connection')
        self.assertIsNone(Atlas.route_at(atlas, 100, 52))
        self.assertIsNone(Atlas.route_at(atlas, 100, 100))

    def test_route_hits_choose_the_nearest_path_and_break_ties_by_draw_order(self):
        back = RoutePath(0, 30, 200, 30, 0, 0, 0, False)
        front = replace(back, y=36, end_y=36)
        atlas = SimpleNamespace(route_targets=[(back, 'back'), (front, 'front')])
        self.assertEqual(Atlas.route_at(atlas, 70, 31), 'back')
        self.assertEqual(Atlas.route_at(atlas, 70, 33), 'front')

    def test_pin_hit_prefers_a_destination_dot_over_an_overlapping_label(self):
        row, = parse_sockets('tcp ESTAB 0 0 192.168.1.2:5000 1.1.1.1:443')
        amsterdam = DestinationPin(92, 50, (25, 40, 83, 59), row, frozenset({('Amsterdam', 'NL')}), True)
        london = DestinationPin(80, 52, None, row, frozenset({('London', 'GB')}), False)
        atlas = SimpleNamespace(points=[amsterdam, london])
        self.assertIs(Atlas.destination_at(atlas, 80, 52), london)
        self.assertIs(Atlas.destination_at(atlas, 44, 50), amsterdam)

    def test_route_tooltip_uses_the_picked_process_and_destination(self):
        row, = parse_sockets('tcp ESTAB 0 0 192.168.1.2:5000 [2606:4700::1111]:443')
        row = replace(row, app='Firefox', host='example.com')
        atlas = SimpleNamespace(globe_rotating=False, filter_location=None, can_hover=lambda: True,
                                connection_at=Mock(return_value=row))
        tip = Mock()
        self.assertTrue(Atlas.query_route_tooltip(atlas, None, 40, 60, False, tip))
        atlas.connection_at.assert_called_once_with(40, 60)
        tip.set_text.assert_called_once_with('Firefox\nexample.com\n[2606:4700::1111]:443')
        tip.reset_mock()
        atlas.connection_at.return_value = replace(row, host='')
        self.assertTrue(Atlas.query_route_tooltip(atlas, None, 40, 60, False, tip))
        tip.set_text.assert_called_once_with('Firefox\n[2606:4700::1111]:443')

    def test_trace_fit_keeps_the_continuous_route_in_frame_across_the_dateline(self):
        origin = Place('Origin', '', -70, 0)
        hop = Place('Hop', '', 60, 150)
        destination = Place('Destination', '', 60, -80)
        atlas = SimpleNamespace(origin=origin, globe=False,
                                traced_route=lambda: (None, [(hop, 1, False), (destination, None, False)]))
        lon, lat, zoom = Atlas.fit_view(atlas, 420, 170, 'trace')
        self.assertAlmostEqual(lon, 140)
        self.assertLess(zoom, 1.3)

    def test_selection_fit_centers_the_route_arch_in_a_short_map(self):
        origin = Place('Origin', '', 45, -90)
        destination = Place('Destination', '', 45, 90)
        atlas = SimpleNamespace(origin=origin, globe=False, rows=(), selected_places=lambda rows: (destination,))
        _, lat, zoom = Atlas.fit_view(atlas, 840, 170, 'selection')
        scale = min(840 / 365, 170 / 168) * zoom
        arch_y = 85 + (lat - 45) * scale - 85 * .75
        self.assertGreaterEqual(arch_y, 170 * .14)
