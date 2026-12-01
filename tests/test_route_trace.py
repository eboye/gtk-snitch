from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.connections import Place, SAMPLE_CONNECTIONS
from gtksnitch.route_trace import parse_trace, trace_route


BUDAPEST = Place('Budapest', 'HU', 47.50, 19.04)
NEW_YORK = Place('New York', 'US', 40.71, -74.00)
DESTINATION = replace(SAMPLE_CONNECTIONS[0], ip='8.8.8.8', place=NEW_YORK)


class RouteTraceTest(TestCase):
    def test_route_includes_mapped_hop_and_preserves_unknown_gaps(self):
        places = {'1.1.1.1': BUDAPEST, '8.8.8.8': NEW_YORK}
        trace = parse_trace(
            'traceroute to 8.8.8.8\n'
            ' 1  192.168.1.1  0.41 ms\n'
            ' 2  1.1.1.1  12.8 ms\n'
            ' 3  *\n'
            ' 4  8.8.8.8  89.1 ms\n'
            ' 5  *\n',
            DESTINATION.ip,
            places.get,
        )
        self.assertTrue(trace.reached)
        self.assertEqual(trace.responding, 3)
        self.assertEqual(trace.hops[1].milliseconds, 12.8)
        self.assertIsNone(trace.hops[2].address)
        self.assertEqual(tuple(trace.waypoints(DESTINATION)),
                         ((BUDAPEST, 2, True), (NEW_YORK, None, True)))

    def test_contiguous_mapped_route_and_unreached_destination(self):
        places = {'1.1.1.1': BUDAPEST, '8.8.8.8': NEW_YORK}
        complete = parse_trace('1  1.1.1.1  10 ms\n2  8.8.8.8  89 ms', DESTINATION.ip, places.get)
        self.assertEqual(tuple(complete.waypoints(DESTINATION)),
                         ((BUDAPEST, 1, False), (NEW_YORK, None, False)))
        partial = parse_trace('1  1.1.1.1  10 ms\n2  *', DESTINATION.ip, places.get)
        self.assertFalse(partial.reached)
        self.assertEqual(tuple(partial.waypoints(DESTINATION))[-1], (NEW_YORK, None, True))

    def test_only_numeric_ip_can_reach_subprocess(self):
        with patch('gtksnitch.route_trace.subprocess.run') as run:
            with self.assertRaises(ValueError):
                trace_route('--help')
            run.assert_not_called()
