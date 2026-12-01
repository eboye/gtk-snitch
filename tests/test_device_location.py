from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.connections import Place
from gtksnitch.device_location import PUBLIC_IP_ENDPOINT, DeviceLocation, ip_origin


class DeviceLocationTest(TestCase):
    def test_desktop_fix_wins_before_ip_fallback(self):
        report = Mock()
        request = DeviceLocation(report)
        request.on_location(None, 44.81, 20.46)
        report.assert_called_once_with(Place('This device', '', 44.81, 20.46), 'desktop')
        with patch('gtksnitch.device_location.Thread') as thread:
            request.use_ip()
            thread.assert_not_called()

    def test_public_address_is_looked_up_locally(self):
        place = Place('Example', 'DE', 51.0, 9.0)
        with patch('gtksnitch.device_location.GeoLookup') as lookup, patch('gtksnitch.device_location.urlopen') as url:
            url.return_value.__enter__.return_value.read.return_value = b'1.1.1.1\n'
            lookup.return_value.locate.return_value = place
            self.assertEqual(ip_origin(), place)
            url.assert_called_once_with(PUBLIC_IP_ENDPOINT, timeout=5)
            lookup.return_value.locate.assert_called_once_with('1.1.1.1')
            lookup.return_value.close.assert_called_once()

    def test_private_address_and_missing_geoip_are_ignored(self):
        with patch('gtksnitch.device_location.GeoLookup') as lookup, patch('gtksnitch.device_location.urlopen') as url:
            url.return_value.__enter__.return_value.read.return_value = b'192.168.1.2'
            self.assertIsNone(ip_origin())
            lookup.return_value.locate.assert_not_called()
            lookup.return_value.reader = None
            url.reset_mock()
            self.assertIsNone(ip_origin())
            url.assert_not_called()

    def test_closing_request_ignores_in_flight_ip_result(self):
        report = Mock()
        request = DeviceLocation(report)
        request.close()
        request.finish(Place('This device', '', 51.0, 9.0), 'ip')
        report.assert_not_called()
