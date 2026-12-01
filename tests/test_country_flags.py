from dataclasses import replace
from unittest import TestCase

from gtksnitch.connections import ORIGIN, SAMPLE_CONNECTIONS, Place, country_flag


class CountryFlagTests(TestCase):
    def test_flag_displays_with_city_and_preserves_plain_location_for_search(self):
        row = SAMPLE_CONNECTIONS[1]
        self.assertEqual(row.place.short_label, '🇬🇧 London')
        self.assertEqual(row.location_label, '🇬🇧 London, GB')
        self.assertEqual(row.location, 'London, GB')
        self.assertEqual(ORIGIN.short_label, '🇷🇸 Belgrade')

    def test_normalizes_country_codes_and_skips_unavailable_flags(self):
        self.assertEqual(country_flag(' gb '), '🇬🇧')
        for value in ('', 'ZZ', 'XX', 'USA', 'United States', 'éE'):
            self.assertEqual(country_flag(value), '')
        self.assertEqual(Place('', 'JP', 0, 0).short_label, '🇯🇵 JP')
        self.assertEqual(Place('Custom location', '', 0, 0).short_label, 'Custom location')
        self.assertEqual(replace(SAMPLE_CONNECTIONS[0], place=None, local=True).location_label, 'Local network')
