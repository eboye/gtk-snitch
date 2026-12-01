from dataclasses import replace
from unittest import TestCase

from gtksnitch.connection_groups import group_path
from gtksnitch.connections import Place
from gtksnitch.live import parse_sockets


class ConnectionGroupTests(TestCase):
    def setUp(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443')
        self.row = replace(row, app='Browser', observed_host='CDN.Example.CO.UK.',
                           place=Place('London', 'GB', 51.5, -.1))

    def test_grouping_uses_dns_suffixes_and_keeps_the_hostname(self):
        self.assertEqual(group_path(self.row, 'app'), ('Browser', 'example.co.uk', 'cdn.example.co.uk'))
        self.assertEqual(group_path(self.row, 'domain'), ('example.co.uk', 'Browser', 'cdn.example.co.uk'))
        self.assertEqual(group_path(self.row, 'country'), ('GB', 'Browser', 'example.co.uk', 'cdn.example.co.uk'))

    def test_unnamed_peers_keep_distinct_ip_groups_without_using_provider_names(self):
        row = replace(self.row, observed_host='', organization='ISP', place=None)
        self.assertEqual(group_path(row, 'app'), ('Browser', 'No hostname', '8.8.8.8'))
        self.assertEqual(group_path(row, 'country')[0], 'Unknown country')
