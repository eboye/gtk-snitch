import os
import socket
from concurrent.futures import Future
from dataclasses import replace
from ipaddress import ip_address
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.connections import Place
from gtksnitch.host_client import HostClient, UnsupportedHostMethod
from gtksnitch.live import parse_sockets
from gtksnitch.traffic_store import decode_row, encode_row
from gtksnitch.vpn_routes import VPNRoutes, lookup_exit, tunnel_addresses


def link(name, index, *addresses, kind='', up=True):
    return {
        'ifname': name, 'ifindex': index, 'flags': ['UP'] if up else [],
        'linkinfo': {'info_kind': kind}, 'addr_info': [{'local': address} for address in addresses],
    }


class VPNRouteTests(TestCase):
    def setUp(self):
        self.vpn, self.direct, self.ipv6 = parse_sockets(
            'tcp ESTAB 0 0 10.8.0.3:5000 8.8.8.8:443\n'
            'tcp ESTAB 0 0 192.168.1.2:6000 8.8.8.8:443\n'
            'tcp ESTAB 0 0 [fd44::2]:7000 [2606:4700::1111]:443\n'
        )
        self.addresses = tunnel_addresses([
            link('my-wireguard', 3, '10.8.0.3', 'fd44::2', kind='wireguard'),
            link('eth0', 2, '192.168.1.2'),
        ])

    def test_split_tunnel_is_identified_from_each_capture_source_address(self):
        self.assertIsNone(VPNRoutes.route_key(self.direct, self.addresses))
        for row, version in ((self.vpn, 4), (self.ipv6, 6)):
            tunnel, family = VPNRoutes.route_key(row, self.addresses)
            self.assertEqual((tunnel.name, family), ('my-wireguard', version))
        for row in (replace(self.vpn, direction='incoming'), replace(self.vpn, last_seen=50),
                    replace(self.vpn, observed_verdict='deny'), replace(self.vpn, ip='')):
            self.assertIsNone(VPNRoutes.route_key(row, self.addresses))
        private = replace(self.vpn, ip='10.30.20.10', local=True)
        self.assertEqual(VPNRoutes.route_key(private, self.addresses),
                         VPNRoutes.route_key(self.vpn, self.addresses))

    def test_inactive_and_ambiguous_tunnel_addresses_are_ignored(self):
        addresses = tunnel_addresses([
            link('tun0', 2, '10.8.0.3', kind='tun'),
            link('eth1', 5, '10.8.0.3'),
            link('tun1', 3, '10.8.0.4', kind='tun', up=False),
            link('nordtun', 4, '10.8.0.5', kind='ovpn'),
        ])
        self.assertEqual(set(addresses), {ip_address('10.8.0.5')})

    def test_exit_lookup_is_shared_and_discards_old_interface_results(self):
        routes = VPNRoutes()
        self.addCleanup(routes.close)
        first, second = Future(), Future()
        first.set_running_or_notify_cancel()
        with (patch('gtksnitch.vpn_routes.read_tunnel_addresses', return_value=self.addresses) as read,
              patch.object(routes.worker, 'submit', side_effect=(first, second)) as submit):
            vpn, direct = routes.enrich([self.vpn, self.direct])
            self.assertEqual((vpn.vpn_interface, vpn.vpn_exit_ip), ('my-wireguard', ''))
            self.assertEqual(direct, self.direct)
            read.return_value = {}
            self.assertEqual(routes.enrich([self.vpn]), [self.vpn])
            read.return_value = self.addresses
            first.set_result('1.1.1.1')
            vpn, = routes.enrich([self.vpn])
            self.assertEqual(vpn.vpn_exit_ip, '')
            second.set_result('9.9.9.9')
            vpn, other = routes.enrich([self.vpn, replace(self.vpn, key='another')])
            self.assertEqual((vpn.vpn_exit_ip, other.vpn_exit_ip), ('9.9.9.9', '9.9.9.9'))
            self.assertEqual(submit.call_count, 2)

    def test_probe_does_not_connect_if_it_cannot_bind_to_the_interface(self):
        target = (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('1.1.1.1', 443))
        with (patch('gtksnitch.vpn_routes.socket.getaddrinfo', return_value=[target]),
              patch('gtksnitch.vpn_routes.socket.socket') as create):
            raw = create.return_value.__enter__.return_value
            raw.setsockopt.side_effect = PermissionError
            self.assertEqual(lookup_exit('tun0', 4), '')
            raw.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'tun0\0')
            raw.connect.assert_not_called()

    def test_vpn_location_round_trips_with_existing_traffic_history(self):
        endpoint = replace(self.vpn, vpn_interface='tun0', vpn_exit_ip='1.1.1.1',
                           vpn_exit=Place('Lisbon', 'PT', 38.7, -9.1))
        self.assertEqual(decode_row(encode_row(endpoint), ''), endpoint)
        legacy = {key: value for key, value in encode_row(self.vpn).items() if not key.startswith('vpn_')}
        self.assertEqual(decode_row(legacy, ''), self.vpn)

    def test_old_flatpak_helper_still_supplies_live_connections(self):
        client = HostClient()
        local = replace(self.vpn, uid=os.getuid())
        record = encode_row(local)
        with patch.object(client, 'call', side_effect=(UnsupportedHostMethod('old helper'), [record])) as call:
            self.assertEqual(client.snapshot(include_vpn_routes=True), [local])
            self.assertEqual([args[0] for args, _ in call.call_args_list],
                             ['SnapshotWithVPNRoutes', 'SnapshotWithProcessTreeArguments'])
