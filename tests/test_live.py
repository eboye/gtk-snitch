from dataclasses import replace
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.connections import UNKNOWN_PROCESS, Place
from gtksnitch.filters import ConnectionFilters
from gtksnitch.live import GeoLookup, TrafficBucket, parse_sockets, read_connections, traffic_delta
from gtksnitch.preferences import load_origin, save_origin
from gtksnitch.processes import ProcessResolver


class LiveConnectionsTest(TestCase):
    def test_parse_established_and_connecting_tcp_and_connected_udp(self):
        rows = parse_sockets(
            'tcp ESTAB 0 0 [::1]:5000 [2606:4700::1111]:443 '
            'users:(("firefox-bin",pid=42,fd=7)) ino:123 sk:155 bytes_sent:903 bytes_received:445\n'
            'udp ESTAB 0 0 192.168.1.2%eth0:68 192.168.1.1:67\n'
            'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\n'
            'tcp SYN-SENT 0 1 127.0.0.1:4302 [::ffff:1.1.1.1]:443\n'
        )
        first, local, connecting = rows
        self.assertEqual(first.endpoint, '[2606:4700::1111]:443')
        self.assertEqual((first.app, first.pid, first.sent, first.received), ('Firefox', '42', 903, 445))
        self.assertTrue(first.key.endswith('/155'))
        self.assertEqual((local.protocol, local.location, local.app, local.sent),
                         ('UDP', 'Local network', 'Unknown process', None))
        self.assertEqual((connecting.ip, connecting.status, connecting.local), ('1.1.1.1', 'Connecting', False))

    def test_traffic_uses_existing_tcp_counters(self):
        row, = parse_sockets('tcp ESTAB 0 0 192.168.1.2:5000 1.1.1.1:443 bytes_sent:21 bytes_received:35')
        newer = replace(row, sent=26, received=55)
        self.assertEqual(traffic_delta([row], [newer, replace(newer, key='new')]), (5, 20))
        self.assertIsNone(traffic_delta([], [newer]))

    def test_traffic_bucket_can_be_refiltered_after_capture(self):
        public, local = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 users:(("firefox",pid=42,fd=1)) bytes_sent:21 bytes_received:35\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 10.0.0.1:443 users:(("code",pid=43,fd=1)) bytes_sent:40 bytes_received:15'
        )
        current = [replace(public, sent=26, received=55), replace(local, sent=49, received=15)]
        activity = {public.key: (110, 200), local.key: (200, 0)}
        bucket = TrafficBucket.capture([public, local], current, activity, 150)
        activity.clear()
        self.assertEqual(bucket.totals(ConnectionFilters()), (14, 20))
        self.assertEqual(bucket.totals(ConnectionFilters(scope='public')), (5, 20))
        self.assertEqual(bucket.totals(ConnectionFilters(process='Code')), (9, 0))
        self.assertEqual(bucket.totals(ConnectionFilters(traffic='receiving')), (5, 20))
        self.assertIsNone(bucket.totals(ConnectionFilters(scope='public', traffic='sending')))
        trace_filter = ConnectionFilters(trace='traced')
        self.assertIsNone(bucket.totals(trace_filter))
        self.assertEqual(bucket.totals(trace_filter, traced_keys={local.key}), (9, 0))

    def test_read_captures_a_real_local_peer_without_geoip(self):
        with TemporaryDirectory() as directory, socket.socket() as listener, socket.socket() as client:
            geo = GeoLookup(Path(directory) / 'missing.mmdb')
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            target = listener.getsockname()
            client.connect(target)
            peer, _ = listener.accept()
            with peer:
                match = next(row for row in read_connections(geo)
                             if row.local_endpoint.endswith(f':{client.getsockname()[1]}')
                             and (row.ip, row.port) == target)
                unresolved = replace(match, app=UNKNOWN_PROCESS, pid='', owners=(), owner_source='')
                recovered, = ProcessResolver().resolve([unresolved])
        self.assertEqual(match.state, 'Connected')
        self.assertIsNone(match.place)
        self.assertEqual(match.pid, str(os.getpid()))
        self.assertTrue(match.owners[0].executable)
        self.assertEqual((recovered.pid, recovered.owner_source), (match.pid, 'proc'))

    def test_recovers_unreported_owner_by_socket_inode_and_ignores_other_descriptors(self):
        with TemporaryDirectory() as directory:
            proc = Path(directory)
            process = proc / '240'
            (process / 'fd').mkdir(parents=True)
            (process / 'fd' / '3').symlink_to('socket:[842]')
            (process / 'fd' / '4').symlink_to('socket:[843]')
            (process / 'comm').write_text('local-helper\n', encoding='utf-8')
            (process / 'exe').symlink_to('/opt/local-helper/bin/local-helper')
            row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5512 1.1.1.1:443 ino:842 sk:e12')
            resolved, = ProcessResolver(proc).resolve([row])
            self.assertEqual((resolved.app, resolved.pid, resolved.owner_source), ('local-helper', '240', 'proc'))
            self.assertEqual(resolved.owners[0].executable, '/opt/local-helper/bin/local-helper')

    def test_uses_systemd_service_without_assigning_a_pid(self):
        named, generic = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5512 1.1.1.1:443 uid:964 ino:842 sk:e12 cgroup:/system.slice/redis.service\n'
            'tcp ESTAB 0 0 10.0.0.2:5513 1.1.1.1:443 ino:843 sk:e13 cgroup:/user.slice/session-4.scope\n'
        )
        self.assertEqual((named.app, named.pid, named.owner_source, named.uid), ('redis.service', '', 'cgroup', 964))
        self.assertEqual(generic.app, UNKNOWN_PROCESS)
        self.assertEqual(ConnectionFilters(owner='service').apply([named, generic]), [named])

    def test_retains_shared_owners_only_for_the_same_kernel_socket(self):
        before, = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5512 1.1.1.1:443 '
            'users:(("firefox",pid=42,fd=21),("worker",pid=81,fd=13),("firefox",pid=42,fd=22)) ino:842 sk:e12'
        )
        closed, = parse_sockets('tcp FIN-WAIT-1 0 0 10.0.0.2:5512 1.1.1.1:443 sk:e12')
        with TemporaryDirectory() as directory:
            resolver = ProcessResolver(Path(directory))
            live, = resolver.resolve([before])
            self.assertEqual([(owner.pid, owner.name) for owner in live.owners], [('42', 'Firefox'), ('81', 'worker')])
            self.assertEqual(ConnectionFilters(query='pid:81 process:worker').apply([live]), [live])
            previous, = resolver.resolve([closed])
            self.assertEqual((previous.app, previous.owner_source), ('Firefox', 'previous'))
            resolver.resolve([])
            gone, = resolver.resolve([closed])
            self.assertEqual(gone.app, UNKNOWN_PROCESS)
            resolver.resolve([before])
            changed, = resolver.resolve([replace(closed, inode=900)])
            self.assertEqual(changed.app, UNKNOWN_PROCESS)

    def test_origin_round_trips_in_an_isolated_config_directory(self):
        origin = Place('Your location', '', 44.81, 20.46)
        with TemporaryDirectory() as directory, patch.dict(os.environ, {'XDG_CONFIG_HOME': directory}):
            self.assertIsNone(load_origin())
            save_origin(origin)
            self.assertEqual(load_origin(), origin)
