from dataclasses import replace
from ipaddress import IPv6Address
from struct import pack
from time import monotonic_ns
from unittest import TestCase
from unittest.mock import patch

from gtksnitch import capture, conntrack
from gtksnitch.connections import ProcessOwner
from gtksnitch.filters import ConnectionFilters
from gtksnitch.live import TrafficBucket, parse_sockets, traffic_deltas
from gtksnitch.processes import ProcessResolver


class CaptureTests(TestCase):
    def test_kernel_command_line_preserves_empty_arguments_and_marks_a_partial_argument(self):
        raw = b'program\x00two words\x00\x00--flag\x00'
        self.assertEqual(conntrack.kernel_command_line(pack('=II', len(raw), 0) + raw),
                         (('program', 'two words', '', '--flag'), False))
        partial = raw + b'--part'
        self.assertEqual(conntrack.kernel_command_line(pack('=II', len(partial), 1) + partial),
                         (('program', 'two words', '', '--flag'), True))

    def test_saved_ancestry_keeps_the_parent_path_when_loading_an_older_record(self):
        owner = ProcessOwner.from_record({
            'pid': '55', 'name': 'sender', 'parent_executable': '/usr/bin/launcher',
            'ancestors': [['42', 'launcher'], ['1', 'init']],
        })
        self.assertEqual([(entry.pid, entry.name, entry.executable) for entry in owner.ancestors],
                         [('42', 'launcher', '/usr/bin/launcher'), ('1', 'init', '')])

    def test_udp_process_tree_stops_at_an_ancestor_outside_the_account_scope(self):
        tree = (pack('=II', 3, 1)
                + pack('=QII16s', 300, 42, 1000, b'launcher')
                + pack('=QII16s', 200, 20, 1001, b'other-user')
                + pack('=QII16s', 100, 1, 0, b'init'))
        self.assertEqual(conntrack.kernel_process_ancestry(tree, 1000), (((42, 'launcher'),), False))
        self.assertEqual(conntrack.kernel_process_ancestry(tree, 1001), ((), False))
        complete = pack('=II', 2, 1) + tree[8:40] + tree[72:]
        self.assertEqual(conntrack.kernel_process_ancestry(complete, 1000), (((42, 'launcher'), (1, 'init')), True))

    def test_short_lived_udp_counts_are_archived_once_and_accept_a_later_final_sample(self):
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        key = ('UDP', ('10.0.0.2', 5000), ('1.1.1.1', 53), '155')
        with patch('gtksnitch.capture.read_sockets', return_value=[]), patch.object(collector, 'drain', return_value=[]):
            with patch.object(collector, 'conntrack', return_value={}):
                collector.read(ProcessResolver())
            counters = conntrack.UdpPeerSample(
                40, 90, 'udp/1', 1000, monotonic_ns(), pid=4242, process='short-udp',
                executable='/opt/tools/short-udp', parent_pid=4141, parent_name='launcher',
                parent_executable='/opt/tools/launch helper',
                ancestors=((4141, 'launcher'), (1, 'init')), ancestry_complete=True,
                ancestor_executables=('/opt/tools/launch helper', '/usr/lib/systemd/systemd'),
                command_line=conntrack.UdpCommandLine(('short-udp', 'one argument'), False),
                ancestor_command_lines=(conntrack.UdpCommandLine(('launcher', '--flag'), True),),
            )
            with patch.object(collector, 'conntrack', return_value={key: counters}):
                closed, = collector.read(ProcessResolver())
                self.assertEqual(collector.read(ProcessResolver()), [])
            updated = counters._replace(sent=85, received=185, last_seen_ns=monotonic_ns())
            with patch.object(collector, 'conntrack', return_value={key: updated}):
                final, = collector.read(ProcessResolver())
                self.assertEqual(collector.read(ProcessResolver()), [])
        self.assertEqual((closed.state, closed.uid, closed.sent, closed.received), ('Closed', 1000, 40, 90))
        self.assertEqual((closed.app, closed.pid, closed.owner_source), ('short-udp', '4242', 'udp-socket-create'))
        self.assertEqual([(owner.name, owner.pid) for owner in closed.owners], [('short-udp', '4242')])
        self.assertEqual(closed.owners[0].executable, '/opt/tools/short-udp')
        self.assertEqual(final.owners[0].executable, '/opt/tools/short-udp')
        self.assertEqual((closed.owners[0].parent_name, closed.owners[0].parent_pid), ('launcher', '4141'))
        self.assertEqual(closed.owners[0].parent_executable, '/opt/tools/launch helper')
        owner = closed.owners[0]
        self.assertEqual([(entry.pid, entry.name, entry.executable) for entry in owner.ancestors],
                         [('4141', 'launcher', '/opt/tools/launch helper'), ('1', 'init', '/usr/lib/systemd/systemd')])
        self.assertEqual(owner.arguments, ('short-udp', 'one argument'))
        self.assertEqual(owner.ancestors[0].arguments, ('launcher', '--flag'))
        self.assertTrue(owner.ancestors[0].arguments_truncated)
        self.assertTrue(closed.owners[0].ancestry_complete)
        self.assertEqual(final.owners[0], closed.owners[0])
        self.assertEqual(ConnectionFilters(owner='confirmed', query='process:short-udp').apply([closed]), [closed])
        self.assertEqual(traffic_deltas([], [closed]), {closed.key: (40, 90)})
        self.assertEqual(traffic_deltas([], [final]), {closed.key: (45, 95)})
        self.assertEqual(closed.captured_at, final.captured_at)
        self.assertGreater(closed.captured_at, 0)

    def test_udp_packet_totals_and_socket_close_notification_produce_one_closed_row(self):
        row, = parse_sockets('udp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:53 sk:155 users:(("client",pid=42,fd=9))')
        key = (*capture.endpoint_tuple(row), row.cookie)
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        first = conntrack.UdpPeerSample(40, 90, 'udp/1', 1000, monotonic_ns(), pid=12, process='other')
        final = first._replace(sent=85, received=185)
        with (patch('gtksnitch.capture.read_sockets', side_effect=[[row], []]),
              patch.object(collector, 'conntrack', side_effect=[{key: first}, {key: final}]),
              patch.object(collector, 'drain', side_effect=[[], [replace(row, state='Closed')]])):
            before = collector.read(ProcessResolver())
            closed, = collector.read(ProcessResolver())
        self.assertEqual((closed.key, closed.app, closed.state), (row.key, 'client', 'Closed'))
        self.assertEqual(traffic_deltas(before, [closed]), {row.key: (45, 95)})

    def test_udp_datagrams_appear_per_peer_with_socket_identity_and_rates(self):
        socket_listing = (
            'udp UNCONN 0 0 *:5000 *:* users:(("test-client",pid=42,fd=9)) ino:71 sk:155\n'
            'udp UNCONN 0 0 *:5000 *:* users:(("other-client",pid=43,fd=9)) ino:72 sk:156'
        )
        self.assertEqual(parse_sockets(socket_listing), [])
        live = parse_sockets(socket_listing, include_unconnected=True)
        first = {
            ('UDP', ('10.0.0.2', 5000), ('1.1.1.1', 53), '155'): conntrack.UdpPeerSample(40, 90, 'udp/1', 1000, 0),
            ('UDP', ('10.0.0.2', 5000), ('1.0.0.1', 53), '155'): conntrack.UdpPeerSample(20, 10, 'udp/2', 1000, 0),
            ('UDP', ('10.0.0.2', 5000), ('8.8.8.8', 53), '999'): conntrack.UdpPeerSample(88, 80, 'udp/3', 1000, 0),
        }
        second = dict(first)
        second[next(iter(first))] = conntrack.UdpPeerSample(85, 185, 'udp/1', 1000, 0)
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        with (patch('gtksnitch.capture.read_sockets', return_value=live),
              patch.object(collector, 'conntrack', side_effect=[first, second])):
            prior = collector.read(ProcessResolver())
            current = collector.read(ProcessResolver())
        self.assertEqual({(row.app, row.ip, row.state, row.sent, row.received) for row in current}, {
            ('test-client', '1.1.1.1', 'UDP peer', 85, 185),
            ('test-client', '1.0.0.1', 'UDP peer', 20, 10),
        })
        self.assertEqual({row.ip: traffic_deltas(prior, current)[row.key] for row in current}, {
            '1.1.1.1': (45, 95), '1.0.0.1': (0, 0),
        })

    def test_udp_accounting_includes_system_services_and_excludes_other_users(self):
        def proc_row(local, remote, uid):
            return f'0: {local} {remote} 01 0:0 0:0 0 {uid} 0 1\n'

        rows = [
            proc_row('0100007F:A000', '0100007F:0035', 1000),
            proc_row('0100007F:A001', '0100007F:0035', 1001),
            proc_row('0100007F:A002', '00000000:0000', 1000),
            proc_row('0100007F:A003', '0100007F:0035', 1000),
            proc_row('0100007F:A003', '0100007F:0035', 1001),
            proc_row('00000000000000000000000001000000:A004',
                     '00000000000000000000000001000000:0035', 1000),
            proc_row('0100007F:A005', '0100007F:0035', 0),
            proc_row('0100007F:A006', '0100007F:0035', 999),
            proc_row('0100007F:A007', '0100007F:0035', 61184),
            proc_row('0100007F:A008', '0100007F:0035', 1001),
            proc_row('0100007F:A009', '0100007F:0035', 0),
            proc_row('0100007F:A009', '0100007F:0035', 1001),
            proc_row('0100007F:A00A', '0100007F:0035', 65520),
        ]
        self.assertEqual(conntrack.accountable_udp_tuples(rows, 1000), {
            ('UDP', ('127.0.0.1', 0xA000), ('127.0.0.1', 53)),
            ('UDP', ('::1', 0xA004), ('::1', 53)),
            ('UDP', ('127.0.0.1', 0xA005), ('127.0.0.1', 53)),
            ('UDP', ('127.0.0.1', 0xA006), ('127.0.0.1', 53)),
            ('UDP', ('127.0.0.1', 0xA007), ('127.0.0.1', 53)),
        })

    def test_udp_totals_are_read_from_the_system_relay_when_direct_access_is_denied(self):
        row, = parse_sockets('udp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        key = capture.endpoint_tuple(row)
        with (patch('gtksnitch.capture.read_sockets', return_value=[row]),
              patch('gtksnitch.capture.conntrack_dump', side_effect=PermissionError),
              patch('gtksnitch.capture.read_udp_accounting',
                    side_effect=[{key: ('outgoing', 40, 90, 'conntrack/1')},
                                 {key: ('outgoing', 85, 185, 'conntrack/1')}])):
            first = collector.read(ProcessResolver())
            next_rows = collector.read(ProcessResolver())
        self.assertTrue(collector.conntrack_available)
        self.assertEqual((next_rows[0].sent, next_rows[0].received), (85, 185))
        self.assertEqual(traffic_deltas(first, next_rows), {row.key: (45, 95)})

    def test_udp_close_keeps_last_totals_when_the_relay_no_longer_sees_the_socket(self):
        row, = parse_sockets('udp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        closed = replace(row, state='Closed', capture_source='socket-event')
        entries = {capture.endpoint_tuple(row): ('outgoing', 85, 185, 'conntrack/1')}
        with (patch('gtksnitch.capture.read_sockets', side_effect=[[row], []]),
              patch.object(collector, 'conntrack', side_effect=[entries, {}]),
              patch.object(collector, 'drain', side_effect=[[], [closed]])):
            first = collector.read(ProcessResolver())
            terminal, = collector.read(ProcessResolver())
        self.assertEqual((terminal.state, terminal.sent, terminal.received), ('Closed', 85, 185))
        self.assertEqual(traffic_deltas(first, [terminal]), {row.key: (0, 0)})

    def test_close_between_snapshots_keeps_event_and_tcp_totals(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155')
        closed = replace(row, sent=60, received=12, last_seen=102, captured_at=102,
                         capture_source='socket-event', state='Closed')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        with patch.object(collector, 'drain', side_effect=[[], [closed]]):
            with patch('gtksnitch.capture.read_sockets', return_value=[]):
                collector.read(ProcessResolver())
                current = collector.read(ProcessResolver())
        bucket = TrafficBucket.capture([], current, {}, 2_000_000, started_at=100, ended_at=102)
        self.assertEqual([(row.state, row.captured_at) for row in bucket.events], [('Closed', 102)])
        self.assertEqual(bucket.totals(ConnectionFilters()), (60, 12))

    def test_close_uses_last_socket_sample_and_retains_direction(self):
        prior, = parse_sockets(
            'tcp SYN-SENT 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155 '
            'bytes_sent:15 bytes_received:2 users:(("test-client",pid=42,fd=9))'
        )
        closed = replace(prior, app='Unknown process', pid='', owners=(), direction='unknown',
                         sent=60, received=12, last_seen=102, captured_at=102,
                         capture_source='socket-event', state='Closed')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        with patch.object(collector, 'drain', side_effect=[[], [closed]]):
            with patch('gtksnitch.capture.read_sockets', side_effect=[[prior], []]):
                first = collector.read(ProcessResolver())
                current = collector.read(ProcessResolver())
        row, = current
        self.assertEqual((row.app, row.direction), ('test-client', 'outgoing'))
        self.assertEqual(traffic_deltas(first, current), {prior.key: (45, 10)})
        self.assertEqual(ConnectionFilters(direction='outgoing', query='direction:outgoing').apply(current), current)

    def test_udp_uses_connection_tracking_generation_for_byte_deltas(self):
        row, = parse_sockets('udp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155')
        before = replace(row, sent=40, received=90, counter_identity='conntrack/1')
        same_flow = replace(before, sent=85, received=185)
        new_flow = replace(same_flow, counter_identity='conntrack/2')
        self.assertEqual(traffic_deltas([before], [same_flow]), {row.key: (45, 95)})
        self.assertEqual(traffic_deltas([before], [new_flow]), {})

    def test_conntrack_udp_counters_follow_the_local_side_of_an_inbound_flow(self):
        def attribute(kind, value):
            return pack('=HH', len(value) + 4, kind) + value + bytes((-len(value)) % 4)

        def endpoint(source, target, sport, dport):
            ips = attribute(3, IPv6Address(source).packed) + attribute(4, IPv6Address(target).packed)
            transport = attribute(1, b'\x11') + attribute(2, pack('!H', sport)) + attribute(3, pack('!H', dport))
            return attribute(0x8001, ips) + attribute(0x8002, transport)

        def dump(incoming, outgoing):
            payload = (
                b'\x0a\x00\x00\x00'
                + attribute(0x8001, endpoint('2001:db8::9', '2001:db8::2', 53000, 5353))
                + attribute(0x8002, endpoint('2001:db8::2', '2001:db8::9', 5353, 53000))
                + attribute(0x8009, attribute(2, pack('!Q', incoming)))
                + attribute(0x800a, attribute(2, pack('!Q', outgoing)))
                + attribute(12, pack('!I', 15))
            )
            return dict(conntrack.conntrack_rows(payload))

        local, = parse_sockets('udp ESTAB 0 0 [2001:db8::2]:5353 [2001:db8::9]:53000 sk:155')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        with (patch.object(collector, 'conntrack', side_effect=[dump(90, 40), dump(185, 85)]),
              patch('gtksnitch.capture.read_sockets', return_value=[local])):
            first = collector.read(ProcessResolver())
            next_rows = collector.read(ProcessResolver())
        row, = next_rows
        self.assertEqual((row.direction, row.sent, row.received), ('incoming', 85, 185))
        self.assertEqual(traffic_deltas(first, next_rows), {local.key: (45, 95)})

    def test_close_before_initial_snapshot_does_not_backfill_tcp_lifetime_bytes(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155')
        closed = replace(row, sent=60, received=12, last_seen=102, captured_at=102,
                         capture_source='socket-event', state='Closed')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        with (patch.object(collector, 'drain', return_value=[closed]),
              patch('gtksnitch.capture.read_sockets', return_value=[])):
            current = collector.read(ProcessResolver())
        self.assertEqual(traffic_deltas([], current), {})

    def read_tcp(self, *snapshots, pauses=()):
        """Read one snapshot of (cookie, sent, received) sockets after another."""
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        listings = [parse_sockets('\n'.join(
            f'tcp ESTAB 0 0 10.0.0.2:5{cookie} 1.1.1.1:443 sk:{cookie} bytes_sent:{sent} bytes_received:{received}'
            for cookie, sent, received in rows)) for rows in snapshots]
        pauses = (*pauses, *(2,) * (len(listings) - len(pauses)))
        clock = [sum(pauses[:index]) + 1000 for index in range(len(listings))]
        results = []
        with patch.object(collector, 'drain', return_value=[]), patch.object(collector, 'conntrack', return_value={}):
            for listing, tick in zip(listings, clock):
                with (patch('gtksnitch.capture.read_sockets', return_value=listing),
                      patch('gtksnitch.capture.monotonic', return_value=tick)):
                    results.append(collector.read(ProcessResolver()))
        return results

    def test_tcp_connection_opened_between_snapshots_counts_its_first_bytes(self):
        before, opened, later = self.read_tcp([('155', 10, 20)], [('155', 10, 20), ('156', 700, 9000)],
                                              [('155', 10, 20), ('156', 750, 9500)])
        self.assertEqual({row.cookie: traffic_deltas(before, opened)[row.key] for row in opened},
                         {'155': (0, 0), '156': (700, 9000)})
        self.assertEqual({row.cookie: traffic_deltas(opened, later)[row.key] for row in later},
                         {'155': (0, 0), '156': (50, 500)})

    def test_tcp_totals_from_before_monitoring_or_a_long_pause_are_not_counted(self):
        first, = self.read_tcp([('155', 700, 9000)])
        self.assertEqual(traffic_deltas([], first), {})
        # The host helper keeps running while the app is closed.
        _, reopened = self.read_tcp([], [('155', 700, 9000)], pauses=(3600,))
        self.assertEqual(traffic_deltas([], reopened), {})

    def test_more_open_sockets_than_the_baseline_limit_are_not_counted_again(self):
        sockets = [(str(cookie), 700, 9000) for cookie in range(155, 160)]
        with patch('gtksnitch.capture.MAX_SOCKET_BASELINES', 2):
            _, second, third = self.read_tcp(sockets, sockets, sockets)
        self.assertTrue(all(row.interval_sent is None for row in (*second, *third)))

    def test_tcp_connection_closed_after_its_first_snapshot_is_counted_once(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 sk:155 bytes_sent:15 bytes_received:2')
        closed = replace(row, sent=60, received=12, last_seen=102, captured_at=102,
                         capture_source='socket-event', state='Closed')
        collector = capture.ConnectionCapture()
        self.addCleanup(collector.close)
        with (patch.object(collector, 'drain', side_effect=[[], [], [closed]]),
              patch('gtksnitch.capture.read_sockets', side_effect=[[], [row], []])):
            before, opened, ended = (collector.read(ProcessResolver()) for _ in range(3))
        self.assertEqual(traffic_deltas(before, opened), {row.key: (15, 2)})
        self.assertEqual(traffic_deltas(opened, ended), {row.key: (45, 10)})
