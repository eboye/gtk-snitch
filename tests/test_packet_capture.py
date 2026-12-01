import os
import shutil
import subprocess
import sys
from dataclasses import asdict, replace
from ipaddress import ip_address
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest import TestCase, skipUnless
from unittest.mock import patch

from gtksnitch.connections import SAMPLE_CONNECTIONS
from gtksnitch.packet_capture import (
    CaptureTuple,
    PacketCaptureError,
    PacketCaptures,
    packet_count,
)

CONNECTION = replace(SAMPLE_CONNECTIONS[0], protocol='TCP', state='Connected',
                     local_endpoint='192.0.2.4:52736', ip='198.51.100.21', port=443)
ENDPOINTS = ('TCP', '192.0.2.4', 52736, '198.51.100.21', 443)
HEADER = bytes.fromhex('d4c3b2a10200040000000000000000000020000001000000')
PACKET = bytes.fromhex('01000000000000000300000003000000010203')


def ethernet_ipv4_tcp(source, source_port, destination, destination_port, *, protocol=6):
    ethernet = b'\0' * 12 + b'\x08\x00'
    ip = (pack('!BBHHHBBH', 0x45, 0, 40, 0, 0, 64, protocol, 0)
          + ip_address(source).packed + ip_address(destination).packed)
    transport = pack('!HH', source_port, destination_port) + b'\0' * 16
    frame = ethernet + ip + transport
    return pack('<IIII', 1, 0, len(frame), len(frame)) + frame


class CaptureTupleTest(TestCase):
    def test_exact_filter_pairs_addresses_and_ports_in_both_directions(self):
        flow = CaptureTuple.from_connection(CONNECTION)
        self.assertEqual(flow.arguments, ENDPOINTS)
        self.assertEqual(flow.filter, 'ip and tcp and ((src host 192.0.2.4 and src port 52736 '
                         'and dst host 198.51.100.21 and dst port 443) or (src host 198.51.100.21 '
                         'and src port 443 and dst host 192.0.2.4 and dst port 52736))')

    def test_ipv6_flow_retains_link_local_interface(self):
        flow = CaptureTuple.from_connection(replace(CONNECTION, protocol='UDP',
                                                  local_endpoint='[fe80::1%lo]:52736', ip='fe80::2'))
        self.assertEqual(flow.interface, 'lo')
        self.assertEqual(flow.arguments, ('UDP', 'fe80::1%lo', 52736, 'fe80::2', 443))
        self.assertIn('ip6 and udp', flow.filter)
        self.assertNotIn('%lo', flow.filter)

    def test_archive_and_observed_verdicts_are_ineligible(self):
        for changes in ({'state': 'Closed'}, {'last_seen': 123}, {'observed_verdict': 'allow'}):
            with self.subTest(changes=changes), self.assertRaises(PacketCaptureError):
                CaptureTuple.from_connection(replace(CONNECTION, **changes))

    def test_malformed_or_ambiguous_flows_are_rejected(self):
        for args in (
            ('ICMP', *ENDPOINTS[1:]), ('TCP or UDP', *ENDPOINTS[1:]),
            ('TCP', '192.0.2.4 or ip', *ENDPOINTS[2:]), ('TCP', '0.0.0.0', *ENDPOINTS[2:]),
            ('TCP', '192.0.2.4', True, *ENDPOINTS[3:]), ('TCP', *ENDPOINTS[1:-1], 0),
            ('TCP', '::1', *ENDPOINTS[2:]), ('UDP', 'fe80::1', 52736, 'fe80::2', 443),
            ('UDP', 'fe80::1%any', 52736, 'fe80::2', 443),
        ):
            with self.subTest(args=args), self.assertRaises(PacketCaptureError):
                CaptureTuple(*args)

    @skipUnless(shutil.which('tcpdump'), 'tcpdump unavailable for offline filter validation')
    def test_filter_extracts_only_both_directions_of_selected_tuple_offline(self):
        outgoing = ethernet_ipv4_tcp('192.0.2.4', 52736, '198.51.100.21', 443)
        incoming = ethernet_ipv4_tcp('198.51.100.21', 443, '192.0.2.4', 52736)
        unrelated = (
            ethernet_ipv4_tcp('192.0.2.5', 52736, '198.51.100.21', 443)
            + ethernet_ipv4_tcp('192.0.2.4', 52737, '198.51.100.21', 443)
            + ethernet_ipv4_tcp('192.0.2.4', 443, '198.51.100.21', 52736)
            + ethernet_ipv4_tcp('192.0.2.4', 52736, '198.51.100.21', 443, protocol=17)
        )
        flow = CaptureTuple(*ENDPOINTS)
        result = subprocess.run(['tcpdump', '-r', '-', '-w', '-', '--', flow.filter],
                                input=HEADER + outgoing + unrelated + incoming, capture_output=True, check=True)
        self.assertEqual(result.stdout[24:], outgoing + incoming)

    @skipUnless(shutil.which('tcpdump'), 'tcpdump unavailable for offline filter validation')
    def test_tcpdump_accepts_ipv6_filter_offline(self):
        flow = CaptureTuple('UDP', '2001:db8::4', 52736, '2001:db8::21', 443)
        result = subprocess.run(['tcpdump', '-ddd', '-r', '-', '--', flow.filter], input=HEADER,
                                capture_output=True, check=True)
        self.assertGreater(int(result.stdout.splitlines()[0]), 1)


class PcapTest(TestCase):
    def test_pcap_records_are_counted_and_incomplete_records_rejected(self):
        self.assertEqual(packet_count(HEADER), 0)
        self.assertEqual(packet_count(HEADER + PACKET * 2), 2)
        for data in (b'malformed', HEADER + PACKET[:-1], HEADER + PACKET + b'\0'):
            with self.subTest(data=data), self.assertRaises(PacketCaptureError):
                packet_count(data)


class PacketCaptureTest(TestCase):
    def poll_for_result(self, captures, identifier, owner=''):
        deadline = monotonic() + 3
        while monotonic() < deadline:
            if (result := captures.poll(identifier, owner=owner)) is not None:
                return result
            sleep(.01)
        self.fail('Capture did not finish')

    def test_success_returns_pcap_to_capture_owner_only(self):
        data = HEADER + PACKET
        command = [sys.executable, '-c', f'import sys; sys.stdout.buffer.write({data!r})']
        captures = PacketCaptures(connections=lambda: (asdict(CONNECTION),))
        with patch('gtksnitch.packet_capture.capture_command', return_value=command):
            identifier = captures.start(*ENDPOINTS, owner='selected')
            with self.assertRaises(PacketCaptureError):
                captures.poll(identifier, owner='another')
            with self.assertRaises(PacketCaptureError):
                captures.cancel(identifier, owner='another')
            self.assertEqual(self.poll_for_result(captures, identifier, 'selected'), {
                'data': '1MOyoQIABAAAAAAAAAAAAAAgAAABAAAAAQAAAAAAAAADAAAAAwAAAAECAw==', 'packets': 1,
            })

    @skipUnless(shutil.which('timeout'), 'GNU timeout unavailable for capture deadline validation')
    def test_elapsed_capture_returns_valid_pcap(self):
        data = HEADER + PACKET
        script = f'import sys, time; sys.stdout.buffer.write({data!r}); sys.stdout.buffer.flush(); time.sleep(30)'
        command = ['timeout', '--foreground', '.1s', sys.executable, '-c', script]
        captures = PacketCaptures()
        with patch('gtksnitch.packet_capture.capture_command', return_value=command):
            identifier = captures.start(*ENDPOINTS)
            self.assertEqual(self.poll_for_result(captures, identifier)['packets'], 1)

    def test_capture_refuses_tuple_when_connection_is_no_longer_live(self):
        captures = PacketCaptures(connections=lambda: (replace(CONNECTION, state='Closed'),))
        with patch('gtksnitch.packet_capture.capture_command') as command:
            identifier = captures.start(*ENDPOINTS)
            with self.assertRaisesRegex(PacketCaptureError, 'no longer active'):
                self.poll_for_result(captures, identifier)
            command.assert_not_called()

    def test_cancel_stops_process_and_discards_partial_pcap(self):
        with TemporaryDirectory() as directory:
            started = Path(directory) / 'started'
            script = ('import pathlib, sys, time; '
                      f'sys.stdout.buffer.write({HEADER!r}); sys.stdout.buffer.flush(); '
                      f'pathlib.Path({str(started)!r}).touch(); time.sleep(30)')
            command = [sys.executable, '-c', script]
            captures = PacketCaptures()
            with patch('gtksnitch.packet_capture.capture_command', return_value=command):
                identifier = captures.start(*ENDPOINTS)
                deadline = monotonic() + 3
                while not started.exists() and monotonic() < deadline:
                    sleep(.01)
                self.assertTrue(started.exists())
                captures.cancel(identifier)
                self.assertEqual(self.poll_for_result(captures, identifier), {'cancelled': True})

    def test_close_terminates_active_process_and_rejects_new_captures(self):
        with TemporaryDirectory() as directory:
            pid_file = Path(directory) / 'pid'
            script = ('import os, pathlib, time; '
                      f'pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); time.sleep(5)')
            captures = PacketCaptures()
            with patch('gtksnitch.packet_capture.capture_command', return_value=[sys.executable, '-c', script]):
                captures.start(*ENDPOINTS)
                deadline = monotonic() + 3
                while not pid_file.exists() and monotonic() < deadline:
                    sleep(.01)
                self.assertTrue(pid_file.exists())
                captures.close()
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(pid_file.read_text()), 0)
                with self.assertRaises(PacketCaptureError):
                    captures.start(*ENDPOINTS)
