"""Bounded, bidirectional PCAP capture for one live TCP or UDP flow."""

import os
import signal
import subprocess
from base64 import b64encode
from dataclasses import dataclass, field
from ipaddress import ip_address
from pwd import getpwuid
from socket import if_indextoname, if_nametoindex
from struct import unpack_from
from threading import Event, Lock, Thread
from time import monotonic
from uuid import uuid4

from .connections import UDP_PEER_STATE, Connection
from .firewall import binary

CAPTURE_SECONDS = 15
PACKET_LIMIT = 512
SNAP_LENGTH = 8192
AUTHORIZATION_SECONDS = 120
RESULT_SECONDS = 60
PCAP_BYTE_ORDER = {
    b'\xd4\xc3\xb2\xa1': '<', b'\x4d\x3c\xb2\xa1': '<',
    b'\xa1\xb2\xc3\xd4': '>', b'\xa1\xb2\x3c\x4d': '>',
}
LIVE_STATES = {'Connected', 'Connecting', 'Closing', UDP_PEER_STATE}


class PacketCaptureError(OSError):
    pass


def numeric_address(value):
    try:
        if not isinstance(value, str) or len(value) > 64:
            raise ValueError
        address = ip_address(value)
    except ValueError as error:
        raise PacketCaptureError('Packet capture requires numeric IP addresses.') from error
    address = getattr(address, 'ipv4_mapped', None) or address
    if address.is_unspecified or address.is_multicast or str(address) == '255.255.255.255':
        raise PacketCaptureError('Packet capture requires specific unicast endpoints.')
    return address


def capture_interface(scope):
    if not scope:
        return 'any'
    try:
        index = int(scope) if scope.isascii() and scope.isdecimal() else if_nametoindex(scope)
        if (name := if_indextoname(index)) != 'any':
            return name
    except (OSError, OverflowError, ValueError):
        pass
    raise PacketCaptureError('The network interface for this IPv6 connection is unavailable.')


@dataclass(frozen=True)
class CaptureTuple:
    protocol: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    interface: str = field(init=False)

    def __post_init__(self):
        if self.protocol not in ('TCP', 'UDP'):
            raise PacketCaptureError('Packet capture requires a TCP or UDP connection.')
        for port in (self.local_port, self.remote_port):
            if type(port) is not int or not 1 <= port <= 65535:
                raise PacketCaptureError('Packet capture requires both numeric port numbers.')
        local, remote = numeric_address(self.local_ip), numeric_address(self.remote_ip)
        if local.version != remote.version:
            raise PacketCaptureError('Both endpoints must use the same IP version.')
        local_scope = getattr(local, 'scope_id', None)
        remote_scope = getattr(remote, 'scope_id', None)
        if local_scope and remote_scope and local_scope != remote_scope:
            raise PacketCaptureError('Both endpoints must use the same network interface.')
        scope = local_scope or remote_scope
        if local.version == 6 and (local.is_link_local or remote.is_link_local) and not scope:
            raise PacketCaptureError('Packet capture requires the interface for this IPv6 connection.')
        object.__setattr__(self, 'interface', capture_interface(scope))
        object.__setattr__(self, 'local_ip', str(local))
        object.__setattr__(self, 'remote_ip', str(remote))

    @classmethod
    def from_connection(cls, connection):
        if connection.last_seen or connection.observed_verdict or connection.state not in LIVE_STATES:
            raise PacketCaptureError('This connection is no longer active.')
        address, separator, port = connection.local_endpoint.rpartition(':')
        if not separator or not 1 <= len(port) <= 5 or not port.isascii() or not port.isdecimal():
            raise PacketCaptureError('The local endpoint is unavailable for this connection.')
        if address.startswith('[') and address.endswith(']'):
            address = address[1:-1]
        return cls(connection.protocol, address, int(port), connection.ip, connection.port)

    @property
    def arguments(self):
        return self.protocol, self.local_ip, self.local_port, self.remote_ip, self.remote_port

    @property
    def filter(self):
        local = self.local_ip.partition('%')[0]
        remote = self.remote_ip.partition('%')[0]
        family = 'ip6' if ':' in local else 'ip'
        return (f'{family} and {self.protocol.lower()} and '
                f'((src host {local} and src port {self.local_port} and dst host {remote} and dst port {self.remote_port}) '
                f'or (src host {remote} and src port {self.remote_port} and dst host {local} and dst port {self.local_port}))')


def capture_command(flow):
    if not (tcpdump := binary('tcpdump')):
        raise PacketCaptureError('Install tcpdump on the host to capture packets.')
    if not (timer := binary('timeout')):
        raise PacketCaptureError('Install GNU coreutils on the host to limit packet capture duration.')
    try:
        username = getpwuid(os.getuid()).pw_name
    except KeyError as error:
        raise PacketCaptureError('The current user account is unavailable for packet capture.') from error
    command = [timer, '--foreground', '--signal=INT', '--kill-after=2s', f'{CAPTURE_SECONDS}s', tcpdump,
               '-i', flow.interface, '-p', '-n', '-U', '-s', str(SNAP_LENGTH), '-c', str(PACKET_LIMIT),
               '-Z', username, '-w', '-', '--', flow.filter]
    if os.geteuid() == 0:
        return command
    if not (pkexec := binary('pkexec')):
        raise PacketCaptureError('Install Polkit (pkexec) on the host to authorize packet capture.')
    return [pkexec, '--disable-internal-agent', *command]


def packet_count(data):
    order = PCAP_BYTE_ORDER.get(data[:4])
    if not order or len(data) < 24:
        raise PacketCaptureError('tcpdump did not return a valid PCAP file.')
    count, offset = 0, 24
    while offset < len(data):
        if len(data) - offset < 16 or count == PACKET_LIMIT:
            raise PacketCaptureError('tcpdump returned an invalid packet record.')
        captured, original = unpack_from(f'{order}II', data, offset + 8)
        offset += 16 + captured
        if captured > min(original, SNAP_LENGTH) or offset > len(data):
            raise PacketCaptureError('tcpdump returned an invalid packet record.')
        count += 1
    return count


def signal_capture(process, signum):
    try:
        os.killpg(process.pid, signum)
    except (PermissionError, ProcessLookupError):
        # The privileged timer stops tcpdump even if it has not dropped privileges yet.
        pass


def read_packets(flow, cancelled):
    command = capture_command(flow)
    if cancelled.is_set():
        return {'cancelled': True}
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env={**os.environ, 'LC_ALL': 'C'}, start_new_session=True) as process:
        deadline = monotonic() + AUTHORIZATION_SECONDS + CAPTURE_SECONDS + 3
        while True:
            if cancelled.is_set():
                signal_capture(process, signal.SIGTERM)
            if monotonic() >= deadline:
                signal_capture(process, signal.SIGKILL)
                raise PacketCaptureError('Packet capture timed out while waiting for authorization or tcpdump.')
            try:
                data, stderr = process.communicate(timeout=.2)
            except subprocess.TimeoutExpired:
                continue
            break
    if cancelled.is_set():
        return {'cancelled': True}
    if process.returncode not in (0, 124):
        detail = stderr.decode('utf-8', errors='replace').strip()[-900:]
        message = detail or 'Permission was denied or tcpdump could not run.'
        raise PacketCaptureError(f'Could not capture packets. {message}')
    count = packet_count(data)
    return {'data': b64encode(data).decode('ascii'), 'packets': count}


@dataclass
class _Capture:
    identifier: str
    owner: str
    cancelled: Event = field(default_factory=Event)
    consumed: Event = field(default_factory=Event)
    outcome: dict | OSError | None = None


class PacketCaptures:
    """Run one capture at a time and keep its result briefly for the initiating caller."""

    def __init__(self, *, connections=None):
        self.connections = connections
        self.lock = Lock()
        self.active = None
        self.worker = None
        self.closed = False

    def start(self, protocol, local_ip, local_port, remote_ip, remote_port, *, owner=''):
        flow = CaptureTuple(protocol, local_ip, local_port, remote_ip, remote_port)
        with self.lock:
            if self.closed:
                raise PacketCaptureError('Packet capture is shutting down.')
            if self.active is not None:
                raise PacketCaptureError('Another packet capture is already in progress.')
            capture = _Capture(uuid4().hex, owner)
            self.active = capture
            self.worker = Thread(target=self._run, args=(capture, flow), name='packet-capture', daemon=True)
            self.worker.start()
        return capture.identifier

    def _run(self, capture, flow):
        try:
            if self.connections is not None and not any(
                self._matches(row, flow) for row in self.connections()
            ):
                raise PacketCaptureError('This connection is no longer active.')
            outcome = {'cancelled': True} if capture.cancelled.is_set() else read_packets(flow, capture.cancelled)
        except OSError as error:
            outcome = error
        except (ValueError, TypeError, subprocess.SubprocessError) as error:
            outcome = PacketCaptureError(f'Could not verify the active connection. {error}')
        with self.lock:
            capture.outcome = outcome
        capture.consumed.wait(RESULT_SECONDS)
        with self.lock:
            if self.active is capture:
                self.active = None

    @staticmethod
    def _matches(row, flow):
        if isinstance(row, dict):
            row = Connection(**row)
        try:
            return CaptureTuple.from_connection(row) == flow
        except PacketCaptureError:
            return False

    def _for_owner(self, identifier, owner):
        capture = self.active
        if capture is None or capture.identifier != identifier or capture.owner != owner:
            raise PacketCaptureError('This packet capture is no longer available.')
        return capture

    def poll(self, identifier, *, owner=''):
        with self.lock:
            capture = self._for_owner(identifier, owner)
            if capture.outcome is None:
                return None
            self.active = None
            capture.consumed.set()
            if capture.cancelled.is_set():
                return {'cancelled': True}
            if isinstance(capture.outcome, OSError):
                raise PacketCaptureError(str(capture.outcome)) from capture.outcome
            return capture.outcome

    def cancel(self, identifier, *, owner=''):
        with self.lock:
            self._for_owner(identifier, owner).cancelled.set()

    def close(self):
        with self.lock:
            self.closed = True
            if self.active is not None:
                self.active.cancelled.set()
                self.active.consumed.set()
            worker = self.worker
        if worker is not None:
            worker.join(timeout=CAPTURE_SECONDS + 3)
