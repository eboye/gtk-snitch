"""Read-only Linux socket events and optional conntrack metadata."""

import socket
from collections import OrderedDict, deque
from dataclasses import replace
from errno import ENOBUFS
from ipaddress import ip_address
from pathlib import Path
from struct import unpack_from
from threading import Event, Lock, Thread
from time import monotonic, monotonic_ns, time

from .connections import (
    UDP_PEER_STATE,
    UNKNOWN_PROCESS,
    Connection,
    ProcessAncestor,
    ProcessOwner,
)
from .conntrack import (
    BUFFER_SIZE,
    PROTOCOLS,
    UdpCommandLine,
    conntrack_dump,
    netlink_attributes,
    netlink_messages,
    normalized_ip,
    read_udp_accounting,
    unpack_number,
)
from .live import (
    counter_delta,
    format_endpoint,
    is_global,
    parse_endpoint,
    read_sockets,
)
from .processes import APP_NAMES

NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
SOCKET_CLOSE_GROUPS = 0xF  # IPv4 and IPv6, TCP and UDP (linux/sock_diag.h).
MAX_SOCKET_EVENTS = 1024
MAX_SOCKET_BASELINES = 8192
MAX_SNAPSHOT_GAP_SECONDS = 10  # Several missed two-second polls.


def decode_close_event(payload, received_at):
    # struct inet_diag_msg and inet_diag_sockid from linux/inet_diag.h.
    if len(payload) < 72 or payload[0] not in (socket.AF_INET, socket.AF_INET6):
        return None
    port, peer_port = unpack_from('!HH', payload, 4)
    if not port or not peer_port:
        return None
    address_length = 4 if payload[0] == socket.AF_INET else 16
    address = normalized_ip(payload[8:8 + address_length])
    peer = normalized_ip(payload[24:24 + address_length])
    if peer.is_unspecified or address.is_unspecified:
        return None
    cookie_low, cookie_high = unpack_from('=II', payload, 44)
    cookie_number = (cookie_high << 32) | cookie_low
    if cookie_number in (0, 2**64 - 1):
        return None
    attrs = netlink_attributes(payload[72:])
    protocol = PROTOCOLS.get(unpack_number(attrs.get(10, b''), '=B'))  # INET_DIAG_PROTOCOL
    if protocol is None:
        return None
    info = attrs.get(2, b'') if protocol == 'TCP' else b''  # INET_DIAG_INFO
    # The appended tcp_info fields may be absent on older Linux kernels.
    received = unpack_number(info, '=Q', 128)  # tcpi_bytes_received
    sent = unpack_number(info, '=Q', 200)  # tcpi_bytes_sent
    local_endpoint = format_endpoint(address, port)
    remote_endpoint = format_endpoint(peer, peer_port)
    cookie = f'{cookie_number:x}'
    uid, inode = unpack_from('=II', payload, 64)
    return Connection(
        key=f'{protocol}/{local_endpoint}/{remote_endpoint}/{cookie}', app=UNKNOWN_PROCESS,
        host='', ip=str(peer), port=peer_port, protocol=protocol, place=None, action='', time='',
        state='Closed', local_endpoint=local_endpoint, sent=sent, received=received,
        local=not is_global(peer), cookie=cookie, uid=uid, inode=inode, last_seen=received_at, captured_at=received_at,
        capture_source='socket-event',
    )


class SocketEvents:
    def __init__(self):
        self.lock = Lock()
        self.pending = deque(maxlen=MAX_SOCKET_EVENTS)
        self.stop = Event()
        self.sock = None
        self.thread = None
        self.started = False
        self.lost = False

    def start(self):
        if self.started:
            return
        self.started = True
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG)
            try:
                sock.bind((0, SOCKET_CLOSE_GROUPS))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
                sock.settimeout(.2)
            except OSError:
                sock.close()
                return
        except OSError:
            return
        self.sock = sock
        self.thread = Thread(target=self.receive, args=(sock,), name='socket-events', daemon=True)
        self.thread.start()

    def receive(self, sock):
        while not self.stop.is_set():
            try:
                data, _, flags, sender = sock.recvmsg(BUFFER_SIZE)
            except TimeoutError:
                continue
            except OSError as error:
                if error.errno != ENOBUFS:
                    self.stop.set()
                    break
                self.lost = True
                continue
            if sender[0] != 0:
                continue
            if flags & socket.MSG_TRUNC:
                self.lost = True
                continue
            received_at = time()
            events = [row for kind, _, _, payload in netlink_messages(data) if kind == SOCK_DIAG_BY_FAMILY
                      if (row := decode_close_event(payload, received_at)) is not None]
            if events:
                with self.lock:
                    self.lost |= len(self.pending) + len(events) > MAX_SOCKET_EVENTS
                    self.pending.extend(events)

    def drain(self):
        with self.lock:
            events = list(self.pending)
            self.pending.clear()
        return events

    def close(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
        if self.sock is not None:
            self.sock.close()


def endpoint_tuple(row):
    try:
        local, port = parse_endpoint(row.local_endpoint)
    except ValueError:
        return None
    return row.protocol, (str(local), port), (row.ip, row.port)


def conntrack_metadata(entries, endpoints):
    if metadata := entries.get(endpoints):
        _, (local, _), (remote, _) = endpoints
        # A conntrack tuple does not carry the IPv6 scope ID.
        if not any(':' in address and ip_address(address).is_link_local for address in (local, remote)):
            return metadata
    return None


def socket_identity(row):
    return row.cookie, endpoint_tuple(row)


class ConnectionCapture:
    def __init__(self):
        self.events = SocketEvents()
        self.baselines = OrderedDict()
        self.udp_baselines = OrderedDict()
        self.started_ns = monotonic_ns()
        self.conntrack_next = 0
        self.conntrack_available = False
        self.observed = False
        self.observed_at = 0

    @property
    def event_capture(self):
        return self.events.sock is not None and not self.events.stop.is_set()

    @property
    def description(self):
        text = 'Socket snapshots and socket-close events' if self.event_capture else 'Socket snapshots'
        if self.conntrack_available:
            text += ' with conntrack metadata'
        if self.events.lost:
            text += '. Some socket-close events were lost'
        return text

    def drain(self):
        return self.events.drain()

    def conntrack(self):
        tick = monotonic()
        if tick < self.conntrack_next:
            return {}
        try:
            if not Path('/proc/sys/net/netfilter/nf_conntrack_count').is_file():
                raise OSError
            entries = conntrack_dump()
        except OSError:
            try:
                entries = read_udp_accounting()
            except OSError:
                self.conntrack_next = tick + 60
                self.conntrack_available = False
                return {}
        self.conntrack_available = True
        return entries

    def account_udp_peers(self, active, sockets, observed):
        completed = []
        accounted = set()
        wall_time, sampled_ns = time(), monotonic_ns()
        for (protocol, local, remote, cookie), sample in observed:
            identity = cookie, (protocol, local, remote)
            previous = self.udp_baselines.get(identity)
            same_generation = previous is not None and previous.counter_identity == sample.identity
            matched = active.get(identity)
            sock = matched or sockets.get(cookie)
            if sock is None and previous is None and sample.last_seen_ns < self.started_ns:
                continue
            accounted.add(identity)
            if same_generation and sock is None and previous.last_seen:
                if (sample.sent, sample.received) == (previous.sent, previous.received):
                    continue
                last_seen = previous.last_seen
            elif sock is None:
                last_seen = wall_time if not sample.last_seen_ns else (
                    wall_time - max(0, sampled_ns - sample.last_seen_ns) / 1_000_000_000
                )
            else:
                last_seen = 0

            prior_socket = self.baselines.get(identity)
            reference = matched or previous or prior_socket
            template = sock or reference
            local_endpoint = format_endpoint(ip_address(local[0]), local[1])
            address = ip_address(remote[0])
            endpoint = format_endpoint(address, remote[1])
            key = reference.key if reference else f'UDP/{local_endpoint}/{endpoint}/{cookie}'
            if template is None:
                template = Connection(
                    key=key, app=UNKNOWN_PROCESS, host='', ip=str(address), port=remote[1],
                    protocol='UDP', place=None, action='', time='',
                )
            if not template.pid and sample.pid:
                pid = str(sample.pid)
                name = APP_NAMES.get(sample.process, sample.process) or f'PID {pid}'
                paths = sample.ancestor_executables or (sample.parent_executable,)
                lines = sample.ancestor_command_lines
                ancestors = tuple(
                    ProcessAncestor(str(ancestor_pid), ancestor_name, paths[index] if index < len(paths) else '',
                                    *(lines[index] if index < len(lines) else UdpCommandLine()))
                    for index, (ancestor_pid, ancestor_name) in enumerate(sample.ancestors)
                )
                template = replace(template, app=name, pid=pid,
                                   owners=(ProcessOwner(pid, name, executable=sample.executable,
                                                        parent_pid=str(sample.parent_pid) if sample.parent_pid else '',
                                                        parent_name=sample.parent_name,
                                                        parent_executable=sample.parent_executable,
                                                        ancestors=ancestors,
                                                        ancestry_complete=sample.ancestry_complete,
                                                        arguments=sample.command_line.arguments,
                                                        arguments_truncated=sample.command_line.truncated),),
                                   owner_source='udp-socket-create')
            up = down = None
            # A connection-tracking total has a different lifetime from the packet observer.
            if not (prior_socket and prior_socket.counter_identity.startswith('conntrack/')):
                if same_generation:
                    up = counter_delta(previous.sent, sample.sent)
                    down = counter_delta(previous.received, sample.received)
                elif self.observed:
                    up, down = sample.sent, sample.received
            row = replace(
                template, key=key, cookie=cookie,
                state='Closed' if last_seen else matched.state if matched else UDP_PEER_STATE,
                ip=str(address), port=remote[1], local=not is_global(address), local_endpoint=local_endpoint,
                sent=sample.sent, received=sample.received, counter_identity=sample.identity,
                uid=template.uid if template.uid is not None else sample.uid,
                capture_source='udp-datagram', last_seen=last_seen, captured_at=last_seen,
                interval_sent=up, interval_received=down,
            )
            self.udp_baselines[identity] = row
            self.udp_baselines.move_to_end(identity)
            if last_seen:
                completed.append(row)
            else:
                active[identity] = row
        while len(self.udp_baselines) > MAX_SOCKET_BASELINES:
            self.udp_baselines.popitem(last=False)
        return accounted, completed

    def read(self, resolver):
        self.events.start()
        tick = monotonic()
        # The host helper keeps its last snapshot while the app is closed. Traffic from that time is not recent.
        continuous = self.observed and tick - self.observed_at <= MAX_SNAPSHOT_GAP_SECONDS
        conntrack = self.conntrack()
        observed = [(key, value) for key, value in conntrack.items() if len(key) == 4]
        live = read_sockets(resolver, include_unconnected=bool(observed))
        udp_sockets = {row.cookie.lower(): row for row in live if row.cookie and row.protocol == 'UDP'}
        live = [row for row in live if row.ip]
        active = {}
        udp_tuples = {}
        for row in live:
            if row.protocol == 'UDP' and conntrack:
                key = endpoint_tuple(row)
                udp_tuples[key] = udp_tuples.get(key, 0) + 1
        for row in live:
            identity = socket_identity(row)
            previous = self.baselines.get(identity) if row.cookie else None
            metadata = conntrack_metadata(conntrack, identity[1])
            if previous is not None and row.protocol == 'TCP' and row.direction == 'unknown':
                row = replace(row, direction=previous.direction)
            if metadata is not None and row.direction == 'unknown':
                row = replace(row, direction=metadata[0])
            if row.protocol == 'TCP' and row.cookie and previous is None and continuous:
                # The previous snapshot did not have this socket, so all of its traffic is new.
                row = replace(row, interval_sent=row.sent, interval_received=row.received)
            if row.protocol == 'UDP':
                if previous and previous.capture_source == 'udp-datagram':
                    # The relay stops sending idle samples. Keep the same counter while the socket is open.
                    row = replace(
                        row, sent=previous.sent, received=previous.received,
                        counter_identity=previous.counter_identity, capture_source=previous.capture_source,
                    )
                elif metadata is not None and udp_tuples.get(identity[1]) == 1:
                    _, sent, received, counter = metadata
                    row = replace(row, sent=sent, received=received, counter_identity=counter)
            active[identity if row.cookie else ('', row.key)] = row
        accounted, completed = self.account_udp_peers(active, udp_sockets, observed)
        for terminal in self.drain():
            identity = socket_identity(terminal)
            if identity in accounted:
                continue
            latest = active.pop(identity, None)
            previous = self.baselines.pop(identity, None)
            known = latest or previous
            metadata = conntrack_metadata(conntrack, identity[1])
            if known is not None:
                final_sent, final_received = terminal.sent, terminal.received
                if known.protocol == 'UDP':
                    final_sent, final_received = known.sent, known.received
                terminal = replace(
                    known, state='Closed', sent=final_sent, received=final_received,
                    last_seen=terminal.last_seen, captured_at=terminal.captured_at, capture_source='socket-event',
                    owner_source='previous' if known.owners else known.owner_source,
                    interval_sent=None, interval_received=None,
                )
            if metadata is not None and terminal.direction == 'unknown':
                terminal = replace(terminal, direction=metadata[0])
            if terminal.protocol == 'TCP':
                if previous is not None:
                    up = counter_delta(previous.sent, terminal.sent)
                    down = counter_delta(previous.received, terminal.received)
                elif self.observed:
                    up, down = terminal.sent, terminal.received
                else:
                    up = down = None
                terminal = replace(terminal, interval_sent=up, interval_received=down)
            elif metadata is not None and previous is not None:
                _, sent, received, counter = metadata
                if previous.counter_identity == counter and udp_tuples.get(identity[1], 0) <= int(latest is not None):
                    terminal = replace(
                        terminal, sent=sent, received=received, counter_identity=counter,
                        interval_sent=counter_delta(previous.sent, sent),
                        interval_received=counter_delta(previous.received, received),
                    )
            completed.append(terminal)
        for identity, row in active.items():
            if row.cookie:
                self.baselines[identity] = row
                self.baselines.move_to_end(identity)
        # Keep every open socket, or its lifetime totals would count as new in each snapshot.
        while len(self.baselines) > max(MAX_SOCKET_BASELINES, len(active)):
            self.baselines.popitem(last=False)
        self.observed = True
        self.observed_at = tick
        return [*active.values(), *completed]

    def close(self):
        self.events.close()
