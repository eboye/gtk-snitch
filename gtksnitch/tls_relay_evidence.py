"""Decode and match the kernel evidence for a redirected TCP attempt."""

import logging
import os
import select
import socket
from contextlib import contextmanager
from struct import Struct
from time import monotonic
from typing import NamedTuple

from .launch_provenance_client import launch_matches
from .rule_lifetime import process_anchor
from .tcp_socket_diagnostics import exact_tcp_identity

CALLER = Struct('=IIII16s')
TASK = Struct('=QQQII')
ATTEMPT = Struct('=Q16sII')
HANDSHAKE = Struct('=QII')
GRANT = Struct('=QQQIIQII')
RECORD_SIZE = CALLER.size + TASK.size + ATTEMPT.size + HANDSHAKE.size
USER_HZ = os.sysconf('SC_CLK_TCK')
LOGGER = logging.getLogger(__name__)


class RelayTask(NamedTuple):
    start_ns: int
    inode: int
    exec_id: int
    device: int
    pid: int

    def matches_process_anchor(self, anchor):
        pid, start_ticks, device, inode = map(int, anchor.split(':'))
        return (self.pid == pid and self.inode == inode
                and self.start_ns * USER_HZ // 1_000_000_000 == start_ticks
                and self.device >> 20 == os.major(device)
                and self.device & ((1 << 20) - 1) == os.minor(device))


class RelayConnectRecord(NamedTuple):
    caller: tuple[int, int, int, int, str]
    task: RelayTask
    started_ns: int
    source: tuple[str, int]
    handshake: tuple[int, int, int]

    @property
    def grant(self):
        return GRANT.pack(*self.task, self.started_ns, self.caller[1], 0)


def parse_connect_record(value):
    if value is None or len(value) != RECORD_SIZE:
        return None
    pid, uid, family, port, address = CALLER.unpack_from(value)
    task = RelayTask(*TASK.unpack_from(value, CALLER.size))
    started, local_address, local_port, padding = ATTEMPT.unpack_from(value, CALLER.size + TASK.size)
    handshake = HANDSHAKE.unpack_from(value, CALLER.size + TASK.size + ATTEMPT.size)
    if (not 0 < pid < 2**31 or pid != task.pid or not task.start_ns or not task.inode or not task.device
            or not 0 < port <= 65535 or not 0 < local_port <= 65535 or padding
            or not 0 < started <= handshake[0]):
        return None
    if family == socket.AF_INET:
        if any(address[4:]) or any(local_address[4:]):
            return None
        width = 4
    elif family == socket.AF_INET6:
        width = 16
    else:
        return None
    caller = (pid, uid, family, port, socket.inet_ntop(family, address[:width]))
    source = (socket.inet_ntop(family, local_address[:width]), local_port)
    return RelayConnectRecord(caller, task, started, source, handshake)


def valid_handshake(connect, accepted):
    """Check that both sides of the handshake identify the same TCP attempt."""
    return (accepted is not None and connect.started_ns <= connect.handshake[0] <= accepted[0]
            and connect.handshake[1:] == accepted[1:])


@contextmanager
def pidfd_handle(pid):
    descriptor = os.pidfd_open(pid)
    try:
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)
        yield descriptor, lambda: not poller.poll(0)
    finally:
        os.close(descriptor)


def only_visible_owner(inode, pid, deadline):
    target = f'socket:[{inode}]'
    match = ''
    with os.scandir('/proc') as processes:
        for process in processes:
            if monotonic() >= deadline:
                return False
            if not process.name.isascii() or not process.name.isdecimal():
                continue
            try:
                with os.scandir(f'{process.path}/fd') as descriptors:
                    for descriptor in descriptors:
                        if monotonic() >= deadline:
                            return False
                        try:
                            linked = os.readlink(descriptor.path)
                        except (FileNotFoundError, ProcessLookupError):
                            continue
                        if linked == target:
                            if process.name != str(pid):
                                return False
                            match = descriptor.path
            except (FileNotFoundError, ProcessLookupError):
                continue
    return bool(match and os.readlink(match) == target and deadline > monotonic())


def verify_connect_owner(client, destination, uid, executable, evidence, *, deadline, interface=0, launch_proof=None):
    """Match the same live process image, TCP attempt and kernel I/O binding throughout proof.

    `evidence` reads the privileged program's pinned maps and pidfd task iterator.
    The caller supplies the destination and trusted executable selected by policy.
    A configured launch proof additionally requires the measured creator and helper.
    """
    family, address, port = destination
    try:
        local = client.getpeername()[:2]
        remote = (address, port)
        identity = exact_tcp_identity(client, local, remote, deadline, interface=interface)
        if identity is None or identity[0] != uid:
            LOGGER.debug('Rejected TLS owner proof at the initial socket lookup')
            return False
        _, inode, cookie = identity
        record = evidence.connect(cookie)
        handshake = evidence.handshake(client)
        if (record is None or record.caller[1:] != (uid, family, port, address) or record.source != local
                or not valid_handshake(record, handshake) or evidence.grant(cookie) != record.grant):
            LOGGER.debug('Rejected TLS owner proof at the TCP attempt match')
            return False
        pid = record.task.pid
        if deadline <= monotonic():
            LOGGER.debug('TLS owner proof expired before checking the process')
            return False
        with pidfd_handle(pid) as (pidfd, alive):
            anchor = process_anchor(pid, executable, uid) if alive() else ''
            if (not anchor or not record.task.matches_process_anchor(anchor) or deadline <= monotonic()
                    or evidence.task(pidfd) != record.task or not only_visible_owner(inode, pid, deadline)):
                LOGGER.debug('Rejected TLS owner proof at the process or descriptor check')
                return False
            if launch_proof is not None and not launch_matches(launch_proof, pidfd, pid, uid, deadline):
                LOGGER.debug('Rejected TLS owner proof at the launch check')
                return False
            if exact_tcp_identity(client, local, remote, deadline, interface=interface) != identity:
                LOGGER.debug('Rejected TLS owner proof at the final socket lookup')
                return False
            valid = (process_anchor(pid, executable, uid) == anchor and evidence.task(pidfd) == record.task
                     and evidence.connect(cookie) == record and evidence.handshake(client) == handshake
                     and evidence.grant(cookie) == record.grant and alive() and deadline > monotonic())
            if not valid:
                LOGGER.debug('Rejected TLS owner proof at the final process or TCP attempt check')
            return valid
    except (OSError, ValueError) as error:
        LOGGER.debug('TLS owner proof could not read kernel or process evidence: %s', type(error).__name__)
        return False
