"""Ask the privileged verifier about the exact socket held by the TLS relay."""

import logging
import os
import socket
from array import array
from math import isfinite
from stat import S_ISSOCK
from struct import Struct
from time import monotonic_ns, sleep

MAX_VERIFY_NS = 4_000_000_000
PEER_CREDENTIALS = Struct('=iII')
VERIFY_REQUEST = Struct('!6sQ')
MAX_PACKET = 16
LOGGER = logging.getLogger(__name__)


def peer_credentials(connection):
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size)
    return PEER_CREDENTIALS.unpack(credentials)


def broker_uid(connection):
    return peer_credentials(connection)[1]


def verify_relay_owner(client, address, deadline):
    """Return True only for a timely approval from the root-owned Unix broker.

    The caller owns the accepted socket and configures the local broker address.
    The verifier receives a duplicate descriptor and the original absolute budget.
    """
    if not isfinite(deadline):
        return False
    now = monotonic_ns()
    max_deadline = now + MAX_VERIFY_NS
    expires = max_deadline if deadline >= max_deadline / 1_000_000_000 else int(deadline * 1_000_000_000)
    if expires <= now:
        return False
    message = VERIFY_REQUEST.pack(b'verify', expires)

    def remaining():
        seconds = (expires - monotonic_ns()) / 1_000_000_000
        if seconds <= 0:
            raise TimeoutError()
        return seconds

    try:
        while True:
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as request:
                request.settimeout(remaining())
                request.connect(address)
                if broker_uid(request) != 0:
                    return False
                request.settimeout(remaining())
                if socket.send_fds(request, [message], [client.fileno()]) != len(message):
                    return False
                request.settimeout(remaining())
                decision, _, flags, _ = request.recvmsg(MAX_PACKET)
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                    return False
            if decision != b'pending':
                return decision == b'allow' and expires > monotonic_ns()
            sleep(min(.01, remaining()))
    except OSError as error:
        LOGGER.debug('TLS relay could not get a verifier response: %s', type(error).__name__)
        return False


def request_decision(request, relay_credentials, relay_alive, decide):
    if not relay_alive() or peer_credentials(request) != relay_credentials:
        return b'deny'
    fds = array('i')
    packet, controls, flags, _ = request.recvmsg(MAX_PACKET, socket.CMSG_SPACE(fds.itemsize), socket.MSG_CMSG_CLOEXEC)
    try:
        for level, kind, data in controls:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
        if len(packet) != VERIFY_REQUEST.size or len(fds) != 1 or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            return b'deny'
        command, expires = VERIFY_REQUEST.unpack(packet)
        if command != b'verify' or not 0 < expires - monotonic_ns() <= MAX_VERIFY_NS:
            LOGGER.debug('The TLS verifier received an expired or invalid request')
            return b'deny'
        fd, = fds
        if not S_ISSOCK(os.fstat(fd).st_mode):
            return b'deny'
        with socket.socket(fileno=fd) as client:
            fds.pop()
            if client.family not in (socket.AF_INET, socket.AF_INET6) or client.proto != socket.IPPROTO_TCP:
                return b'deny'
            decision = decide(client, expires / 1_000_000_000)
            if decision in ('allow', 'pending') and expires > monotonic_ns() and relay_alive():
                return decision.encode('ascii')
        return b'deny'
    finally:
        for fd in fds:
            os.close(fd)


def reply_to_verifier_request(request, relay_credentials, relay_alive, decide):
    """Process one Unix request from the live relay identified by the supervisor."""
    request.settimeout(.5)
    try:
        decision = request_decision(request, relay_credentials, relay_alive, decide)
    except (OSError, ValueError) as error:
        LOGGER.debug('The TLS verifier could not read a request: %s', type(error).__name__)
        decision = b'deny'
    try:
        request.send(decision)
    except OSError:
        pass
