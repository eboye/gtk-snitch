"""Look up one established TCP connection in the accepted socket's network namespace."""

import socket
from ipaddress import ip_address
from math import isfinite
from struct import Struct, pack, unpack_from
from time import monotonic

NETLINK_HEADER = Struct('=IHHII')
NETLINK_SOCK_DIAG = 4
INET_DIAG = 20
NETLINK_REQUEST = 1
ESTABLISHED = 1
SO_NETNS_COOKIE = 71
NO_COOKIE = 0xffffffff


def exact_tcp_identity(anchor, local, remote, deadline, *, interface=0):
    """Return (UID, inode, socket cookie), or None if the lookup cannot verify the tuple.

    `anchor` is the accepted relay socket. The supplied endpoints describe the
    original client socket, before redirection. A nonzero interface is exact.
    """
    if not isfinite(deadline) or deadline <= monotonic() or not 0 <= interface < 2**32:
        return None
    try:
        source, peer = ip_address(local[0]), ip_address(remote[0])
        if (source.version != peer.version or not 0 < local[1] <= 65535 or not 0 < remote[1] <= 65535
                or any(address.is_unspecified or getattr(address, 'scope_id', None) for address in (source, peer))):
            return None
        family = socket.AF_INET if source.version == 4 else socket.AF_INET6
        endpoints = pack('!HH', local[1], remote[1]) + source.packed.ljust(16, b'\0') + peer.packed.ljust(16, b'\0')
        identity = endpoints + pack('=III', interface, NO_COOKIE, NO_COOKIE)
        payload = pack('=BBBBI', family, socket.IPPROTO_TCP, 0, 0, 1 << ESTABLISHED) + identity
        message = NETLINK_HEADER.pack(NETLINK_HEADER.size + len(payload), INET_DIAG, NETLINK_REQUEST, 1, 0) + payload
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as diag:
            namespace = anchor.getsockopt(socket.SOL_SOCKET, SO_NETNS_COOKIE, 8)
            if len(namespace) != 8 or not any(namespace) or namespace != diag.getsockopt(socket.SOL_SOCKET, SO_NETNS_COOKIE, 8):
                return None
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None
            diag.settimeout(remaining)
            diag.sendto(message, (0, 0))
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None
            diag.settimeout(remaining)
            data, _, flags, sender = diag.recvmsg(8192)
    except (OSError, ValueError):
        return None

    if monotonic() >= deadline or sender != (0, 0) or flags & socket.MSG_TRUNC or len(data) < 88:
        return None
    length, kind, _, sequence, _ = NETLINK_HEADER.unpack_from(data)
    if kind != INET_DIAG or sequence != 1 or length != len(data):
        return None
    if data[16] != family or data[17] != ESTABLISHED or data[20:56] != endpoints:
        return None
    found_interface, low, high = unpack_from('=III', data, 56)
    if interface and interface != found_interface:
        return None
    uid, inode = unpack_from('=II', data, 80)
    cookie = high << 32 | low
    return (uid, inode, cookie) if inode and 0 < cookie < 2**64 - 1 else None
