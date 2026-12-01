"""Forward admitted TLS streams with bounded, independent buffers."""

import logging
import socket
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
from math import isfinite
from selectors import EVENT_READ, EVENT_WRITE, DefaultSelector
from struct import unpack_from
from threading import BoundedSemaphore
from time import monotonic

from .tls_client_hello import open_verified_tls
from .tls_relay_broker import verify_relay_owner

ORIGINAL_DESTINATION = 80
LOGGER = logging.getLogger(__name__)


def redirected_tcp_destination(client):
    """Return the numeric destination from Linux conntrack for a redirected TCP socket."""
    family = client.family
    if family == socket.AF_INET:
        level, start, end, length = socket.SOL_IP, 4, 8, 16
    elif family == socket.AF_INET6:
        level, start, end, length = socket.IPPROTO_IPV6, 8, 24, 28
    else:
        return None
    try:
        if client.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP:
            return None
        record = client.getsockopt(level, ORIGINAL_DESTINATION, length)
        if len(record) != length or unpack_from('=H', record)[0] != family:
            return None
        port = unpack_from('!H', record, 2)[0]
        address = ip_address(record[start:end])
        if not port or address.is_unspecified or address.is_multicast:
            return None
        if family == socket.AF_INET6 and (any(record[24:]) or address.ipv4_mapped is not None):
            return None
        local_address, local_port = client.getsockname()[:2]
        if (address, port) == (ip_address(local_address), local_port):
            return None
        return family, str(address), port
    except (OSError, ValueError):
        return None


def forward_tls_stream(client, upstream, *, idle_timeout, buffer_size=64 * 1024):
    """Relay without terminating TLS. The caller owns both sockets.

    Return True after both directions reach EOF and flush. Return False on idle
    timeout or a socket error. Forward each EOF after its pending bytes drain.
    """
    if not isfinite(idle_timeout) or idle_timeout <= 0 or type(buffer_size) is not int or buffer_size <= 0:
        raise ValueError('Use a positive relay idle timeout and buffer size.')

    endpoints = {client: upstream, upstream: client}
    timeouts = {endpoint: endpoint.gettimeout() for endpoint in endpoints}
    pending = {endpoint: bytearray() for endpoint in endpoints}
    eof = set()
    registered = set()
    try:
        for endpoint in endpoints:
            endpoint.setblocking(False)
        deadline = monotonic() + idle_timeout
        with DefaultSelector() as selector:
            while len(eof) < len(endpoints) or any(pending.values()):
                for endpoint, peer in endpoints.items():
                    mask = EVENT_READ if endpoint not in eof and len(pending[peer]) < buffer_size else 0
                    if pending[endpoint]:
                        mask |= EVENT_WRITE
                    if mask:
                        if endpoint in registered:
                            selector.modify(endpoint, mask)
                        else:
                            selector.register(endpoint, mask)
                            registered.add(endpoint)
                    elif endpoint in registered:
                        selector.unregister(endpoint)
                        registered.remove(endpoint)
                remaining = deadline - monotonic()
                if remaining <= 0 or not (events := selector.select(remaining)):
                    return False
                for key, mask in events:
                    endpoint = key.fileobj
                    peer = endpoints[endpoint]
                    if mask & EVENT_READ:
                        try:
                            data = endpoint.recv(buffer_size - len(pending[peer]))
                        except BlockingIOError:
                            data = None
                        if data:
                            pending[peer].extend(data)
                            deadline = monotonic() + idle_timeout
                        elif data == b'':
                            eof.add(endpoint)
                            if not pending[peer]:
                                peer.shutdown(socket.SHUT_WR)
                            deadline = monotonic() + idle_timeout
                    if mask & EVENT_WRITE:
                        try:
                            sent = endpoint.send(pending[endpoint])
                        except BlockingIOError:
                            continue
                        if not sent:
                            return False
                        del pending[endpoint][:sent]
                        if not pending[endpoint] and peer in eof:
                            endpoint.shutdown(socket.SHUT_WR)
                        deadline = monotonic() + idle_timeout
        return True
    except OSError:
        return False
    finally:
        for endpoint, timeout in timeouts.items():
            endpoint.settimeout(timeout)


def relay_redirected_tcp(client, hostnames, broker_address, *, timeouts=(2, 4, 4), idle_timeout=300):
    """Enforce an exact hostname for a configured address and port before forwarding.

    The caller owns the accepted local socket. Routes come from the relay's
    trusted policy. This path uses the default routing domain in its namespace.
    """
    destination = redirected_tcp_destination(client)
    if destination is None or not (hostname := hostnames.get(destination)):
        return 'unknown-destination'
    family, address, port = destination

    def verify(stream, deadline):
        return verify_relay_owner(stream, broker_address, deadline)

    def connect(deadline):
        upstream = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError()
            upstream.settimeout(remaining)
            upstream.connect((address, port))
            return upstream
        except BaseException:
            upstream.close()
            raise

    outcome, upstream = open_verified_tls(client, hostname, verify, connect, timeouts=timeouts)
    if upstream is not None:
        with upstream:
            forward_tls_stream(client, upstream, idle_timeout=idle_timeout)
    return outcome


def serve_tls_connections(listeners, handle, stopping, *, max_streams=64):
    """Accept up to max_streams at once. Drain current workers when stopping is set."""
    slots = BoundedSemaphore(max_streams)

    def run(client):
        try:
            with client:
                handle(client)
        except Exception:
            LOGGER.exception('TLS relay worker failed')
        finally:
            slots.release()

    with DefaultSelector() as selector, ThreadPoolExecutor(max_workers=max_streams) as workers:
        for listener in listeners:
            selector.register(listener, EVENT_READ)
        while not stopping.is_set():
            for key, _ in selector.select(.2):
                if stopping.is_set():
                    break
                client, _ = key.fileobj.accept()
                if slots.acquire(blocking=False):
                    try:
                        workers.submit(run, client)
                    except BaseException:
                        client.close()
                        slots.release()
                        raise
                else:
                    client.close()
