"""Run the unprivileged TLS relay or its separate root verifier."""

import argparse
import json
import os
import re
import signal
import socket
from contextlib import ExitStack
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from threading import Event

from .executable_identity import trusted_path
from .hostnames import normalized_host
from .tls_relay import (
    redirected_tcp_destination,
    relay_redirected_tcp,
    serve_tls_connections,
)
from .tls_relay_broker import reply_to_verifier_request
from .tls_relay_evidence import pidfd_handle, verify_connect_owner
from .tls_relay_kernel import PinnedRelayEvidence

LOCAL_BINDINGS = {socket.AF_INET: '127.0.0.1', socket.AF_INET6: '::1'}
SHA256 = re.compile(r'[0-9a-fA-F]{64}')


@dataclass(frozen=True)
class Route:
    hostname: str
    uid: int
    executable: str
    launch_proof: tuple[str, str, str] | None


@dataclass(frozen=True)
class RelayPolicy:
    uid: int
    gid: int
    port: int
    broker: Path
    routes: dict[tuple[int, str, int], Route]


def bounded_id(value, *, minimum=0, maximum=2**32 - 2):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('Expected a valid numeric account ID or TCP port.')
    return value


def absolute_path(value):
    if not isinstance(value, str) or not value.startswith('/') or '\0' in value or '..' in Path(value).parts:
        raise ValueError('Expected an absolute host path.')
    return value


def parse_relay_policy(data):
    if not isinstance(data, dict):
        raise TypeError('Expected TLS relay policy settings.')
    uid = bounded_id(data.get('relay_uid'), minimum=1)
    gid = bounded_id(data.get('relay_gid'), minimum=1)
    listen_port = bounded_id(data.get('listen_port'), minimum=1024, maximum=65535)
    broker = Path(absolute_path(data.get('broker_socket')))
    entries = data.get('routes')
    if not isinstance(entries, list) or not 0 < len(entries) <= 16:
        raise ValueError('Configure between one and sixteen protected TLS destinations.')
    routes = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get('address'), str):
            raise TypeError('Each TLS route requires a numeric IP address.')
        address = ip_address(entry['address'])
        if (address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local
                or getattr(address, 'scope_id', None) or getattr(address, 'ipv4_mapped', None)):
            raise ValueError('Use an unscoped, non-loopback unicast address.')
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        port = bounded_id(entry.get('port'), minimum=1, maximum=65535)
        client_uid = bounded_id(entry.get('uid'))
        executable = absolute_path(entry.get('executable'))
        name = entry.get('hostname')
        hostname = normalized_host(name) if isinstance(name, str) else ''
        key = (family, str(address), port)
        if not hostname or key in routes or client_uid == uid:
            raise ValueError('Each route needs one exact hostname and a separate client account.')
        launch = entry.get('launch')
        launch_proof = None
        if launch is not None:
            if not isinstance(launch, dict):
                raise ValueError('Expected a launch observer path and two SHA-256 fs-verity digests.')
            observer = absolute_path(launch.get('socket'))
            digests = (launch.get('launcher_sha256'), launch.get('helper_sha256'))
            if any(not isinstance(digest, str) or not SHA256.fullmatch(digest) for digest in digests):
                raise ValueError('Both launch digests must be SHA-256 fs-verity values.')
            launch_proof = (observer, *digests)
        routes[key] = Route(hostname, client_uid, executable, launch_proof)
    return RelayPolicy(uid, gid, listen_port, broker, routes)


def read_policy(path):
    if not trusted_path(path):
        raise ValueError('Use a root-owned relay policy outside writable directories.')
    with path.open('rb') as config:
        data = config.read(65537)
    if len(data) > 65536:
        raise ValueError('The TLS relay policy exceeds 64 KiB.')
    return parse_relay_policy(json.loads(data))


def announce_ready(role):
    if address := os.environ.get('NOTIFY_SOCKET'):
        if address.startswith('@'):
            address = '\0' + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as control:
            control.settimeout(1)
            control.sendto(b'READY=1', address)
    print(f'READY {role}', flush=True)


def run_relay(policy, stopping):
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (policy.uid, policy.uid, policy.gid, policy.gid):
        raise ValueError('Run the TLS relay as its configured unprivileged account.')
    hostnames = {destination: route.hostname for destination, route in policy.routes.items()}
    with ExitStack() as lifetime:
        listeners = []
        for family in {destination[0] for destination in policy.routes}:
            listener = lifetime.enter_context(socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP))
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((LOCAL_BINDINGS[family], policy.port))
            listener.listen(64)
            listeners.append(listener)

        def handle(client):
            relay_redirected_tcp(client, hostnames, os.fspath(policy.broker))

        announce_ready('relay')
        serve_tls_connections(listeners, handle, stopping)


def run_verifier(policy, stopping, pid, pins, native):
    if os.geteuid() != 0 or not trusted_path(native) or not trusted_path(policy.broker.parent, directory=True):
        raise ValueError('Use a privileged verifier and root-owned native library and runtime directory.')
    for route in policy.routes.values():
        if route.launch_proof is None and not trusted_path(Path(route.executable)):
            raise ValueError(f'Use a root-owned client executable or a measured launch for {route.executable}.')
    with PinnedRelayEvidence(native, pins / 'connect-evidence', pins / 'relay-handshakes', pins / 'write-grants',
                             pins / 'measure-live-task') as evidence, pidfd_handle(pid) as (_, alive):
        if not alive():
            raise ValueError('The selected relay process has stopped.')

        def decide(client, deadline):
            destination = redirected_tcp_destination(client)
            route = policy.routes.get(destination)
            if route is None or client.getsockname()[:2] != (LOCAL_BINDINGS[destination[0]], policy.port):
                return 'deny'
            handshake = evidence.handshake(client)
            if handshake is not None and not handshake[0]:
                return 'pending'
            if verify_connect_owner(client, destination, route.uid, route.executable, evidence,
                                    deadline=deadline, launch_proof=route.launch_proof):
                return 'allow'
            return 'deny'

        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(os.fspath(policy.broker))
            try:
                os.chown(policy.broker, 0, policy.gid)
                os.chmod(policy.broker, 0o660)
                listener.listen(64)
                listener.settimeout(.2)
                announce_ready('verifier')
                while alive() and not stopping.is_set():
                    try:
                        request, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with request:
                        reply_to_verifier_request(request, (pid, policy.uid, policy.gid), alive, decide)
            finally:
                policy.broker.unlink(missing_ok=True)


def main():
    commands = argparse.ArgumentParser(description=__doc__)
    commands.add_argument('policy', type=Path)
    roles = commands.add_subparsers(dest='role', required=True)
    roles.add_parser('relay')
    verifier = roles.add_parser('verify')
    verifier.add_argument('pid', type=int)
    verifier.add_argument('pins', type=Path)
    verifier.add_argument('native', type=Path)
    arguments = commands.parse_args()
    stopping = Event()

    def stop(*_):
        stopping.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        policy = read_policy(arguments.policy)
        if arguments.role == 'relay':
            run_relay(policy, stopping)
        else:
            os.umask(0o077)
            run_verifier(policy, stopping, arguments.pid, arguments.pins, arguments.native)
    except (OSError, TypeError, ValueError) as error:
        commands.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
