"""Identify tunnel-sourced connections and estimate their public VPN exit."""

import json
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from http.client import HTTPConnection, HTTPException
from ipaddress import ip_address
from time import monotonic

from .live import is_global, parse_endpoint

PUBLIC_IP_HOST = 'api64.ipify.org'
PUBLIC_IP_ENDPOINT = f'https://{PUBLIC_IP_HOST}'
EXIT_CACHE_SECONDS = 300
RETRY_SECONDS = 60
TUNNEL_KINDS = {'tun', 'wireguard', 'ovpn', 'ovpn-dco'}


@dataclass(frozen=True)
class Tunnel:
    name: str
    index: int
    addresses: frozenset


def tunnel_addresses(links):
    owners = {}
    ambiguous = set()
    for link in links:
        name, index = link.get('ifname'), link.get('ifindex')
        if not name or not isinstance(index, int):
            continue
        addresses = set()
        for record in link.get('addr_info', ()):
            try:
                address = ip_address(record.get('local', ''))
            except ValueError:
                continue
            addresses.add(address)
        info = link.get('linkinfo', {})
        tunnel = (Tunnel(name, index, frozenset(addresses))
                  if info.get('info_kind') in TUNNEL_KINDS and 'UP' in link.get('flags', ()) else None)
        for address in addresses:
            if address in owners:
                ambiguous.add(address)
            owners[address] = tunnel
    return {address: tunnel for address, tunnel in owners.items()
            if tunnel is not None and address not in ambiguous}


def read_tunnel_addresses():
    try:
        # Include inactive interfaces when looking for ambiguous source addresses.
        result = subprocess.run(['ip', '-j', '-d', 'address', 'show'], check=True,
                                capture_output=True, timeout=1)
        return tunnel_addresses(json.loads(result.stdout))
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}


def lookup_exit(interface, version):
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    try:
        targets = socket.getaddrinfo(PUBLIC_IP_HOST, 443, family, socket.SOCK_STREAM)
        context = ssl.create_default_context()
        for family, kind, protocol, _, address in targets[:2]:
            try:
                with socket.socket(family, kind, protocol) as raw:
                    # Fail closed if Linux cannot bind the probe to this tunnel.
                    raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b'\0')
                    raw.settimeout(2.5)
                    raw.connect(address)
                    with context.wrap_socket(raw, server_hostname=PUBLIC_IP_HOST) as channel:
                        request = HTTPConnection(PUBLIC_IP_HOST)
                        request.sock = channel
                        request.auto_open = False
                        request.request('GET', '/')
                        with request.getresponse() as response:
                            if response.status != 200:
                                continue
                            raw_ip = response.read(65)
                if len(raw_ip) > 64:
                    continue
                public_ip = ip_address(raw_ip.decode('ascii').strip())
                if public_ip.version == version and is_global(public_ip):
                    return str(public_ip)
            except (OSError, HTTPException, ValueError):
                continue
    except OSError:
        pass
    return ''


class VPNRoutes:
    def __init__(self):
        self.worker = ThreadPoolExecutor(max_workers=2, thread_name_prefix='vpn-exit')
        self.pending = {}
        self.retired = set()
        self.exits = {}

    @staticmethod
    def route_key(connection, addresses):
        if (not connection.ip or connection.last_seen or connection.observed_verdict
                or connection.direction == 'incoming' or not connection.local_endpoint):
            return None
        try:
            address, _ = parse_endpoint(connection.local_endpoint)
        except ValueError:
            return None
        if tunnel := addresses.get(address):
            return tunnel, address.version
        return None

    def enrich(self, rows):
        addresses = read_tunnel_addresses()
        active_tunnels = set(addresses.values())
        now = monotonic()
        self.exits = {key: record for key, record in self.exits.items() if key[0] in active_tunnels}
        self.retired = {future for future in self.retired if not future.done()}
        for key, future in tuple(self.pending.items()):
            if key[0] not in active_tunnels:
                self.pending.pop(key)
                if not future.cancel() and not future.done():
                    self.retired.add(future)
            elif future.done():
                self.pending.pop(key)
                address = future.result()
                self.exits[key] = address, now + (EXIT_CACHE_SECONDS if address else RETRY_SECONDS)

        enriched = []
        for row in rows:
            if key := self.route_key(row, addresses):
                tunnel, version = key
                cached = self.exits.get(key)
                if ((cached is None or cached[1] <= now) and key not in self.pending
                        and len(self.pending) + len(self.retired) < 2):
                    self.pending[key] = self.worker.submit(lookup_exit, tunnel.name, version)
                row = replace(row, vpn_interface=tunnel.name, vpn_exit_ip=cached[0] if cached else '')
            enriched.append(row)
        return enriched

    def close(self):
        self.worker.shutdown(wait=False, cancel_futures=True)
