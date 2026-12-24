"""An isolated host dnsproxy instance for encrypted DNS transports."""

import os
import re
import socket
import sys
from base64 import urlsafe_b64encode
from ipaddress import ip_address
from pathlib import Path
from secrets import randbits
from shutil import which
from struct import pack, unpack_from
from subprocess import TimeoutExpired, run
from tempfile import NamedTemporaryFile
from time import monotonic, sleep
from uuid import uuid4

PROXY_HOST = '127.0.0.1'
ACCOUNTING_SCRIPT = Path(__file__).with_name('dns_proxy_accounting.py')
UNIT_PATTERN = re.compile(r'gtksnitch-dns-[0-9a-f]{32}\.service')
# DNS stamps carry the numeric address separately from the TLS identity.
PROXY_UPSTREAMS = {
    'dot': {
        'cloudflare': ('one.one.one.one', ('1.1.1.1', '1.0.0.1', '2606:4700:4700::1111')),
        'quad9': ('dns.quad9.net', ('9.9.9.9', '149.112.112.112', '2620:fe::fe')),
        'google': ('dns.google', ('8.8.8.8', '8.8.4.4', '2001:4860:4860::8888')),
    },
    'doh': {
        'cloudflare': ('cloudflare-dns.com', ('1.1.1.1', '1.0.0.1', '2606:4700:4700::1111')),
        'quad9': ('dns.quad9.net', ('9.9.9.9', '149.112.112.112', '2620:fe::fe')),
        'google': ('dns.google', ('8.8.8.8', '8.8.4.4', '2001:4860:4860::8888')),
        'adguard': ('unfiltered.adguard-dns.com', ('94.140.14.140', '94.140.14.141', '2a10:50c0::1:ff')),
    },
    'doq': {
        'quad9': ('dns.quad9.net', ('9.9.9.9', '149.112.112.112', '2620:fe::fe')),
        'adguard': ('unfiltered.adguard-dns.com', ('94.140.14.140', '94.140.14.141', '2a10:50c0::1:ff')),
    },
}


def resolver_transport(settings, role):
    primary = settings.get('transport', 'dot')
    return settings.get('fallback_transport', primary) if role == 'fallback' else primary


def dns_stamp(transport, host, address, *, port=None, path='/dns-query'):
    def field(value):
        data = value.encode('ascii')
        return bytes((len(data),)) + data

    address = ip_address(address)
    endpoint = f'[{address}]' if address.version == 6 else str(address)
    # Keep the port explicit in the authority for TLS and QUIC stamps.
    if transport in ('dot', 'doq'):
        port = port or 853
        code = b'\x03' if transport == 'dot' else b'\x04'
        payload = code + bytes(8) + field(f'{endpoint}:{port}') + b'\x00' + field(f'{host}:{port}')
    else:
        port = port or 443
        authority = host if port == 443 else f'{host}:{port}'
        payload = b'\x02' + bytes(8) + field(f'{endpoint}:{port}') + b'\x00' + field(authority) + field(path)
    return 'sdns://' + urlsafe_b64encode(payload).decode().rstrip('=')


def unit_name(instance):
    unit = instance.get('unit', '')
    if not isinstance(unit, str) or not UNIT_PATTERN.fullmatch(unit):
        raise OSError('The saved encrypted DNS proxy service name is invalid.')
    return unit


def local_dns_probe(port, timeout):
    query_id = randbits(16)
    question = b'\x07example\x03com\x00\x00\x01\x00\x01'
    packet = pack('!6H', query_id, 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.settimeout(timeout)
        probe.connect((PROXY_HOST, port))
        probe.send(packet)
        response = probe.recv(4096)
    if len(response) < 12:
        return False
    response_id, flags, _, answers, _, _ = unpack_from('!6H', response)
    return response_id == query_id and flags & 0x8000 and not flags & 0x000f and answers > 0


class DNSProxy:
    def __init__(self, config_dir, counts_path):
        self.config_dir = config_dir
        self.counts_path = counts_path

    def resolver_arguments(self, instance, settings):
        arguments = []
        for role, flag in (('primary', '--upstream'), ('fallback', '--fallback')):
            identifier = settings[role]
            if not identifier:
                continue
            transport = resolver_transport(settings, role)
            if identifier == 'custom':
                resolver = settings[f'custom_{role}']
                stamps = [dns_stamp(transport, resolver['host'], address, port=resolver['port'],
                                    path=resolver.get('path', '/dns-query')) for address in resolver['addresses']]
                file = self.upstream_file(instance, role, stamps)
                arguments.append(f'{flag}={file}')
                continue
            host, addresses = PROXY_UPSTREAMS[transport][identifier]
            stamps = [dns_stamp(transport, host, address) for address in addresses]
            arguments.extend(f'{flag}={stamp}' for stamp in stamps)
        return arguments

    def accounting_path(self, instance):
        return self.config_dir / f'{unit_name(instance)}-accounting.py'

    def accounting_arguments(self, instance):
        """Return the command that counts the proxy's replies, or nothing if it cannot outlive the app."""
        python, script = sys.executable, ACCOUNTING_SCRIPT
        if script.parent.with_name('appimage-launch.py').exists():
            # An AppImage's files disappear when the app closes, but systemd must still be able to restart the proxy.
            python = which('python3', path='/usr/bin:/usr/local/bin:/bin')
            check = 'import sqlite3, sys; sys.exit(sys.version_info < (3, 9))'
            if not python or self.command(python, '-I', '-c', check).returncode:
                return ()
            script = self.private_file(self.accounting_path(instance), script.read_text(encoding='utf-8'))
        return python, '-I', str(script), str(self.counts_path), '--metrics-unit', unit_name(instance)

    def upstream_path(self, instance, role):
        return self.config_dir / f'{unit_name(instance)}-{role}.txt'

    def upstream_file(self, instance, role, stamps):
        return self.private_file(self.upstream_path(instance, role), '\n'.join(stamps) + '\n')

    def private_file(self, destination, text):
        self.config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.config_dir, delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(text)
                file.flush()
                temporary.replace(destination)
            finally:
                temporary.unlink(missing_ok=True)
        return destination

    @staticmethod
    def unavailable_reason():
        if not which('dnsproxy'):
            return 'Install the host dnsproxy package to use HTTPS, QUIC, or mixed DNS transports.'
        if not which('systemd-run') or not which('systemctl'):
            return 'A systemd user service manager is required for HTTPS, QUIC, or mixed DNS transports.'
        return ''

    @staticmethod
    def allocate():
        # Check both transports without relying on a fixed host port.
        for _ in range(8):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                tcp.bind((PROXY_HOST, 0))
                port = tcp.getsockname()[1]
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                        udp.bind((PROXY_HOST, port))
                except OSError:
                    continue
                return {'unit': f'gtksnitch-dns-{uuid4().hex}.service', 'port': port}
        raise OSError('Could not reserve a local port for the encrypted DNS proxy.')

    @staticmethod
    def command(*arguments, timeout=8):
        try:
            return run(arguments, timeout=timeout, capture_output=True, text=True, check=False)
        except TimeoutExpired as error:
            raise OSError('The systemd user service manager did not respond.') from error

    def start(self, instance, settings):
        if reason := self.unavailable_reason():
            raise OSError(reason)
        result = self.command(
            'systemd-run', '--user', '--quiet', '--collect', '--unit', unit_name(instance),
            '--property=Type=exec', '--property=Restart=on-failure', '--property=RestartSec=1s',
            '--property=NoNewPrivileges=yes', '--property=UMask=0077',
            '--property=StandardOutput=null', '--property=StandardError=null',
            '--', *self.accounting_arguments(instance), which('dnsproxy'), '--verbose',
            f'--listen={PROXY_HOST}', f'--port={instance["port"]}',
            '--timeout=3s', *self.resolver_arguments(instance, settings),
        )
        if result.returncode:
            raise OSError(f'Could not start the local encrypted DNS proxy. {result.stderr.strip()}')

        # Confirm an encrypted lookup succeeds before redirecting the host. A
        # service that is starting or restarting can briefly have no listener.
        deadline = monotonic() + 12
        while (remaining := deadline - monotonic()) > 0:
            try:
                if local_dns_probe(instance['port'], min(remaining, 7)) and self.running(instance):
                    return
            except OSError:
                sleep(min(remaining, 0.25))
        raise OSError('The encrypted DNS proxy could not reach a configured upstream resolver.')

    def running(self, instance):
        return self.command('systemctl', '--user', 'is-active', '--quiet', unit_name(instance), timeout=3).returncode == 0

    def lingering(self):
        """Whether systemd keeps this user's services running after logout."""
        try:
            result = self.command('loginctl', 'show-user', str(os.getuid()), '--property=Linger', '--value', timeout=3)
        except OSError:
            return False
        return result.returncode == 0 and result.stdout.strip() == 'yes'

    def set_lingering(self, enabled):
        result = self.command('loginctl', '--no-ask-password', 'enable-linger' if enabled else 'disable-linger')
        if result.returncode:
            raise OSError(f'Could not change whether services keep running after logout. {result.stderr.strip()}')

    def stop(self, instance):
        unit = unit_name(instance)
        result = self.command('systemctl', '--user', 'stop', unit)
        if result.returncode:
            status = self.command('systemctl', '--user', 'show', '--property=LoadState', '--value', unit, timeout=3)
            if status.returncode or status.stdout.strip() != 'not-found':
                raise OSError(f'Could not stop the local encrypted DNS proxy. {result.stderr.strip()}')
        for role in ('primary', 'fallback'):
            self.upstream_path(instance, role).unlink(missing_ok=True)
        self.accounting_path(instance).unlink(missing_ok=True)
