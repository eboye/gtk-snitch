"""Opt-in encrypted DNS using the host systemd-resolved stub."""

import json
import os
import re
import socket
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from fcntl import LOCK_EX, flock
from ipaddress import ip_address
from pathlib import Path
from subprocess import TimeoutExpired
from sys import byteorder
from tempfile import NamedTemporaryFile
from threading import Lock
from time import monotonic
from uuid import uuid4

from gi.repository import Gio, GLib

from . import managed_controls
from .dns_monitor import (
    INTERACTIVE_REQUIRED,
    MONITOR_SOCKET,
    DNSQueryMonitor,
    ResolverMonitorError,
    read_resolver_monitor,
)
from .dns_proxy import PROXY_HOST, PROXY_UPSTREAMS, DNSProxy, resolver_transport
from .dns_proxy_accounting import read_lookup_count, read_resolver_outcomes
from .firewall import FirewallError, binary, run_command, run_nft

PROVIDERS = {
    'cloudflare': ('Cloudflare', *PROXY_UPSTREAMS['dot']['cloudflare']),
    'quad9': ('Quad9', *PROXY_UPSTREAMS['dot']['quad9']),
    'google': ('Google Public DNS', *PROXY_UPSTREAMS['dot']['google']),
    'adguard': ('AdGuard DNS (unfiltered)', 'unfiltered.adguard-dns.com', ()),
    'custom': ('Custom resolver', '', ()),
}
PROVIDER_JURISDICTIONS = {
    'cloudflare': 'United States', 'quad9': 'Switzerland',
    'google': 'United States', 'adguard': 'Cyprus',
}
TRANSPORTS = {'dot': 'DNS over TLS', 'doh': 'DNS over HTTPS', 'doq': 'DNS over QUIC'}
TRANSPORT_PROVIDERS = {mode: (*choices, 'custom') for mode, choices in PROXY_UPSTREAMS.items()}
ROOT_DOMAIN = ['.', True]
MAX_EXCEPTIONS = 24
MAX_DIAGNOSTICS = 100
DNS_SCOPE = 1
RESOLVE_NAME = 'org.freedesktop.resolve1'
RESOLVE_PATH = '/org/freedesktop/resolve1'
RESOLVE_MANAGER = f'{RESOLVE_NAME}.Manager'
RESOLVE_LINK = f'{RESOLVE_NAME}.Link'
FIELDS = {
    'dns': ('SetLinkDNSEx', '(ia(iayqs))'),
    'domains': ('SetLinkDomains', '(ia(sb))'),
    'tls': ('SetLinkDNSOverTLS', '(is)'),
}
# Unicast DNS without search suffixes, synthetic records, cache or local zone records.
LOOKUP_FLAGS = (1 << 0) | (1 << 8) | (1 << 11) | (1 << 12) | (1 << 13)
DOMAIN_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
DOH_PATH = re.compile(r'/[a-zA-Z0-9._~/-]{0,254}')
DIRECT_DNS_CHAIN = 'type filter hook output priority -5; policy accept;'
DIRECT_DNS_STUB_MODES = ('stub', 'static')
DIRECT_DNS_STUB_ADDRESSES = ('127.0.0.53', '127.0.0.54')
DIRECT_DNS_TRANSPORT_ISSUE = 'Direct DNS needs the systemd-resolved stub to serve both UDP and TCP.'
DIRECT_DNS_LISTENER_ISSUE = 'Could not verify live DNS listeners for systemd-resolved on both UDP and TCP.'
DIRECT_DNS_CHECK_ISSUES = {
    'missing': 'The Direct DNS table is missing.',
    'changed': 'The Direct DNS table differs from the expected rules.',
}


def dns_name(value):
    if not isinstance(value, str) or len(value) > 254:
        raise ValueError('Enter a valid DNS hostname or domain.')
    try:
        name = value.strip().removesuffix('.').encode('idna').decode('ascii').lower()
    except UnicodeError as error:
        raise ValueError('Enter a valid DNS hostname or domain.') from error
    if len(name) > 253 or len(name.split('.')) < 2 or not all(map(DOMAIN_LABEL.fullmatch, name.split('.'))):
        raise ValueError('Enter a full DNS hostname or domain such as printer.home.arpa.')
    try:
        ip_address(name)
    except ValueError:
        return name
    raise ValueError('Enter a DNS hostname or domain instead of an IP address.')


def interface_name(value):
    if not isinstance(value, str) or not 0 < len(value) <= 15 or any(char.isspace() for char in value):
        raise ValueError('Choose an active network interface.')
    return value


def validate_custom_resolver(record, transport):
    if not isinstance(record, dict):
        raise ValueError('Enter the custom resolver TLS hostname and IP addresses.')
    host = dns_name(record.get('host'))
    values = record.get('addresses')
    if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 6:
        raise ValueError('Enter one to six resolver IP addresses.')
    addresses = []
    for value in values:
        try:
            address = ip_address(value) if isinstance(value, str) else None
        except ValueError:
            address = None
        if not address or address.is_unspecified or address.is_multicast or getattr(address, 'scope_id', None):
            raise ValueError('Use numeric unicast resolver IP addresses without an interface zone.')
        addresses.append(str(address))
    default_port = 443 if transport == 'doh' else 853
    port = record.get('port', default_port)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Enter a resolver port from 1 to 65535.')
    authority = host if transport == 'doh' and port == 443 else f'{host}:{port}'
    if transport != 'dot' and len(authority) > 255:
        raise ValueError('The custom resolver hostname is too long for this transport.')
    resolver = {'host': host, 'addresses': list(dict.fromkeys(addresses)), 'port': port}
    if transport == 'doh':
        path = record.get('path', '/dns-query')
        if not isinstance(path, str) or not DOH_PATH.fullmatch(path):
            raise ValueError('Enter a DNS-over-HTTPS path beginning with /, such as /dns-query or /your-profile-id.')
        resolver['path'] = path
    elif 'path' in record:
        raise ValueError('Only DNS over HTTPS supports a resolver path.')
    return resolver


def validate_settings(record):
    if not isinstance(record, dict):
        raise TypeError('DNS settings must be an object.')
    interface = interface_name(record.get('interface'))
    transport = record.get('transport', 'dot')
    if not isinstance(transport, str) or transport not in TRANSPORTS:
        raise ValueError('Choose a supported encrypted DNS transport.')
    primary, fallback = record.get('primary'), record.get('fallback', '')
    fallback_transport = resolver_transport(record, 'fallback')
    if not isinstance(fallback_transport, str) or fallback_transport not in TRANSPORTS:
        raise ValueError('Choose a supported fallback DNS transport.')
    if not isinstance(primary, str) or primary not in TRANSPORT_PROVIDERS[transport]:
        raise ValueError('Choose a supported DNS resolver.')
    same_transport = transport == fallback_transport
    if (not isinstance(fallback, str) or (fallback and fallback not in TRANSPORT_PROVIDERS[fallback_transport])
            or same_transport and fallback == primary and primary != 'custom'):
        raise ValueError('Choose a different fallback resolver or leave it disabled.')
    allow_plaintext = record.get('allow_plaintext', False)
    if type(allow_plaintext) is not bool:
        raise ValueError('Choose whether to allow plaintext fallback.')
    proxied = uses_proxy(record)
    if proxied and allow_plaintext:
        raise ValueError('Proxied DNS transports do not allow plaintext fallback.')
    if allow_plaintext and 'custom' in (primary, fallback):
        raise ValueError('Custom DNS resolvers require certificate verification.')
    exceptions = record.get('exceptions', {})
    if not isinstance(exceptions, dict) or len(exceptions) > MAX_EXCEPTIONS:
        raise ValueError(f'Enter up to {MAX_EXCEPTIONS} local domain exceptions.')
    routes = {}
    for domain, target in exceptions.items():
        domain, target = dns_name(domain), interface_name(target)
        if target == interface:
            raise ValueError('Local exceptions need a different interface with its own DNS servers.')
        if domain in routes:
            raise ValueError(f'Enter only one interface for {domain}.')
        routes[domain] = target
    settings = {'interface': interface, 'primary': primary, 'fallback': fallback,
                'allow_plaintext': allow_plaintext, 'exceptions': routes}
    for role in ('primary', 'fallback'):
        if settings[role] == 'custom':
            key = f'custom_{role}'
            mode = resolver_transport(record, role)
            resolver = validate_custom_resolver(record.get(key), mode)
            if proxied and mode == 'dot' and len(f'{resolver["host"]}:{resolver["port"]}') > 255:
                raise ValueError('The custom resolver hostname is too long for this transport.')
            settings[key] = resolver
    if same_transport and primary == fallback == 'custom':
        first, second = settings['custom_primary'], settings['custom_fallback']
        if ({**first, 'addresses': set(first['addresses'])} ==
                {**second, 'addresses': set(second['addresses'])}):
            raise ValueError('Choose a different fallback resolver or leave it disabled.')
    if 'transport' in record:
        settings['transport'] = transport
    if fallback and not same_transport:
        settings['fallback_transport'] = fallback_transport
    return settings


def provider_servers(settings):
    servers = []
    for role in ('primary', 'fallback'):
        provider = settings[role]
        if not provider:
            continue
        if provider == 'custom':
            resolver = settings[f'custom_{role}']
            name, addresses, port = resolver['host'], resolver['addresses'], resolver['port']
        else:
            _, name, addresses = PROVIDERS[provider]
            port = 0
        for address in map(ip_address, addresses):
            family = socket.AF_INET if address.version == 4 else socket.AF_INET6
            servers.append([family, list(address.packed), port, name])
    return servers


def proxy_servers(instance):
    return [[socket.AF_INET, list(ip_address(PROXY_HOST).packed), instance['port'], '']]


def uses_proxy(settings):
    return bool(settings and (
        resolver_transport(settings, 'primary') in ('doh', 'doq')
        or settings.get('fallback') and resolver_transport(settings, 'fallback') in ('doh', 'doq')
    ))


def domain_rank(domains, name):
    matches = (0 if domain == '.' else domain.count('.') + 1
               for domain in (domain.casefold() for domain, _ in domains)
               if domain == '.' or name == domain or name.endswith('.' + domain))
    return max(matches, default=-1)


def competing_route(snapshot, interface, domain):
    if any(name.casefold() == domain for name, _ in snapshot['global_domains']):
        return 'global DNS settings'
    return next((name for name, link in snapshot['links'].items()
                 if name != interface and link['dns']
                 and any(existing.casefold() == domain for existing, _ in link['domains'])), '')


def route_for_name(snapshot, name):
    ranks = {interface: domain_rank(link['domains'], name) for interface, link in snapshot['links'].items()
             if link['dns'] and link['scopes'] & DNS_SCOPE}
    ranks[''] = domain_rank(snapshot['global_domains'], name)
    highest = max(ranks.values())
    return {interface for interface, rank in ranks.items() if rank == highest and rank >= 0}


def difference(snapshot, proposed):
    """Order changes to install local routes first and tighten TLS before changing servers."""
    changes = []
    for name, link in snapshot['links'].items():
        for field in FIELDS:
            before, after = link[field], proposed['links'][name][field]
            if before != after:
                changes.append({'name': name, 'index': link['index'], 'field': field,
                                'before': before, 'after': after})

    installing_root = any(change['field'] == 'domains' and ROOT_DOMAIN in change['after']
                          for change in changes)
    releasing_roots = {change['name'] for change in changes
                       if change['field'] == 'domains' and ROOT_DOMAIN in change['before']
                       and ROOT_DOMAIN not in change['after']}

    def order(change):
        if installing_root and change['name'] in releasing_roots:
            # Keep the old encrypted route until the new one is ready, then
            # remove that root route before restoring the old link's settings.
            return {'domains': 7, 'dns': 8, 'tls': 9}[change['field']]
        field, before, after = change['field'], change['before'], change['after']
        if field == 'domains':
            if ROOT_DOMAIN in before:
                return 2
            if ROOT_DOMAIN in after:
                return 5
            return 1 if len(after) >= len(before) else 6
        if field == 'tls':
            return 0 if after == 'yes' else 4
        return 3

    return sorted(changes, key=order)


def routing_interface_issue(snapshot, name):
    link = snapshot['links'].get(name)
    if not link or not link['dns'] or not link['scopes'] & DNS_SCOPE:
        return 'Choose an active interface with DNS servers.'
    if any(domain != '.' for domain, _ in link['domains']):
        return f'{name} already handles local DNS domains. Manage DNS in the VPN or network settings to keep those routes.'
    if competitor := competing_route(snapshot, name, '.'):
        other = snapshot['links'].get(competitor)
        if (other and other['scopes'] & DNS_SCOPE and not any(domain != '.' for domain, _ in other['domains'])
                and not competing_route(snapshot, competitor, '.')):
            return f'{competitor} already routes all DNS queries. Choose {competitor} as the routing interface.'
        return f'{competitor} already routes all DNS queries. Manage DNS in the VPN or network settings.'
    return ''


def proposed_snapshot(baseline, settings, proxy=None):
    proposed = deepcopy(baseline)
    if settings is None:
        return proposed
    if baseline['mode'] != 'stub':
        raise ValueError('System DNS must use the systemd-resolved stub resolver.')
    name, links = settings['interface'], proposed['links']
    if issue := routing_interface_issue(baseline, name):
        raise ValueError(issue)
    link = links[name]
    for domain, target in settings['exceptions'].items():
        if target not in links or not links[target]['dns'] or not links[target]['scopes'] & DNS_SCOPE:
            raise ValueError(f'{target} must have active DNS servers for {domain}.')
        if competitor := competing_route(baseline, target, domain):
            raise ValueError(f'{domain} is already routed by {competitor}.')
        target_domains = links[target]['domains']
        if not any(existing.casefold() == domain for existing, _ in target_domains):
            target_domains.append([domain, True])
    if uses_proxy(settings):
        if proxy is None:
            raise ValueError('The local encrypted DNS proxy is unavailable.')
        link.update(dns=proxy_servers(proxy), tls='no', domains=[ROOT_DOMAIN])
    else:
        link.update(dns=provider_servers(settings), tls='opportunistic' if settings['allow_plaintext'] else 'yes',
                    domains=[ROOT_DOMAIN])
    return proposed


def owned_value(snapshot, change, expected):
    link = snapshot['links'].get(change['name'])
    return link if link and link['index'] == change['index'] and link[change['field']] == change[expected] else None


def direct_dns_table(uid):
    return f'gtksnitch_dns_{int(uid)}'


def resolver_server_address(server):
    _, packed, port, _ = server
    address = ip_address(bytes(packed))
    if not port:
        return str(address)
    return f'[{address}]:{port}' if address.version == 6 else f'{address}:{port}'


def resolv_conf_nameservers(path):
    limit = 64 * 1024
    try:
        with path.open('rb') as config:
            contents = config.read(limit + 1)
    except OSError:
        return None
    if len(contents) > limit:
        return None
    servers = set()
    for line in contents.splitlines():
        fields = line.split(None, 2)
        if fields and fields[0] == b'nameserver':
            servers.add(fields[1].decode('ascii', errors='replace') if len(fields) > 1 else '')
    return frozenset(servers)


def resolver_socket_table_matches(rows, endpoints, state, uid):
    remaining = endpoints.copy()
    for line in rows:
        fields = line.split()
        if len(fields) < 10 or fields[1] not in endpoints or fields[3] != state:
            continue
        if fields[7] != str(uid):
            return False
        remaining.discard(fields[1])
    return not remaining


def direct_dns_resolver_issue(snapshot):
    if snapshot['mode'] not in DIRECT_DNS_STUB_MODES:
        return 'The system resolver configuration changed. Direct DNS may block lookups that bypass the stub.'
    if snapshot.get('stub_listener') != 'yes':
        return DIRECT_DNS_TRANSPORT_ISSUE
    nameservers = snapshot.get('stub_nameservers')
    if nameservers is None:
        return 'Could not verify the resolver file. Direct DNS may block lookups that bypass the stub.'
    if not nameservers or nameservers.difference(DIRECT_DNS_STUB_ADDRESSES):
        return ('The resolver file must list only systemd-resolved stub nameservers. '
                'Direct DNS may block lookups that bypass the stub.')
    if snapshot.get('stub_sockets_ready') is not True:
        return DIRECT_DNS_LISTENER_ISSUE
    return ''


def direct_dns_rules(uid):
    account = f'meta skuid {int(uid)} meta l4proto {{ {socket.IPPROTO_TCP}, {socket.IPPROTO_UDP} }}'
    dns = f'{account} th dport 53'
    stub_addresses = ', '.join(DIRECT_DNS_STUB_ADDRESSES)
    # nft -n lists the original conntrack direction as 0.
    return (
        f'{dns} oifname "lo" ip daddr {{ {stub_addresses} }} accept',
        f'{dns} reject',
        f'{account} ct direction 0 ct original proto-dst 53 reject',
    )


def direct_dns_commands(uid, enabled):
    table = direct_dns_table(uid)
    lines = [f'destroy table inet {table}']
    if enabled:
        lines.extend((f'add table inet {table}', f'add chain inet {table} output {{ {DIRECT_DNS_CHAIN} }}'))
        lines.extend(f'add rule inet {table} output {rule}' for rule in direct_dns_rules(uid))
    return '\n'.join(lines) + '\n'


def check_direct_dns_table(uid):
    nft = binary('nft')
    if not nft:
        raise FirewallError('nftables is unavailable.')
    table = direct_dns_table(uid)
    target = ('list', 'table', 'inet', table)
    result = run_command([nft, '-n', '-s', *target], privileged=True, allowed=(0, 1),
                         env={**os.environ, 'LC_ALL': 'C'})
    if result.returncode == 1:
        detail = result.stderr.strip()
        if detail.splitlines()[:2] == ['Error: No such file or directory', ' '.join(target)]:
            return 'missing'
        raise FirewallError(detail[-900:] or 'Could not read the Direct DNS table.')
    if not result.stdout.strip():
        raise FirewallError('nftables returned an empty Direct DNS listing.')
    expected = (f'table inet {table} {{ chain output {{ {DIRECT_DNS_CHAIN} '
                + ' '.join(direct_dns_rules(uid)) + ' } }')
    return 'matched' if ' '.join(result.stdout.split()) == expected else 'changed'


class ResolvedBackend:
    def __init__(self, monitor_socket=MONITOR_SOCKET, *, resolv_conf=Path('/etc/resolv.conf')):
        self.monitor_socket = monitor_socket
        self.resolv_conf = resolv_conf

    def start_query_monitor(self):
        return DNSQueryMonitor(self.monitor_socket)

    def statistics(self, *, authenticated=False):
        status = {'transactions': {}, 'cache': {}, 'dnssec': {}, 'servers': [],
                  'statistics_error': '', 'servers_error': '', 'authorization_required': False}
        try:
            metrics = read_resolver_monitor(self.monitor_socket, 'DumpStatistics', authenticated=authenticated)
            for group in ('transactions', 'cache', 'dnssec'):
                values = metrics.get(group)
                if isinstance(values, dict):
                    status[group] = {key: value for key, value in values.items() if type(value) is int and value >= 0}
            if not any(status[group] for group in ('transactions', 'cache', 'dnssec')):
                raise OSError('The DNS statistics reply did not contain counters.')
        except OSError as error:
            status['statistics_error'] = str(error)
            status['authorization_required'] = self.can_authorize_statistics(error, authenticated)
            try:
                properties = self.properties(RESOLVE_PATH, RESOLVE_MANAGER)
            except OSError as fallback_error:
                status['statistics_error'] = str(fallback_error)
            else:
                for group, prop, keys in (
                    ('transactions', 'TransactionStatistics', ('currentTransactions', 'totalTransactions')),
                    ('cache', 'CacheStatistics', ('size', 'hits', 'misses')),
                    ('dnssec', 'DNSSECStatistics', ('secure', 'insecure', 'bogus', 'indeterminate')),
                ):
                    status[group] = dict(zip(keys, properties.get(prop, ())))
        try:
            details = read_resolver_monitor(self.monitor_socket, 'DumpServerState', authenticated=authenticated)
            if not isinstance(details.get('dump'), list):
                raise OSError('The DNS server-state reply did not contain server details.')
            status['servers'] = [server for server in details['dump']
                                 if isinstance(server, dict) and isinstance(server.get('Server'), str)]
        except OSError as error:
            status['servers_error'] = str(error)
            status['authorization_required'] |= self.can_authorize_statistics(error, authenticated)
        return status

    @staticmethod
    def can_authorize_statistics(error, attempted):
        return isinstance(error, ResolverMonitorError) and (error.name == INTERACTIVE_REQUIRED or (
            attempted and error.name in ('io.systemd.PermissionDenied', 'org.varlink.service.PermissionDenied')
        ))

    def call(self, path, interface, method, signature, args, *, authenticated=False, timeout=3500,
             destination=RESOLVE_NAME):
        try:
            bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
            flags = (Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION
                     if authenticated else Gio.DBusCallFlags.NONE)
            return bus.call_sync(destination, path, interface, method, GLib.Variant(signature, args),
                                 None, flags, timeout).unpack()
        except GLib.Error as error:
            remote = Gio.DBusError.get_remote_error(error)
            if remote in ('org.freedesktop.DBus.Error.ServiceUnknown', 'org.freedesktop.DBus.Error.NameHasNoOwner'):
                raise OSError('The systemd-resolved service is unavailable.') from error
            Gio.DBusError.strip_remote_error(error)
            raise OSError(error.message) from error

    def manager(self, method, signature, args, **kwargs):
        return self.call(RESOLVE_PATH, RESOLVE_MANAGER, method, signature, args, **kwargs)

    def properties(self, path, interface):
        return self.call(path, 'org.freedesktop.DBus.Properties', 'GetAll', '(s)', (interface,))[0]

    def stub_sockets_ready(self, nameservers):
        # /proc prints IPv4 addresses in host byte order and ports in network byte order.
        endpoints = {f'{int.from_bytes(socket.inet_aton(server), byteorder):08X}:0035' for server in nameservers}
        dbus = 'org.freedesktop.DBus'
        try:
            uid, = self.call('/org/freedesktop/DBus', dbus, 'GetConnectionUnixUser', '(s)',
                             (RESOLVE_NAME,), destination=dbus)
            # TCP LISTEN and UDP unconnected (TCP_CLOSE).
            for protocol, state in (('tcp', '0A'), ('udp', '07')):
                with Path(f'/proc/net/{protocol}').open(encoding='ascii') as rows:
                    if not resolver_socket_table_matches(rows, endpoints, state, uid):
                        return False
        except OSError:
            return False
        return True

    def snapshot(self, include=()):
        manager = self.properties(RESOLVE_PATH, RESOLVE_MANAGER)
        if 'DNSEx' not in manager or 'ResolvConfMode' not in manager:
            raise OSError('This systemd-resolved version cannot configure encrypted DNS.')
        links = {}
        resolver_links = []
        # Resolve each link's DNS independently. Manager.DNSEx reports the
        # destination's interface index for local servers, often loopback.
        for index, name in sorted(socket.if_nameindex()):
            try:
                object_path, = self.manager('GetLink', '(i)', (index,))
                props = self.properties(object_path, RESOLVE_LINK)
            except OSError:
                if index not in dict(socket.if_nameindex()):
                    continue
                raise
            if not {'DNSEx', 'Domains', 'DNSOverTLS', 'ScopesMask'} <= props.keys():
                raise OSError('This systemd-resolved version cannot configure encrypted DNS.')
            if name != 'lo' or props['DNSEx'] or props['Domains']:
                resolver_links.append({
                    'name': name,
                    'servers': [resolver_server_address(server) for server in props['DNSEx']],
                    'domains': [f'~{domain}' if routing else domain for domain, routing in props['Domains']],
                    'default_route': props.get('DefaultRoute'),
                    'dns_active': bool(props['ScopesMask'] & DNS_SCOPE),
                })
            if not props['DNSEx'] and index not in include:
                continue
            # Use the same representation for D-Bus, saved state, and desired settings.
            links[name] = {'index': index, 'dns': [list(server) for server in props['DNSEx']],
                           'domains': [list(domain) for domain in props['Domains']], 'tls': props['DNSOverTLS'],
                           'scopes': props['ScopesMask'], 'server': list(props.get('CurrentDNSServerEx', ()))}
        mode = manager['ResolvConfMode']
        stub_listener = manager.get('DNSStubListener', '')
        nameservers = resolv_conf_nameservers(self.resolv_conf) if mode in DIRECT_DNS_STUB_MODES else None
        return {
            'links': links,
            'resolver_links': resolver_links,
            'global_domains': [[domain, routing] for index, domain, routing in manager['Domains'] if index == 0],
            'mode': mode,
            'stub_listener': stub_listener,
            'stub_nameservers': nameservers,
            'stub_sockets_ready': bool(stub_listener == 'yes' and nameservers
                                       and not nameservers.difference(DIRECT_DNS_STUB_ADDRESSES)
                                       and self.stub_sockets_ready(nameservers)),
        }

    def set_link(self, name, index, field, value, *, authenticated=True):
        if dict(socket.if_nameindex()).get(index) != name:
            raise OSError(f'The network interface {name} changed. Refresh the DNS settings and try again.')
        method, signature = FIELDS[field]
        self.manager(method, signature, (index, value), authenticated=authenticated,
                     timeout=120000 if authenticated else 3500)

    def lookup(self, name):
        addresses, _, _ = self.manager('ResolveHostname', '(isit)', (0, name, socket.AF_UNSPEC, LOOKUP_FLAGS),
                                       timeout=18000)
        interfaces = dict(socket.if_nameindex())
        return sorted({interfaces.get(index, 'global or unspecified route') for index, _, _ in addresses})


class EncryptedDNS:
    def __init__(self, backend=None, path=None, *, proxy=None, profile_policy=None):
        runtime = Path(os.environ.get('XDG_RUNTIME_DIR') or f'/run/user/{os.getuid()}')
        state = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
        self.path = Path(path) if path is not None else state / 'gtksnitch' / 'encrypted-dns.json'
        self.log_path = (self.path.with_suffix('.log.json') if path is not None else
                         runtime / 'gtksnitch' / 'encrypted-dns-log.json')
        self.lookup_counts_path = self.path.with_suffix('.lookups.sqlite3')
        self.profiles_path = self.path.with_suffix('.profiles.json')
        self.profile_policy = profile_policy
        self.boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.backend = backend if backend is not None else ResolvedBackend()
        self.proxy = proxy if proxy is not None else DNSProxy(runtime / 'gtksnitch' / 'dns-proxy', self.lookup_counts_path)
        self.monitor_lock = Lock()
        self.monitors = {}

    def read_dns_statistics(self, authenticated=False):
        return {**self.backend.statistics(authenticated=authenticated),
                'encrypted_lookups_24h': read_lookup_count(self.lookup_counts_path),
                'proxy_performance': self.proxy_performance()}

    def proxy_performance(self):
        try:
            state = self.read_json(self.path, {})
        except (OSError, ValueError):
            return None
        if (not isinstance(state, dict) or state.get('boot_id') != self.boot_id
                or state.get('pending') or state.get('pending_proxy')):
            return None
        settings, instance = state.get('settings'), state.get('proxy')
        if (not isinstance(settings, dict) or not uses_proxy(settings) or not isinstance(instance, dict)
                or not isinstance(instance.get('unit'), str)):
            return None
        outcomes = read_resolver_outcomes(self.lookup_counts_path, instance['unit']) or {}
        return {
            'available': bool(outcomes),
            'fallback_started': outcomes.get('fallback_started', 0),
            'resolvers': [
                {'role': role, 'provider': provider, 'transport': resolver_transport(settings, role),
                 'succeeded': outcomes.get(f'{role}_success', 0),
                 'failed': outcomes.get(f'{role}_failure', 0)}
                for role in ('primary', 'fallback')
                if isinstance(provider := settings.get(role), str) and provider in PROVIDERS
            ],
        }

    def start_dns_monitor(self):
        with self.monitor_lock:
            self.monitors = {token: monitor for token, monitor in self.monitors.items() if monitor.active}
            if len(self.monitors) >= 4:
                raise OSError('Too many DNS query monitors are open.')
            token = uuid4().hex
            self.monitors[token] = self.backend.start_query_monitor()
        return token

    def poll_dns_monitor(self, session):
        with self.monitor_lock:
            monitor = self.monitors.get(session)
            if not monitor:
                return {'active': False, 'ready': False, 'events': [],
                        'error': 'The DNS query monitor is no longer running.'}
            update = monitor.poll()
            if not update['active']:
                del self.monitors[session]
            return update

    def stop_dns_monitor(self, session):
        with self.monitor_lock:
            monitor = self.monitors.pop(session, None)
        if monitor:
            monitor.close()

    def close_dns_monitors(self):
        with self.monitor_lock:
            monitors = tuple(self.monitors.values())
            self.monitors.clear()
        for monitor in monitors:
            monitor.close()

    @contextmanager
    def transaction(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.path.with_suffix('.lock').open('a') as lock:
            flock(lock, LOCK_EX)
            state = self.read_json(self.path, {})
            if not isinstance(state, dict):
                raise OSError('The DNS restoration state is invalid.')
            restarted = state.get('boot_id') != self.boot_id
            if restarted:
                state = {'boot_id': self.boot_id, 'settings': None, 'changes': [], 'pending': [],
                         'linger': state.get('linger', False)}
            state.setdefault('linger', False)
            state.setdefault('proxy', None)
            state.setdefault('pending_proxy', None)
            state.setdefault('retired_proxies', [])
            state.setdefault('direct_dns', '')
            state.setdefault('profile_dns_error', '')
            state['diagnostics'] = self.read_json(self.log_path, [])
            if restarted and state['linger']:
                self.release_linger(state)
                self.save(state)  # Try once per boot. Later reads leave a failure for the next change.
            yield state

    @staticmethod
    def read_json(path, default):
        try:
            return json.loads(path.read_text())
        except FileNotFoundError:
            return default

    @staticmethod
    def write_json(path, record):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as temporary:
            temp_path = Path(temporary.name)
            try:
                json.dump(record, temporary)
                temporary.flush()
                os.fsync(temporary.fileno())
                temp_path.replace(path)
            finally:
                temp_path.unlink(missing_ok=True)

    def save(self, state):
        fields = ('boot_id', 'settings', 'changes', 'pending', 'proxy', 'pending_proxy', 'retired_proxies', 'direct_dns',
                  'profile_dns_error', 'linger')
        self.write_json(self.path, {field: state[field] for field in fields})

    def add_event(self, state, action, detail, *, ok=True, name='', milliseconds=None):
        state['diagnostics'].insert(0, {'time': datetime.now(UTC).isoformat(), 'action': action,
                                        'detail': detail, 'ok': ok, 'name': name, 'milliseconds': milliseconds})
        del state['diagnostics'][MAX_DIAGNOSTICS:]
        try:
            self.write_json(self.log_path, state['diagnostics'])
        except OSError as error:
            state['log_error'] = f'Could not save DNS diagnostics. {error}'

    def snapshot(self, state):
        managed_indexes = {change['index'] for change in (*state['changes'], *state['pending'])}
        return self.backend.snapshot(managed_indexes)

    def describe(self, state):
        status = self.resolver_status(state)
        if self.profile_policy is not None:
            policy = self.profile_policy()
            try:
                preferences = self.profile_preferences(state)
            except (OSError, ValueError) as error:
                status['profile_error'] = str(error)
                return status
            desired = preferences['overrides'].get(policy.active_profile, preferences['default'])
            status['profile_dns'] = {
                'profiles': policy.profiles, 'active': policy.active_profile, **preferences,
                'needs_apply': bool(self.profiles_path.exists() and (
                    desired != state['settings'] or desired is not None and not status['active']
                    or state['pending'] or state['pending_proxy']
                )),
                'error': state['profile_dns_error'],
            }
        return status

    def resolver_status(self, state):
        proxy_reason = self.proxy.unavailable_reason()
        direct_dns_tools = bool(binary('nft') and (os.geteuid() == 0 or binary('pkexec')))
        status = {'available': False, 'active': False, 'reason': '', 'links': [], 'settings': state['settings'],
                  'diagnostics': state['diagnostics'], 'current_server': '',
                  'managed': bool(state['settings'] or state['pending'] or state['pending_proxy']
                                  or state['retired_proxies'] or state['direct_dns']),
                  'proxy_available': not proxy_reason, 'proxy_reason': proxy_reason,
                  'direct_dns': state['direct_dns'], 'direct_dns_available': False, 'direct_dns_issue': '',
                  'direct_dns_check': '', 'direct_dns_check_available': direct_dns_tools,
                  'encrypted_lookups_24h': read_lookup_count(self.lookup_counts_path),
                  'log_error': state.get('log_error', '')}
        controls = managed_controls.read_managed_controls()
        if controls.settings_locked:
            status['management_notice'] = controls.notice
        try:
            snapshot = self.snapshot(state)
        except OSError as error:
            status['reason'] = str(error)
            if state['direct_dns']:
                status['direct_dns_issue'] = 'Could not verify the resolver. Direct DNS may still be filtering port 53.'
            return status
        status['resolver_links'] = snapshot.get('resolver_links', [])
        compatibility_issue = direct_dns_resolver_issue(snapshot)
        status['direct_dns_available'] = direct_dns_tools and not compatibility_issue
        if state['direct_dns']:
            status['direct_dns_issue'] = compatibility_issue
        elif compatibility_issue == DIRECT_DNS_LISTENER_ISSUE:
            status['direct_dns_unavailable_reason'] = compatibility_issue
        if snapshot['mode'] != 'stub':
            status['reason'] = 'Encrypted DNS settings require the systemd-resolved stub file with dynamic search domains.'
            return status
        status['available'] = True
        base = deepcopy(snapshot)
        self.undo_in_snapshot(base, state['pending'])
        self.undo_in_snapshot(base, state['changes'])
        status['links'] = [{'name': name, 'domains': [domain for domain, _ in link['domains']],
                            'routing_issue': routing_interface_issue(base, name)}
                           for name, link in snapshot['links'].items() if link['dns'] and link['scopes'] & DNS_SCOPE]
        if state['pending'] or state['pending_proxy']:
            status['reason'] = 'A DNS change was interrupted. Apply settings or restore system DNS to recover it.'
        elif settings := state['settings']:
            try:
                expected = proposed_snapshot(base, settings, state['proxy'])
            except ValueError as error:
                status['reason'] = str(error)
            else:
                status['active'] = not difference(snapshot, expected)
                if not status['active']:
                    status['reason'] = 'The network changed the DNS configuration. Apply settings again to restore it.'
                link = snapshot['links'][settings['interface']]
                if status['active'] and uses_proxy(settings):
                    try:
                        self.ensure_proxy_running(state)
                    except OSError as error:
                        status.update(active=False, reason=str(error))
                elif status['active'] and link['server'] in link['dns']:
                    _, address, _, server_name = link['server']
                    ip = str(ip_address(bytes(address)))
                    status['current_server'] = f'{server_name} ({ip})' if server_name else ip
        elif not status['links']:
            status['reason'] = 'No active network interface has DNS servers.'
        if state['retired_proxies'] and not status['reason']:
            status['reason'] = 'Previous DNS proxy cleanup is pending. Restore system DNS to retry it.'
        if status['active'] and uses_proxy(state['settings']) and not status['reason'] and not self.proxy.lingering():
            status['reason'] = ('DNS for this computer stops when you log out. Apply settings again to keep it running, '
                                'or restore system DNS first.')
        return status

    @staticmethod
    def undo_in_snapshot(snapshot, changes):
        for change in reversed(changes):
            if link := owned_value(snapshot, change, 'after'):
                link[change['field']] = change['before']

    def write_change(self, change, field, *, authenticated=True):
        args = (change['name'], change['index'], change['field'], change[field])
        if authenticated:
            self.backend.set_link(*args)
        else:
            self.backend.set_link(*args, authenticated=False)

    def cleanup_proxies(self, state):
        remaining = []
        error = ''
        for instance in state['retired_proxies']:
            try:
                self.proxy.stop(instance)
            except OSError as failure:
                remaining.append(instance)
                error = str(failure)
        if remaining != state['retired_proxies']:
            state['retired_proxies'] = remaining
            self.save(state)
        self.release_linger(state)
        return error

    def keep_after_logout(self, state):
        """Keep the proxy running after logout, because system DNS still points at it."""
        if self.proxy.lingering():
            return
        state['linger'] = True
        self.save(state)
        try:
            self.proxy.set_lingering(True)
        except OSError as error:
            state['linger'] = False
            self.save(state)
            self.add_event(state, 'Settings', str(error), ok=False)

    def release_linger(self, state):
        """Undo keep_after_logout once no proxy needs it. A failure is retried on the next change."""
        if not state['linger'] or state['proxy'] or state['pending_proxy'] or state['retired_proxies']:
            return
        try:
            self.proxy.set_lingering(False)
        except OSError as error:
            self.add_event(state, 'Settings', str(error), ok=False)
            return
        state['linger'] = False
        self.save(state)

    def ensure_proxy_running(self, state):
        if not state['proxy'] or not self.proxy.running(state['proxy']):
            raise OSError('The encrypted DNS proxy is unavailable. Apply settings again or restore system DNS.')

    def recover(self, state, *, authenticated=True):
        if state['pending']:
            snapshot = self.snapshot(state)
            for change in reversed(state['pending']):
                if link := owned_value(snapshot, change, 'after'):
                    self.write_change(change, 'before', authenticated=authenticated)
                    link[change['field']] = change['before']
            state['pending'] = []
            self.save(state)
        if state['pending_proxy']:
            state['retired_proxies'].append(state['pending_proxy'])
            state['pending_proxy'] = None
            self.save(state)
        return self.cleanup_proxies(state)

    def read_dns_settings(self):
        with self.transaction() as state:
            return self.describe(state)

    def verify_direct_dns(self):
        # Do not hold the settings lock while waiting for administrator authorization.
        check = check_direct_dns_table(os.getuid())
        status = self.read_dns_settings()
        status['direct_dns_check'] = check
        if status['direct_dns']:
            if issue := DIRECT_DNS_CHECK_ISSUES.get(check):
                if status['direct_dns_available']:
                    issue += ' Choose Reapply to restore the filter.'
                status['direct_dns_issue'] = ' '.join(filter(None, (status['direct_dns_issue'], issue)))
        elif check != 'missing':
            issue = 'Direct DNS is set to Off, but its firewall table is still present.'
            if not status.get('management_notice'):
                issue += ' Choose Remove Filter to clear it.'
            status['direct_dns_issue'] = issue
        return status

    def configure_direct_dns(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('Choose whether to block direct DNS.')
        with self.transaction() as state:
            managed_controls.require_editing('settings')
            if enabled and (issue := direct_dns_resolver_issue(self.snapshot(state))):
                raise OSError(issue)
            self.update_direct_dns(state, enabled)
            return self.describe(state)

    def update_direct_dns(self, state, enabled):
        previous = state['direct_dns']
        state['direct_dns'] = 'pending'
        self.save(state)
        try:
            run_nft(direct_dns_commands(os.getuid(), enabled))
        except FirewallError as error:
            if not isinstance(error.__cause__, TimeoutExpired):
                state['direct_dns'] = previous
                self.save(state)
            raise
        state['direct_dns'] = 'enabled' if enabled else ''
        self.save(state)

    def configure_dns(self, record):
        settings = None if record is None else validate_settings(record)
        with self.transaction() as state:
            managed_controls.require_editing('settings')
            if settings is None and state['direct_dns']:
                self.update_direct_dns(state, False)
            return self.apply_dns_settings(state, settings)

    def profile_preferences(self, state):
        record = self.read_json(self.profiles_path, {'default': state['settings'], 'overrides': {}})
        if not isinstance(record, dict) or not isinstance(record.get('overrides'), dict) or 'default' not in record:
            raise OSError('The saved DNS profile settings are invalid.')
        try:
            def validated(settings):
                return None if settings is None else validate_settings(settings)

            return {'default': validated(record['default']),
                    'overrides': {key: validated(value) for key, value in record['overrides'].items()}}
        except (TypeError, ValueError) as error:
            raise OSError('The saved DNS profile settings are invalid.') from error

    def configure_profile_dns(self, profile, mode, record):
        if self.profile_policy is None:
            raise OSError('Firewall profiles are unavailable.')
        if not isinstance(profile, str) or mode not in ('inherit', 'system', 'custom') or not profile and mode == 'inherit':
            raise ValueError('Choose a DNS mode for this profile.')
        settings = validate_settings(record) if mode == 'custom' else None
        with self.transaction() as state:
            managed_controls.require_editing('settings')
            policy = self.profile_policy()
            if profile and profile not in policy.profiles:
                raise ValueError('That firewall profile is unavailable.')
            preferences = self.profile_preferences(state)
            overrides = preferences['overrides']
            # Discard entries for profiles that no longer exist.
            preferences['overrides'] = overrides = {key: value for key, value in overrides.items() if key in policy.profiles}
            if not profile:
                preferences['default'] = settings
            elif mode == 'inherit':
                overrides.pop(profile, None)
            else:
                overrides[profile] = settings
            self.write_json(self.profiles_path, preferences)
            if profile == policy.active_profile or not profile and policy.active_profile not in overrides:
                return self.apply_profile_dns(state, preferences, authenticated=True)
            return self.describe(state)

    def sync_profile_dns(self, *, authenticated=True):
        if self.profile_policy is None or not self.profiles_path.exists():
            return self.read_dns_settings() if authenticated else None
        with self.transaction() as state:
            return self.apply_profile_dns(state, self.profile_preferences(state), authenticated=authenticated)

    def apply_profile_dns(self, state, preferences, *, authenticated):
        try:
            managed_controls.require_editing('settings')
            active = self.profile_policy().active_profile
            desired = preferences['overrides'].get(active, preferences['default'])
            if state['profile_dns_error']:
                state['profile_dns_error'] = ''
                self.save(state)
            if (desired != state['settings'] or state['pending'] or state['pending_proxy']
                    or desired is not None and not self.resolver_status(state)['active']):
                return self.apply_dns_settings(state, desired, authenticated=authenticated)
        except (OSError, ValueError, TypeError) as error:
            state['profile_dns_error'] = str(error)
            self.save(state)
        return self.describe(state)

    def apply_dns_settings(self, state, settings, *, authenticated=True):
        cleanup_error = self.recover(state, authenticated=authenticated)
        if cleanup_error and settings is not None:
            raise OSError(f'Previous DNS proxy cleanup is pending. {cleanup_error}')
        if settings is None and state['settings'] is None:
            return self.describe(state)
        snapshot = self.snapshot(state)
        baseline = deepcopy(snapshot)
        self.undo_in_snapshot(baseline, state['changes'])
        proxy = None
        if uses_proxy(settings):
            if reason := self.proxy.unavailable_reason():
                raise OSError(reason)
            proxy = self.proxy.allocate()
        desired = proposed_snapshot(baseline, settings, proxy)
        transition = difference(snapshot, desired)
        state.update(pending_proxy=proxy)
        self.save(state)
        try:
            if proxy is not None:
                self.proxy.start(proxy, settings)
                self.keep_after_logout(state)
            state['pending'] = transition
            self.save(state)
            for change in transition:
                self.write_change(change, 'after', authenticated=authenticated)
            actual = self.snapshot(state)
            if any(not owned_value(actual, change, 'after') for change in transition):
                raise OSError('The network changed the DNS configuration during the update.')
        except OSError as error:
            self.add_event(state, 'Settings', str(error), ok=False)
            try:
                cleanup_error = self.recover(state, authenticated=authenticated)
            except OSError as rollback:
                raise OSError(f'{error} DNS restoration is incomplete. {rollback}') from error
            if cleanup_error:
                raise OSError(f'{error} Proxy cleanup is pending. {cleanup_error}') from error
            raise
        if state['proxy']:
            state['retired_proxies'].append(state['proxy'])
        state.update(settings=settings, changes=difference(baseline, desired), pending=[],
                     proxy=proxy, pending_proxy=None)
        if settings is None:
            detail = 'Restored system DNS.'
        else:
            resolver = PROVIDERS[settings['primary']][0]
            transport = TRANSPORTS[resolver_transport(settings, 'primary')]
            detail = f'Applied {resolver} {transport} on {settings["interface"]}.'
            if 'fallback_transport' in settings:
                backup = PROVIDERS[settings['fallback']][0]
                fallback_transport = TRANSPORTS[resolver_transport(settings, 'fallback')]
                detail += f' Fallback is {backup} over {fallback_transport.removeprefix("DNS over ")}.'
        self.save(state)
        if cleanup_error := self.cleanup_proxies(state):
            detail += f' Previous proxy cleanup is pending. {cleanup_error}'
        self.add_event(state, 'Settings', detail)
        return self.describe(state)

    def test_dns(self, value):
        name = dns_name(value)
        with self.transaction() as state:
            milliseconds = None
            settings = state['settings'] or {}
            try:
                if state['pending'] or state['pending_proxy']:
                    raise OSError('Complete or restore the interrupted DNS change before running a lookup.')
                snapshot = self.snapshot(state)
                routes = settings.get('exceptions', {})
                exceptions = {suffix: target for suffix, target in routes.items()
                              if name == suffix or name.endswith('.' + suffix)}
                if exceptions:
                    suffix = max(exceptions, key=lambda domain: domain.count('.'))
                    if route_for_name(snapshot, name) != {exceptions[suffix]}:
                        raise OSError(f'The local route for {suffix} is unavailable. No lookup was sent.')
                if not exceptions and uses_proxy(settings):
                    self.ensure_proxy_running(state)
                    link = snapshot['links'].get(settings['interface'])
                    if (not link or link['dns'] != proxy_servers(state['proxy']) or link['tls'] != 'no'
                            or route_for_name(snapshot, name) != {settings['interface']}):
                        raise OSError('The managed proxy route is unavailable for this name. No lookup was sent.')
                begin = monotonic()
                try:
                    routes_used = self.backend.lookup(name)
                finally:
                    milliseconds = round((monotonic() - begin) * 1000)
                detail = f'Resolved via {", ".join(routes_used)}.'
                ok = True
            except OSError as error:
                detail, ok = str(error), False
            status = self.describe(state)
            if ok and status['current_server'] and settings.get('interface') in routes_used:
                detail += f' Current upstream {status["current_server"]}.'
            self.add_event(state, 'Lookup', detail, ok=ok, name=name, milliseconds=milliseconds)
            status['log_error'] = state.get('log_error', '')
            return status

    def clear_dns_diagnostics(self):
        with self.transaction() as state:
            state['diagnostics'] = []
            self.log_path.unlink(missing_ok=True)
            return self.describe(state)
