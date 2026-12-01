import re
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from shutil import which
from urllib.parse import urlencode

from .application_icons import is_wrapper
from .connection_groups import registrable_domain
from .connections import UNKNOWN_PROCESS, Connection
from .dns_cache import normalized_hostname
from .firewall_activity import verified_programs


@dataclass(frozen=True)
class ConnectionExplanation:
    recorded: tuple[tuple[str, str], ...]
    clues: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class DesktopConnectionMetadata:
    source: str
    description: str
    purpose: str
    block_consequences: str = ''


@dataclass(frozen=True)
class ResearchQuery:
    label: str
    identifier: str
    source: str
    query: str

    @property
    def url(self):
        return 'https://duckduckgo.com/?' + urlencode({'q': self.query})


RECORDED_PROCESS_SOURCES = {
    'ss': 'Socket owner',
    'proc': 'Socket owner',
    'opensnitch': 'OpenSnitch-reported process',
    'udp-socket-create': 'Socket creator',
}
APPLICATION_LABELS = {
    'cgroup': 'Service or scope',
    'previous': 'Last known application',
    'udp-socket-create': 'Socket creator application',
}
ENDPOINT_SELECTOR = re.compile(
    r'(?P<target>\[[0-9a-fA-F:.]+\]|[^:/]+)(?::(?P<port>[1-9][0-9]{0,4}))?(?:/(?P<protocol>tcp|udp))?'
)


def process_caption(name, pid, executable=''):
    identity = f'{name} (PID {pid})' if name and pid else name or (f'PID {pid}' if pid else '')
    return '\n'.join(filter(None, (identity, executable)))


def parent_caption(owner):
    if owner.parent_name or owner.parent_pid or owner.parent_executable:
        return process_caption(owner.parent_name, owner.parent_pid, owner.parent_executable)
    if owner.ancestors:
        parent = owner.ancestors[0]
        return process_caption(parent.name, parent.pid, parent.executable)
    return ''


def explain_connection(connection: Connection) -> ConnectionExplanation:
    recorded = []
    clues = []
    if connection.ip:
        recorded.append(('Peer endpoint', connection.endpoint))
    if connection.protocol:
        recorded.append(('Protocol', connection.protocol))
    if connection.local_endpoint:
        recorded.append(('Local endpoint', connection.local_endpoint))
    if connection.direction in ('incoming', 'outgoing'):
        recorded.append(('Direction', connection.direction_label))
    if connection.observed_host:
        recorded.append(('OpenSnitch-reported hostname', connection.observed_host))
    if connection.observed_verdict:
        verdict = ' · '.join(filter(None, (connection.status, connection.observed_rule)))
        recorded.append(('OpenSnitch verdict', verdict))
    elif connection.state:
        recorded.append(('Socket state', connection.state))

    source = connection.owner_source
    recorded_source = RECORDED_PROCESS_SOURCES.get(source)
    if connection.app and connection.app != UNKNOWN_PROCESS:
        entries = recorded if recorded_source else clues
        title = APPLICATION_LABELS.get(source, 'Application' if recorded_source else 'Application attribution')
        entries.append((title, connection.app))
    if connection.uid is not None:
        recorded.append(('OpenSnitch-reported UID' if connection.observed_verdict else 'Socket UID',
                         str(connection.uid)))
    if recorded_source:
        entries, owner_title, parent_title = recorded, recorded_source, 'Parent process'
    else:
        entries = clues
        owner_title, parent_title = (
            ('Last known socket owner', 'Previously recorded parent') if source == 'previous'
            else ('Process attribution', 'Reported parent')
        )
    for owner in connection.owners:
        if caption := process_caption(owner.name, owner.pid, owner.executable):
            entries.append((owner_title, caption))
        if parent := parent_caption(owner):
            entries.append((parent_title, parent))
    if not connection.owners and connection.pid:
        entries.append((owner_title, f'PID {connection.pid}'))
    if source == 'udp-socket-create':
        clues.append(('Sender attribution', 'The recorded socket creator may differ from the datagram sender.'))
    if source == 'cgroup' and connection.cgroup:
        clues.append(('Socket group', connection.cgroup))

    if connection.host and connection.host != connection.observed_host:
        clues.append(('Reverse DNS', connection.host))
    if connection.service_host and not connection.observed_host:
        service = ' · '.join(dict.fromkeys(filter(None, (connection.service, connection.service_host))))
        clues.append(('Likely service', service))
    if connection.organization:
        clues.append(('Network provider', connection.organization))
    if connection.asn is not None:
        clues.append(('Autonomous system', f'AS{connection.asn}'))
    if connection.domain_matches:
        matched_lists = ', '.join(dict.fromkeys(name for _, name in connection.domain_matches))
        categories = ' · '.join(filter(None, (connection.classification, matched_lists)))
        if categories:
            clues.append(('Domain list matches', categories))
    return ConnectionExplanation(tuple(recorded), tuple(clues))


def endpoint_address(value):
    try:
        address = ip_address(value)
    except ValueError:
        return None
    return None if getattr(address, 'scope_id', None) else address


def connection_research(connection):
    address = endpoint_address(connection.ip)
    if connection.local or not address or not address.is_global or address.is_multicast or address.is_reserved:
        return ()
    queries = []
    for candidate, source in ((connection.observed_host, 'Reported hostname'),
                              (connection.service_host, 'Attributed service'),
                              (connection.host, 'Reverse DNS')):
        host = normalized_hostname(candidate)
        if host and not host.endswith(('.arpa', '.onion')) and (domain := registrable_domain(host)):
            queries.append(ResearchQuery('Research domain', domain, source, f'"{domain}" connection documentation'))
            break
    queries.append(ResearchQuery('Research IP address', str(address), 'Recorded peer address', f'"{address}" IP network operator'))
    return tuple(queries)


def desktop_metadata_executable(connection):
    if len(connection.owners) != 1:
        return ''
    programs = verified_programs(connection, include_reported=True)
    if not programs or is_wrapper(Path(programs[0]).name.casefold()):
        return ''
    return programs[0]


def desktop_metadata_arguments(connection):
    if not (executable := desktop_metadata_executable(connection)):
        return None
    if connection.direction == 'incoming':
        return executable, '', '', 0, ''
    return executable, normalized_hostname(connection.observed_host), connection.ip, connection.port, connection.protocol


def declaration_rank(selector, host, address, port, protocol):
    match = ENDPOINT_SELECTOR.fullmatch(selector)
    if not match:
        return None
    target, selector_port, selector_protocol = match.group('target', 'port', 'protocol')
    if (selector_port and int(selector_port) != port or selector_protocol and selector_protocol != protocol):
        return None
    qualifiers = bool(selector_port) + bool(selector_protocol)
    if target.startswith('*.'):
        domain = normalized_hostname(target[2:])
        return (0, domain.count('.'), qualifiers) if domain and host.endswith(f'.{domain}') else None
    if peer := endpoint_address(target.removeprefix('[').removesuffix(']')):
        return (1, 0, qualifiers) if address == peer else None
    return (1, 0, qualifiers) if host and normalized_hostname(target) == host else None


def match_declaration(entries, host, address, port, protocol):
    best = None
    found = set()
    for entry in entries:
        selector, separator, value = entry.partition('=')
        value = value.strip()
        if separator and value:
            rank = declaration_rank(selector.strip().casefold(), host, address, port, protocol)
            if rank is None or best is not None and rank < best:
                continue
            if best != rank:
                found.clear()
                best = rank
            found.add(value)
    return next(iter(found))[:1000] if len(found) == 1 else ''


def desktop_metadata(executable, observed_host, ip, port, protocol, desktop_apps):
    if not executable.startswith('/') or is_wrapper(Path(executable).name.casefold()):
        return None
    matches = []
    for app in desktop_apps:
        if not app.get_id() or not hasattr(app, 'get_string_list') or app.get_is_hidden():
            continue
        command = app.get_executable()
        if command and (candidate := which(command)):
            try:
                matches_executable = str(Path(candidate).resolve(strict=True)) == executable
            except (OSError, ValueError, RuntimeError):
                continue
            if matches_executable:
                matches.append(app)
    if len(matches) != 1:
        return None

    app = matches[0]
    description = (app.get_description() or '').strip()[:1000]
    endpoint = normalized_hostname(observed_host), endpoint_address(ip), port, protocol.casefold()
    purpose = match_declaration(app.get_string_list('X-GTKSnitch-Network-Purposes') or (), *endpoint)
    consequences = match_declaration(app.get_string_list('X-GTKSnitch-Network-Block-Consequences') or (), *endpoint)
    if description or purpose or consequences:
        return DesktopConnectionMetadata(app.get_id(), description, purpose, consequences)
    return None


def local_desktop_metadata(connection, desktop_apps):
    if arguments := desktop_metadata_arguments(connection):
        return desktop_metadata(*arguments, desktop_apps)
    return None
