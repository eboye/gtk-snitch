from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .firewall import Rule


UNKNOWN_PROCESS = 'Unknown process'
UDP_PEER_STATE = 'UDP peer'
DESTINATION_CATEGORIES = {'ads': 'Ads', 'tracker': 'Tracker'}
CONNECTION_GROUPINGS = {
    'flat': 'Ungrouped',
    'app': 'App → Domain → Host',
    'domain': 'Domain → App → Host',
    'country': 'Country → App → Domain → Host',
}
CONNECTION_SORTS = {
    'default': 'Default order',
    'upload-speed': 'Upload speed',
    'download-speed': 'Download speed',
    'total': 'Total transferred',
    'total-uploaded': 'Total uploaded',
    'total-downloaded': 'Total downloaded',
}


def country_flag(country):
    code = country.strip() if isinstance(country, str) else ''
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        return ''
    code = code.upper()
    if code in ('AA', 'XX', 'ZZ'):
        return ''
    return ''.join(chr(0x1F1E6 + ord(letter) - ord('A')) for letter in code)


def with_country_flag(text, country):
    flag = country_flag(country)
    return f'{flag} {text}' if flag and text else text


@dataclass(frozen=True)
class Place:
    city: str
    country: str
    lat: float
    lon: float

    @property
    def label(self):
        return ', '.join(part for part in (self.city, self.country) if part)

    @property
    def short_label(self):
        return with_country_flag(self.city or self.country, self.country)

    @property
    def display_label(self):
        return with_country_flag(self.label, self.country)


@dataclass(frozen=True)
class ProcessAncestor:
    pid: str
    name: str
    executable: str = ''
    arguments: tuple[str, ...] = ()
    arguments_truncated: bool = False


@dataclass(frozen=True)
class ProcessOwner:
    pid: str
    name: str
    fd: str = ''
    executable: str = ''
    parent_pid: str = ''
    parent_name: str = ''
    parent_executable: str = ''
    ancestors: tuple[ProcessAncestor, ...] = ()
    ancestry_complete: bool = False
    arguments: tuple[str, ...] = ()
    arguments_truncated: bool = False

    @classmethod
    def from_record(cls, record):
        ancestors = []
        for index, entry in enumerate(record.get('ancestors', ())):
            if isinstance(entry, dict):
                ancestors.append(ProcessAncestor(**{**entry, 'arguments': tuple(entry.get('arguments', ()))}))
                continue
            pid, name, *path = entry
            executable = path[0] if path else ''
            if not path and index == 0:
                executable = record.get('parent_executable', '')
            ancestors.append(ProcessAncestor(pid, name, executable))
        return cls(**{**record, 'ancestors': tuple(ancestors), 'arguments': tuple(record.get('arguments', ()))})


@dataclass(frozen=True)
class Connection:
    key: str
    app: str
    host: str
    ip: str
    port: int
    protocol: str
    place: Place | None
    action: str
    time: str
    state: str = ''
    pid: str = ''
    local_endpoint: str = ''
    sent: int | None = None
    received: int | None = None
    local: bool = False
    inode: int = 0
    cookie: str = ''
    uid: int | None = None
    cgroup: str = ''
    owners: tuple[ProcessOwner, ...] = ()
    owner_source: str = ''
    firewall_rule: 'Rule | None' = None
    last_seen: float = 0
    organization: str = ''
    asn: int | None = None
    domain_matches: tuple[tuple[str, str], ...] = ()
    blocklist_keys: tuple[str, ...] = ()
    service: str = ''
    service_host: str = ''
    observed_host: str = ''
    observed_verdict: str = ''
    observed_rule: str = ''
    observed_blocklist: bool = False
    first_seen_at: int = field(default=0, compare=False, repr=False)
    review_mode: str = ''
    direction: str = 'unknown'
    capture_source: str = ''
    captured_at: float = 0
    counter_identity: str = ''
    interval_sent: int | None = None
    interval_received: int | None = None
    vpn_interface: str = ''
    vpn_exit_ip: str = ''
    vpn_exit: Place | None = None

    @property
    def vpn_location(self):
        if self.vpn_exit:
            return self.vpn_exit.display_label or 'Approximate location'
        return 'Exit location unknown'

    @property
    def classification(self):
        categories = {category for category, _ in self.domain_matches}
        return ' · '.join(caption for category, caption in DESTINATION_CATEGORIES.items() if category in categories)

    @property
    def process_names(self):
        return frozenset((self.app, *(owner.name for owner in self.owners)))

    @property
    def endpoint(self):
        if not self.port and self.protocol == 'ICMP':
            return self.ip
        address = f'[{self.ip}]' if ':' in self.ip else self.ip
        return f'{address}:{self.port}'

    @property
    def destination(self):
        return self.service or self.host or self.organization or self.endpoint

    @property
    def location(self):
        if self.place:
            return self.place.label or 'Approximate location'
        return 'Local network' if self.local else 'Unknown location'

    @property
    def location_label(self):
        return self.place.display_label if self.place and self.place.label else self.location

    @property
    def status(self):
        if self.observed_verdict:
            return {'allow': 'Allowed', 'reject': 'Rejected'}.get(self.observed_verdict, 'Denied')
        return self.state or {'allow': 'Allowed', 'deny': 'Denied'}.get(self.action, '')

    @property
    def observed_blocked(self):
        return self.observed_verdict in ('deny', 'reject')

    @property
    def event_time(self):
        return self.last_seen if self.observed_verdict else self.captured_at

    @property
    def direction_label(self):
        return {'incoming': 'Incoming', 'outgoing': 'Outgoing'}.get(self.direction, 'Direction unknown')

    @property
    def blocked(self):
        if self.observed_verdict:
            return self.observed_blocked
        return self.firewall_rule is not None and self.firewall_rule.action == 'deny'

    @property
    def display_status(self):
        if self.observed_verdict:
            return self.status
        if self.firewall_rule is not None:
            return 'Blocked' if self.blocked else 'Allowlisted'
        return self.status


ORIGIN = Place('Belgrade', 'RS', 44.81, 20.46)
APPS = {
    'Firefox': ('web-browser-symbolic', 'coral'),
    'Matrix': ('mail-message-new-symbolic', 'mint'),
    'Steam': ('applications-games-symbolic', 'blue'),
    'Code': ('text-editor-symbolic', 'lilac'),
    'System': ('preferences-system-symbolic', 'stone'),
}

SAMPLE_CONNECTIONS = (
    Connection('1', 'Firefox', 'media.example', '198.51.100.32', 443, 'QUIC',
               Place('Amsterdam', 'NL', 52.37, 4.90), 'allow', '14:22:08'),
    Connection('2', 'Matrix', 'sync.example', '198.51.100.45', 443, 'TCP',
               Place('London', 'GB', 51.51, -0.13), 'allow', '14:22:04'),
    Connection('3', 'Firefox', 'telemetry.example', '203.0.113.71', 443, 'TCP',
               Place('Virginia', 'US', 39.04, -77.49), 'deny', '14:21:59'),
    Connection('4', 'Steam', 'edge-ap.example', '203.0.113.18', 443, 'QUIC',
               Place('Tokyo', 'JP', 35.68, 139.69), 'allow', '14:21:52'),
    Connection('5', 'Code', 'updates.example', '192.0.2.27', 443, 'TCP',
               Place('San Francisco', 'US', 37.77, -122.42), 'allow', '14:21:45'),
    Connection('6', 'System', 'clock.example', '192.0.2.23', 123, 'UDP',
               Place('Stockholm', 'SE', 59.33, 18.07), 'allow', '14:21:39'),
    Connection('7', 'Firefox', 'images.example', '198.51.100.17', 443, 'TCP',
               Place('Toronto', 'CA', 43.65, -79.38), 'allow', '14:21:33'),
    Connection('8', 'Firefox', 'metrics.example', '192.0.2.44', 443, 'TCP',
               Place('Frankfurt', 'DE', 50.12, 8.68), 'deny', '14:21:24'),
    Connection('9', 'Steam', 'downloads.example', '203.0.113.41', 443, 'QUIC',
               Place('Singapore', 'SG', 1.35, 103.82), 'allow', '14:21:20'),
    Connection('10', 'Matrix', 'relay.example', '198.51.100.22', 443, 'TCP',
               Place('São Paulo', 'BR', -23.55, -46.63), 'allow', '14:21:14'),
    Connection('11', 'Code', 'packages.example', '203.0.113.11', 443, 'TCP',
               Place('Sydney', 'AU', -33.87, 151.21), 'allow', '14:21:09'),
    Connection('12', 'System', 'time.example', '192.0.2.89', 123, 'UDP',
               Place('Amsterdam', 'NL', 52.37, 4.90), 'allow', '14:21:03'),
)
