import json
import os
import re
import subprocess
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from fcntl import LOCK_EX, flock
from functools import partial
from hashlib import sha256
from ipaddress import ip_address, ip_network
from logging import getLogger
from math import ceil
from pathlib import Path
from shutil import copyfile
from stat import S_ISDIR
from tempfile import NamedTemporaryFile
from threading import Event, Thread
from time import time, time_ns
from uuid import uuid4

from . import arch_package, flatpak_publisher, managed_controls, stable_app_identity
from .app_hash_watch import AppHashWatches
from .app_identity_admin import (
    APP_HASH_APPROVER,
    SHA256,
    approver_installed,
    valid_app_identity,
)
from .connection_modes import (
    ASK_ANSWER_DURATIONS,
    BOUND_RULE_DURATIONS,
    CONNECTION_MODES,
    LOCAL_RULE_ACTIONS,
    MONITOR_RULE_ACTIONS,
    PROMPT_DURATIONS,
)
from .conntrack import DYNAMIC_UID_MAX, DYNAMIC_UID_MIN, SYSTEM_UID_MAX
from .executable_identity import (
    check_verification_budget,
    executable_digest,
    trusted_path,
)
from .firewall_activity import (
    ACCOUNT_SCOPE_RANK,
    ACCOUNT_SCOPES,
    RuleMatcher,
    rule_priority,
)
from .hostnames import normalized_host
from .listener_endpoints import CGROUP_ROOT, listener_endpoint, valid_socket_invocation
from .listener_guard import ADMIN_COMMAND as LISTENER_GUARD_COMMAND
from .listener_guard import SNAPSHOT_TOKEN
from .listener_identity import UNIT_NAME
from .reference_data import FILTER_KEY
from .rule_lifetime import (
    PROCESS_ANCHOR,
    SESSION_ANCHOR,
    SessionCheckError,
    process_anchor,
    session_anchor,
)
from .rule_notifications import RuleNotifications
from .rule_subscriptions import (
    RuleSubscription,
    RuleSubscriptions,
    decode_rule_subscriptions,
)
from .rule_transfer import RuleTransfer

DURATIONS = {'hour': '1 hour', 'day': '1 day', 'boot': 'Until reboot', 'always': 'Permanent',
             'five-minutes': '5 minutes', 'app-exit': 'Until this process exits', 'logout': 'Until logout'}
SECONDS = {'hour': 3600, 'day': 86400, 'five-minutes': 300}
BACKEND_NAMES = {'nftables': 'nftables', 'opensnitch': 'OpenSnitch', 'firewalld': 'firewalld',
                 'listener-guard': 'Verified socket unit'}
FIREWALLD_PRIORITY_MIN, FIREWALLD_PRIORITY_MAX = -32768, 32767
RULE_PRIORITY_LIMITS = {'opensnitch': (0, 1), 'firewalld': (FIREWALLD_PRIORITY_MIN, FIREWALLD_PRIORITY_MAX)}
# Leave room for an expiry and a timezone offset before datetime's upper limit.
MAX_RULE_TIMESTAMP = 253402128000
MAX_RULE_NOTES = 2000
MAX_RULE_ENDPOINTS = 64
INVALID_RULE_NOTE_CHARACTERS = re.compile(r'[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff]')
MAX_ASN_PREFIXES = 32768
MAX_BLOCKLIST_DOMAINS = 250000
BLOCKLIST_HOST_PREFIX = '0.0.0.0 '
BLOCKLIST_DISABLED_PREFIX = '# gtksnitch-disabled '
BLOCKLIST_REVIEW_PREFIX = '# gtksnitch-unreviewed '
MAX_BACKUP_BYTES = 16 * 1024 * 1024
MAX_BULK_RULES = 256
MAX_EXPIRED_RULES = 200
POLICY_CACHE_SETTLE_NS = 50_000_000
BACKUP_FORMAT = 'gtksnitch-firewall'
UNDO_SECTION = 'this_device'
DAMAGED_POLICY_ERRORS = (ValueError, TypeError, AttributeError, KeyError, RecursionError)
PROFILE_ID = re.compile(r'[0-9a-f]{32}')
WIFI_CONNECTION_ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
SHARED_PROFILE_LABEL = 'Shared rules only'
SHARED_RULE_LABEL = 'Shared across profiles'
SUPPORTED_DURATIONS = {
    'nftables': ('hour', 'day', 'boot', 'five-minutes'),
    'opensnitch': PROMPT_DURATIONS[1:],
    'firewalld': ('hour', 'day', 'always', 'five-minutes'),
    'listener-guard': ('boot',),
}


NOTIFY_VERDICTS = {'both': 'Allowed and blocked', 'allowed': 'Allowed', 'blocked': 'Blocked'}


class FirewallError(RuntimeError):
    pass


class DamagedPolicyError(FirewallError):
    """The saved rules exist but cannot be decoded."""


def rule_endpoint_list(value, normalize):
    entries = value.split(',', MAX_RULE_ENDPOINTS)
    if len(entries) > MAX_RULE_ENDPOINTS:
        raise ValueError(f'Enter at most {MAX_RULE_ENDPOINTS} comma-separated destinations.')
    result = [normalize(entry.strip()) for entry in entries]
    if not all(result):
        raise ValueError('Enter valid destinations separated by commas.')
    return ','.join(sorted(set(result)))


def rule_ip(value):
    address = ip_address(value)
    if getattr(address, 'scope_id', None) or address.is_unspecified:
        raise ValueError('Use a specific IP address without a zone identifier.')
    return str(address)


def rule_domain(value):
    domain = value.rstrip('.').encode('idna').decode('ascii').lower()
    labels = domain.split('.')
    if (len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in labels)):
        raise ValueError('Enter a domain name such as example.com.')
    return domain


INTERFACE_BOUND_LISTENER = ('This listener is bound to a network interface. '
                            'Listener cgroup rules cannot preserve that restriction.')


def valid_listener_cgroup(value):
    if (not isinstance(value, str) or not value or len(value) > 512
            or not re.fullmatch(r'(?:/(?:[A-Za-z0-9_.@:-]|\\x[0-9a-fA-F]{2})+)+', value)):
        return False
    parts = value[1:].split('/')
    unit = parts[-1]
    if len(parts) > 255 or {'.', '..'}.intersection(parts):
        return False
    if unit.endswith('.socket'):
        return unit != '.socket' and parts[0] != 'user.slice' and all(part.endswith('.slice') for part in parts[:-1])
    if len(parts) < 2:
        return False
    if unit.endswith('.service'):
        return unit != '.service' and not unit.startswith('user@')
    if len(parts) < 5 or parts[0] != 'user.slice' or not re.fullmatch(r'app-.+\.scope', unit):
        return False
    account = re.fullmatch(r'user-([0-9]{1,10})\.slice', parts[1])
    return bool(account and parts[2:4] == [f'user@{account[1]}.service', 'app.slice']
                and all(part.endswith('.slice') for part in parts[4:-1]))


def listener_instance_id(cgroup):
    try:
        if (CGROUP_ROOT / 'cgroup.controllers').is_file():
            info = (CGROUP_ROOT / cgroup[1:]).stat()
            if S_ISDIR(info.st_mode):
                return info.st_ino
    except OSError:
        pass
    return 0


@dataclass(frozen=True)
class Rule:
    backend: str
    action: str
    duration: str
    address: str = ''
    executable: str = ''
    protocol: str = ''
    port: int = 0
    policy: str = ''
    id: str = ''
    created: float = 0
    boot: str = ''
    snoozed: bool = False
    domain: str = ''
    asn: int | None = None
    organization: str = ''
    prefixes: tuple[str, ...] = ()
    blocklist: str = ''
    blocklist_name: str = ''
    hostname: str = ''
    profile: str = ''
    disabled: bool = False
    priority: int = 0
    group: str = ''
    notify_on: str = 'both'
    notify_sound: bool = False
    direction: str = 'outgoing'
    source_network: str = ''
    verify_executable: bool = False
    executable_sha256: str = ''
    account_scope: str = 'all'
    lifetime_anchor: str = ''
    app_identity: str = ''
    notes: str = ''
    modified_at: float = 0
    port_end: int = 0
    listener_cgroup: str = ''
    listener_cgroup_id: int = 0
    listener_wildcard: bool = False
    listener_addresses: tuple[str, ...] = ()
    flatpak_publisher: bool = False
    arch_package: bool = False
    flatpak_helpers: bool = False
    arch_helpers: bool = False
    listener_wildcard_families: tuple[int, ...] = ()
    exclude_dns_questions: bool = False
    local_address: str = ''
    local_interface: str = ''
    listener_invocation: str = ''
    listener_unit: str = ''
    listener_user: bool = False
    listener_snapshot: str = ''

    def __post_init__(self):
        if any(not isinstance(value, str) for value in (
            self.backend, self.action, self.duration, self.address, self.executable,
            self.protocol, self.policy, self.id, self.boot, self.domain, self.organization,
            self.blocklist, self.blocklist_name, self.hostname, self.profile, self.group, self.notify_on,
            self.direction, self.source_network, self.executable_sha256, self.account_scope, self.lifetime_anchor,
            self.app_identity, self.notes, self.listener_cgroup, self.local_address, self.local_interface,
            self.listener_invocation, self.listener_unit, self.listener_snapshot,
        )):
            raise ValueError('Invalid firewall rule fields.')
        if any(type(stamp) not in (int, float) or not 0 <= stamp < MAX_RULE_TIMESTAMP
               for stamp in (self.created, self.modified_at)):
            raise ValueError('Invalid rule timestamp.')
        notes = self.notes.replace('\r\n', '\n').replace('\r', '\n')
        if len(notes) > MAX_RULE_NOTES or INVALID_RULE_NOTE_CHARACTERS.search(notes):
            raise ValueError(f'Enter up to {MAX_RULE_NOTES} characters of plain text for the rule notes.')
        if notes != self.notes:
            object.__setattr__(self, 'notes', notes)
        if self.duration not in SUPPORTED_DURATIONS.get(self.backend, ()):
            raise ValueError('This firewall does not support the selected duration.')
        if self.action not in ('allow', 'deny', *LOCAL_RULE_ACTIONS):
            raise ValueError('Choose a supported rule action.')
        if self.duration in BOUND_RULE_DURATIONS:
            anchor_pattern = PROCESS_ANCHOR if self.duration == 'app-exit' else SESSION_ANCHOR
            if (self.action not in ('allow', 'deny') or not self.executable or self.verify_executable
                    or not anchor_pattern.fullmatch(self.lifetime_anchor)):
                raise ValueError('This lifetime needs a verified process or login session from a connection prompt.')
        elif self.lifetime_anchor:
            raise ValueError('This rule duration does not use a lifetime anchor.')
        if self.action in LOCAL_RULE_ACTIONS and self.backend != 'opensnitch':
            raise ValueError('Ask, Notify, and Hide use the OpenSnitch rule scopes.')
        if self.notify_on not in NOTIFY_VERDICTS or (self.action != 'notify' and self.notify_on != 'both'):
            raise ValueError('Choose which verdicts trigger a notification.')
        if type(self.notify_sound) is not bool or self.notify_sound and self.action != 'notify':
            raise ValueError('Sound is available for Notify rules.')
        if (self.direction not in ('outgoing', 'incoming')
                or self.direction == 'outgoing' and (self.source_network or self.local_address or self.local_interface)):
            raise ValueError('Choose a valid rule direction.')
        if self.account_scope not in ACCOUNT_SCOPES or (
            self.account_scope != 'all' and (self.backend != 'nftables' or self.direction != 'outgoing')
        ):
            raise ValueError('Account scopes are available for outgoing nftables rules.')
        if type(self.listener_user) is not bool:
            raise ValueError('Choose the system or current user socket-unit manager.')
        if self.backend == 'listener-guard':
            if (self.direction != 'incoming' or self.action != 'deny' or not self.port or self.port_end
                    or self.source_network or self.local_address or self.local_interface or self.listener_cgroup
                    or len(self.listener_unit) > 255 or not UNIT_NAME.fullmatch(self.listener_unit)
                    or self.listener_snapshot and not SNAPSHOT_TOKEN.fullmatch(self.listener_snapshot)):
                raise ValueError('Choose an active .socket unit, a transport and a single local port to block.')
        elif self.listener_unit or self.listener_user or self.listener_snapshot:
            raise ValueError('A socket-unit identity requires the Verified socket unit firewall.')
        if self.direction == 'incoming':
            if (self.backend not in ('nftables', 'listener-guard') or self.action not in ('allow', 'deny') or not self.port
                    or self.address or self.executable or self.domain or self.hostname or self.asn is not None
                    or self.blocklist):
                raise ValueError('Incoming rules use an nftables source network and a local TCP or UDP port.')
            if self.source_network:
                if '%' in self.source_network or not self.source_network.isascii():
                    raise ValueError('Enter an IP address or CIDR without a zone identifier.')
                object.__setattr__(self, 'source_network', str(ip_network(self.source_network, strict=False)))
            if self.local_address:
                if self.listener_cgroup:
                    raise ValueError('Choose a local IP address or a verified listener cgroup.')
                local = ip_address(rule_ip(self.local_address))
                local = getattr(local, 'ipv4_mapped', None) or local
                if local.is_unspecified:
                    raise ValueError('Enter a specific local IP address.')
                if self.source_network and ip_network(self.source_network).version != local.version:
                    raise ValueError('Choose source and local addresses in the same IP family.')
                object.__setattr__(self, 'local_address', str(local))
            if self.local_interface:
                if self.listener_cgroup:
                    raise ValueError('Choose an incoming interface or a verified listener cgroup.')
                if self.local_interface in ('.', '..') or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', self.local_interface):
                    raise ValueError('Enter an exact interface name using up to 15 letters, digits, dots, underscores, or hyphens.')
        if (type(self.listener_cgroup_id) is not int or not 0 <= self.listener_cgroup_id < 2**64
                or self.listener_cgroup_id and not self.listener_cgroup):
            raise ValueError('Invalid listener instance.')
        if self.listener_invocation and (not self.listener_cgroup.endswith('.socket')
                                         or not self.listener_cgroup_id
                                         or not valid_socket_invocation(self.listener_invocation)):
            raise ValueError('Invalid systemd socket unit invocation.')
        if type(self.listener_wildcard) is not bool or self.listener_wildcard and not self.listener_cgroup:
            raise ValueError('A wildcard listener needs a verified app or service scope.')
        families = self.listener_wildcard_families
        if (not isinstance(families, (tuple, list)) or len(families) > 2
                or any(type(family) is not int or family not in (4, 6) for family in families)
                or families and (not self.listener_cgroup_id or not self.listener_wildcard)):
            raise ValueError('Wildcard listener families need a verified wildcard scope.')
        object.__setattr__(self, 'listener_wildcard_families', tuple(sorted(set(families))))
        if (not isinstance(self.listener_addresses, (tuple, list)) or len(self.listener_addresses) > MAX_RULE_ENDPOINTS
                or any(not isinstance(address, str) for address in self.listener_addresses)
                or self.listener_addresses and (not self.listener_cgroup_id or self.listener_wildcard and not families)):
            raise ValueError('Local listener addresses need a verified specific-address scope.')
        object.__setattr__(self, 'listener_addresses',
                           tuple(sorted({rule_ip(address) for address in self.listener_addresses})))
        if self.listener_cgroup and (self.direction != 'incoming' or self.port_end
                                     or not valid_listener_cgroup(self.listener_cgroup)):
            raise ValueError('Enter a system socket unit, service, or desktop app cgroup path and a single incoming port.')
        if (type(self.verify_executable) is not bool
                or self.verify_executable and (self.backend != 'opensnitch' or self.action != 'allow' or not self.executable)
                or self.executable_sha256 and (
                    not self.verify_executable or not re.fullmatch(r'[0-9a-f]{64}', self.executable_sha256))):
            raise ValueError('Executable verification requires an OpenSnitch Allow rule with an exact executable.')
        if self.app_identity and (self.backend != 'opensnitch' or self.action != 'allow' or not self.executable
                                  or self.verify_executable or self.lifetime_anchor
                                  or not valid_app_identity(self.app_identity)):
            raise ValueError('Use a valid managed app ID on an OpenSnitch Allow rule with a reference executable.')
        if type(self.flatpak_publisher) is not bool or self.flatpak_publisher and (
            not self.app_identity or not self.executable.startswith('/app/')
            or not flatpak_publisher.safe_parts(self.executable.removeprefix('/app/'))
        ):
            raise ValueError('Enter the Flatpak app ID and its executable path inside /app.')
        if type(self.flatpak_helpers) is not bool or self.flatpak_helpers and not self.flatpak_publisher:
            raise ValueError('Registered helpers require Flatpak publisher verification.')
        if type(self.arch_package) is not bool or self.arch_package and (
            not self.app_identity or self.flatpak_publisher or not arch_package.package_executable(self.executable)
        ):
            raise ValueError('Enter the managed Arch package ID and its exact executable path under /usr.')
        if type(self.arch_helpers) is not bool or self.arch_helpers and not self.arch_package:
            raise ValueError('Registered Arch helpers require signed package verification.')
        if type(self.disabled) is not bool or self.disabled and self.blocklist:
            raise ValueError('Invalid firewall rule status.')
        minimum, maximum = (0, 0) if self.blocklist or self.action in MONITOR_RULE_ACTIONS else RULE_PRIORITY_LIMITS.get(self.backend, (0, 0))
        if type(self.priority) is not int or not minimum <= self.priority <= maximum:
            raise ValueError('Choose a priority supported by this firewall rule.')
        if type(self.snoozed) is not bool or self.snoozed and (
            self.action != 'deny' or self.duration not in SECONDS
        ):
            raise ValueError('A snooze must be a timed block.')
        if self.id and not re.fullmatch(r'[0-9a-f]{32}', self.id):
            raise ValueError('Invalid rule identifier.')
        if self.profile and (not PROFILE_ID.fullmatch(self.profile) or self.blocklist):
            raise ValueError('Choose a valid profile. Blocklists are shared.')
        if self.group and (not PROFILE_ID.fullmatch(self.group) or self.blocklist):
            raise ValueError('Choose a valid rule group.')
        if self.address:
            object.__setattr__(self, 'address', rule_endpoint_list(self.address, rule_ip))
        if self.executable and (self.backend != 'opensnitch' or not self.executable.startswith('/')
                                or '\x00' in self.executable or self.executable.endswith(' (deleted)')):
            raise ValueError('This executable cannot be matched by the selected firewall.')
        if self.domain:
            if self.backend != 'opensnitch' or self.address or self.asn is not None:
                raise ValueError('Choose OpenSnitch and a domain as the destination.')
            object.__setattr__(self, 'domain', rule_endpoint_list(self.domain, rule_domain))
        if self.hostname:
            if self.backend != 'opensnitch' or self.address or self.domain or self.asn is not None:
                raise ValueError('Choose OpenSnitch and an exact hostname as the destination.')
            object.__setattr__(self, 'hostname', rule_endpoint_list(self.hostname, normalized_host))
        if self.asn is not None and (
            type(self.asn) is not int or not 1 <= self.asn <= 4294967295 or self.backend != 'nftables'
            or self.action != 'deny' or self.address or self.executable
        ):
            raise ValueError('Company network blocks require nftables and a valid ASN.')
        if not isinstance(self.prefixes, (list, tuple)) or len(self.prefixes) > MAX_ASN_PREFIXES:
            raise ValueError('Invalid company network list.')
        if (self.prefixes or self.organization) and self.asn is None:
            raise ValueError('Choose an ASN for a company network.')
        prefixes = []
        for prefix in self.prefixes:
            network = ip_network(prefix) if isinstance(prefix, str) else None
            if network is None or network.prefixlen == 0 or not network.is_global or network.is_multicast:
                raise ValueError('Company blocks require public network ranges.')
            prefixes.append(str(network))
        object.__setattr__(self, 'prefixes', tuple(prefixes))
        if self.blocklist or self.blocklist_name:
            if (not FILTER_KEY.fullmatch(self.blocklist) or not self.blocklist_name.isprintable()
                    or not 1 <= len(self.blocklist_name) <= 100
                    or (self.backend, self.action, self.duration) != ('opensnitch', 'deny', 'always')
                    or self.address or self.executable or self.domain or self.hostname or self.asn is not None or self.port):
                raise ValueError('List blocks require an OpenSnitch hostname list.')
        if self.direction == 'outgoing' and not (
            self.address or self.executable or self.domain or self.hostname or self.asn or self.blocklist
        ):
            raise ValueError('Choose a destination or a confirmed executable.')
        if type(self.port) is not int or not 0 <= self.port <= 65535 or bool(self.protocol) != bool(self.port) or (
            self.port and (self.protocol not in ('tcp', 'udp') or self.direction == 'outgoing'
                           and self.backend != 'opensnitch' and not self.address)
        ):
            raise ValueError('Choose a valid TCP or UDP destination port.')
        if type(self.port_end) is not int or (self.port_end and not 1 <= self.port <= self.port_end <= 65535):
            raise ValueError('Enter an inclusive port range between 1 and 65535.')
        if self.port_end == self.port:
            object.__setattr__(self, 'port_end', 0)
        if self.backend == 'firewalld' and not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', self.policy):
            raise ValueError('Choose an eligible firewalld outbound policy.')
        if self.backend != 'firewalld' and self.policy:
            raise ValueError('Only firewalld uses a named policy.')
        if type(self.exclude_dns_questions) is not bool:
            raise ValueError('Invalid DNS question exclusion.')
        if self.exclude_dns_questions and not self.can_exclude_dns_questions:
            object.__setattr__(self, 'exclude_dns_questions', False)

    @property
    def addresses(self):
        return tuple(self.address.split(',')) if self.address else ()

    @property
    def port_text(self):
        return f'{self.port}-{self.port_end}' if self.port_end else str(self.port)

    def matches_port(self, port, protocol):
        if self.exclude_dns_questions and port == 53:
            return False
        return not self.port or (self.protocol == protocol.lower() and self.port <= port <= (self.port_end or self.port))

    @property
    def can_exclude_dns_questions(self):
        return (self.backend == 'opensnitch' and self.action == 'allow' and not self.handled_locally
                and bool(self.hostname or self.domain) and (not self.port or self.port <= 53 <= self.port_end))

    def with_dns_question_guard(self):
        if not self.exclude_dns_questions and self.can_exclude_dns_questions:
            return replace(self, exclude_dns_questions=True)
        return self

    @property
    def target(self):
        if self.direction == 'incoming':
            if self.listener_unit:
                scope = 'User' if self.listener_user else 'System'
                return f'{scope} {self.listener_unit} · Local {self.protocol.upper()} port {self.port_text}'
            local = self.local_address
            if ':' in local:
                local = f'[{local}]'
            endpoint = f'{local}:{self.port_text}' if local else f'port {self.port_text}'
            target = f'{self.source_network or "Any source"} → Local {self.protocol.upper()} {endpoint}'
            scope = self.listener_cgroup or self.local_interface
            return f'{target} · {scope}' if scope else target
        if self.blocklist:
            return self.blocklist_name
        if self.asn is not None:
            target = f'{self.organization or "Company network"} · AS{self.asn}'
            return f'{ACCOUNT_SCOPES[self.account_scope]} · {target}' if self.account_scope != 'all' else target
        app = self.app_identity or self.executable
        if self.domain or self.hostname:
            destination = self.hostname.replace(',', ', ') or f'{self.domain.replace(",", ", ")} and subdomains'
        else:
            destination = self.address.replace(',', ', ') or 'Any destination'
        if self.port:
            if len(self.addresses) == 1:
                endpoint = f'[{destination}]' if ':' in destination else destination
                destination = f'{endpoint}:{self.port_text} {self.protocol.upper()}'
            else:
                destination += f' · {self.protocol.upper()} {self.port_text}'
        if self.exclude_dns_questions:
            destination += ' · Excludes port 53'
        if self.account_scope != 'all':
            return f'{ACCOUNT_SCOPES[self.account_scope]} · {destination}'
        return f'{app} → {destination}' if app else destination

    @property
    def action_label(self):
        return 'Snooze' if self.snoozed else {'deny': 'Block', 'allow': 'Allow', 'ask': 'Ask', 'notify': 'Notify', 'hide': 'Hide'}[self.action]

    @property
    def title(self):
        return f'{self.action_label} · {DURATIONS[self.duration]}'

    @property
    def expires_at(self):
        return self.created + SECONDS[self.duration] if self.duration in SECONDS else None

    @property
    def backend_label(self):
        name = BACKEND_NAMES[self.backend]
        return f'{name} · {self.policy}' if self.policy else name

    @property
    def handled_locally(self):
        return self.action in LOCAL_RULE_ACTIONS or self.verify_executable or bool(self.lifetime_anchor or self.app_identity)

    @property
    def instance_bound(self):
        """Whether the rule belongs to a running process, login or listener on this device."""
        return bool(self.lifetime_anchor or self.listener_cgroup or self.listener_unit)

    @property
    def signature(self):
        program = f'@{self.app_identity}' if self.app_identity else self.executable
        return (self.backend, self.policy, self.address, program, self.protocol, self.port,
                self.domain, self.asn, self.blocklist, self.hostname, self.direction, self.source_network,
                self.account_scope, self.port_end, self.listener_cgroup, self.local_address, self.local_interface,
                self.listener_unit, self.listener_user)

    def to_record(self):
        record = asdict(self)
        if not self.blocklist:
            record.pop('blocklist')
            record.pop('blocklist_name')
        if not self.hostname:
            record.pop('hostname')
        if not self.profile:
            record.pop('profile')
        if not self.disabled:
            record.pop('disabled')
        if not self.priority:
            record.pop('priority')
        if not self.group:
            record.pop('group')
        if self.notify_on == 'both':
            record.pop('notify_on')
        for key in ('notify_sound', 'source_network', 'verify_executable', 'executable_sha256', 'lifetime_anchor',
                    'app_identity', 'notes', 'modified_at', 'port_end', 'listener_cgroup', 'listener_cgroup_id',
                    'listener_wildcard', 'listener_addresses', 'listener_wildcard_families',
                    'flatpak_publisher', 'flatpak_helpers', 'arch_package', 'arch_helpers', 'exclude_dns_questions',
                    'local_address', 'local_interface', 'listener_invocation',
                    'listener_unit', 'listener_user', 'listener_snapshot'):
            if not record[key]:
                record.pop(key)
        if self.direction == 'outgoing':
            record.pop('direction')
        if self.account_scope == 'all':
            record.pop('account_scope')
        return record


@dataclass(frozen=True)
class WifiProfileSettings:
    enabled: bool = False
    fallback: str = ''
    bindings: dict[str, str] = field(default_factory=dict)
    show_notifications: bool = True

    def validate(self, profiles):
        if (type(self.enabled) is not bool or type(self.show_notifications) is not bool
                or not isinstance(self.fallback, str)
                or (self.fallback and self.fallback not in profiles) or not isinstance(self.bindings, dict)
                or any(not WIFI_CONNECTION_ID.fullmatch(key) or not isinstance(value, str) or value not in profiles
                       for key, value in self.bindings.items())):
            raise ValueError('Invalid Wi-Fi profile settings.')


@dataclass(frozen=True)
class WifiProfileSync:
    complete: bool
    changed_to: str = ''


@dataclass(frozen=True)
class RuleRemoval:
    id: str
    removed_at: float | None
    rules: tuple[Rule, ...]

    def to_record(self):
        return {'id': self.id, 'removed_at': self.removed_at, 'rules': [rule.to_record() for rule in self.rules]}


@dataclass(frozen=True)
class ExpiredRule:
    id: str
    target: str
    title: str
    backend: str
    profile: str
    created: float
    expires_at: float | None
    reason: str

    def __post_init__(self):
        if (not isinstance(self.id, str) or not PROFILE_ID.fullmatch(self.id)
                or any(not isinstance(value, str) or len(value) > 1024 or not value.isprintable()
                       for value in (self.target, self.title, self.backend, self.profile))
                or type(self.created) not in (float, int) or not 0 <= self.created < MAX_RULE_TIMESTAMP
                or self.reason not in ('boot', 'timer', 'process', 'session', 'listener')):
            raise ValueError('Invalid expired rule.')
        if self.reason == 'timer':
            if (type(self.expires_at) not in (float, int)
                    or not self.created < self.expires_at < MAX_RULE_TIMESTAMP + max(SECONDS.values())):
                raise ValueError('Invalid scheduled rule expiry.')
        elif self.expires_at is not None:
            raise ValueError('This rule expiry has no scheduled time.')

    @classmethod
    def from_rule(cls, rule, profiles, reason):
        target = ''.join(char if char.isprintable() else '�' for char in rule.target[:1024])
        if len(target) == 1024:
            target = f'{target[:1023]}…'
        return cls(rule.id, target, rule.title, rule.backend_label,
                   profiles.get(rule.profile, SHARED_RULE_LABEL), rule.created,
                   rule.expires_at if reason == 'timer' else None, reason)

    @property
    def sort_key(self):
        return self.expires_at if self.expires_at is not None else self.created, self.id


@dataclass(frozen=True)
class RuleGroup:
    name: str
    enabled: bool = True


@dataclass(frozen=True)
class FirewallState:
    enabled: bool = True
    rules: tuple[Rule, ...] = ()
    profiles: dict[str, str] = field(default_factory=dict)
    active_profile: str = ''
    wifi: WifiProfileSettings = field(default_factory=WifiProfileSettings)
    insights_undo_history: tuple[RuleRemoval, ...] = ()
    rule_groups: dict[str, RuleGroup] = field(default_factory=dict)
    profile_modes: dict[str, str] = field(default_factory=dict)
    pause_until: float = 0
    expired_rules: tuple[ExpiredRule, ...] = ()
    rule_subscriptions: dict[str, RuleSubscription] = field(default_factory=dict)
    management: managed_controls.ManagedControls = field(default_factory=managed_controls.ManagedControls)
    blocklist_exclusions: frozenset[str] = frozenset()
    recorded_match_counts: dict[str, int] = field(default_factory=dict, compare=False)
    unchecked_rules: frozenset[str] = field(default=frozenset(), compare=False)

    @property
    def profile_rules(self):
        return tuple(rule for rule in self.rules
                     if not rule.disabled and (not rule.profile or rule.profile == self.active_profile)
                     and (not rule.group or self.rule_groups[rule.group].enabled))

    @property
    def needs_background_bridge(self):
        return self.enabled and any(rule.action == 'notify' or rule.lifetime_anchor for rule in self.profile_rules)

    def effective_mode(self, workspace_mode):
        if self.management.mode_locked:
            return self.management.connection_mode
        return self.profile_modes.get(self.active_profile, workspace_mode)

    def to_record(self, *, rules=None):
        record = {'enabled': self.enabled, 'rules': [rule.to_record() for rule in (self.rules if rules is None else rules)],
                  'profiles': self.profiles, 'active_profile': self.active_profile, 'wifi': asdict(self.wifi)}
        if self.insights_undo_history:
            record['insights_undo_history'] = [batch.to_record() for batch in self.insights_undo_history]
        if self.rule_groups:
            record['rule_groups'] = {identifier: asdict(group) for identifier, group in self.rule_groups.items()}
        if self.profile_modes:
            record['profile_modes'] = self.profile_modes
        if self.pause_until:
            record['pause_until'] = self.pause_until
        if self.expired_rules:
            record['expired_rules'] = [asdict(rule) for rule in self.expired_rules]
        if self.rule_subscriptions:
            record['rule_subscriptions'] = {key: asdict(value) for key, value in self.rule_subscriptions.items()}
        if self.blocklist_exclusions:
            record['blocklist_exclusions'] = sorted(self.blocklist_exclusions)
        return record


def profile_name(name):
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 48 or not name.strip().isprintable():
        raise ValueError('Enter a profile name of 1 to 48 characters.')
    name = name.strip()
    if name.casefold() in (SHARED_PROFILE_LABEL.casefold(), SHARED_RULE_LABEL.casefold()):
        raise ValueError('Choose a different profile name.')
    return name


def overlapping_scope(first, second):
    if (first.duration == second.duration == 'app-exit'
            and first.lifetime_anchor != second.lifetime_anchor):
        return False
    if first.action != second.action and ({first.action, second.action} & MONITOR_RULE_ACTIONS):
        return False
    if first.backend == second.backend == 'opensnitch' and first.action != second.action:
        if 'ask' in (first.action, second.action):
            decision = second if first.action == 'ask' else first
            if decision.duration in ASK_ANSWER_DURATIONS:
                # The daemon decides first, leaving Ask as a fallback if the decision goes away.
                return False
        if first.priority != second.priority:
            preferred = first if first.priority else second
            if preferred.duration == 'five-minutes':
                return False
    return first.signature == second.signature and (not first.profile or not second.profile
                                                    or first.profile == second.profile)


def blocklist_directory(key):
    if not isinstance(key, str) or not FILTER_KEY.fullmatch(key):
        raise ValueError('Invalid blocklist identifier.')
    root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    return root / 'gtksnitch' / 'domain-blocks' / key


def installed_blocklist_hosts(lines, query=''):
    pending = ''
    for raw in lines:
        line = raw.strip()
        if line.startswith(BLOCKLIST_REVIEW_PREFIX):
            pending = line.removeprefix(BLOCKLIST_REVIEW_PREFIX)
            continue
        host = line.removeprefix(BLOCKLIST_HOST_PREFIX).removeprefix(BLOCKLIST_DISABLED_PREFIX)
        if host and query in host and normalized_host(host) == host:
            yield host, pending == host
        pending = ''


def write_blocklist(directory, domains, exclusions=frozenset(), *, review_updates=False):
    if not isinstance(domains, (list, tuple)) or len(domains) > MAX_BLOCKLIST_DOMAINS:
        raise ValueError('The list exceeds the supported number of domains.')
    for host in domains:
        if not isinstance(host, str) or not host or normalized_host(host) != host:
            raise ValueError('The blocklist contains an invalid hostname.')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / 'hosts.txt'
    try:
        previous = target.read_text(encoding='ascii')
    except (FileNotFoundError, UnicodeError):
        previous = None
    unreviewed = set()
    if previous is not None:
        existing = dict(installed_blocklist_hosts(previous.splitlines()))
        unreviewed = {host for host, pending in existing.items() if pending}
        if review_updates:
            unreviewed.update(set(domains) - existing.keys())
    content = ''.join(
        (f'{BLOCKLIST_REVIEW_PREFIX}{host}\n' if host in unreviewed else '') +
        f'{BLOCKLIST_DISABLED_PREFIX if host in exclusions else BLOCKLIST_HOST_PREFIX}{host}\n'
        for host in sorted(set(domains))
    )
    if previous != content:
        replace_blocklist_content(target, content)


def replace_blocklist_content(target, content):
    with NamedTemporaryFile(mode='w', encoding='ascii', dir=target.parent, prefix='.hosts-', delete=False) as saved:
        stage = Path(saved.name)
        try:
            saved.write(content)
            saved.close()
            os.replace(stage, target)
        finally:
            stage.unlink(missing_ok=True)


def edit_blocklist_hostname(path, hostname, disabled):
    previous, updated = (
        (BLOCKLIST_HOST_PREFIX, BLOCKLIST_DISABLED_PREFIX) if disabled
        else (BLOCKLIST_DISABLED_PREFIX, BLOCKLIST_HOST_PREFIX)
    )
    content = path.read_text(encoding='ascii')
    # Match the whole line, even when a list contains children of the hostname.
    end = f'{hostname}\n'
    prefixed = '\n' + content
    replacement = prefixed.replace('\n' + previous + end, '\n' + updated + end)
    if replacement == prefixed:
        return False if f'\n{updated}{end}' in prefixed else None
    replace_blocklist_content(path, replacement[1:])
    return True


def edit_blocklist_review(path, hostname, pending):
    content = '\n' + path.read_text(encoding='ascii')
    review = f'{BLOCKLIST_REVIEW_PREFIX}{hostname}\n'
    if (f'\n{review}' in content) == pending:
        return False
    if pending:
        for prefix in (BLOCKLIST_HOST_PREFIX, BLOCKLIST_DISABLED_PREFIX):
            line = f'{prefix}{hostname}\n'
            content = content.replace(f'\n{line}', f'\n{review}{line}')
    else:
        content = content.replace(f'\n{review}', '\n')
    replace_blocklist_content(path, content[1:])
    return True


def binary(name):
    for directory in ('/usr/bin', '/usr/sbin', '/bin', '/sbin'):
        target = Path(directory) / name
        if target.is_file() and os.access(target, os.X_OK):
            return str(target)
    return ''


def run_command(args, *, script=None, privileged=False, timeout=12, allowed=(0,), env=None):
    if privileged and os.geteuid() != 0:
        if not (pkexec := binary('pkexec')):
            raise FirewallError('Polkit (pkexec) is required to authorize this operation.')
        args = [pkexec, *args]
        timeout = max(120, timeout)
    try:
        result = subprocess.run(args, input=script, capture_output=True, text=True, env=env,
                                errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise FirewallError('The firewall did not respond in time. Check its rule list before retrying.') from error
    except OSError as error:
        raise FirewallError(str(error)) from error
    if result.returncode not in allowed:
        detail = (result.stderr.strip() or result.stdout.strip() or 'Permission denied or operation cancelled.')
        raise FirewallError(detail[-900:])
    return result


def listener_guard_installed():
    try:
        return trusted_path(LISTENER_GUARD_COMMAND) and os.access(LISTENER_GUARD_COMMAND, os.X_OK)
    except OSError:
        return False


def guard_arguments(rule):
    if rule.listener_user and os.getuid() == 0:
        raise FirewallError('Open GTKSnitch as the account that owns the user socket unit.')
    account = ['--user', str(os.getuid())] if rule.listener_user else []
    return [*account, '--', rule.listener_unit, rule.protocol, str(rule.port)]


def verify_guard_snapshot(rule):
    if not listener_guard_installed():
        raise FirewallError('Install the GTKSnitch listener guard to verify this socket unit.')
    result = run_command([str(LISTENER_GUARD_COMMAND), '--inspect', *guard_arguments(rule)],
                         privileged=True, timeout=25)
    try:
        snapshot = json.loads(result.stdout)['snapshot']
    except (ValueError, TypeError, KeyError) as error:
        raise FirewallError('The listener guard did not return a verified snapshot.') from error
    if not isinstance(snapshot, str) or not SNAPSHOT_TOKEN.fullmatch(snapshot):
        raise FirewallError('The listener guard did not return a verified snapshot.')
    return snapshot


def update_listener_guard(rule, enabled):
    if not PROFILE_ID.fullmatch(rule.id):
        raise FirewallError('The listener rule has no saved identifier.')
    service = listener_guard_service(rule.id)
    if enabled:
        if not rule.listener_snapshot:
            raise FirewallError('Verify the socket unit before activating this rule.')
        if not listener_guard_installed() or not (runner := binary('systemd-run')):
            raise FirewallError('The GTKSnitch listener guard and systemd are required to activate this rule.')
        run_command([runner, '--system', '--quiet', '--collect', f'--unit={service}',
                     '--property=Type=notify', '--property=NotifyAccess=main', '--property=TimeoutStartSec=40s',
                     str(LISTENER_GUARD_COMMAND), '--notify', '--expect-snapshot', rule.listener_snapshot,
                     *guard_arguments(rule)], privileged=True, timeout=45)
    else:
        stop_listener_guard(service)


def listener_guard_service(identifier):
    return f'gtksnitch-listener-{os.getuid()}-{identifier}.service'


def stop_listener_guard(service):
    if not (manager := binary('systemctl')):
        raise FirewallError('systemd is required to stop this listener block.')
    try:
        run_command([manager, '--system', 'stop', '--', service], privileged=True)
    except FirewallError:
        result = run_command([manager, '--system', 'show', '--property=LoadState', '--value', '--', service],
                             allowed=(0, 1))
        if result.stdout.strip() != 'not-found':
            raise


def systemd_socket_listeners(unit):
    from gi.repository import Gio, GLib

    name = 'org.freedesktop.systemd1'
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
        path, = bus.call_sync(name, '/org/freedesktop/systemd1', f'{name}.Manager', 'GetUnit',
                              GLib.Variant('(s)', (unit,)), GLib.VariantType.new('(o)'),
                              Gio.DBusCallFlags.NO_AUTO_START, 1500, None).unpack()
        result = bus.call_sync(name, path, 'org.freedesktop.DBus.Properties', 'Get',
                               GLib.Variant('(ss)', (f'{name}.Socket', 'Listen')), GLib.VariantType.new('(v)'),
                               Gio.DBusCallFlags.NO_AUTO_START, 1500, None)
        listeners = result.get_child_value(0).get_variant()
        if listeners.get_type_string() == 'a(ss)':
            return listeners.unpack()
    except GLib.Error as error:
        raise FirewallError('Could not read the configured listeners from the systemd socket unit.') from error
    raise FirewallError('The systemd socket unit returned an invalid listener list.')


def socket_unit_invocation(cgroup, instance):
    folder = CGROUP_ROOT / cgroup[1:]
    try:
        protected = all(trusted_path(folder / name) for name in ('cgroup.procs', 'cgroup.threads'))
    except OSError:
        protected = False
    if not protected:
        raise FirewallError('Socket-unit rules require a root-managed listener cgroup.')
    systemctl = binary('systemctl')
    if not systemctl:
        raise FirewallError('Install systemd to verify the socket unit.')
    unit = cgroup.rsplit('/', 1)[-1]
    expected = {'Id': unit, 'ActiveState': 'active', 'ControlGroup': cgroup, 'ControlGroupId': str(instance)}
    output = run_command([systemctl, '--system', 'show', *(f'--property={key}' for key in expected),
                          '--property=InvocationID', '--', unit]).stdout
    properties = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
    if any(properties.get(key) != value for key, value in expected.items()):
        raise FirewallError('Systemd could not verify this active socket unit and its listener cgroup.')
    invocation = properties.get('InvocationID', '')
    if not valid_socket_invocation(invocation):
        raise FirewallError('Systemd could not verify the socket unit’s current invocation.')
    return invocation


def verify_socket_unit_listener(cgroup, instance, protocol, port):
    invocation = socket_unit_invocation(cgroup, instance)
    unit = cgroup.rsplit('/', 1)[-1]
    socket_type = 'Stream' if protocol == 'tcp' else 'Datagram'
    bindings = set()
    for configured_type, endpoint in systemd_socket_listeners(unit):
        if configured_type != socket_type:
            continue
        try:
            address, configured_port, interface_bound = listener_endpoint(endpoint)
        except ValueError:
            continue
        if configured_port == port:
            if interface_bound:
                raise FirewallError(INTERFACE_BOUND_LISTENER)
            bindings.add(address)
    return invocation, bindings


def verify_saved_socket_rules(rules):
    for rule in rules:
        if rule.listener_invocation:
            bind_listener_rule(rule)


def bind_listener_rule(rule):
    cgroup = rule.listener_cgroup
    if not cgroup:
        return rule
    instance = listener_instance_id(cgroup)
    if not instance:
        raise FirewallError('The listener cgroup is unavailable. Start the app, service, or socket unit and check its path.')
    socket_unit = cgroup.endswith('.socket')
    invocation = ''
    verified_bindings = set()
    if socket_unit:
        invocation, configured = verify_socket_unit_listener(cgroup, instance, rule.protocol, rule.port)
        if rule.listener_invocation and (invocation != rule.listener_invocation or instance != rule.listener_cgroup_id):
            unit = cgroup.rsplit('/', 1)[-1]
            raise FirewallError(f'The socket unit restarted. Remove and recreate the rule for {unit}.')
    if not (ss := binary('ss')):
        raise FirewallError('Install iproute2 to verify the listener.')
    flags = '-HnlteO' if rule.protocol == 'tcp' else '-HnaueO'
    output = run_command([ss, flags, f'sport = :{rule.port}']).stdout
    listeners = set()
    wildcard_families = set()
    other_bindings = set()
    other_wildcard_families = set()
    other_owners = set()
    uncertain_wildcard = False
    expected_state = 'LISTEN' if rule.protocol == 'tcp' else 'UNCONN'
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        owners = [value.removeprefix('cgroup:') for value in fields[5:] if value.startswith('cgroup:/')]
        if len(owners) != 1:
            raise FirewallError('This port has an unidentified socket owner.')
        try:
            binding, binding_port, interface_bound = listener_endpoint(fields[3])
            if binding_port != rule.port:
                raise ValueError('Unexpected listener port.')
        except ValueError as error:
            raise FirewallError('The listener’s local address could not be verified.') from error
        address = getattr(binding, 'ipv4_mapped', None) or binding
        if owners[0] == cgroup:
            if fields[0] != expected_state:
                continue
            if interface_bound:
                raise FirewallError(INTERFACE_BOUND_LISTENER)
            if socket_unit:
                if binding not in configured:
                    raise FirewallError('The kernel listener does not match a configured listener on this systemd socket unit.')
                verified_bindings.add(binding)
            addresses, wildcards = listeners, wildcard_families
        else:
            other_owners.add(owners[0])
            addresses, wildcards = other_bindings, other_wildcard_families
        if address.is_unspecified:
            wildcards.add(address.version)
            if address.version == 6:
                family_details = {'v6only:0', 'v6only:1'}.intersection(fields)
                if family_details == {'v6only:0'}:
                    wildcards.add(4)
                elif family_details != {'v6only:1'}:
                    uncertain_wildcard = True
        else:
            addresses.add(address)
    has_listener = bool(listeners or wildcard_families)
    if not has_listener and any(owner.endswith('/init.scope') for owner in other_owners):
        raise FirewallError('The kernel reports a systemd manager socket on this port. '
                            'Choose a verified socket-unit cgroup if one is available, or use an incoming port and source rule.')
    if not has_listener or listener_instance_id(cgroup) != instance:
        raise FirewallError('No verified listener for this cgroup, protocol, and local port is running.')
    if socket_unit:
        if verify_socket_unit_listener(cgroup, instance, rule.protocol, rule.port) != (invocation, configured):
            raise FirewallError('The systemd socket unit changed during verification. Check its current listeners and try again.')
        if verified_bindings != configured:
            raise FirewallError('Some configured bindings are missing from this systemd socket unit’s live listeners. '
                                'Check that the unit is listening on all configured addresses for this port and try again.')
    if uncertain_wildcard:
        if other_owners:
            raise FirewallError('Could not rule out an overlapping local binding because a wildcard listener’s IP families could not be verified.')
        raise FirewallError('Could not verify whether this IPv6 wildcard listener also accepts IPv4.')
    if other_owners and (listeners & other_bindings
                         or wildcard_families & other_wildcard_families
                         or any(address.version in wildcard_families for address in other_bindings)
                         or any(address.version in other_wildcard_families for address in listeners)):
        raise FirewallError('Another socket owner has an overlapping local binding for this port.')
    addresses = tuple(str(address) for address in listeners if address.version not in wildcard_families)
    saved = replace(rule, listener_cgroup_id=instance, listener_wildcard=bool(wildcard_families),
                    listener_addresses=addresses, listener_wildcard_families=tuple(sorted(wildcard_families)),
                    listener_invocation=invocation)
    if rule.listener_invocation and saved != rule:
        raise FirewallError('The listener bindings changed. Remove and recreate the rule for the current bindings.')
    require_listener_source_family(saved)
    return saved


def require_listener_source_family(rule):
    if not rule.source_network or not (rule.listener_addresses or rule.listener_wildcard_families):
        return
    version = ip_network(rule.source_network).version
    if (version not in rule.listener_wildcard_families
            and not any(ip_address(address).version == version for address in rule.listener_addresses)):
        raise FirewallError(f'The verified listener has no IPv{version} binding. Choose a source in a supported IP family.')


def nft_account_set(name, scope):
    return name if scope == 'all' else f'{scope}_{name}'


def nft_account_expression(uid, scope):
    if scope == 'user':
        return f'meta skuid {int(uid)} '
    if scope == 'system':
        return f'meta skuid {{ 0-{SYSTEM_UID_MAX}, {DYNAMIC_UID_MIN}-{DYNAMIC_UID_MAX} }} '
    return ''


def nft_commands(uid, rule=None, remove=False, *, enabled=True, organizations=(), outgoing_groups=None):
    table = f'gtksnitch_{int(uid)}'
    lines = [
        f'add table inet {table}',
        f'add chain inet {table} output {{ type filter hook output priority -5; policy accept; }}',
        f'flush chain inet {table} output',
    ]
    outgoing_groups = {} if outgoing_groups is None else outgoing_groups
    # More specific endpoint and account scopes run before broader scopes.
    for proto in ('tcp', 'udp', ''):
        for scope in ('user', 'system', 'all'):
            account = nft_account_expression(uid, scope)
            for action, verdict in (('allow', 'accept'), ('deny', 'drop')):
                for version, field in ((4, 'ip'), (6, 'ip6')):
                    expression = f'{field} daddr'
                    kind = f'ipv{version}_addr'
                    if proto:
                        expression += f' . {proto} dport'
                        kind += ' . inet_service'
                    name = nft_account_set(f'{action}{version}{proto}', scope)
                    lines.append(f'add set inet {table} {name} {{ type {kind}; flags timeout; }}')
                    if enabled:
                        lines.append(f'add rule inet {table} output {account}{expression} @{name} {verdict}')
                    for grouped, elements in outgoing_groups.get((proto, scope, action, version), ()):
                        grouped_set = f'out_{grouped.id}_{version}'
                        flags = 'interval,timeout' if grouped.port_end else 'timeout'
                        lines.append(f'add set inet {table} {grouped_set} {{ type {kind}; flags {flags}; }}')
                        lines.append(f'add element inet {table} {grouped_set} {{ {", ".join(elements)} }}')
                        if enabled:
                            lines.append(f'add rule inet {table} output {account}{expression} @{grouped_set} {verdict}')
    organizations = set(organizations)
    if rule is not None and rule.asn is not None:
        organization = rule.asn, rule.account_scope
        organizations.discard(organization)
        for family in (4, 6):
            name = nft_account_set(f'asn{rule.asn}_{family}', rule.account_scope)
            lines.append(f'destroy set inet {table} {name}')
            if not remove:
                lines.append(nft_asn_set(table, name, family))
                timeout = f' timeout {SECONDS[rule.duration]}s' if rule.duration in SECONDS else ''
                prefixes = [prefix + timeout for prefix in rule.prefixes if (':' in prefix) == (family == 6)]
                if prefixes:
                    lines.append(f'add element inet {table} {name} {{ {", ".join(prefixes)} }}')
        if not remove:
            organizations.add(organization)
    elif rule is not None:
        family = ip_address(rule.address).version
        element = rule.address + (f' . {rule.port}' if rule.port else '')
        name = nft_account_set(f'{rule.action}{family}{rule.protocol}', rule.account_scope)
        lines.append(f'destroy element inet {table} {name} {{ {element} }}')
        if not remove:
            timeout = f' timeout {SECONDS[rule.duration]}s' if rule.duration in SECONDS else ''
            lines.append(f'add element inet {table} {name} {{ {element}{timeout} }}')
    for asn, scope in sorted(organizations, key=lambda item: (-ACCOUNT_SCOPE_RANK[item[1]], item[0])):
        account = nft_account_expression(uid, scope)
        for family, field in ((4, 'ip'), (6, 'ip6')):
            name = nft_account_set(f'asn{asn}_{family}', scope)
            lines.append(nft_asn_set(table, name, family))
            if enabled:
                lines.append(f'add rule inet {table} output {account}{field} daddr @{name} drop')
    return '\n'.join(lines) + '\n'


def nft_asn_set(table, name, family):
    return f'add set inet {table} {name} {{ type ipv{family}_addr; flags interval,timeout; }}'


def nft_outgoing_group(rule):
    return (rule.backend == 'nftables' and rule.direction == 'outgoing'
            and (rule.port_end or ',' in rule.address))


def nft_profile_commands(uid, rules, *, enabled=True, now=None):
    now = time() if now is None else now
    table = f'gtksnitch_{int(uid)}'
    active = [(rule, None if rule.expires_at is None else ceil(rule.expires_at - now))
              for rule in rules if not rule.disabled]
    active = [(rule, seconds) for rule, seconds in active if seconds is None or seconds > 0]
    organizations = {(rule.asn, rule.account_scope) for rule, _ in active if rule.asn is not None}
    outgoing_groups = defaultdict(list)
    for rule, seconds in active:
        if not nft_outgoing_group(rule):
            continue
        timeout = f' timeout {seconds}s' if seconds is not None else ''
        endpoint = f' . {rule.port_text}' if rule.port else ''
        by_family = defaultdict(list)
        for address in rule.addresses:
            by_family[ip_address(address).version].append(address + endpoint + timeout)
        for family, elements in by_family.items():
            outgoing_groups[rule.protocol, rule.account_scope, rule.action, family].append((rule, elements))
    # Replace just GTKSnitch's own table in a single transaction.
    lines = [f'destroy table inet {table}\n', nft_commands(
        uid, enabled=enabled, organizations=organizations, outgoing_groups=outgoing_groups,
    )]
    incoming = sorted(((rule, seconds) for rule, seconds in active if rule.direction == 'incoming'),
                      key=lambda item: rule_priority(item[0]), reverse=True)
    if incoming:
        lines.append(f'add chain inet {table} input {{ type filter hook input priority -5; policy accept; }}\n')
        for rule, seconds in incoming:
            socket_scope = ''
            if rule.listener_cgroup:
                if not rule.listener_cgroup_id:
                    raise ValueError('Verify the listener before applying this rule.')
                socket_scope = (f'socket cgroupv2 level {rule.listener_cgroup.count("/")} '
                                f'{rule.listener_cgroup_id} ')
            name = f'in_{rule.id}'
            timeout = f' timeout {seconds}s' if seconds is not None else ''
            flags = 'interval,timeout' if rule.port_end else 'timeout'
            lines.append(f'add set inet {table} {name} {{ type inet_service; flags {flags}; }}\n')
            lines.append(f'add element inet {table} {name} {{ {rule.port_text}{timeout} }}\n')
            if enabled:
                network = rule.source_network
                field = 'ip6' if ':' in network else 'ip'
                source = f'{field} saddr {network} ' if network else ''
                interface = f'iifname "{rule.local_interface}" ' if rule.local_interface else ''
                verdict = 'accept' if rule.action == 'allow' else 'drop'
                bindings = [('', rule.listener_wildcard)]
                if rule.local_address:
                    family = 'ip6' if ':' in rule.local_address else 'ip'
                    bindings = [(f'{family} daddr {rule.local_address} ', False)]
                elif rule.listener_addresses or rule.listener_wildcard_families:
                    bindings = []
                    for family, version in (('ip', 4), ('ip6', 6)):
                        if network and field != family:
                            continue
                        if version in rule.listener_wildcard_families:
                            bindings.append((f'meta nfproto ipv{version} ', True))
                            continue
                        addresses = [address for address in rule.listener_addresses if ip_address(address).version == version]
                        if addresses:
                            bindings.append((f'{family} daddr {{ {", ".join(addresses)} }} ', False))
                for destination, wildcard in bindings:
                    address_scope = 'socket wildcard 0 ' if socket_scope and not wildcard else ''
                    lines.append(f'add rule inet {table} input ct direction original {interface}{source}{destination}'
                                 f'{rule.protocol} dport @{name} {address_scope}{socket_scope}{verdict}\n')
    for rule, seconds in active:
        if rule.direction == 'incoming' or nft_outgoing_group(rule):
            continue
        timeout = f' timeout {seconds}s' if seconds is not None else ''
        if rule.asn is not None:
            for family in (4, 6):
                prefixes = [prefix + timeout for prefix in rule.prefixes if (':' in prefix) == (family == 6)]
                if prefixes:
                    name = nft_account_set(f'asn{rule.asn}_{family}', rule.account_scope)
                    lines.append(f'add element inet {table} {name} {{ {", ".join(prefixes)} }}\n')
        else:
            family = ip_address(rule.address).version
            element = rule.address + (f' . {rule.port}' if rule.port else '')
            name = nft_account_set(f'{rule.action}{family}{rule.protocol}', rule.account_scope)
            lines.append(f'add element inet {table} {name} {{ {element}{timeout} }}\n')
    return ''.join(lines)


def update_nft(rule=None, remove=False, *, enabled=True, organizations=()):
    run_nft(nft_commands(os.getuid(), rule, remove, enabled=enabled, organizations=organizations))


def run_nft(script):
    if not (nft := binary('nft')):
        raise FirewallError('nftables is unavailable.')
    run_command([nft, '-f', '-'], script=script, privileged=True)


def firewalld_policies():
    if not (cmd := binary('firewall-cmd')):
        return ()
    try:
        policies = run_command([cmd, '--get-active-policies'], timeout=3).stdout.splitlines()
        eligible = []
        for line in policies:
            # Indented rows are the policy's ingress and egress zones.
            if not line or line[0].isspace():
                continue
            name = line.split()[0]
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name):
                continue
            base = [cmd, f'--policy={name}']
            if (run_command([*base, '--list-ingress-zones'], timeout=3).stdout.split() == ['HOST']
                    and run_command([*base, '--list-egress-zones'], timeout=3).stdout.split() == ['ANY']):
                eligible.append(name)
        return tuple(eligible)
    except FirewallError:
        return ()


def rich_rule(rule, address=None):
    address = rule.address if address is None else address
    version = ip_address(address).version
    port = f' port port="{rule.port_text}" protocol="{rule.protocol}"' if rule.port else ''
    priority = f' priority="{rule.priority}"' if rule.priority else ''
    verdict = 'accept' if rule.action == 'allow' else 'drop'
    return f'rule family="ipv{version}"{priority} destination address="{address}"{port} {verdict}'


def update_firewalld(rule, remove, *, seconds=None):
    if rule.policy not in firewalld_policies():
        raise FirewallError('Select an active firewalld policy from HOST to ANY.')
    base = [binary('firewall-cmd'), f'--policy={rule.policy}']
    operation = 'remove' if remove else 'add'
    inverse = 'add' if remove else 'remove'
    targets = ([*base, '--permanent'], base) if rule.duration == 'always' else (base,)
    planned = [(target, rich_rule(rule, address)) for address in rule.addresses for target in targets]
    if not remove or len(rule.addresses) > 1:
        changes = []
        for target, item in planned:
            present = run_command([*target, f'--query-rich-rule={item}'], allowed=(0, 1)).returncode == 0
            if present and not remove:
                raise FirewallError('An identical rule already exists in this policy.')
            if present == remove:
                changes.append((target, item))
        planned = changes
    deadline = None
    if rule.duration in SECONDS:
        deadline = rule.expires_at if remove and rule.created else time() + (
            SECONDS[rule.duration] if seconds is None else seconds
        )

    def change(target, item, action):
        args = [*target]
        if action == 'add' and deadline is not None:
            remaining = ceil(deadline - time())
            if remaining <= 0:
                raise FirewallError('The rule expired while firewalld was applying it.')
            args.append(f'--timeout={remaining}')
        run_command([*args, f'--{action}-rich-rule={item}'], timeout=120)

    completed = []
    try:
        for target, item in planned:
            change(target, item, operation)
            completed.append((target, item))
    except (FirewallError, OSError) as error:
        rollback_errors = []
        for target, item in reversed(completed):
            if deadline is not None and time() >= deadline:
                break
            try:
                change(target, item, inverse)
            except (FirewallError, OSError) as failure:
                rollback_errors.append(str(failure))
        if rollback_errors:
            raise FirewallError(f'{error}\nFirewalld could not restore a destination. {rollback_errors[0]}') from error
        raise


def opensnitch_rule_name(rule):
    # OpenSnitch stops at the first matching deny or priority rule in name order.
    return f"{'gtksnitch-0-priority-' if rule.priority else 'gtksnitch-'}{rule.id}"


def readable_rule_records(text):
    """Read whole rules from the start of a saved policy that is not valid JSON."""
    records = []
    if start := re.search(r'"rules":\s*\[', text):
        decoder, separator, position = json.JSONDecoder(), re.compile(r'[\s,]*'), start.end()
        try:
            while True:
                record, position = decoder.raw_decode(text, separator.match(text, position).end())
                records.append(record)
        except (ValueError, RecursionError):
            pass
    return records


def salvage_policy(text):
    """Return the valid parts of a damaged policy and the backends that may hold rules missing from it."""
    everywhere = set(SUPPORTED_DURATIONS)
    incomplete = set()
    try:
        records = json.loads(text)
    except (ValueError, RecursionError):
        records = None
    if isinstance(records, list):
        records = {'enabled': True, 'rules': records}
    if not isinstance(records, dict) or not isinstance(records.get('rules'), list):
        paused = re.match(r'\s*\{\s*"enabled":\s*false', text)
        records = {'enabled': not paused, 'rules': readable_rule_records(text)}
        incomplete |= everywhere
    valid = {'enabled': records.get('enabled') is not False, 'rules': []}

    def keep(name):
        if name not in records:
            return True
        try:
            FirewallRules.decode_policy({**valid, name: records[name]})
        except DAMAGED_POLICY_ERRORS:
            return False
        valid[name] = records[name]
        return True

    # Without the profiles, groups and active profile, there is no telling which rules are in force.
    kept = [keep(name) for name in ('profiles', 'active_profile', 'rule_groups')]
    if not all(kept):
        incomplete |= everywhere
    profiles = valid['profiles'] = dict(valid.get('profiles', {}))
    groups = valid['rule_groups'] = dict(valid.get('rule_groups', {}))
    identifiers = set()
    for record in records['rules']:
        try:
            rule = Rule(**record)
            if not rule.id or rule.id in identifiers or rule.verify_executable and not rule.executable_sha256:
                raise ValueError('Invalid rule')
        except DAMAGED_POLICY_ERRORS:
            backend = record.get('backend') if isinstance(record, dict) else None
            incomplete |= {backend} if isinstance(backend, str) and backend in everywhere else everywhere
            continue
        identifiers.add(rule.id)
        valid['rules'].append(record)
        if rule.profile and rule.profile not in profiles:
            profiles[rule.profile] = f'Recovered {rule.profile}'
            incomplete |= everywhere
        if rule.group and rule.group not in groups:
            groups[rule.group] = {'name': f'Recovered {rule.group}'}
            incomplete |= everywhere
    for name in ('wifi', 'profile_modes', 'pause_until', 'insights_undo', 'insights_undo_history', 'expired_rules',
                 'rule_subscriptions', 'blocklist_exclusions'):
        keep(name)
    return FirewallRules.decode_policy(valid), incomplete


class FirewallRules(RuleTransfer, RuleSubscriptions):
    def __init__(self, opensnitch=None, path=None):
        root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
        self.path = Path(path) if path else root / 'gtksnitch' / 'firewall-rules.json'
        self.app_hash_watches = AppHashWatches(self.path.with_name('app-hash-watches.json'))
        self.opensnitch = opensnitch
        self.profile_dns = None
        if opensnitch is not None:
            opensnitch.match_ask = self.match_ask
            opensnitch.match_identity = self.match_identity
            opensnitch.match_lifetime = self.match_lifetime
            opensnitch.record_rule_notifications = self.record_rule_notifications
        self.policy_cache = None
        self.rule_notifications = RuleNotifications()
        self.is_root = os.geteuid() == 0
        self.boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if opensnitch is not None:
            opensnitch.watch_connection(self.restore_timed_rules)

    def restore_timed_rules(self, present):
        # OpenSnitch keeps rules with an expiry only in memory, so a daemon restart drops them.
        try:
            with self.transaction(editing=()):
                state = self.read_policy()
                if not state.enabled:
                    return
                for rule in state.profile_rules:
                    if (rule.backend == 'opensnitch' and rule.expires_at is not None and not rule.handled_locally
                            and opensnitch_rule_name(rule) not in present):
                        self.set_rule_enabled(rule, True)
        except (FirewallError, OSError) as error:
            getLogger(__name__).warning('Could not restore timed OpenSnitch rules: %s', error)

    @contextmanager
    def transaction(self, *, editing=('rules',)):
        # The native app and Flatpak helper can both write the same firewall state.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.path.with_suffix('.lock').open('a') as lock_file:
            flock(lock_file, LOCK_EX)
            managed_controls.require_editing(*editing)
            yield

    def list_rules(self):
        return self.read_state()[1]

    def read_state_with_usage(self):
        state, last_used = self.read_policy_with_usage()
        return state.enabled, list(state.rules), last_used

    def read_policy_with_usage(self):
        state = replace(self.read_policy(), management=managed_controls.read_managed_controls())
        activity, counts = self.opensnitch.rule_usage.snapshot() if self.opensnitch is not None else ({}, {})
        last_used = {rule.id: activity[rule.id] for rule in state.rules
                     if rule.backend == 'opensnitch' and rule.id in activity}
        recorded = {rule.id: counts[rule.id] for rule in state.rules
                    if rule.id in last_used and rule.id in counts and not rule.blocklist
                    and rule.action not in MONITOR_RULE_ACTIONS}
        return replace(state, recorded_match_counts=recorded), last_used

    def record_rule_notifications(self, events):
        try:
            state = self.read_policy()
        except FirewallError:
            return
        if state.enabled or state.pause_until:
            rules = tuple(rule for rule in state.profile_rules if rule.action == 'notify')
            if rules:
                self.rule_notifications.record(events, rules)

    def take_rule_notifications(self):
        return self.rule_notifications.take()

    def poll_connection_prompt(self):
        return self.poll_connection_mode('alert')

    def match_ask(self, request):
        return self.match_prompt_rule(request, lambda rule: rule.action == 'ask')

    def match_identity(self, request, *, verification_budget=None):
        policy = self.read_policy()
        if not policy.enabled or not request.executable:
            return None
        uid, executable = os.getuid(), request.executable
        rules = tuple(rule for rule in policy.profile_rules if rule.verify_executable or rule.app_identity)
        matches = list(self.prompt_matches(request, rules, (executable,)))
        delegated = tuple(rule for rule in rules if rule.executable != executable and (
            rule.flatpak_helpers and executable.startswith('/app/') or
            rule.arch_helpers and arch_package.package_executable(executable)
        ))
        helper_matches = tuple(self.prompt_matches(request, delegated, {rule.executable for rule in delegated}))
        flatpak_matches = [rule for rule in helper_matches if rule.flatpak_helpers]
        if flatpak_matches or any(rule.flatpak_publisher for rule in matches):
            app = flatpak_publisher.claimed_app_id(request.pid, uid)
            if app:
                matches = [rule for rule in matches if not rule.flatpak_publisher or rule.app_identity == app]
                eligible = [rule for rule in flatpak_matches if rule.app_identity == app]
                if eligible and executable in flatpak_publisher.registered_helpers(app):
                    matches.extend(eligible)
        matches.extend(rule for rule in helper_matches if rule.arch_helpers and arch_package.helper_candidate(
            rule.app_identity, rule.executable, executable, request.pid, uid,
        ))
        moved = tuple(rule for rule in rules if rule.app_identity and not (rule.flatpak_publisher or rule.arch_package)
                      and rule.executable != executable)
        candidates = tuple(self.prompt_matches(request, moved, {rule.executable for rule in moved}))
        if candidates:
            check_verification_budget(verification_budget)
            identifiers = stable_app_identity.running_app_ids(
                executable, request.pid, uid, eligible={rule.app_identity for rule in candidates},
                verification_budget=verification_budget,
            )
            # An interrupted fingerprint is inconclusive, so do not use the unmatched-request policy.
            check_verification_budget(verification_budget)
            matches.extend(rule for rule in candidates if rule.app_identity in identifiers)
        return max(matches, key=rule_priority, default=None)

    def match_lifetime(self, request):
        # read_policy verifies the saved instance before matching the requesting PID.
        policy = self.read_policy()

        def applies(rule):
            if rule.duration == 'logout':
                # A login that cannot be checked right now keeps blocking but grants nothing.
                return rule.action == 'deny' or rule.id not in policy.unchecked_rules
            return rule.duration == 'app-exit' and rule.lifetime_anchor.partition(':')[0] == str(request.pid)

        return self.match_prompt_rule(request, applies, policy=policy)

    @staticmethod
    def app_hash_authorization(*, revoke=False, replace_old=False):
        if not approver_installed():
            return [], 'Install the GTKSnitch app hash approver on the host to change approved hashes.'
        if revoke or replace_old:
            operation = 'replacement' if replace_old else 'revocation'
            try:
                probe = subprocess.run([str(APP_HASH_APPROVER), f'--supports-{operation}'],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                return [], 'Could not check the host app hash approver.'
            if probe.returncode:
                return [], f'Update the GTKSnitch app hash approver on the host for hash {operation}.'
        if os.geteuid() == 0:
            return [str(APP_HASH_APPROVER)], ''
        if pkexec := binary('pkexec'):
            return [pkexec, '--disable-internal-agent', str(APP_HASH_APPROVER)], ''
        return [], 'Install Polkit (pkexec) on the host to authorize hash changes.'

    @staticmethod
    def registered_app_hashes(identifier):
        managed_controls.require_editing('rules')
        if not valid_app_identity(identifier):
            raise ValueError('Enter a valid managed app ID.')
        registered = stable_app_identity.read_app_identities().get(identifier)
        if registered is None:
            raise FirewallError('This managed app ID is not registered in the administrator catalogue.')
        return registered

    @staticmethod
    def reference_executable_hash(executable):
        if not executable.startswith('/') or len(executable) > 4096 or not executable.isprintable():
            raise ValueError('Enter an absolute executable path.')
        return executable_digest(executable)

    def review_app_hash(self, identifier, executable, *, watch=None):
        registered = self.registered_app_hashes(identifier)
        digest = self.reference_executable_hash(executable)
        if watch is None:
            try:
                watch = self.app_hash_watches.read().get(identifier)
            except (OSError, ValueError):
                pass  # The watch history is optional for a manual review.
        previous = watch.last_approved if watch is not None and watch.executable == executable else ''
        if previous == digest or previous not in registered:
            previous = ''
        alternatives = registered - {digest}
        reference = next(iter(alternatives)) if not previous and len(alternatives) == 1 else ''
        _, error = self.app_hash_authorization()
        replacement_error = error
        if not error and digest not in registered and (previous or reference):
            _, replacement_error = self.app_hash_authorization(replace_old=True)
        return {'sha256': digest, 'approved': digest in registered, 'authorization_error': error,
                'previous_sha256': previous, 'reference_sha256': reference, 'replacement_error': replacement_error}

    def review_watched_app_hash(self, identifier):
        watch = self.app_hash_watches.read().get(identifier)
        if watch is None:
            raise FirewallError('This app ID no longer has a hash watch.')
        return {'executable': watch.executable, **self.review_app_hash(identifier, watch.executable, watch=watch)}

    def list_app_hashes(self, identifier, executable):
        registered = self.registered_app_hashes(identifier)
        try:
            current = self.reference_executable_hash(executable) if executable else ''
        except (OSError, ValueError):
            current = ''
        _, error = self.app_hash_authorization(revoke=True)
        watch_path = watch_error = ''
        try:
            watch = self.app_hash_watches.read().get(identifier)
            if watch is not None:
                watch_path = watch.executable
        except (OSError, ValueError) as failure:
            watch_error = str(failure)
        return {'hashes': sorted(registered), 'current_sha256': current, 'authorization_error': error,
                'watch_path': watch_path, 'watch_error': watch_error}

    def set_app_hash_watch(self, identifier, executable, enabled):
        managed_controls.require_editing('settings')
        return self.app_hash_watches.configure(identifier, executable, enabled)

    def approve_app_hash(self, identifier, executable, expected_digest, old_digest=''):
        registered = self.registered_app_hashes(identifier)
        if self.reference_executable_hash(executable) != expected_digest:
            raise FirewallError('The executable changed. Review its new hash before approving it.')
        if old_digest:
            if not SHA256.fullmatch(old_digest) or old_digest == expected_digest:
                raise ValueError('Choose a different, valid SHA-256 hash to revoke.')
            if old_digest not in registered and expected_digest not in registered:
                raise FirewallError('The old hash is no longer approved. Review the executable hash again.')
            if old_digest in registered:
                return self.change_approved_app_hash(identifier, expected_digest, old_digest=old_digest)
        if expected_digest in registered:
            return True
        return self.change_approved_app_hash(identifier, expected_digest)

    def revoke_app_hash(self, identifier, digest):
        registered = self.registered_app_hashes(identifier)
        if not SHA256.fullmatch(digest):
            raise ValueError('Enter a valid SHA-256 hash to revoke.')
        if digest not in registered:
            return True
        return self.change_approved_app_hash(identifier, digest, revoke=True)

    def change_approved_app_hash(self, identifier, digest, *, revoke=False, old_digest=''):
        command, error = self.app_hash_authorization(revoke=revoke, replace_old=bool(old_digest))
        if error:
            raise FirewallError(error)
        if old_digest:
            arguments = 'replace', identifier, digest, old_digest
        else:
            arguments = ('revoke', identifier, digest) if revoke else (identifier, digest)
        result = run_command([*command, *arguments], timeout=120, allowed=(0, 126, 127))
        if result.returncode == 127:
            raise FirewallError('Administrator authorization was unavailable or denied.')
        return result.returncode == 0

    def match_prompt_rule(self, request, predicate, *, policy=None):
        policy = policy or self.read_policy()
        if not policy.enabled:
            return None
        rules = tuple(rule for rule in policy.profile_rules if predicate(rule))
        programs = (request.executable,) if request.executable else ()
        return max(self.prompt_matches(request, rules, programs), key=rule_priority, default=None)

    @staticmethod
    def prompt_matches(request, rules, programs):
        if not rules:
            return ()
        return RuleMatcher(rules).endpoint_matches(
            request.address, request.port, request.protocol, programs,
            observed=normalized_host(request.hostname), pid=request.pid,
        )

    def poll_connection_mode(self, mode):
        controls = managed_controls.read_managed_controls()
        if controls.mode_locked:
            mode = controls.connection_mode
        if self.opensnitch is not None and self.opensnitch.available():
            policy = self.read_policy()
            if policy.enabled:
                prompts = self.opensnitch.prompts.poll_all(mode)
                if controls.rules_locked:
                    prompts = [{**prompt, 'managed_once': True} for prompt in prompts]
                return {'available': True, 'prompt': prompts[0] if prompts else None, 'prompts': prompts,
                        'profiles': policy.profiles, 'active_profile': policy.active_profile}
        if self.opensnitch is not None:
            self.opensnitch.prompts.stop()
        return {'available': False, 'prompt': None, 'prompts': []}

    def answer_connection_prompt(self, identifier, action, duration, scope='endpoint', profile=''):
        if duration != 'once':
            managed_controls.require_editing('rules')
        if self.opensnitch is None or not self.opensnitch.available() or not self.read_state()[0]:
            return 'expired'
        saved = []
        result = self.opensnitch.prompts.answer(
            identifier, action, duration, lambda rule: saved.append(self.change(rule)), scope=scope, profile=profile,
            save_ask_answer=lambda request, rule: saved.append(self.save_ask_answer(request, rule)),
        )
        for rule in saved:
            self.answer_covered_prompts(rule)
        return result

    def answer_covered_prompts(self, saved):
        policy = self.read_policy()
        if not policy.enabled or saved.id not in {rule.id for rule in policy.profile_rules}:
            return

        def matches(request):
            programs = (request.executable,) if request.executable else ()
            return not request.needs_hostname_review(saved) and any(self.prompt_matches(request, (saved,), programs))

        self.opensnitch.prompts.answer_covered(matches, saved.action)

    def save_ask_answer(self, request, decision):
        with self.transaction():
            ask = self.match_ask(request)
            if ask is None or ask.id != request.ask_rule_id:
                raise FirewallError('The Ask rule changed or is no longer active. Try the connection again.')
            return self._change(replace(decision, profile=ask.profile, group=ask.group), False)

    def available_backends(self):
        backends = []
        if self.opensnitch is not None and self.opensnitch.available():
            backends.append(('opensnitch', ''))
        backends.extend(('firewalld', policy) for policy in firewalld_policies())
        if binary('nft') and (binary('pkexec') or self.is_root):
            backends.append(('nftables', ''))
        if (listener_guard_installed() and binary('systemd-run') and binary('systemctl')
                and (binary('pkexec') or self.is_root)):
            backends.append(('listener-guard', ''))
        return backends

    def read_state(self):
        state = self.read_policy()
        return state.enabled, list(state.rules)

    def load_policy(self):
        with self.path.open(encoding='utf-8') as saved:
            info = os.fstat(saved.fileno())
            version = info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
            cached = self.policy_cache
            if cached is not None and cached[0] == version:
                return cached[1]
            state = self.decode_policy(json.load(saved))
        # Another write within the clock's resolution could leave the same timestamps.
        settled = time_ns() - max(info.st_mtime_ns, info.st_ctime_ns) > POLICY_CACHE_SETTLE_NS
        self.policy_cache = (version, state) if settled else None
        return state

    def read_policy(self):
        try:
            state = self.load_policy()
        except FileNotFoundError:
            return FirewallState()
        except DAMAGED_POLICY_ERRORS as error:
            raise DamagedPolicyError(f'Could not read GTKSnitch rules: {error}') from error
        except OSError as error:
            raise FirewallError(f'Could not read GTKSnitch rules: {error}') from error
        reasons, unchecked = self.expiry_reasons(state.rules)
        expired = {entry.id: entry for entry in state.expired_rules}
        expired.update((rule.id, ExpiredRule.from_rule(rule, state.profiles, reasons[rule.id]))
                       for rule in state.rules if rule.id in reasons)
        archive = sorted(expired.values(), key=lambda rule: rule.sort_key, reverse=True)[:MAX_EXPIRED_RULES]
        return replace(state, rules=tuple(rule for rule in state.rules if rule.id not in reasons),
                       expired_rules=tuple(archive), unchecked_rules=unchecked)

    def expiry_reasons(self, rules):
        """Return why rules have ended, by rule ID, and the IDs of rules whose login could not be checked."""
        now = time()
        reasons = {}
        unchecked = set()
        lifetime_checks = {}
        listener_instances = {}
        for rule in rules:
            reason = ''
            if rule.duration != 'always' and rule.boot != self.boot_id:
                reason = 'boot'
            elif rule.expires_at is not None and now >= rule.expires_at:
                reason = 'timer'
            elif rule.lifetime_anchor:
                key = (rule.duration, rule.lifetime_anchor, rule.executable if rule.duration == 'app-exit' else '')
                if key not in lifetime_checks:
                    lifetime_checks[key] = self.lifetime_is_active(rule)
                if lifetime_checks[key] is None:
                    unchecked.add(rule.id)
                elif not lifetime_checks[key]:
                    reason = 'process' if rule.duration == 'app-exit' else 'session'
            elif rule.listener_cgroup:
                if rule.listener_cgroup not in listener_instances:
                    listener_instances[rule.listener_cgroup] = listener_instance_id(rule.listener_cgroup)
                if not rule.listener_cgroup_id or listener_instances[rule.listener_cgroup] != rule.listener_cgroup_id:
                    reason = 'listener'
            if reason:
                reasons[rule.id] = reason
        return reasons, frozenset(unchecked)

    @staticmethod
    def lifetime_is_active(rule):
        """Return whether the rule's process or login is still open, or None if that could not be checked."""
        uid = os.getuid()
        owner, _, _ = rule.lifetime_anchor.partition(':')
        try:
            actual = (process_anchor(int(owner), rule.executable, uid) if rule.duration == 'app-exit'
                      else session_anchor(uid, owner))
        except SessionCheckError:
            return None
        return actual == rule.lifetime_anchor

    @classmethod
    def require_live_lifetime(cls, rule):
        active = cls.lifetime_is_active(rule) if rule.lifetime_anchor else True
        if active is None:
            raise FirewallError('The login session for this decision could not be checked. Try again.')
        if not active:
            raise FirewallError('The process or login session for this decision is no longer available.')

    @staticmethod
    def decode_policy(records):
        # Older releases stored only the rule list.
        expired = []
        subscriptions = {}
        exclusions = []
        if isinstance(records, list):
            enabled, entries, profiles, active = True, records, {}, ''
            wifi = WifiProfileSettings()
            undo_history = []
            groups, modes = {}, {}
            pause_until = 0
        elif isinstance(records, dict):
            enabled, entries = records.get('enabled'), records.get('rules')
            profiles, active = records.get('profiles', {}), records.get('active_profile', '')
            wifi = WifiProfileSettings(**records.get('wifi', {}))
            previous_undo = records.get('insights_undo')
            undo_history = records.get('insights_undo_history', [previous_undo] if previous_undo else [])
            groups = records.get('rule_groups', {})
            modes = records.get('profile_modes', {})
            pause_until = records.get('pause_until', 0)
            expired = records.get('expired_rules', [])
            subscriptions = records.get('rule_subscriptions', {})
            exclusions = records.get('blocklist_exclusions', [])
        else:
            raise ValueError('Invalid rule history')
        if type(enabled) is not bool or not isinstance(entries, list):
            raise ValueError('Invalid rule history')
        if (type(pause_until) not in (int, float) or not 0 <= pause_until < MAX_RULE_TIMESTAMP
                or pause_until and enabled):
            raise ValueError('Invalid timed firewall pause.')
        if (not isinstance(profiles, dict) or
                any(not PROFILE_ID.fullmatch(key) or profile_name(name) != name for key, name in profiles.items())
                or len({name.casefold() for name in profiles.values()}) != len(profiles)):
            raise ValueError('Invalid firewall profiles')
        FirewallRules.require_profile(profiles, active)
        if not isinstance(groups, dict) or any(not isinstance(value, dict) for value in groups.values()):
            raise ValueError('Invalid rule groups.')
        groups = {key: RuleGroup(**value) for key, value in groups.items()}
        if any(not PROFILE_ID.fullmatch(key) or profile_name(group.name) != group.name or type(group.enabled) is not bool
               for key, group in groups.items()):
            raise ValueError('Invalid rule groups.')
        if (not isinstance(modes, dict) or any(key not in profiles or not isinstance(mode, str)
                                                or mode not in CONNECTION_MODES for key, mode in modes.items())):
            raise ValueError('Invalid profile connection modes.')
        wifi.validate(profiles)
        rules = tuple(Rule(**record) for record in entries)
        if any(rule.verify_executable and not rule.executable_sha256 for rule in rules):
            raise ValueError('A verified rule is missing its executable SHA-256.')
        if (len({rule.id for rule in rules}) != len(rules)
                or any(not rule.id or (rule.profile and rule.profile not in profiles)
                       or (rule.group and rule.group not in groups) for rule in rules)):
            raise ValueError('Invalid rule identifier or profile')
        history = FirewallRules.decode_removals(undo_history)
        archive = FirewallRules.decode_expired_rules(expired)
        subscriptions = decode_rule_subscriptions(subscriptions, groups)
        if (not isinstance(exclusions, list) or len(exclusions) > MAX_BLOCKLIST_DOMAINS
                or any(not isinstance(host, str) or not host or normalized_host(host) != host for host in exclusions)):
            raise ValueError('Invalid blocklist hostname exclusions.')
        return FirewallState(enabled, rules, profiles, active, wifi, history, groups, modes, pause_until, archive,
                             subscriptions, blocklist_exclusions=frozenset(exclusions))

    @staticmethod
    def decode_expired_rules(records):
        # Review metadata is optional and must not prevent loading enforceable rules.
        expired = {}
        if isinstance(records, list):
            for record in records[:MAX_EXPIRED_RULES]:
                try:
                    entry = ExpiredRule(**record)
                except (TypeError, ValueError):
                    continue
                expired[entry.id] = entry
        return tuple(sorted(expired.values(), key=lambda rule: rule.sort_key, reverse=True))

    @staticmethod
    def decode_removals(undo_history):
        if not isinstance(undo_history, list):
            raise ValueError('Invalid Rule Insights undo history.')
        history = []
        identifiers = set()
        for index, batch in enumerate(undo_history):
            if isinstance(batch, list):
                # Older entries have no recorded date. Derive a stable ID so they can be selected before the next write.
                key = sha256(json.dumps((index, batch), sort_keys=True).encode('utf-8')).hexdigest()[:32]
                removed_at, records = None, batch
            elif isinstance(batch, dict):
                key, removed_at, records = batch.get('id'), batch.get('removed_at'), batch.get('rules')
            else:
                raise ValueError('Invalid Rule Insights undo history.')
            if (not isinstance(key, str) or not PROFILE_ID.fullmatch(key) or key in identifiers
                    or not isinstance(records, list) or not records
                    or (removed_at is not None and (type(removed_at) not in (int, float)
                                                    or not 0 <= removed_at < MAX_RULE_TIMESTAMP))):
                raise ValueError('Invalid Rule Insights undo history.')
            rules = tuple(Rule(**record) for record in records)
            if len({rule.id for rule in rules}) != len(rules) or any(not rule.id or rule.blocklist for rule in rules):
                raise ValueError('Invalid Rule Insights undo history.')
            identifiers.add(key)
            history.append(RuleRemoval(key, removed_at, rules))
        return tuple(history)

    @staticmethod
    def require_profile(profiles, identifier):
        if not isinstance(identifier, str) or (identifier and identifier not in profiles):
            raise ValueError('That firewall profile is unavailable.')

    def create_profile(self, name):
        return self.save_profile_name(uuid4().hex, name, creating=True)

    def rename_profile(self, identifier, name):
        return self.save_profile_name(identifier, name)

    def save_profile_name(self, identifier, name, *, creating=False):
        name = profile_name(name)
        with self.transaction():
            state = self.read_policy()
            if not creating and (not identifier or identifier not in state.profiles):
                raise ValueError('Choose a named firewall profile.')
            if any(key != identifier and value.casefold() == name.casefold()
                   for key, value in state.profiles.items()):
                raise ValueError('A profile already has this name.')
            with self.stage_state(replace(state, profiles={**state.profiles, identifier: name})):
                pass
        return identifier

    def delete_profile(self, identifier):
        with self.transaction():
            state = self.read_policy()
            if not identifier or identifier not in state.profiles:
                raise ValueError('Choose a named firewall profile.')
            if any(rule.profile == identifier for rule in state.rules):
                raise FirewallError('Move or remove this profile’s rules before deleting it.')
            profiles = {key: name for key, name in state.profiles.items() if key != identifier}
            active = '' if state.active_profile == identifier else state.active_profile
            wifi = replace(state.wifi, fallback='' if state.wifi.fallback == identifier else state.wifi.fallback,
                           bindings={key: value for key, value in state.wifi.bindings.items() if value != identifier})
            modes = {key: mode for key, mode in state.profile_modes.items() if key != identifier}
            with self.stage_state(replace(state, profiles=profiles, active_profile=active, wifi=wifi, profile_modes=modes)):
                pass
        if active != state.active_profile:
            self.sync_profile_dns(authenticated=True)
        return active

    def set_active_profile(self, identifier):
        with self.transaction():
            state = self.read_policy()
            self.require_profile(state.profiles, identifier)
            if identifier != state.active_profile:
                self.transition_profile(state, replace(state, active_profile=identifier))
        self.sync_profile_dns(authenticated=True)
        return identifier

    def sync_profile_dns(self, *, authenticated=False):
        if self.profile_dns is None:
            return
        try:
            self.profile_dns.sync_profile_dns(authenticated=authenticated)
        except (OSError, ValueError, TypeError) as error:
            getLogger(__name__).warning('Could not apply DNS for the active profile: %s', error)

    def set_profile_mode(self, identifier, mode):
        if not isinstance(mode, str) or (mode and mode not in CONNECTION_MODES):
            raise ValueError('Choose a valid connection mode.')
        with self.transaction(editing=('rules', 'settings')):
            state = self.read_policy()
            if not identifier or identifier not in state.profiles:
                raise ValueError('Choose a named firewall profile.')
            modes = {key: value for key, value in state.profile_modes.items() if key != identifier}
            if mode:
                modes[identifier] = mode
            with self.stage_state(replace(state, profile_modes=modes)):
                pass

    def configure_rule_group(self, identifier, name, enabled):
        if type(enabled) is not bool or not isinstance(identifier, str) or not isinstance(name, str):
            raise ValueError('Choose valid rule group settings.')
        with self.transaction():
            state = self.read_policy()
            groups = dict(state.rule_groups)
            if identifier and identifier not in groups:
                raise ValueError('This rule group is unavailable.')
            if not name and identifier:
                if identifier in state.rule_subscriptions:
                    raise FirewallError('Stop following this group before deleting it.')
                if any(rule.group == identifier for rule in state.rules):
                    raise FirewallError('Move the rules out of this group before deleting it.')
                del groups[identifier]
            else:
                name = profile_name(name)
                if any(key != identifier and group.name.casefold() == name.casefold()
                       for key, group in groups.items()):
                    raise ValueError('A rule group already has this name.')
                identifier = identifier or uuid4().hex
                groups[identifier] = RuleGroup(name, enabled)
            self.transition_profile(state, replace(state, rule_groups=groups))
        return identifier

    @property
    def damaged_policy_path(self):
        return self.path.with_name('firewall-rules-damaged.json')

    def read_replaceable_policy(self):
        """Read the policy for a change that replaces every rule, recovering what a damaged file still holds."""
        try:
            return self.read_policy()
        except DamagedPolicyError:
            state, incomplete = salvage_policy(self.path.read_bytes().decode('utf-8', 'replace'))
        # The damaged file stays in place until every untracked rule is gone, so a failure can be retried.
        with self.stage_state(state):
            self.remove_untracked_rules(state, incomplete)
            copyfile(self.path, self.damaged_policy_path)
            self.damaged_policy_path.chmod(0o600)
        return self.read_policy()

    def remove_untracked_rules(self, state, backends):
        ended, _ = self.expiry_reasons(state.rules)
        active = [rule for rule in state.profile_rules
                  if rule.id not in ended and (state.enabled or not rule.profile)]
        if 'opensnitch' in backends and self.opensnitch is not None:
            if self.opensnitch.available():
                self.opensnitch.remove_unlisted({opensnitch_rule_name(rule) for rule in active
                                                 if rule.backend == 'opensnitch' and not rule.handled_locally})
            elif binary('opensnitchd'):
                raise FirewallError('The saved rules are damaged. Connect the OpenSnitch daemon to GTKSnitch, '
                                    'then try again so its rules can be found.')
        if 'listener-guard' in backends and (systemctl := binary('systemctl')):
            prefix = listener_guard_service('')
            units = run_command([systemctl, '--system', 'list-units', '--all', '--plain', '--no-legend',
                                 f'{prefix.removesuffix(".service")}*']).stdout
            tracked = {listener_guard_service(rule.id) for rule in active if rule.listener_unit}
            for service in (line.split()[0] for line in units.splitlines() if line.strip()):
                if service not in tracked:
                    stop_listener_guard(service)
        if 'nftables' in backends and binary('nft') and (binary('pkexec') or self.is_root):
            if any(rule.backend == 'nftables' for rule in active):
                self.replace_nft_profile(active, enabled=state.enabled)
            else:
                run_nft(f'destroy table inet gtksnitch_{os.getuid()}\n')

    @property
    def undo_backup_path(self):
        return self.path.with_name('firewall-before-restore.json')

    @staticmethod
    def backup_text(state, *, undo=False):
        rules = [rule for rule in state.rules if not (rule.blocklist or rule.instance_bound)]
        record = replace(state, enabled=state.enabled or bool(state.pause_until),
                         pause_until=0, insights_undo_history=(), expired_rules=(), rule_subscriptions={},
                         blocklist_exclusions=frozenset()).to_record(rules=rules)
        if undo:
            # These only make sense on this device, so portable backups leave them out.
            record[UNDO_SECTION] = {
                'rules': [rule.to_record() for rule in state.rules if rule.instance_bound],
                'rule_subscriptions': {key: asdict(value) for key, value in state.rule_subscriptions.items()},
            }
        payload = json.dumps({'format': BACKUP_FORMAT, 'version': 1, **record}, indent=2) + '\n'
        if len(payload) > MAX_BACKUP_BYTES:
            raise FirewallError('The firewall backup exceeds 16 MiB.')
        return payload

    def export_backup(self):
        return self.backup_text(self.read_policy())

    def read_undo_backup(self):
        try:
            return self.undo_backup_path.read_text(encoding='utf-8')
        except FileNotFoundError as error:
            raise FirewallError('There is no previous restore to undo.') from error

    def decode_backup(self, payload):
        if len(payload.encode('utf-8')) > MAX_BACKUP_BYTES:
            raise ValueError('The firewall backup exceeds 16 MiB.')
        try:
            records = json.loads(payload)
        except RecursionError as error:
            raise ValueError('The firewall backup is nested too deeply.') from error
        if (not isinstance(records, dict) or records.get('format') != BACKUP_FORMAT
                or type(records.get('version')) is not int or records['version'] != 1):
            raise ValueError('Choose a supported GTKSnitch firewall backup.')
        try:
            records.pop('insights_undo', None)
            records.pop('insights_undo_history', None)
            records.pop('expired_rules', None)
            records.pop('rule_subscriptions', None)
            records.pop('blocklist_exclusions', None)
            device = records.pop(UNDO_SECTION, None)
            bound = set()
            if device is not None:
                if payload != self.read_undo_backup():
                    raise ValueError('This undo copy is out of date. Choose Undo Last Restore again.')
                bound = {record['id'] for record in device['rules']}
                records['rules'] = [*records['rules'], *device['rules']]
                records['rule_subscriptions'] = device['rule_subscriptions']
            state = self.decode_policy(records)
        except (TypeError, KeyError) as error:
            raise ValueError('The backup contains invalid firewall settings or rules.') from error
        if any(rule.blocklist or rule.instance_bound != (rule.id in bound)
               or (rule.asn is not None and not rule.prefixes)
               for rule in state.rules):
            raise ValueError('The backup contains an invalid firewall rule.')
        ended, _ = self.expiry_reasons(replace(rule, boot=self.boot_id)
                                       if rule.duration in SECONDS and rule.id not in bound else rule
                                       for rule in state.rules)
        usable = tuple(self.reactivated_rule(rule) if rule.id in bound
                       else replace(rule, boot=self.boot_id) if rule.duration in SECONDS else rule
                       for rule in state.rules if rule.id not in ended)
        scopes = {}
        for rule in usable:
            by_profile = scopes.setdefault(rule.signature, {})
            scopes_to_check = (by_profile.get('', ()), by_profile.get(rule.profile, ())) if rule.profile else by_profile.values()
            if any(overlapping_scope(previous, rule)
                   and (rule.backend != 'nftables' or rule.profile != previous.profile or rule.action == previous.action)
                   for entries in scopes_to_check for previous in entries):
                raise ValueError('The backup contains overlapping rules for the same scope.')
            by_profile.setdefault(rule.profile, []).append(rule)
        return replace(state, rules=tuple(rule.with_dns_question_guard() for rule in usable)), len(state.rules) - len(usable)

    @staticmethod
    def reactivated_rule(rule):
        """Turn off a listener rule that needs a new check, so it cannot make the whole undo fail."""
        if rule.listener_unit:
            return replace(rule, disabled=True)
        if rule.listener_invocation and not rule.disabled:
            try:
                bind_listener_rule(rule)
            except FirewallError:
                return replace(rule, disabled=True)
        return rule

    def preview_backup(self, payload):
        state, skipped = self.decode_backup(payload)
        missing_wifi = 0
        wifi_verified = True
        if state.wifi.bindings:
            from .wifi_profiles import saved_wifi_networks
            try:
                known = {network.uuid for network in saved_wifi_networks()}
                missing_wifi = len(state.wifi.bindings.keys() - known)
            except FirewallError:
                wifi_verified = False
        return {'rules': len(state.rules), 'profiles': sorted(state.profiles.values(), key=str.casefold),
                'active': state.profiles.get(state.active_profile, SHARED_PROFILE_LABEL), 'enabled': state.enabled,
                'skipped': skipped, 'turned_off': sum(rule.instance_bound and rule.disabled for rule in state.rules),
                'missing_wifi': missing_wifi, 'wifi_verified': wifi_verified}

    def restore_backup(self, payload):
        with self.transaction(editing=('rules', 'settings')):
            imported, _ = self.decode_backup(payload)
            before = self.read_replaceable_policy()
            blocklists = tuple(rule for rule in before.rules if rule.blocklist)
            if {rule.id for rule in imported.rules} & {rule.id for rule in blocklists}:
                raise ValueError('A backup rule has the same identifier as an installed blocklist.')
            after = replace(imported, rules=(*imported.rules, *blocklists),
                            insights_undo_history=before.insights_undo_history, expired_rules=before.expired_rules,
                            blocklist_exclusions=before.blocklist_exclusions,
                            rule_subscriptions=imported.rule_subscriptions if UNDO_SECTION in json.loads(payload)
                            else {key: value for key, value in before.rule_subscriptions.items()
                                  if key in imported.rule_groups})
            try:
                previous_undo = self.undo_backup_path.read_text(encoding='utf-8')
            except FileNotFoundError:
                previous_undo = None
            self.write_undo_backup(self.backup_text(before, undo=True))
            try:
                self.restore_policy(before, after)
            except (FirewallError, OSError):
                if previous_undo is None:
                    self.undo_backup_path.unlink(missing_ok=True)
                else:
                    self.write_undo_backup(previous_undo)
                raise
            if not after.enabled and self.opensnitch is not None:
                self.opensnitch.prompts.stop()
        if before.active_profile != after.active_profile:
            self.sync_profile_dns(authenticated=True)

    def write_undo_backup(self, payload):
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.path.parent, delete=False) as staged:
            staging_path = Path(staged.name)
            try:
                staged.write(payload)
                staged.flush()
                os.replace(staging_path, self.undo_backup_path)
            finally:
                staging_path.unlink(missing_ok=True)

    def configure_wifi_profiles(self, enabled, fallback, bindings, show_notifications=None):
        with self.transaction(editing=('rules', 'settings')):
            state = self.read_policy()
            selection = WifiProfileSettings(enabled, fallback, bindings, state.wifi.show_notifications)
            settings = selection if show_notifications is None else replace(selection,
                                                                            show_notifications=show_notifications)
            settings.validate(state.profiles)
            if settings != state.wifi:
                with self.stage_state(replace(state, wifi=settings)):
                    pass
            # Saving unchanged settings retries a failed switch. A notification-only edit leaves the selection alone.
            return selection != state.wifi or settings == state.wifi

    @property
    def network_history_path(self):
        return self.path.with_name('known-networks.json')

    def assign_network_profile(self, network, profile):
        if (not isinstance(network, str) or not WIFI_CONNECTION_ID.fullmatch(network)
                or not isinstance(profile, str)):
            raise ValueError('Choose a valid network and firewall profile.')
        with self.transaction(editing=('rules', 'settings')):
            state = self.read_policy()
            self.require_profile(state.profiles, profile)
            bindings = dict(state.wifi.bindings)
            if profile:
                bindings[network] = profile
            else:
                bindings.pop(network, None)
            if bindings != state.wifi.bindings:
                with self.stage_state(replace(state, wifi=replace(state.wifi, bindings=bindings))):
                    pass

    def synchronize_wifi_profile(self, network, expected):
        with self.transaction(editing=()):
            state = self.read_policy()
            if state.wifi != expected or not state.wifi.enabled:
                return None
            target = state.wifi.bindings.get(network, state.wifi.fallback)
            changed_to = ''
            if target != state.active_profile:
                if state.enabled and any(rule.backend == 'opensnitch' and rule.profile and
                                         rule.profile in (state.active_profile, target) for rule in state.rules):
                    if self.opensnitch is None:
                        raise FirewallError('Start the OpenSnitch integration to switch profiles.')
                    if not self.opensnitch.available():
                        return WifiProfileSync(complete=False)
                self.transition_profile(state, replace(state, active_profile=target))
                changed_to = state.profiles.get(target, SHARED_PROFILE_LABEL)
        self.sync_profile_dns()
        return WifiProfileSync(complete=True, changed_to=changed_to)

    def move_rule(self, identifier, profile):
        with self.transaction():
            state = self.read_policy()
            self.require_profile(state.profiles, profile)
            current = next((rule for rule in state.rules if rule.id == identifier), None)
            if current is None:
                raise FirewallError('This rule has expired or been removed.')
            if current.profile == profile:
                return current
            moved = replace(current, profile=profile, modified_at=time())
            if any(rule.id != identifier and overlapping_scope(rule, moved) for rule in state.rules):
                raise FirewallError('A rule already covers this scope in the chosen profile.')
            rules = tuple(moved if rule.id == identifier else rule for rule in state.rules)
            self.transition_profile(state, replace(state, rules=rules))
            return moved

    def transition_profile(self, before, after):
        old = {rule.id: rule for rule in before.profile_rules} if before.enabled else {}
        new = {rule.id: rule for rule in after.profile_rules} if after.enabled else {}
        previous_records = {rule.id: rule for rule in before.rules}
        next_records = {rule.id: rule for rule in after.rules}
        leaving = [next_records[key] for key in old if key not in new]
        entering = [rule for key, rule in new.items() if key not in old]
        changes = [(partial(self.set_rule_enabled, rule, active),
                    partial(self.set_rule_enabled, previous_records[rule.id], not active))
                   for rules, active in ((leaving, False), (entering, True))
                   for rule in rules if rule.backend != 'nftables']
        nft_changed = any(rule.backend == 'nftables' for rule in (*leaving, *entering))
        self.commit_firewall_policy(after, changes, old, new, nft_changed)

    def restore_policy(self, before, after, *, verify=None):
        old = {rule.id: rule for rule in before.profile_rules} if before.enabled else {}
        new = {rule.id: rule for rule in after.profile_rules} if after.enabled else {}
        retained = {rule.id: rule for rule in after.rules}
        changes = []
        for rule in before.rules:
            if rule.backend == 'nftables' or rule.disabled:
                continue
            was_active = rule.id in old
            obsolete = rule != retained.get(rule.id)
            if not (was_active and rule != new.get(rule.id) or rule.backend == 'opensnitch' and obsolete):
                continue
            undo = None
            if was_active or (rule.backend == 'opensnitch' and not before.enabled and not rule.profile):
                undo = partial(self.set_rule_enabled, rule, was_active)
            changes.append((partial(self.remove_backup_rule, rule), undo))
        for rule in new.values():
            if rule.backend != 'nftables' and rule != old.get(rule.id):
                changes.append((partial(self.set_rule_enabled, rule, True), partial(self.remove_backup_rule, rule)))
        nft_changed = ({key: rule for key, rule in old.items() if rule.backend == 'nftables'}
                       != {key: rule for key, rule in new.items() if rule.backend == 'nftables'})
        self.commit_firewall_policy(after, changes, old, new, nft_changed, verify=verify)

    def remove_backup_rule(self, rule):
        if rule.handled_locally:
            return
        if rule.backend == 'opensnitch':
            if self.opensnitch is None:
                raise FirewallError('Connect the OpenSnitch daemon to restore its rules.')
            self.opensnitch.change(rule, remove=True)
        else:
            self.set_rule_enabled(rule, False)

    def commit_firewall_policy(self, after, changes, old, new, nft_changed, *, verify=None):
        if nft_changed:
            verify_saved_socket_rules(rule for key, rule in new.items() if rule != old.get(key))
        completed = []
        nft_applied = False
        try:
            with self.stage_state(after):
                if nft_changed:
                    self.replace_nft_profile(new.values())
                    nft_applied = True
                for apply, undo in changes:
                    apply()
                    if undo is not None:
                        completed.append(undo)
                if verify is not None:
                    verify()
        except (FirewallError, OSError) as error:
            rollback_errors = []
            for undo in reversed(completed):
                try:
                    undo()
                except (FirewallError, OSError) as failure:
                    rollback_errors.append(str(failure))
            if nft_applied:
                try:
                    self.replace_nft_profile(old.values())
                except (FirewallError, OSError) as failure:
                    rollback_errors.append(str(failure))
            if rollback_errors:
                raise FirewallError(f'{error}\nCould not restore part of the previous firewall policy: {rollback_errors[0]}') from error
            raise

    @staticmethod
    def replace_nft_profile(rules, *, enabled=True):
        run_nft(nft_profile_commands(os.getuid(), (rule for rule in rules if rule.backend == 'nftables'),
                                     enabled=enabled))

    def change(self, rule, remove=False):
        with self.transaction():
            if rule.blocklist and not remove:
                raise ValueError('Enable domain blocks from the Blocklists panel.')
            return self._change(rule, remove)

    def update_rule(self, expected, replacement):
        with self.transaction():
            before = self.read_policy()
            current = next((rule for rule in before.rules if rule.id == expected.id), None)
            if current is None or current != expected:
                raise FirewallError('This rule changed, expired, or was removed. Review it before trying again.')
            if current.blocklist or replacement.blocklist:
                raise ValueError('Manage subscribed lists in Blocklists.')
            if (current.backend, current.policy) != (replacement.backend, replacement.policy):
                raise ValueError('The firewall backend of a saved rule cannot be changed.')
            self.require_profile(before.profiles, replacement.profile)
            if replacement.group and replacement.group not in before.rule_groups:
                raise ValueError('This rule group is unavailable.')
            if replacement.asn is not None and not replacement.prefixes:
                raise ValueError('No public networks were found for this ASN.')
            if replacement.verify_executable:
                keep_digest = (replacement.executable == current.executable and current.verify_executable
                               and replacement.executable_sha256 == current.executable_sha256)
                replacement = self.pin_rule(replacement, refresh=not keep_digest)
            if replacement.app_identity and (
                (replacement.app_identity, replacement.executable, replacement.flatpak_publisher, replacement.arch_package)
                != (current.app_identity, current.executable, current.flatpak_publisher, current.arch_package)
                or replacement.flatpak_helpers and not current.flatpak_helpers
                or replacement.arch_helpers and not current.arch_helpers
            ):
                self.pin_rule(replacement)
            self.require_live_lifetime(replacement)
            if replacement.listener_unit:
                snapshot = (current.listener_snapshot if replacement.signature == current.signature
                            else verify_guard_snapshot(replacement))
                replacement = replace(replacement, listener_snapshot=snapshot)
            if replacement.listener_cgroup:
                if (replacement.listener_cgroup, replacement.protocol, replacement.port) == (
                        current.listener_cgroup, current.protocol, current.port):
                    replacement = replace(replacement, listener_cgroup_id=current.listener_cgroup_id,
                                          listener_wildcard=current.listener_wildcard,
                                          listener_addresses=current.listener_addresses,
                                          listener_wildcard_families=current.listener_wildcard_families,
                                          listener_invocation=current.listener_invocation)
                    if replacement.source_network != current.source_network:
                        require_listener_source_family(replacement)
                else:
                    replacement = bind_listener_rule(replacement)
            now = time()
            same_lifetime = current.duration == replacement.duration
            saved = replace(replacement, id=current.id, boot=current.boot if same_lifetime else self.boot_id,
                            created=current.created if same_lifetime else now,
                            modified_at=current.modified_at).with_dns_question_guard()
            if saved == current:
                return current
            if any(rule.id != current.id and overlapping_scope(rule, saved)
                   and (rule.profile != saved.profile or saved.backend != 'nftables' or rule.action == saved.action)
                   for rule in before.rules):
                raise FirewallError('Another GTKSnitch rule already covers this scope.')
            policy_unchanged = replace(saved, notes=current.notes) == current
            saved = replace(saved, modified_at=now)
            rules = tuple(saved if rule.id == saved.id else rule for rule in before.rules)
            after = replace(before, rules=rules)
            if policy_unchanged:
                with self.stage_state(after):
                    pass
            else:
                self.restore_policy(before, after)
            return saved

    def bulk_update_rules(self, expected, *, enabled=None, profile=None):
        expected = tuple(expected)
        identifiers = {rule.id for rule in expected}
        if not 0 < len(expected) <= MAX_BULK_RULES or len(identifiers) != len(expected):
            raise ValueError(f'Select between 1 and {MAX_BULK_RULES} different rules.')
        if enabled is not None and type(enabled) is not bool:
            raise ValueError('Choose whether to enable the selected rules.')
        if profile is not None and not isinstance(profile, str):
            raise ValueError('Choose a firewall profile.')
        if enabled is None and profile is None:
            raise ValueError('Choose a change for the selected rules.')
        with self.transaction():
            before = self.read_policy()
            current = {rule.id: rule for rule in before.rules}
            if any(current.get(rule.id) != rule for rule in expected):
                raise FirewallError('A selected rule changed, expired, or was removed. Review the rules before trying again.')
            if any(rule.blocklist for rule in expected):
                raise ValueError('Manage subscribed lists in Blocklists.')
            if profile is not None:
                self.require_profile(before.profiles, profile)
            replacements = {}
            now = time()
            for rule in expected:
                revised = replace(rule, disabled=rule.disabled if enabled is None else not enabled,
                                  profile=rule.profile if profile is None else profile)
                if enabled and rule.disabled:
                    revised = revised.with_dns_question_guard()
                if revised != rule:
                    replacements[rule.id] = replace(revised, modified_at=now)
            if not replacements:
                return 0
            rules = tuple(replacements.get(rule.id, rule) for rule in before.rules)
            by_scope = defaultdict(list)
            for rule in rules:
                by_scope[rule.signature].append(rule)
            for revised in replacements.values():
                self.require_live_lifetime(revised)
                if any(other.id != revised.id and overlapping_scope(other, revised)
                       and (other.profile != revised.profile or revised.backend != 'nftables'
                            or other.action == revised.action)
                       for other in by_scope[revised.signature]):
                    raise FirewallError(f'Another rule already covers this scope: {revised.target}')
            self.restore_policy(before, replace(before, rules=rules))
            return len(replacements)

    def remove_redundant_rule(self, rule, covering_rule):
        from .rule_insights import inspect_rules

        with self.transaction():
            before = self.read_policy()
            if rule in before.rules and covering_rule in before.rules:
                coverage, _ = inspect_rules((rule, covering_rule), {})
                if any(entry.rule == rule and not entry.overridden for entry in coverage):
                    self.remove_insights_rules(before, (rule,))
                    return
            raise FirewallError('This rule is no longer confirmed redundant. Review the updated findings.')

    def remove_stale_rule(self, rule, last_match):
        from .rule_insights import StaleRule, inspect_rules

        with self.transaction():
            policy, last_used = self.read_policy_with_usage()
            if rule in policy.rules:
                _, stale = inspect_rules((rule,), last_used)
                if stale == (StaleRule(rule, last_match),):
                    self.remove_insights_rules(policy, (rule,))
                    return
            raise FirewallError('This rule no longer matches the stale finding. Review the updated findings.')

    def remove_all_stale_rules(self, expected_signature):
        from .rule_insights import inspect_rules, stale_signature

        def checked_findings():
            policy, last_used = self.read_policy_with_usage()
            _, stale = inspect_rules(policy.rules, last_used)
            if not stale or stale_signature(stale) != expected_signature:
                raise FirewallError('The stale rules changed. Review the updated findings.')
            return policy, stale

        with self.transaction():
            before, stale = checked_findings()
            self.remove_insights_rules(before, tuple(entry.rule for entry in stale), verify=checked_findings)

    def remove_all_redundant_rules(self, expected_signature):
        from .rule_insights import inspect_rules, redundancy_signature

        with self.transaction():
            before = self.read_policy()
            coverage, _ = inspect_rules(before.rules, {})
            entries = tuple(entry for entry in coverage if not entry.overridden)
            if not entries or redundancy_signature(entries) != expected_signature:
                raise FirewallError('The redundant rules changed. Review the updated findings.')

            by_id = {entry.rule.id: entry.covering_rule for entry in entries}
            for entry in entries:
                covering = entry.covering_rule
                # Same-action precedence is strictly ordered, so each chain ends at a retained rule.
                while covering.id in by_id:
                    covering = by_id[covering.id]
                remaining_coverage, _ = inspect_rules((entry.rule, covering), {})
                if not any(finding.rule == entry.rule and not finding.overridden for finding in remaining_coverage):
                    raise FirewallError('A retained rule could not be confirmed to cover each removal.')
            self.remove_insights_rules(before, tuple(entry.rule for entry in entries))

    def remove_insights_rules(self, before, removing, *, verify=None):
        identifiers = {rule.id for rule in removing}
        remaining = tuple(rule for rule in before.rules if rule.id not in identifiers)
        history = (*self.available_insights_undo(before), RuleRemoval(uuid4().hex, time(), removing))
        self.restore_policy(before, replace(before, rules=remaining, insights_undo_history=history), verify=verify)

    def available_insights_undo(self, policy):
        now = time()
        history = []
        for batch in policy.insights_undo_history:
            available = tuple(rule for rule in batch.rules if (rule.duration == 'always' or rule.boot == self.boot_id)
                              and (rule.expires_at is None or rule.expires_at > now)
                              and (not rule.listener_cgroup or rule.listener_cgroup_id
                                   and listener_instance_id(rule.listener_cgroup) == rule.listener_cgroup_id))
            if available:
                history.append(replace(batch, rules=available))
        return tuple(history)

    @staticmethod
    def insights_undo_token(batch):
        return sha256(json.dumps(batch.to_record(), sort_keys=True).encode('utf-8')).hexdigest()

    def insights_undo_info(self):
        policy = self.read_policy()
        history = [
            {'id': batch.id, 'token': self.insights_undo_token(batch), 'count': len(batch.rules),
             'removed_at': batch.removed_at,
             'rules': [{'id': rule.id, 'target': rule.target, 'action': rule.title,
                        'profile': policy.profiles.get(rule.profile, 'Missing profile') if rule.profile else SHARED_RULE_LABEL}
                       for rule in batch.rules]}
            for batch in reversed(self.available_insights_undo(policy))
        ]
        newest = history[0] if history else {'count': 0, 'token': ''}
        return {'batches': len(history), 'count': newest['count'], 'token': newest['token'], 'history': history}

    def undo_insights_removal(self, expected_token, removal_id=None, rule_id=None):
        self.restore_insights_selection(expected_token, removal_id, (rule_id,) if rule_id is not None else None)

    def restore_insights_selection(self, expected_token, removal_id, rule_ids):
        self.restore_insights_selections(((expected_token, removal_id, rule_ids),))

    def restore_insights_selections(self, selections):
        with self.transaction():
            before = self.read_policy()
            history = self.available_insights_undo(before)
            batches = {entry.id: entry for entry in history}
            newest = history[-1] if history else None
            updates = {}
            rules = list(before.rules)
            identifiers = {rule.id for rule in rules}
            for expected_token, removal_id, rule_ids in selections:
                batch = newest if removal_id is None else batches.get(removal_id)
                if batch is None or batch.id in updates or expected_token != self.insights_undo_token(batch):
                    raise FirewallError('The rules available to undo changed. Review the updated findings.')
                selection = {rule.id for rule in batch.rules} if rule_ids is None else set(rule_ids)
                restoring = tuple(rule for rule in batch.rules if rule.id in selection)
                if not restoring or len(restoring) != len(selection):
                    raise FirewallError('One or more selected rules are no longer available to restore.')
                for rule in restoring:
                    if rule.profile and rule.profile not in before.profiles:
                        raise FirewallError('A removed rule belongs to a profile that no longer exists.')
                    if rule.group and rule.group not in before.rule_groups:
                        raise FirewallError('A removed rule belongs to a group that no longer exists.')
                    if rule.id in identifiers or any(overlapping_scope(rule, current) for current in rules):
                        raise FirewallError(f'The restore would duplicate a rule for {rule.target}.')
                    rules.append(rule.with_dns_question_guard())
                    identifiers.add(rule.id)
                updates[batch.id] = replace(batch, rules=tuple(rule for rule in batch.rules if rule.id not in selection))
            if not updates:
                raise FirewallError('Select at least one rule to restore.')
            remaining = tuple(entry for batch in history if (entry := updates.get(batch.id, batch)).rules)
            after = replace(before, rules=tuple(rules), insights_undo_history=remaining)
            self.restore_policy(before, after)

    def change_blocklist(self, key, name, domains, operation):
        directory = blocklist_directory(key)
        if operation not in ('enable', 'disable', 'refresh'):
            raise ValueError('Choose a valid blocklist operation.')
        with self.transaction():
            state = self.read_policy()
            current = next((rule for rule in state.rules if rule.blocklist == key), None)
            if operation == 'disable':
                if current is not None:
                    self._change(current, True)
                return
            if operation == 'refresh' and current is None:
                return
            if operation == 'enable' and (not state.enabled or self.opensnitch is None or not self.opensnitch.available()):
                raise FirewallError('Enable firewall rules and connect the OpenSnitch daemon to block a list.')
            if operation == 'enable' and not domains:
                raise ValueError('This list has no hostname rules to block.')
            candidate = Rule('opensnitch', 'deny', 'always', blocklist=key, blocklist_name=name)
            write_blocklist(directory, domains, state.blocklist_exclusions, review_updates=current is not None)
            if current is None:
                self._change(candidate, False)

    def set_blocklist_hostname_disabled(self, hostname, disabled):
        hostname = normalized_host(hostname) if isinstance(hostname, str) else ''
        if not hostname or type(disabled) is not bool:
            raise ValueError('Choose a valid blocklist hostname and state.')
        with self.transaction():
            state = self.read_policy()
            exclusions = state.blocklist_exclusions
            if disabled == (hostname in exclusions):
                return
            updated = exclusions | {hostname} if disabled else exclusions - {hostname}
            if len(updated) > MAX_BLOCKLIST_DOMAINS:
                raise FirewallError('The number of disabled blocklist entries has reached its limit.')
            changed = []
            present = False
            try:
                with self.stage_state(replace(state, blocklist_exclusions=updated)):
                    for rule in state.rules:
                        if rule.blocklist:
                            path = blocklist_directory(rule.blocklist) / 'hosts.txt'
                            result = edit_blocklist_hostname(path, hostname, disabled)
                            present |= result is not None
                            if result:
                                changed.append(path)
                    if disabled and not present:
                        raise FirewallError('This hostname is no longer in an installed blocklist.')
            except (FirewallError, OSError, UnicodeError):
                rollback_error = None
                for path in reversed(changed):
                    try:
                        edit_blocklist_hostname(path, hostname, not disabled)
                    except (OSError, UnicodeError) as error:
                        rollback_error = error
                if rollback_error is not None:
                    raise FirewallError(
                        'The change failed and an installed blocklist could not be restored. Refresh blocklists to retry.',
                    ) from rollback_error
                raise

    def approve_blocklist_hostname(self, hostname):
        if not isinstance(hostname, str) or not hostname or normalized_host(hostname) != hostname:
            raise ValueError('Choose an exact blocklist hostname.')
        with self.transaction():
            changed = []
            try:
                for rule in self.read_policy().rules:
                    if rule.blocklist:
                        path = blocklist_directory(rule.blocklist) / 'hosts.txt'
                        if edit_blocklist_review(path, hostname, False):
                            changed.append(path)
            except (OSError, UnicodeError):
                for path in reversed(changed):
                    try:
                        edit_blocklist_review(path, hostname, True)
                    except (OSError, UnicodeError) as error:
                        raise FirewallError('Approval failed and one list’s review flag could not be restored.') from error
                raise

    def read_blocklist_entries(self, identifier, query='', offset=0, *, entry_filter=''):
        from .blocklist_entries import read_entries

        state = self.read_policy()
        rule = next((item for item in state.rules if item.id == identifier and item.blocklist), None)
        if rule is None:
            raise FirewallError('This blocklist is no longer installed.')
        usage = getattr(self.opensnitch, 'blocklist_usage', None)
        return read_entries(blocklist_directory(rule.blocklist) / 'hosts.txt',
                            usage.entries(identifier) if usage is not None else {}, query, offset,
                            exclusions=state.blocklist_exclusions, entry_filter=entry_filter)

    def read_combined_blocklist_entries(self, query='', offset=0, *, entry_filter=''):
        from .blocklist_entries import read_combined_entries

        state = self.read_policy()
        rules = sorted((rule for rule in state.rules if rule.blocklist),
                       key=lambda rule: (rule.blocklist_name.casefold(), rule.blocklist))
        usage = getattr(self.opensnitch, 'blocklist_usage', None)
        return read_combined_entries([
            (rule.blocklist_name, blocklist_directory(rule.blocklist) / 'hosts.txt',
             usage.entries(rule.id) if usage is not None else {})
            for rule in rules
        ], query, offset, exclusions=state.blocklist_exclusions, entry_filter=entry_filter)

    def _change(self, rule, remove):
        state = self.read_policy()
        enabled, rules = state.enabled, state.rules
        if remove:
            rule = next((existing for existing in rules if existing.id == rule.id), None)
            if rule is None:
                raise FirewallError('This rule has already expired or been removed.')
            remaining = [existing for existing in rules if existing.id != rule.id]
        else:
            if not enabled:
                raise FirewallError('Enable firewall rules before adding a rule.')
            if rule.disabled:
                raise ValueError('Save a rule before disabling it.')
            self.require_profile(state.profiles, rule.profile)
            if rule.group and rule.group not in state.rule_groups:
                raise ValueError('This rule group is unavailable.')
            if rule.asn is not None and not rule.prefixes:
                raise FirewallError('No public networks were found for this ASN.')
            self.require_live_lifetime(rule)
            rule = bind_listener_rule(rule)
            if rule.listener_unit:
                rule = replace(rule, listener_snapshot=verify_guard_snapshot(rule))
            same_scope = [previous for previous in rules if overlapping_scope(previous, rule)]
            if any(previous.profile != rule.profile for previous in same_scope):
                raise FirewallError('A shared rule already overlaps this profile’s scope.')
            if rule.backend != 'nftables' and same_scope:
                raise FirewallError('Remove the existing GTKSnitch rule for this scope before replacing it.')
            if rule.backend == 'nftables' and rule.action == 'deny' and any(
                previous.action == 'allow' for previous in same_scope
            ):
                raise FirewallError('Remove the matching GTKSnitch allow rule before blocking this destination.')
            rule = replace(self.pin_rule(rule, refresh=True), id=uuid4().hex, created=time(), boot=self.boot_id,
                           modified_at=0).with_dns_question_guard()
            remaining = [existing for existing in rules if not (
                rule.backend == 'nftables' and existing.signature == rule.signature
                and existing.profile == rule.profile and existing.action == rule.action
            )]
            remaining.append(rule)
        rebuild_nft = rule.backend == 'nftables' and (
            nft_outgoing_group(rule) or any(map(nft_outgoing_group, state.profile_rules))
        )
        grouped_firewalld = rule.backend == 'firewalld' and ',' in rule.address
        if rebuild_nft or grouped_firewalld or rule.listener_unit:
            self.restore_policy(state, replace(state, rules=tuple(remaining)))
            return rule
        active_scope = ((not rule.profile or rule.profile == state.active_profile)
                        and (not rule.group or state.rule_groups[rule.group].enabled))
        with self.stage_state(state, rules=remaining):
            if rule.disabled:
                return rule
            if active_scope and (enabled or not (rule.profile and rule.backend == 'opensnitch')):
                self.apply(rule, remove, enabled=enabled)
            elif (remove and rule.backend == 'opensnitch' and not rule.handled_locally
                  and self.opensnitch is not None and self.opensnitch.available()):
                # A former shared rule can still have a disabled daemon record after it was moved while paused.
                self.opensnitch.change(rule, remove=True)
            if not remove:
                rule = replace(rule, created=time())
                remaining[-1] = rule
        return rule

    @contextmanager
    def stage_state(self, state, *, rules=None):
        rules = state.rules if rules is None else rules
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.path.parent, delete=False) as staged:
            staging_path = Path(staged.name)

            def write_state():
                staged.seek(0)
                json.dump(state.to_record(rules=rules), staged, indent=2)
                staged.truncate()
                staged.flush()

            try:
                write_state()
                yield
                try:
                    write_state()
                    os.replace(staging_path, self.path)
                except OSError as error:
                    raise FirewallError('The firewall changed, but its rule could not be recorded locally.') from error
            finally:
                staging_path.unlink(missing_ok=True)

    def set_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('Choose whether to enable firewall rules.')
        with self.transaction():
            return self._set_enabled(self.read_policy(), enabled)

    def pause_rules_for_five_minutes(self):
        with self.transaction():
            state = self.read_policy()
            if not state.enabled:
                raise FirewallError('Firewall rules are already paused.')
            if not self.is_root and any(rule.backend in ('nftables', 'firewalld', 'listener-guard') and not rule.disabled
                                        for rule in state.rules):
                raise FirewallError('Timed pause needs a backend that can resume without administrator approval.')
            deadline = time() + 300
            self._set_enabled(state, False, pause_until=deadline)
            return deadline

    def resume_paused_rules(self, *, force=False):
        state = self.read_policy()
        if not state.pause_until or (not force and time() < state.pause_until):
            return False
        with self.transaction(editing=()):
            state = self.read_policy()
            if not state.pause_until or (not force and time() < state.pause_until):
                return False
            return self._set_enabled(state, True)

    def start_pause_scheduler(self):
        stop = Event()

        def resume():
            while not stop.is_set():
                try:
                    self.resume_paused_rules()
                except (FirewallError, OSError):
                    # The deadline remains recorded so a disconnected backend can be retried.
                    pass
                stop.wait(2)

        Thread(target=resume, name='gtksnitch-firewall-resume', daemon=True).start()
        return stop

    def _set_enabled(self, state, enabled, *, pause_until=0):
        previous, rules = state.enabled, state.profile_rules
        if enabled == previous and pause_until == state.pause_until:
            return enabled
        if enabled:
            verify_saved_socket_rules(rules)
        # nftables can change all active rules in one transaction.
        changes = [r for r in rules if r.backend != 'nftables']
        if any(r.backend == 'nftables' for r in rules):
            changes.append(None)
        completed = []
        try:
            with self.stage_state(replace(state, enabled=enabled, pause_until=pause_until)):
                for rule in changes:
                    self.set_rule_enabled(rule, enabled)
                    completed.append(rule)
        except (FirewallError, OSError) as error:
            rollback_errors = []
            for rule in reversed(completed):
                try:
                    self.set_rule_enabled(rule, previous)
                except (FirewallError, OSError) as rollback_error:
                    rollback_errors.append(str(rollback_error))
            if rollback_errors:
                raise FirewallError(f'{error}\nSome rules could not be restored: {rollback_errors[0]}') from error
            raise
        if not enabled and self.opensnitch is not None:
            self.opensnitch.prompts.stop()
        return enabled

    def reset(self):
        with self.transaction(editing=('rules', 'settings')):
            state = self.read_replaceable_policy()
            rules = state.rules
            if (not rules and not state.insights_undo_history and not state.expired_rules and state.enabled
                    and not state.blocklist_exclusions
                    and not state.profiles and not state.rule_groups and state.wifi == WifiProfileSettings()):
                self.clear_rule_usage()
                self.network_history_path.unlink(missing_ok=True)
                self.damaged_policy_path.unlink(missing_ok=True)
                self.app_hash_watches.reset()
                return 0
            removed = 0
            try:
                for rule in rules:
                    if rule.backend != 'nftables' and (rule.expires_at is None or rule.expires_at > time()):
                        self._change(rule, remove=True)
                        removed += 1
                nft_count = sum(rule.backend == 'nftables' for rule in rules)
                has_expired_nft_rules = any(entry.backend == BACKEND_NAMES['nftables'] for entry in state.expired_rules)
                with self.stage_state(FirewallState()):
                    if nft_count or has_expired_nft_rules:
                        run_nft(f'destroy table inet gtksnitch_{os.getuid()}\n')
                        removed += nft_count
            except (FirewallError, OSError) as error:
                raise FirewallError(f'Reset stopped after removing {removed} rules. {error}') from error
            self.clear_rule_usage()
            self.network_history_path.unlink(missing_ok=True)
            self.damaged_policy_path.unlink(missing_ok=True)
            self.app_hash_watches.reset()
            return removed

    def clear_rule_usage(self):
        if self.opensnitch is not None:
            self.opensnitch.rule_usage.clear()
        else:
            self.path.with_name('rule-usage.json').unlink(missing_ok=True)
        usage = getattr(self.opensnitch, 'blocklist_usage', None)
        if usage is not None and hasattr(usage, 'clear'):
            usage.clear()
        else:
            self.path.with_name('blocklist-usage.json').unlink(missing_ok=True)

    def set_rule_enabled(self, rule, enabled):
        if rule is None:
            if enabled:
                self.replace_nft_profile(self.read_policy().profile_rules)
            else:
                self.replace_nft_profile((), enabled=False)
            return
        if rule.handled_locally:
            return
        if rule.listener_unit:
            update_listener_guard(rule, enabled)
            return
        seconds = ceil(rule.expires_at - time()) if rule.expires_at is not None else None
        if seconds is not None and seconds <= 0:
            return
        if rule.backend == 'opensnitch':
            if self.opensnitch is None:
                raise FirewallError('Connect the OpenSnitch daemon to change its rules.')
            if rule.profile and not enabled:
                self.opensnitch.change(rule, remove=True)
            else:
                self.opensnitch.change(rule, enabled=enabled, seconds=seconds)
        else:
            update_firewalld(rule, not enabled, seconds=seconds)

    @staticmethod
    def pin_rule(rule, *, refresh=False):
        if rule.flatpak_publisher:
            if not flatpak_publisher.approved_flatpak_reference(rule.app_identity, rule.executable):
                raise FirewallError('The system Flatpak executable could not be verified against the administrator’s publisher catalogue.')
            if rule.flatpak_helpers and not flatpak_publisher.registered_helpers(rule.app_identity):
                raise FirewallError('The administrator’s publisher catalogue has no registered helpers for this Flatpak.')
        elif rule.arch_package:
            if not arch_package.approved_arch_reference(rule.app_identity, rule.executable):
                raise FirewallError('The executable could not be verified against a signature-validated Arch package in the administrator’s catalogue.')
            if rule.arch_helpers and not arch_package.registered_helpers(rule.app_identity, rule.executable):
                raise FirewallError('The administrator’s Arch package catalogue has no registered helpers for this app.')
        elif rule.app_identity:
            try:
                approved = stable_app_identity.approved_reference_app(rule.app_identity, rule.executable)
            except (OSError, ValueError):
                approved = False
            if not approved:
                raise FirewallError('The reference executable is not approved for this managed app ID.')
        if rule.verify_executable and (refresh or not rule.executable_sha256):
            try:
                return replace(rule, executable_sha256=executable_digest(rule.executable))
            except (OSError, ValueError) as error:
                raise FirewallError(f'Could not fingerprint the executable: {error}') from error
        return rule

    def apply(self, rule, remove, *, enabled=True):
        if rule.handled_locally:
            return
        if rule.backend == 'nftables':
            active = self.read_policy().profile_rules
            if rule.direction == 'incoming':
                rules = [item for item in active if item.id != rule.id
                         and (remove or item.signature != rule.signature or item.action != rule.action)]
                if not remove:
                    rules.append(rule)
                self.replace_nft_profile(rules, enabled=enabled)
            else:
                organizations = {(item.asn, item.account_scope) for item in active if item.asn is not None}
                update_nft(rule, remove, enabled=enabled, organizations=organizations)
        elif rule.backend == 'opensnitch':
            if self.opensnitch is None:
                raise FirewallError('OpenSnitch is unavailable.')
            self.opensnitch.change(rule, remove)
        elif enabled:
            update_firewalld(rule, remove)

