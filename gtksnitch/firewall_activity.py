from collections import OrderedDict, defaultdict
from dataclasses import replace
from functools import lru_cache
from ipaddress import ip_address, ip_network
from math import ceil
from os import getuid
from time import time

from .connection_modes import MONITOR_RULE_ACTIONS
from .conntrack import DYNAMIC_UID_MAX, DYNAMIC_UID_MIN, SYSTEM_UID_MAX
from .hostnames import normalized_host


def matches_local_address(rule, endpoint):
    if not (rule.local_address or rule.listener_addresses or rule.listener_wildcard_families):
        return True
    try:
        local = ip_address(endpoint.rpartition(':')[0].strip('[]').partition('%')[0])
    except ValueError:
        return False
    local = getattr(local, 'ipv4_mapped', None) or local
    if rule.local_address:
        return str(local) == rule.local_address
    return local.version in rule.listener_wildcard_families or str(local) in rule.listener_addresses

ACCOUNT_SCOPES = {'all': 'All users', 'user': 'Current user', 'system': 'System accounts'}
ACCOUNT_SCOPE_RANK = {'all': 0, 'system': 1, 'user': 2}


def matches_account_scope(scope, uid):
    if scope == 'all':
        return True
    if scope == 'user':
        return uid == getuid()
    return uid is not None and (0 <= uid <= SYSTEM_UID_MAX or DYNAMIC_UID_MIN <= uid <= DYNAMIC_UID_MAX)


def verified_programs(connection, *, owner_name=None, include_reported=False):
    if connection is None or (connection.owner_source not in ('ss', 'proc')
                              and not (connection.owner_source == 'opensnitch' and
                                       (connection.review_mode or include_reported and connection.observed_verdict))):
        return ()
    return tuple(dict.fromkeys(owner.executable for owner in connection.owners
                               if (owner_name is None or owner.name == owner_name)
                               and owner.executable.startswith('/') and not owner.executable.endswith(' (deleted)')))


def firewall_status(rule):
    if rule.snoozed:
        return 'Snoozed'
    return 'Blocked' if rule.action == 'deny' else 'Allowed'


def format_snooze_time(seconds):
    if seconds < 60:
        return f'{ceil(seconds)}s'
    hours, minutes = divmod(int(seconds) // 60, 60)
    return ' '.join(f'{value}{unit}' for value, unit in ((hours, 'h'), (minutes, 'm')) if value)


def connection_status(connection, *, now=None):
    rule = connection.firewall_rule
    if rule is not None and rule.snoozed:
        remaining = rule.expires_at - (time() if now is None else now)
        if remaining > 0:
            return 'Snoozed', f'Snoozed · {format_snooze_time(remaining)}'
    return connection.display_status, connection.display_status


def process_rule_status(rule, now):
    expiry = rule.expires_at
    if expiry is not None and expiry <= now:
        return None
    return firewall_status(rule), expiry if rule.snoozed else None


def rules_by_executable(rules, executables, *, action, snoozed=False, now=None):
    now = time() if now is None else now
    matches = defaultdict(list)
    for rule in rules:
        if (rule.action == action and rule.snoozed == snoozed and rule.executable in executables
                and (rule.expires_at is None or now < rule.expires_at)):
            matches[rule.executable].append(rule)
    return matches


def process_firewall_statuses(rows, rules, known_programs, *, now=None):
    if not rules:
        return {}
    now = time() if now is None else now
    program_rules = {rule.executable: process_rule_status(rule, now) for rule in rules
                     if rule.executable and not rule.handled_locally and not (rule.address or rule.domain or rule.hostname)}
    matches = defaultdict(set)
    for row in rows:
        rule = row.firewall_rule
        if rule is None or (status := process_rule_status(rule, now)) is None:
            continue
        for name in row.process_names:
            if not rule.executable or rule.executable in verified_programs(row, owner_name=name):
                matches[name].add(status)

    badges = {}
    styles = {'Blocked': 'blocked', 'Allowed': 'allowed', 'Snoozed': 'denied'}
    for name in known_programs.keys() | matches.keys():
        programs = {program_rules.get(path) for path in known_programs.get(name, ())}
        relevant = (programs - {None}) | matches.get(name, set())
        statuses = {status for status, _expiry in relevant}
        if len(statuses) > 1:
            caption, style = 'Mixed', 'denied'
            detail = 'Matching firewall rules include ' + ', '.join(sorted(statuses)).lower() + '.'
        elif statuses:
            status, = statuses
            style = styles[status]
            if programs and None not in programs:
                caption, detail = status, f'{status} across all destinations.'
            else:
                caption = f'Some {status.lower()}'
                detail = f'{status} rules match some destinations or executables.'
        else:
            continue

        deadlines = {expiry for _status, expiry in relevant if expiry is not None}
        if deadlines:
            remaining = format_snooze_time(min(deadlines) - now)
            caption = f'{caption} · {remaining}'
            if len(deadlines) == 1:
                detail += f' Snooze ends in {remaining}.'
            else:
                last = format_snooze_time(max(deadlines) - now)
                detail += f' Next snooze ends in {remaining}. Last snooze ends in {last}.'
        badges[name] = caption, style, detail
    return badges


def rule_priority(rule):
    if rule.action in MONITOR_RULE_ACTIONS:
        return -2, 0, int(rule.id or '0', 16)
    if rule.direction == 'incoming':
        source_prefix = ip_network(rule.source_network).prefixlen if rule.source_network else -1
        return (rule.listener_cgroup.count('/'), source_prefix, bool(rule.local_address),
                bool(rule.local_interface), rule.action == 'allow')
    if rule.lifetime_anchor:
        return (-1, rule.priority, rule.duration == 'app-exit', bool(rule.port),
                bool(rule.address or rule.hostname), len(rule.domain), rule.action == 'deny', -int(rule.id or '0', 16))
    if rule.verify_executable or rule.app_identity:
        return -1, rule.priority, -int(rule.id or '0', 16)
    if rule.backend == 'nftables':
        # Exact endpoints and addresses run before the company network sets.
        return (bool(rule.port), bool(rule.address), ACCOUNT_SCOPE_RANK[rule.account_scope],
                rule.action == 'allow', -(rule.asn or 0))
    if rule.backend == 'opensnitch':
        if rule.action == 'ask':
            return -1, rule.priority, -int(rule.id or '0', 16)
        terminal = bool(rule.priority) or rule.action == 'deny'
        return bool(rule.priority), terminal, int(rule.id or '0', 16) * (-1 if terminal else 1)
    # Priority zero uses the default action chains. Other equal priorities have no defined order.
    return -rule.priority, rule.priority == 0 and rule.action == 'deny'


def rule_priority_category(rule):
    if rule.backend in ('nftables', 'listener-guard') or rule.action in MONITOR_RULE_ACTIONS:
        return 'fixed'
    if rule.priority == 0:
        return 'normal'
    return 'low' if rule.backend == 'firewalld' and rule.priority > 0 else 'high'


class RuleMatcher:
    def __init__(self, rules, *, blocklist_exclusions=frozenset()):
        self.addresses = defaultdict(list)
        self.programs = defaultdict(list)
        self.hostnames = defaultdict(list)
        self.domains = defaultdict(list)
        self.blocklists = defaultdict(list)
        self.blocklist_exclusions = blocklist_exclusions
        self.company_rules = []
        self.incoming = defaultdict(list)
        self.incoming_ranges = defaultdict(list)
        for rule in rules:
            if rule.listener_unit:
                continue
            if rule.direction == 'incoming':
                network = ip_network(rule.source_network) if rule.source_network else None
                if rule.port_end:
                    self.incoming_ranges[rule.protocol].append((network, rule))
                else:
                    self.incoming[rule.protocol, rule.port].append((network, rule))
            elif rule.address:
                for address in rule.addresses:
                    self.addresses[address].append(rule)
            elif rule.hostname:
                for hostname in rule.hostname.split(','):
                    self.hostnames[hostname].append(rule)
            elif rule.domain:
                for domain in rule.domain.split(','):
                    self.domains[domain].append(rule)
            elif rule.blocklist:
                self.blocklists[rule.blocklist].append(rule)
            elif rule.asn is not None:
                self.company_rules.append((rule, tuple(map(ip_network, rule.prefixes))))
            else:
                self.programs[rule.executable].append(rule)
        self.company_matches = lru_cache(maxsize=4096)(self.find_company_matches)

    def find_company_matches(self, ip):
        address = ip_address(ip)
        return tuple(rule for rule, prefixes in self.company_rules if any(address in network for network in prefixes))

    def matches(self, connection, *, include_reported=False, include_incoming=False, include_possible_interface=False):
        if connection.direction == 'incoming':
            local_port = connection.local_endpoint.rpartition(':')[2]
            if local_port.isascii() and local_port.isdecimal() and len(local_port) <= 5:
                protocol, port = connection.protocol.lower(), int(local_port)
                exact = self.incoming.get((protocol, port), ())
                ranges = self.incoming_ranges.get(protocol, ())
                if exact or ranges:
                    address = ip_address(connection.ip)
                    yield from (rule for network, rule in exact
                                if (network is None or address in network)
                                and (include_possible_interface or not rule.local_interface)
                                and (not rule.listener_cgroup or connection.cgroup == rule.listener_cgroup
                                     or connection.cgroup.startswith(rule.listener_cgroup + '/'))
                                and matches_local_address(rule, connection.local_endpoint))
                    yield from (rule for network, rule in ranges
                                if rule.matches_port(port, protocol) and (network is None or address in network)
                                and (include_possible_interface or not rule.local_interface)
                                and matches_local_address(rule, connection.local_endpoint))
            if not include_incoming:
                return
        yield from self.endpoint_matches(
            connection.ip, connection.port, connection.protocol,
            verified_programs(connection, include_reported=include_reported),
            observed=normalized_host(connection.observed_host), inferred=normalized_host(connection.host),
            include_reported=include_reported, blocklist_keys=connection.blocklist_keys, uid=connection.uid,
            pid=connection.pid,
        )

    def endpoint_matches(self, ip, port, protocol, programs, *, observed='', inferred='',
                         include_reported=False, blocklist_keys=(), uid=None, pid=''):
        candidates = list(self.addresses.get(ip, ()))
        for program in programs:
            candidates.extend(self.programs.get(program, ()))
        if self.hostnames or self.domains:
            candidates.extend(self.hostnames.get(observed or (inferred if include_reported else ''), ()))
            if self.domains:
                labels = (observed or inferred).split('.')
                for start in range(len(labels) - 1):
                    candidates.extend(rule for rule in self.domains.get('.'.join(labels[start:]), ())
                                      if observed or include_reported or not rule.executable)
        if self.company_rules:
            candidates.extend(self.company_matches(ip))
        if (observed or inferred) not in self.blocklist_exclusions:
            for key in blocklist_keys:
                candidates.extend(self.blocklists.get(key, ()))
        seen = set()
        for rule in candidates:
            if rule.duration == 'app-exit' and rule.lifetime_anchor.partition(':')[0] != str(pid):
                continue
            if not matches_account_scope(rule.account_scope, uid):
                continue
            if rule.executable and rule.executable not in programs:
                continue
            if not rule.matches_port(port, protocol) or id(rule) in seen:
                continue
            seen.add(id(rule))
            yield rule

    def match(self, connection):
        winners = {}
        ambiguous = set()
        interface_ranks = {}
        for rule in self.matches(connection, include_possible_interface=True):
            if rule.handled_locally:
                continue
            backend = rule.backend, rule.policy
            rank = rule_priority(rule)
            if rule.local_interface:
                interface_ranks[backend] = max(rank, interface_ranks.get(backend, ()))
                continue
            current = winners.get(backend)
            current_rank = rule_priority(current) if current is not None else None
            if current_rank is None or rank > current_rank:
                winners[backend] = rule
                ambiguous.discard(backend)
            elif rank == current_rank:
                if rule.action != current.action:
                    ambiguous.add(backend)
                elif rule.port and not current.port:
                    winners[backend] = rule
        return max((rule for backend, rule in winners.items() if backend not in ambiguous
                    and rule_priority(rule) >= interface_ranks.get(backend, ())),
                   key=lambda rule: (rule.action == 'deny', bool(rule.executable), bool(rule.port), bool(rule.address)),
                   default=None)


class FirewallActivity:
    """Keep one last-seen socket per blocked application and endpoint in this session."""

    def __init__(self):
        self.matcher = RuleMatcher(())
        self.recent = OrderedDict()

    def update(self, sockets, seen_at):
        rows = []
        present = set()
        keys = set()
        for socket in sockets:
            if socket.observed_verdict:
                rows.append(socket)
                continue
            target = socket.app, socket.ip, socket.protocol, socket.port, socket.uid, verified_programs(socket)
            present.add(target)
            keys.add(socket.key)
            rule = self.matcher.match(socket)
            row = replace(socket, firewall_rule=rule) if rule else socket
            rows.append(row)
            if row.blocked:
                self.recent[target] = socket, seen_at
                self.recent.move_to_end(target)
            else:
                self.recent.pop(target, None)
        while len(self.recent) > 256:
            self.recent.popitem(last=False)
        expired = []
        for target, (socket, last_seen) in reversed(self.recent.items()):
            rule = self.matcher.match(socket)
            if rule is None or rule.action != 'deny':
                expired.append(target)
            elif target not in present and socket.key not in keys:
                rows.append(replace(socket, firewall_rule=rule, state='Closed', last_seen=last_seen))
                keys.add(socket.key)
        for target in expired:
            del self.recent[target]
        return rows
