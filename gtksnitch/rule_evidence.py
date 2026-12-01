import json
import re
from collections import OrderedDict
from dataclasses import dataclass, replace
from threading import Lock
from time import monotonic, time

from .connection_modes import MONITOR_RULE_ACTIONS
from .firewall import PROFILE_ID, Rule
from .firewall_activity import RuleMatcher, rule_priority, verified_programs
from .hostnames import normalized_host
from .preferences import write_settings

MANAGED_RULE = re.compile(
    r'gtksnitch-(?:0-priority-|lifetime-|(?:hostname|unverified-hostname|dns-question)-review-|ask-(?:default-)?'
    r'|identity-(?:override-|mismatch-|socket-mismatch-)?)?([0-9a-f]{32})'
)
NANOSECONDS = 1_000_000_000


@dataclass(frozen=True)
class BlockExplanation:
    summary: str
    source: str
    rule: Rule | None = None
    saved_rule_id: str = ''
    reported_rule: str = ''
    reported_at: float | None = None


def explain_block(connection, rules):
    if connection.observed_blocked:
        name = connection.observed_rule
        match = MANAGED_RULE.fullmatch(name)
        saved = next((rule for rule in rules if rule.backend == 'opensnitch' and rule.id == match[1]),
                     None) if match else None
        verdict = 'rejected' if connection.observed_verdict == 'reject' else 'denied'
        summary = {
            'gtksnitch-silent-deny': 'Silent Deny automatically blocked this unmatched request.',
            'gtksnitch-daemon-default': f'OpenSnitch’s default action {verdict} this unmatched request.',
            'gtksnitch-connection-prompt': f'A one-time choice in the connection prompt {verdict} this request.',
            'gtksnitch-app-identity-lookup-timeout': 'GTKSnitch ran out of time to identify the application and blocked the request.',
        }.get(name, f'OpenSnitch reported that it {verdict} this connection.')
        if match and name.startswith('gtksnitch-ask-'):
            summary = (f'OpenSnitch’s default action {verdict} this Ask request.'
                       if name.startswith('gtksnitch-ask-default-') else
                       f'An answer to an Ask rule {verdict} this connection.')
        if match and name.startswith('gtksnitch-lifetime-'):
            summary = f'A temporary connection decision {verdict} this request.'
        if match and name.startswith('gtksnitch-hostname-review-'):
            summary = 'Several reported hostnames shared this address. The request needed a one-time Allow.'
        if match and name.startswith('gtksnitch-unverified-hostname-review-'):
            summary = 'The hostname could not be verified for this connection. The request needed a one-time Allow.'
        if match and name.startswith('gtksnitch-dns-question-review-'):
            summary = 'The reported name may be a DNS question. The saved rule needed a one-time Allow.'
        if match and name.startswith('gtksnitch-identity-'):
            identity = ('the Flatpak publisher' if saved and saved.flatpak_publisher else
                        'the installed Arch package' if saved and saved.arch_package else 'the executable identity')
            summary = (f'GTKSnitch could not verify {identity} and blocked the request.'
                       if name.startswith('gtksnitch-identity-mismatch-') else
                       'A one-time choice blocked this request after application verification failed.')
            if name.startswith('gtksnitch-identity-socket-mismatch-'):
                summary = f'GTKSnitch could not confirm the {connection.protocol.upper()} socket belonged to the registered helper.'
        return BlockExplanation(summary, 'Confirmed by OpenSnitch', rule=saved, saved_rule_id=saved.id if saved else '',
                                reported_rule=name, reported_at=connection.last_seen or None)

    rule = connection.firewall_rule
    if connection.blocked and rule is not None:
        saved = any(item.id == rule.id and item.backend == rule.backend for item in rules) if rule.id else False
        summary = ('This connection matched a GTKSnitch snooze rule.' if rule.snoozed
                   else 'This connection matched a GTKSnitch block rule.')
        return BlockExplanation(summary, 'Policy match · packet verdict unavailable', rule=rule,
                                saved_rule_id=rule.id if saved else '')


@dataclass(frozen=True)
class ApplicableRule:
    rule: Rule
    status: str
    precedence_reason: str = ''
    reported_hostname: str = ''


@dataclass(frozen=True)
class ApplicableRulesReport:
    evidence: str
    reported_at: float | None
    reported_rule_id: str
    matches: tuple[ApplicableRule, ...]


def precedence_reason(winner, lower_rule, winner_rank, lower_rank):
    criterion = next(index for index, (top, lower) in enumerate(zip(winner_rank, lower_rank)) if top != lower)
    if lower_rule.action == 'ask':
        if winner.action != 'ask':
            return 'OpenSnitch applies its matching daemon rule before GTKSnitch can ask.'
        if criterion == 1:
            return 'GTKSnitch checks High-priority Ask rules before Normal-priority Ask rules.'
        return 'GTKSnitch checks Ask rules of the same priority in rule ID order.'
    if winner.direction == 'incoming':
        return (
            'The more specific listener scope is checked first.',
            'The narrower source network is checked first.',
            'A specific local IP address is checked before a rule for all local addresses.',
            'A specific incoming interface is checked before a rule for all interfaces.',
            'Allow exceptions are checked first for the same source and local scope.',
        )[criterion]
    if winner.backend == 'nftables':
        return (
            'An exact IP, port, and protocol match is checked before a destination-only rule.',
            'A single IP address is checked before a company network range.',
            'The narrower socket owner scope is checked first.',
            'Allow exceptions are checked before Block rules of the same scope.',
            'Matching company networks are checked in ascending ASN order.',
        )[criterion]
    if winner.backend == 'firewalld':
        if criterion == 0:
            return f'firewalld checks lower priority numbers first ({winner.priority} before {lower_rule.priority}).'
        return 'firewalld checks Block rules before Allow rules in this policy.'
    if criterion == 0:
        return 'GTKSnitch puts High priority rules before Normal rules in OpenSnitch’s rule-name order.'
    if winner.priority:
        return 'OpenSnitch takes the first matching High-priority rule in rule-name order.'
    if criterion == 1:
        return 'OpenSnitch gives matching Block rules precedence over Allow rules.'
    if winner.action == 'deny':
        return 'OpenSnitch takes the first matching Block in rule-name order.'
    return 'OpenSnitch takes the last matching Allow in rule-name order.'


def applicable_rules(connection, policy, *, matcher=None, now=None, recorded=False):
    now = time() if now is None else now
    matcher = RuleMatcher(policy.rules, blocklist_exclusions=policy.blocklist_exclusions) if matcher is None else matcher
    reported_id = ''
    reported_at = None
    evidence = ''
    if connection.observed_verdict:
        if reason := explain_block(connection, policy.rules):
            evidence, reported_id = reason.summary, reason.saved_rule_id
        else:
            evidence = 'OpenSnitch reported that it allowed this connection.'
            name = MANAGED_RULE.fullmatch(connection.observed_rule)
            saved = next((rule for rule in policy.rules if rule.backend == 'opensnitch' and rule.id == name[1]),
                         None) if name else None
            if connection.observed_rule.startswith('gtksnitch-identity-'):
                evidence = ('A one-time choice allowed this request after application verification failed.'
                            if connection.observed_rule.startswith('gtksnitch-identity-override-') else
                            'GTKSnitch verified the running executable against the trusted Flatpak publisher.'
                            if saved and saved.flatpak_publisher else
                            'GTKSnitch verified the running executable against the installed Arch package.'
                            if saved and saved.arch_package else
                            'GTKSnitch verified the running executable’s identity.')
            elif connection.observed_rule.startswith('gtksnitch-lifetime-'):
                evidence = 'A temporary connection decision allowed this request.'
            if saved is not None:
                reported_id = saved.id
        if connection.observed_rule:
            evidence = f'{evidence}\nReported rule: {connection.observed_rule}'
        reported_at = connection.last_seen or None
    elif recorded and connection.firewall_rule is not None:
        rule = connection.firewall_rule
        evidence = f'Recorded policy match · {rule.title} · {rule.target}\nPacket verdict unavailable.'

    candidates = sorted(matcher.matches(connection, include_reported=True, include_possible_interface=True),
                        key=lambda rule: (rule.backend, rule.policy, rule_priority(rule)), reverse=True)
    observed_host = normalized_host(connection.observed_host)
    first_matches = {}
    possible_interfaces = set()
    matches = []
    for rule in candidates:
        backend = rule.backend, rule.policy
        uses_hostname = bool(rule.domain or rule.hostname or rule.blocklist)
        reason = ''
        if rule.expires_at is not None and rule.expires_at <= now:
            status = 'Expired'
        elif rule.disabled:
            status = 'Disabled'
        elif rule.profile and rule.profile != policy.active_profile:
            status = 'Inactive profile'
        elif rule.group and not policy.rule_groups[rule.group].enabled:
            status = 'Disabled rule group'
        elif not policy.enabled and not (policy.pause_until and rule.action in MONITOR_RULE_ACTIONS):
            status = 'Rules paused'
        elif uses_hostname and not observed_host:
            status = 'Possible hostname match'
        elif rule.local_interface:
            status = 'Possible interface match'
            reason = 'Packet ingress is unavailable in the socket snapshot.'
            possible_interfaces.add(backend)
        elif rule.action in MONITOR_RULE_ACTIONS:
            status = 'Monitor rule'
            reason = 'Runs independently of the connection verdict.'
        elif rule.lifetime_anchor:
            status = 'Temporary decision'
            reason = 'GTKSnitch applies this decision to new requests that reach its OpenSnitch helper.'
        elif rule.flatpak_publisher:
            status = 'Identity check'
            reason = 'GTKSnitch checks the running executable against the Flatpak commit and administrator-pinned signer.'
        elif rule.arch_package:
            status = 'Identity check'
            reason = 'GTKSnitch checks the running executable against pacman’s signature-validated package manifest.'
            if rule.arch_helpers:
                reason += ' Registered helpers also need to belong to the verified systemd service or scope.'
        elif rule.verify_executable or rule.app_identity:
            status = 'Identity check'
            reason = ('GTKSnitch checks the running executable against the managed app catalogue.'
                      if rule.app_identity else 'GTKSnitch verifies the running executable before issuing an Allow verdict.')
        elif backend not in first_matches:
            status = 'Conditional precedence' if backend in possible_interfaces else 'First managed match'
            if status == 'Conditional precedence':
                reason = 'An interface-specific rule may take precedence.'
            if rule.action == 'ask':
                reason = 'GTKSnitch asks when OpenSnitch has no matching daemon rule and the current mode supports prompts.'
            first_matches[backend] = len(matches)
        else:
            first = first_matches[backend]
            winner = matches[first].rule
            winner_rank, rank = rule_priority(winner), rule_priority(rule)
            if winner_rank == rank:
                if matches[first].status == 'Conditional precedence':
                    status, reason = matches[first].status, matches[first].precedence_reason
                else:
                    status = 'Same top precedence'
                    reason = ('firewalld leaves the order of these same-priority rules unspecified.'
                              if rule.backend == 'firewalld' and rule.priority else
                              'These matching rules have the same action and priority.')
                    matches[first] = replace(matches[first], status=status, precedence_reason=reason)
            else:
                status = 'Also matches'
                reason = precedence_reason(winner, rule, winner_rank, rank)
        if (status in ('Identity check', 'Temporary decision') and rule.action == 'allow'
                and (rule.hostname or rule.domain) and connection.port != 53):
            reason += ' The reported hostname also requires a one-time decision.'
        matches.append(ApplicableRule(rule, status, reason, observed_host if uses_hostname else ''))
    order = {'First managed match': 0, 'Same top precedence': 0, 'Conditional precedence': 0,
             'Also matches': 1, 'Monitor rule': 1, 'Temporary decision': 1, 'Identity check': 1,
             'Possible hostname match': 2, 'Possible interface match': 2,
             'Inactive profile': 3, 'Disabled rule group': 4, 'Disabled': 4, 'Rules paused': 5, 'Expired': 6}
    return ApplicableRulesReport(evidence, reported_at, reported_id,
                                 tuple(sorted(matches, key=lambda item: order[item.status])))


def process_rule_matches(process, rules, connections, *, known_executables=(), blocklist_exclusions=frozenset()):
    rows = [row for row in connections if process in row.process_names]
    programs = set(known_executables)
    for row in rows:
        programs.update(verified_programs(row, owner_name=process, include_reported=True))
    evidence = {rule.id: 'executable' for rule in rules if rule.executable and rule.executable in programs}
    shared = tuple(rule for rule in rules if not rule.executable)
    matcher = RuleMatcher(shared, blocklist_exclusions=blocklist_exclusions)
    managed_ids = {rule.id for rule in rules if rule.backend == 'opensnitch'}
    for row in rows:
        observed_host = normalized_host(row.observed_host)
        for rule in matcher.matches(row, include_reported=True, include_possible_interface=True):
            if rule.local_interface:
                evidence.setdefault(rule.id, 'possible-interface')
            elif not observed_host and (rule.hostname or rule.domain or rule.blocklist):
                evidence.setdefault(rule.id, 'possible-hostname')
            elif evidence.get(rule.id) != 'reported':
                evidence[rule.id] = 'endpoint'
        if row.observed_verdict and (reported := MANAGED_RULE.fullmatch(row.observed_rule)):
            identifier = reported[1]
            if identifier in managed_ids and evidence.get(identifier) != 'executable':
                evidence[identifier] = 'reported'
    return evidence


class RuleUsage:
    def __init__(self, limit=4096, *, path=None):
        self.path = path
        self.limit = limit
        self.lock = Lock()
        self.matches = self.load_matches()
        self.dirty = False
        self.last_save = float('-inf')

    def load_matches(self):
        if self.path is not None:
            try:
                if self.path.stat().st_size <= 1024 * 1024:
                    data = json.loads(self.path.read_text(encoding='utf-8'))
                    if isinstance(data, dict):
                        cutoff = time() + 5
                        cutoff_ns = round(cutoff * NANOSECONDS)
                        valid = []
                        for key, value in data.items():
                            if not PROFILE_ID.fullmatch(key):
                                continue
                            if type(value) in (int, float) and 0 < value <= cutoff:
                                # Old records have a last match but no count.
                                valid.append((key, (value, 0)))
                            elif (isinstance(value, list) and len(value) == 2 and type(value[0]) is int
                                  and 0 < value[0] <= cutoff_ns
                                  and type(value[1]) is int and value[1] > 0):
                                valid.append((key, tuple(value)))
                        return OrderedDict(valid[-self.limit:])
            except (OSError, ValueError, RecursionError):
                pass
        return OrderedDict()

    def record(self, events, *, now=None):
        now = time() if now is None else now
        cutoff = round((now + 5) * NANOSECONDS)
        with self.lock:
            for event in sorted(events, key=lambda item: item.unixnano):
                if event.rule.action not in ('allow', 'deny', 'reject'):
                    continue
                match = MANAGED_RULE.fullmatch(event.rule.name)
                if match is None:
                    continue
                timestamp = event.unixnano
                identifier = match[1]
                last, count = self.matches.get(identifier, (0, 0))
                newer = timestamp > last if count else timestamp / NANOSECONDS > last
                if newer and timestamp <= cutoff:
                    self.matches[identifier] = timestamp, count + 1
                    self.matches.move_to_end(identifier)
                    self.dirty = True
            while len(self.matches) > self.limit:
                self.matches.popitem(last=False)
            if monotonic() - self.last_save >= 30:
                self.save_matches()

    def save_matches(self):
        if self.path is None or not self.dirty:
            return
        self.last_save = monotonic()
        try:
            write_settings(self.path, {key: (stamp, count) if count else stamp
                                       for key, (stamp, count) in self.matches.items()})
        except OSError:
            return  # Match tracking must not interrupt the OpenSnitch event stream.
        self.dirty = False

    def flush(self):
        with self.lock:
            self.save_matches()

    def clear(self):
        with self.lock:
            if self.path is not None:
                self.path.unlink(missing_ok=True)
            self.matches.clear()
            self.dirty = False

    def snapshot(self):
        with self.lock:
            return (
                {key: stamp / NANOSECONDS if count else stamp for key, (stamp, count) in self.matches.items()},
                {key: count for key, (_, count) in self.matches.items() if count},
            )
