"""Conservative analysis of GTKSnitch's own firewall rules."""

import json
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from time import time

from .connection_modes import MONITOR_RULE_ACTIONS
from .firewall import Rule
from .firewall_activity import rule_priority

STALE_DAYS = 30
STALE_AFTER = STALE_DAYS * 24 * 60 * 60


@dataclass(frozen=True)
class RuleCoverage:
    rule: Rule
    covering_rule: Rule

    @property
    def overridden(self):
        return self.covering_rule.action != self.rule.action


@dataclass(frozen=True)
class StaleRule:
    rule: Rule
    last_match: float


def destination_keys(rule):
    yield '', '', ''
    if rule.address:
        yield rule.address, '', ''
    if rule.hostname:
        yield '', rule.hostname, ''
    if host := rule.hostname or rule.domain:
        parts = host.split('.')
        for index in range(len(parts) - 1):
            yield '', '', '.'.join(parts[index:])


def outlasts(candidate, rule):
    if candidate.duration == 'always':
        return True
    if candidate.duration == 'boot':
        return rule.duration == 'boot' and candidate.boot == rule.boot
    return rule.expires_at is not None and candidate.expires_at >= rule.expires_at


def may_cover(candidate, rule):
    return (candidate.id != rule.id and (not candidate.profile or candidate.profile == rule.profile)
            and (not candidate.group or candidate.group == rule.group)
            and outlasts(candidate, rule))


def compound_endpoint(rule):
    return rule.port_end or ',' in (rule.address or rule.hostname or rule.domain)


def covers_opensnitch_ports(candidate, rule):
    # The coverage scan excludes port ranges. A port of zero represents all ports.
    if rule.port:
        return candidate.matches_port(rule.port, rule.protocol)
    return not candidate.port and (not candidate.exclude_dns_questions or rule.exclude_dns_questions)


def redundancy_signature(entries):
    records = [(entry.rule.to_record(), entry.covering_rule.to_record()) for entry in entries]
    return sha256(json.dumps(records, sort_keys=True).encode('utf-8')).hexdigest()


def stale_signature(entries):
    records = [(entry.rule.to_record(), entry.last_match) for entry in entries]
    return sha256(json.dumps(records, sort_keys=True).encode('utf-8')).hexdigest()


def inspect_rules(rules, last_used, *, now=None):
    now = time() if now is None else now
    rules = tuple(rule for rule in rules if not rule.disabled and not rule.blocklist and not rule.lifetime_anchor and rule.action not in MONITOR_RULE_ACTIONS
                  and (rule.expires_at is None or rule.expires_at > now))
    opensnitch = defaultdict(list)
    nftables = defaultdict(list)
    stale = []
    for rule in rules:
        if rule.backend == 'opensnitch' and not (rule.verify_executable or rule.app_identity):
            if not compound_endpoint(rule):
                opensnitch[rule.executable, rule.address, rule.hostname, rule.domain].append(rule)
            if (rule.duration == 'always' and (last_match := last_used.get(rule.id)) is not None
                    and rule.created <= last_match <= now - STALE_AFTER and last_match > 0):
                stale.append(StaleRule(rule, last_match))
        elif rule.backend == 'nftables' and rule.action == 'allow' and rule.address:
            nftables[rule.address, rule.protocol, rule.port, rule.account_scope].append(rule)

    coverage = []
    for rule in rules:
        if compound_endpoint(rule):
            continue
        if rule.backend == 'opensnitch' and not (rule.verify_executable or rule.app_identity):
            programs = (rule.executable, '') if rule.executable else ('',)
            candidates = (candidate for address, host, domain in destination_keys(rule)
                          for program in programs for candidate in opensnitch.get((program, address, host, domain), ())
                          if covers_opensnitch_ports(candidate, rule)
                          and rule_priority(candidate) > rule_priority(rule))
        elif rule.backend == 'nftables' and rule.action == 'deny' and rule.address:
            # Endpoint rules precede address rules. An allow only wins within an exact scope.
            candidates = iter(nftables.get((rule.address, rule.protocol, rule.port, rule.account_scope), ()))
        else:
            continue
        if covering := next((candidate for candidate in candidates if may_cover(candidate, rule)), None):
            coverage.append(RuleCoverage(rule, covering))
    return tuple(coverage), tuple(sorted(stale, key=lambda entry: entry.last_match))
