import json
from collections import defaultdict
from dataclasses import dataclass, replace
from ipaddress import ip_address
from itertools import chain, islice

from .connection_groups import group_path, registrable_domain
from .connections import Connection
from .firewall_activity import verified_programs
from .hostnames import normalized_host

REVIEW_LIMIT = 500
RESTORE_BATCH = 100


def review_key(row, *, legacy=False):
    # Socket IDs change on reconnect. Use known rule scopes to distinguish observations.
    identity = row.app, sorted(verified_programs(row)), row.ip, row.protocol, row.port
    if not legacy:
        identity = (*identity, normalized_host(row.observed_host), row.direction == 'incoming')
    return json.dumps(identity, separators=(',', ':'))


def review_dismissed(row, key, dismissed):
    return key in dismissed or bool(dismissed and review_key(row, legacy=True) in dismissed)


def review_socket_identity(row):
    if row.cookie and row.uid is not None and not row.observed_verdict:
        return row.uid, row.key, row.cookie
    return None


@dataclass(frozen=True)
class ReviewItem:
    key: str
    connection: Connection
    first_seen: float
    last_seen: float

    @property
    def path(self):
        return group_path(self.connection, 'app')


@dataclass(frozen=True)
class ReviewGroup:
    key: tuple[bool, str, str]
    title: str
    items: tuple[ReviewItem, ...]

    @property
    def incoming(self):
        return self.key[0]

    @property
    def scope(self):
        return '' if self.incoming else self.key[1]

    @property
    def target(self):
        return self.key[2] if self.scope else ''


def destination_scope(row):
    if host := normalized_host(row.observed_host):
        if domain := registrable_domain(host):
            return 'domain', domain
        return 'hostname', host
    try:
        address = ip_address(row.ip)
    except ValueError:
        return '', 'Unknown destination'
    if address.is_unspecified or getattr(address, 'scope_id', None):
        return '', str(address)
    return 'address', str(address)


def review_groups(items, grouping):
    grouped = defaultdict(list)
    for item in items:
        row = item.connection
        if grouping == 'process':
            programs = verified_programs(row)
            scope, target = ('program', programs[0]) if len(programs) == 1 and programs[0].isprintable() else ('', row.app)
        else:
            scope, target = destination_scope(row)
        grouped[row.direction == 'incoming', scope, target].append(item)

    result = []
    for key, members in grouped.items():
        incoming, scope, target = key
        title = members[0].connection.app if scope == 'program' else target
        if incoming:
            title = f'{title} · Incoming'
        ordered = sorted(members, key=lambda item: item.last_seen, reverse=True)
        result.append(ReviewGroup(key, title, tuple(ordered)))
    return tuple(sorted(result, key=lambda group: (group.title.casefold(), group.key)))


class ConnectionReview:
    def __init__(self, limit=REVIEW_LIMIT):
        self.limit = limit
        self.items = {}
        self.restoring_names = None

    def observe(self, rows, timestamp, *, dismissed=(), restoring=False):
        first_seen = {}
        if not restoring:
            rows = tuple(rows)
            first_seen = self.withdraw_socket_names(rows, timestamp)
            if self.restoring_names is not None:
                self.restoring_names.update((identity, bool(row.observed_host)) for row in rows
                                            if (identity := review_socket_identity(row)) is not None)
        for row in rows:
            if row.observed_verdict and not row.review_mode:
                continue
            seen = row.last_seen if row.review_mode else timestamp
            key = review_key(row)
            if review_dismissed(row, key, dismissed):
                continue
            initial = min(seen, first_seen.get(key, seen))
            earlier = self.items.get(key)
            if earlier is None:
                if not restoring or row.review_mode or len(self.items) < self.limit:
                    self.items[key] = ReviewItem(key, row, initial, seen)
            else:
                current = bool(row.review_mode), seen
                previous = bool(earlier.connection.review_mode), earlier.last_seen
                connection, updated = (row, seen) if current >= previous else (earlier.connection, earlier.last_seen)
                self.items[key] = ReviewItem(key, connection, min(initial, earlier.first_seen), updated)
        if len(self.items) > self.limit:
            newest = sorted(self.items.values(), key=lambda item: (bool(item.connection.review_mode), item.last_seen),
                            reverse=True)
            self.items = {item.key: item for item in newest[:self.limit]}

    def withdraw_socket_names(self, rows, timestamp):
        unnamed = {identity: row for row in rows
                   if not row.observed_host and (identity := review_socket_identity(row)) is not None}
        first_seen = {}
        if unnamed:
            for key, item in tuple(self.items.items()):
                if not item.connection.observed_host or item.last_seen > timestamp:
                    continue
                if row := unnamed.get(review_socket_identity(item.connection)):
                    del self.items[key]
                    replacement = review_key(row)
                    first_seen[replacement] = min(first_seen.get(replacement, item.first_seen), item.first_seen)
        return first_seen

    def restore(self, samples, *, dismissed=()):
        for _ in self.restore_steps(samples, dismissed=dismissed):
            pass

    def restore_steps(self, samples, *, dismissed=()):
        # Restore newest first to keep the inbox bounded. Remember each socket's
        # latest evidence so an older snapshot cannot bring back a withdrawn name.
        # Live snapshots can arrive between steps and update this evidence.
        self.restoring_names = latest_names = {}
        for item in sorted(self.items.values(), key=lambda item: item.last_seen, reverse=True):
            if (identity := review_socket_identity(item.connection)) is not None:
                latest_names.setdefault(identity, bool(item.connection.observed_host))

        def restore_row(row):
            if (identity := review_socket_identity(row)) is not None:
                has_name = latest_names.setdefault(identity, bool(row.observed_host))
                if row.observed_host and not has_name:
                    return replace(row, observed_host='')
            return row

        try:
            for sample in reversed(samples):
                rows = map(restore_row, chain(sample.events, sample.rows))
                while batch := tuple(islice(rows, RESTORE_BATCH)):
                    self.observe(batch, sample.ended_at, dismissed=dismissed, restoring=True)
                    yield
        finally:
            self.restoring_names = None

    def pending(self, cutoff, match_rule, dismissed=()):
        for key, item in list(self.items.items()):
            if item.last_seen < cutoff:
                del self.items[key]
        return tuple(item for item in self.items.values()
                     if not review_dismissed(item.connection, item.key, dismissed) and not match_rule(item.connection))
