"""Page installed blocklist entries and track reported OpenSnitch hits."""

import json
from collections import OrderedDict
from contextlib import ExitStack
from heapq import merge
from itertools import groupby, islice, repeat
from threading import Lock
from time import monotonic, time

from .firewall import PROFILE_ID, installed_blocklist_hosts
from .hostnames import normalized_host
from .preferences import write_settings
from .rule_evidence import MANAGED_RULE

PAGE_SIZE = 100
ENTRY_FILTERS = {'': 'All entries', 'unreviewed': 'Needs review', 'enabled': 'Enabled',
                 'disabled': 'Disabled', 'used': 'Used'}


def search_query(query, offset, entry_filter):
    if (not isinstance(query, str) or len(query) > 253 or type(offset) is not int or offset < 0
            or not isinstance(entry_filter, str) or entry_filter not in ENTRY_FILTERS):
        raise ValueError('Invalid blocklist search.')
    return query.strip().lower()


def matches_filter(entry_filter, *, pending, disabled, hits):
    return (not entry_filter or entry_filter == 'unreviewed' and pending
            or entry_filter == 'disabled' and disabled or entry_filter == 'enabled' and not disabled
            or entry_filter == 'used' and hits > 0)


def read_entries(path, usage, query, offset, *, exclusions=frozenset(), entry_filter=''):
    query = search_query(query, offset, entry_filter)
    with path.open(encoding='ascii') as source:
        rows = []
        for host, pending in installed_blocklist_hosts(source, query):
            hits, timestamp = usage.get(host, (0, None))
            disabled = host in exclusions
            if not matches_filter(entry_filter, pending=pending, disabled=disabled, hits=hits):
                continue
            row = host, hits, timestamp, disabled, pending
            if host == query:
                rows.insert(0, row)
            else:
                rows.append(row)
            if len(rows) > offset + PAGE_SIZE and (not query or host >= query):
                break
    entries = []
    for host, hits, timestamp, disabled, pending in rows[offset:offset + PAGE_SIZE]:
        entry = {'hostname': host, 'hits': hits, 'last_used': timestamp, 'disabled': disabled}
        if pending:
            entry['unreviewed'] = True
        entries.append(entry)
    return {'entries': entries, 'more': len(rows) > offset + PAGE_SIZE, 'offset': offset}


def read_combined_entries(lists, query, offset, *, exclusions=frozenset(), entry_filter=''):
    query = search_query(query, offset, entry_filter)
    with ExitStack() as files:
        # Installed hosts.txt files are sorted and deduplicated by write_blocklist.
        streams = [
            zip(installed_blocklist_hosts(files.enter_context(path.open(encoding='ascii')), query), repeat(index))
            for index, (_name, path, _usage) in enumerate(lists)
        ]
        def hostname_key(item):
            return item[0][0]

        def matching_entries():
            for hostname, matches in groupby(merge(*streams, key=hostname_key), key=hostname_key):
                sources = []
                hits, last_used, pending = 0, None, False
                for (_, unreviewed), index in matches:
                    name, _, usage = lists[index]
                    sources.append(name)
                    pending |= unreviewed
                    count, timestamp = usage.get(hostname, (0, None))
                    hits += count
                    if timestamp is not None and (last_used is None or timestamp > last_used):
                        last_used = timestamp
                disabled = hostname in exclusions
                if matches_filter(entry_filter, pending=pending, disabled=disabled, hits=hits):
                    entry = {'hostname': hostname, 'sources': sources, 'hits': hits, 'last_used': last_used,
                             'disabled': disabled}
                    if pending:
                        entry['unreviewed'] = True
                    yield entry

        entries = list(islice(matching_entries(), offset, offset + PAGE_SIZE + 1))
    return {'entries': entries[:PAGE_SIZE], 'more': len(entries) > PAGE_SIZE, 'offset': offset}


class BlocklistUsage:
    def __init__(self, path, limit=8192):
        self.path = path
        self.limit = limit
        self.lock = Lock()
        self.hits = self.load()
        self.dirty = False
        self.last_save = float('-inf')

    def load(self):
        try:
            if self.path.stat().st_size <= 4 * 1024 * 1024:
                records = json.loads(self.path.read_text(encoding='utf-8'))
                cutoff = time() + 5
                if isinstance(records, dict):
                    valid = []
                    for key, row in records.items():
                        identifier, _, host = key.partition('/')
                        if (PROFILE_ID.fullmatch(identifier) and normalized_host(host) == host and host
                                and isinstance(row, list) and len(row) == 2 and type(row[0]) is int and row[0] > 0
                                and type(row[1]) in (int, float) and 0 < row[1] <= cutoff):
                            valid.append((key, tuple(row)))
                    return OrderedDict(valid[-self.limit:])
        except (OSError, ValueError, RecursionError):
            pass
        return OrderedDict()

    def record(self, events, *, now=None):
        now = time() if now is None else now
        with self.lock:
            for event in sorted(events, key=lambda item: item.unixnano):
                if event.rule.action not in ('deny', 'reject'):
                    continue
                match = MANAGED_RULE.fullmatch(event.rule.name)
                host = normalized_host(event.connection.dst_host)
                if not match or not host:
                    continue
                operator = getattr(getattr(event.rule, 'operator', None), 'operand', '')
                if operator and operator != 'lists.domains':
                    continue
                timestamp = event.unixnano / 1_000_000_000
                key = f'{match[1]}/{host}'
                count, last = self.hits.get(key, (0, 0))
                if last < timestamp <= now + 5:
                    self.hits[key] = count + 1, timestamp
                    self.hits.move_to_end(key)
                    self.dirty = True
            while len(self.hits) > self.limit:
                self.hits.popitem(last=False)
            if monotonic() - self.last_save >= 30:
                self.save()

    def save(self):
        if self.dirty:
            self.last_save = monotonic()
            try:
                write_settings(self.path, self.hits)
            except OSError:
                return
            self.dirty = False

    def flush(self):
        with self.lock:
            self.save()

    def clear(self):
        with self.lock:
            self.path.unlink(missing_ok=True)
            self.hits.clear()
            self.dirty = False

    def entries(self, rule_id):
        prefix = f'{rule_id}/'
        with self.lock:
            return {key.removeprefix(prefix): row for key, row in self.hits.items() if key.startswith(prefix)}
