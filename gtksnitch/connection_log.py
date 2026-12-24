from dataclasses import dataclass
from heapq import heappush, heapreplace
from math import inf, nextafter

from .connections import Connection
from .filters import matches_search, search_terms
from .live import HIDDEN_CONNECTION

LOG_PAGE_SIZE = 150
STEP_ENTRIES = 100
DENIAL_WINDOW_SECONDS = 86_400


def matches_denial(row, scope, through):
    return (row.observed_blocked and through - DENIAL_WINDOW_SECONDS < row.event_time <= through
            and (scope != 'blocked' or row.observed_blocklist))


def denial_totals(samples, *, through, hide=None):
    events = {}
    for sample in samples:
        if sample.ended_at + 5 <= through - DENIAL_WINDOW_SECONDS:
            continue
        for row in sample.events:
            if matches_denial(row, 'denied', through) and not (hide and hide(row)):
                key = row.key, row.event_time, row.observed_verdict
                events[key] = events.get(key, False) or row.observed_blocklist
    return len(events), sum(events.values())


@dataclass(frozen=True)
class LogScrollPosition:
    through: float
    offset: float
    anchor: tuple[float, str, str] | None = None

    @property
    def before(self):
        # A saved page includes every event at its newest wall-clock time.
        # Unlike the sample tick, wall-clock time is stable across restarts.
        return nextafter(self.through, inf), 0, '', ''

    @classmethod
    def from_record(cls, record):
        if not isinstance(record, dict):
            return None
        through, offset, anchor = (record.get(name) for name in ('through', 'offset', 'anchor'))
        if (type(through) not in (int, float) or not 0 < through < 2**53
                or type(offset) not in (int, float) or not 0 <= offset < 2**31):
            return None
        if anchor is not None:
            if (not isinstance(anchor, (list, tuple)) or len(anchor) != 3
                    or type(anchor[0]) not in (int, float) or not 0 < anchor[0] <= through
                    or not all(isinstance(value, str) and value and '\x00' not in value for value in anchor[1:])):
                return None
            anchor = tuple(anchor)
        return cls(through, offset, anchor)


@dataclass(frozen=True)
class LogEntry:
    connection: Connection
    timestamp: float
    kind: str
    sampled_at: int
    started_at: float
    archived: bool
    upload: int = 0
    download: int = 0

    @property
    def order(self):
        return self.timestamp, self.sampled_at, self.kind, self.connection.key

    @property
    def scroll_anchor(self):
        key = self.connection.key
        if key.startswith('boot/'):
            key = key.split('/', 2)[-1]
        return self.timestamp, self.kind, key


def log_page(history, filters, **options):
    steps = LogReader().steps(history, filters, **options)
    while True:
        try:
            next(steps)
        except StopIteration as finished:
            return finished.value


class LogReader:
    """Read log pages in steps. Repeated reads skip samples that had no matching entries."""

    def __init__(self):
        self.scope = None
        self.selection = None
        self.unmatched = {}

    def steps(self, history, filters, *, selection=None, from_now=None, traced_keys=(), review_keys=(),
              connection_key=None, before=None, limit=LOG_PAGE_SIZE, hide=None, hide_rules=(), query='', denials=None):
        samples = {sample.sampled_at: sample for sample in history}
        selected = {sample.sampled_at: sample for sample in selection.samples} if selection is not None else {}
        samples.update(selected)
        scope = filters, from_now, traced_keys, review_keys, connection_key, hide_rules, query, denials
        if scope != self.scope or selection is not self.selection:
            self.scope, self.selection, self.unmatched = scope, selection, {}
        else:
            # Hold the skipped samples so that their identities cannot be reused.
            self.unmatched = {id(sample): sample for sample in samples.values() if id(sample) in self.unmatched}
        unmatched = self.unmatched
        terms = (*search_terms(filters.query), *search_terms(query))

        def events(sample):
            show_sample = selection is None or sample.sampled_at in selected
            for row in sample.events:
                if denials is not None and not matches_denial(row, *denials):
                    continue
                if (connection_key is not None and row.key != connection_key) or (hide is not None and hide(row)):
                    continue
                if timestamp := row.event_time:
                    if selection is None or selection.start < timestamp <= selection.end:
                        kind = row.observed_verdict or ('closed' if row.state == 'Closed' else 'observed')
                        yield LogEntry(row, timestamp, kind, 0, timestamp, False)
                elif show_sample:
                    yield LogEntry(row, sample.ended_at, 'observed', sample.sampled_at, sample.started_at, sample.archived)
            if show_sample and denials is None:
                for row in sample.rows:
                    if row.key == HIDDEN_CONNECTION.key or (hide is not None and hide(row)):
                        continue
                    if connection_key is not None and row.key != connection_key:
                        continue
                    upload, download = sample.deltas[row.key]
                    if upload or download:
                        yield LogEntry(row, sample.ended_at, 'transfer', sample.sampled_at, sample.started_at,
                                       sample.archived, upload, download)

        def newest_possible(sample):
            return max(sample.ended_at, max((row.event_time for row in sample.events), default=0))

        newest = []
        seen = set()
        ordered = sorted(((newest_possible(sample), sample) for sample in samples.values()
                          if id(sample) not in unmatched), key=lambda pair: pair[0], reverse=True)
        for ceiling, sample in ordered:
            if len(newest) > limit and ceiling < newest[0][0][0]:
                break
            empty = True
            for index, entry in enumerate(events(sample), 1):
                if index % STEP_ENTRIES == 0:
                    yield
                row, order = entry.connection, entry.order
                if (before is not None and order >= before) or order in seen:
                    empty = False  # Another page or sample can still show this entry.
                    continue
                if from_now is not None:
                    if not row.observed_verdict and sample.sampled_at <= from_now.sampled_after:
                        continue
                    if not from_now.apply((row,)):
                        continue
                if not filters.matches(row, sample.activity, sample.sampled_at,
                                       traced_keys=traced_keys, review_keys=review_keys):
                    continue
                if terms and not matches_search(row, terms):
                    continue
                empty = False
                seen.add(order)
                if len(newest) <= limit:
                    heappush(newest, (order, entry))
                elif order > newest[0][0]:
                    heapreplace(newest, (order, entry))
            if empty:
                unmatched[id(sample)] = sample
            yield

        entries = [entry for _, entry in sorted(newest)]
        return entries[-limit:], len(entries) > limit
