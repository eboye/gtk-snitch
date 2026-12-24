from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, replace
from hashlib import blake2b
from math import ceil
from operator import attrgetter

from .live import HIDDEN_CONNECTION, TrafficBucket
from .preferences import DEFAULT_TRAFFIC_HISTORY_SECONDS

HISTORY_RECORD_LIMIT = 60_000
ARCHIVE_RECORD_LIMIT = 220_000
EXTENDED_RETENTION_SECONDS = 86_400
ARCHIVE_INTERVAL_SECONDS = 900
HOURLY_THRESHOLD_SECONDS = 7 * 86_400
HOURLY_INTERVAL_SECONDS = 3600
SECOND_US = 1_000_000


def history_sample_limit(retention_seconds):
    if retention_seconds > EXTENDED_RETENTION_SECONDS:
        # A detailed window of up to two intervals and the older summaries.
        detailed = ARCHIVE_INTERVAL_SECONDS + 2
        quarter_hours = min(retention_seconds, HOURLY_THRESHOLD_SECONDS) // ARCHIVE_INTERVAL_SECONDS
        hours = max(0, retention_seconds - HOURLY_THRESHOLD_SECONDS) // HOURLY_INTERVAL_SECONDS
        return detailed + quarter_hours + hours + 2
    return retention_seconds // 2  # The live capture interval is two seconds.


def archive_cutoff(now, interval=ARCHIVE_INTERVAL_SECONDS, keep=ARCHIVE_INTERVAL_SECONDS):
    return (int(now) - keep) // interval * interval


def archive_bin(ended_at, interval=ARCHIVE_INTERVAL_SECONDS):
    return ceil(ended_at / interval)


def archive_connection_key(row):
    if row.key == HIDDEN_CONNECTION.key:
        return row.key
    key = row.key.split('/', 2)[-1] if row.key.startswith('boot/') else row.key
    if key.startswith('traffic-archive/'):
        return key
    identity = (row.app, tuple(sorted({owner.executable for owner in row.owners})),
                row.ip, row.port, row.protocol, row.observed_host or row.service_host or row.host,
                row.firewall_rule.action if row.firewall_rule else '')
    if row.direction != 'unknown':
        identity += (row.direction,)
    digest = blake2b(repr(identity).encode(), digest_size=16).hexdigest()
    return f'traffic-archive/{digest}'


@dataclass(frozen=True)
class HistoryDeletion:
    keys: frozenset[str]
    groups: frozenset[str]
    group_ips: frozenset[str]
    through: float

    @classmethod
    def capture(cls, connections, *, through):
        rows = tuple(row for row in connections if row.key != HIDDEN_CONNECTION.key)
        grouped = tuple(row for row in rows if not row.observed_verdict)
        return cls(frozenset(row.key for row in rows),
                   frozenset(archive_connection_key(row) for row in grouped),
                   frozenset(row.ip for row in grouped), through)

    def matches(self, row, *, boot_prefix=''):
        if row.key == HIDDEN_CONNECTION.key:
            return False
        key = row.key if row.observed_verdict else boot_prefix + row.key
        return key in self.keys or (row.ip in self.group_ips and not row.observed_verdict
                                    and archive_connection_key(row) in self.groups)

    def apply(self, sample, *, boot_prefix=''):
        if sample.ended_at > self.through:
            return sample
        deleted = {row.key for row in (*sample.rows, *sample.events) if self.matches(row, boot_prefix=boot_prefix)}
        if not deleted:
            return sample
        return replace(sample,
                       rows=tuple(row for row in sample.rows if row.key not in deleted),
                       events=tuple(row for row in sample.events if row.key not in deleted),
                       deltas={key: counts for key, counts in sample.deltas.items() if key not in deleted},
                       activity={key: value for key, value in sample.activity.items() if key not in deleted})


def archive_samples(samples, interval=ARCHIVE_INTERVAL_SECONDS):
    rows = {}
    events = {}
    deltas = {}
    first_seen = {}
    for sample in samples:
        keys = {}

        def archive_key(row, keys=keys):
            if row.key not in keys:
                keys[row.key] = archive_connection_key(row)
            key = keys[row.key]
            first_seen[key] = min(first_seen.get(key, row.first_seen_at), row.first_seen_at)
            return key

        for row in sample.rows:
            archived = archive_key(row)
            rows[archived] = row
            up, down = sample.deltas[row.key]
            before_up, before_down = deltas.get(archived, (0, 0))
            deltas[archived] = before_up + up, before_down + down
        for row in sample.events:
            if not row.observed_verdict:
                events[archive_key(row)] = row
            else:
                key = ((row.key, row.last_seen, row.observed_verdict)
                       if row.observed_blocked and interval == ARCHIVE_INTERVAL_SECONDS else row.key)
                if key not in events or events[key].last_seen < row.last_seen:
                    events[key] = row

    def summarize(key, row):
        owners = tuple(dict.fromkeys(
            replace(owner, pid='', fd='', parent_pid='', parent_name='', parent_executable='',
                    ancestors=(), ancestry_complete=False, arguments=(), arguments_truncated=False)
            for owner in row.owners
        ))
        return replace(row, key=key, pid='', local_endpoint='', sent=None, received=None, owners=owners,
                       inode=0, cookie='', captured_at=0, counter_identity='',
                       interval_sent=None, interval_received=None, first_seen_at=first_seen[key])

    last = samples[-1]
    activity = {key: (last.sampled_at + int(up > 0), last.sampled_at + int(down > 0))
                for key, (up, down) in deltas.items()}
    return TrafficBucket(
        tuple(summarize(key, row) for key, row in rows.items()), deltas, activity,
        last.sampled_at, samples[0].started_at, last.ended_at,
        tuple(row if row.observed_verdict else summarize(key, row) for key, row in events.items()), True, interval,
    )


def column_start(count, samples_per_column, column):
    columns = (count + samples_per_column - 1) // samples_per_column
    return max(0, count - (columns - column) * samples_per_column)


@dataclass(frozen=True)
class HistoryPage:
    samples: tuple[TrafficBucket, ...]
    older: int | None
    newer: int | None
    can_go_newer: bool
    bin_us: int = 0


class TrafficHistory:
    def __init__(self, *, record_limit=None, retention_seconds=DEFAULT_TRAFFIC_HISTORY_SECONDS):
        self.hours = deque()
        self.archives = deque()
        self.recent = deque()
        self.record_limit = record_limit
        self.record_count = 0
        self.retention_seconds = retention_seconds

    @property
    def samples(self):
        return (*self.hours, *self.archives, *self.recent)

    def append(self, sample):
        # Idle sockets add no traffic to the chart or matches to a selected range.
        deltas = {key: counts for key, counts in sample.deltas.items() if any(counts)}
        rows = tuple(row for row in sample.rows if row.key in deltas)
        activity = {key: deadlines for key, deadlines in sample.activity.items() if key in deltas}
        compact = replace(sample, rows=rows, deltas=deltas, activity=activity)
        directory = (self.hours if sample.resolution_seconds == HOURLY_INTERVAL_SECONDS
                     else self.archives if sample.archived else self.recent)
        directory.append(compact)
        self.record_count += len(rows) + len(sample.events)
        self.prune(sample.sampled_at)
        return compact

    def set_retention(self, seconds, *, now):
        self.retention_seconds = seconds
        self.prune(now)

    def delete(self, request):
        for samples in (self.hours, self.archives, self.recent):
            for index, sample in enumerate(samples):
                updated = request.apply(sample)
                if updated is not sample:
                    self.record_count -= len(sample.rows) + len(sample.events) - len(updated.rows) - len(updated.events)
                    samples[index] = updated

    def prune(self, now):
        cutoff = now - self.retention_seconds * SECOND_US
        for samples in (self.hours, self.archives, self.recent):
            while samples and samples[0].sampled_at <= cutoff:
                self.discard_first(samples)
        extended = self.retention_seconds > EXTENDED_RETENTION_SECONDS
        wall_now = 0
        if available := self.recent or self.archives:
            last = available[-1]
            wall_now = last.ended_at + (now - last.sampled_at) / SECOND_US
        if extended and wall_now:
            self.compact(self.recent, self.archives, archive_cutoff(wall_now), ARCHIVE_INTERVAL_SECONDS)
            if self.retention_seconds > HOURLY_THRESHOLD_SECONDS:
                hourly_cutoff = archive_cutoff(wall_now, HOURLY_INTERVAL_SECONDS, HOURLY_THRESHOLD_SECONDS)
                self.compact(self.archives, self.hours, hourly_cutoff, HOURLY_INTERVAL_SECONDS)
        limit = history_sample_limit(self.retention_seconds)
        record_limit = self.record_limit if self.record_limit is not None else (
            ARCHIVE_RECORD_LIMIT if extended else HISTORY_RECORD_LIMIT
        )
        while (count := len(self.hours) + len(self.archives) + len(self.recent)) and (
            count > limit or (count > 1 and self.record_count > record_limit)
        ):
            # Summarize a full interval before giving up any traffic.
            if self.recent and 0 < self.recent[0].ended_at <= archive_cutoff(wall_now, keep=0):
                self.compact(self.recent, self.archives, self.recent[0].ended_at, ARCHIVE_INTERVAL_SECONDS)
            else:
                self.discard_first(self.hours or self.archives or self.recent)

    def compact(self, source, target, cutoff, interval):
        while source and 0 < source[0].ended_at <= cutoff:
            bucket = archive_bin(source[0].ended_at, interval)
            group = []
            while source and archive_bin(source[0].ended_at, interval) == bucket:
                group.append(self.discard_first(source))
            compact = archive_samples(group, interval)
            target.append(compact)
            self.record_count += len(compact.rows) + len(compact.events)

    def discard_first(self, samples):
        expired = samples.popleft()
        self.record_count -= len(expired.rows) + len(expired.events)
        return expired

    def page(self, size, *, end=None, after=None, bin_us=0):
        samples = self.samples
        clock = attrgetter('sampled_at')
        begin = 0 if after is None else bisect_right(samples, after, key=clock)
        stop = len(samples) if end is None else bisect_right(samples, end, lo=begin, key=clock)
        has_archives = bool(self.archives or self.hours)
        if stop == begin:
            # An older view can outlive the samples it was anchored to.
            stop = min(begin + (1 if bin_us and has_archives else size), len(samples))
        start = max(begin, stop - size)
        if bin_us and has_archives and stop > begin:
            bins = max(1, size * 2 * SECOND_US // bin_us)
            newest = samples[stop - 1].sampled_at
            while True:
                start = bisect_right(samples, newest - bins * bin_us, lo=begin, hi=stop, key=clock)
                oldest = samples[start]
                resolution = oldest.resolution_seconds or (ARCHIVE_INTERVAL_SECONDS if oldest.archived else 0)
                if resolution * SECOND_US <= bin_us:
                    break
                bin_us = resolution * SECOND_US
            next_stop = max(stop + 1, bisect_right(samples, newest + bins * bin_us, lo=stop, key=clock))
        else:
            bin_us = 0
            next_stop = stop + size
        older = samples[start - 1].sampled_at if start > begin else None
        newer = samples[next_stop - 1].sampled_at if next_stop < len(samples) else None
        return HistoryPage(samples[start:stop], older, newer, stop < len(samples), bin_us)
