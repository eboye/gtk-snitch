"""Run the managed DNS proxy and retain aggregate lookup outcomes."""

import os
import re
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path
from selectors import EVENT_READ, DefaultSelector
from signal import SIGTERM, signal
from subprocess import DEVNULL, PIPE, STDOUT, Popen
from time import monotonic, time

DAY_SECONDS = 24 * 60 * 60
READ_SIZE = 64 * 1024
DEBUG_RECORD = rb'\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d+)? DEBUG '
RESOLVED_REPLY = re.compile(DEBUG_RECORD + rb'resolved prefix=dnsproxy '
                            rb'upstream=(?:https|h3|quic|tls)://[^\s\"]+ src=(upstream|fallback)')
FALLBACK = re.compile(DEBUG_RECORD + rb'using fallback prefix=dnsproxy err=.+')
FAILED_LOOKUP = re.compile(DEBUG_RECORD + rb'resolving err prefix=dnsproxy src=(upstream|fallback) err=.+')
SUCCESS_OUTCOMES = ('primary_success', 'fallback_success')


def confirmed_reply(line):
    # Count the selected reply, not every response from attempted upstreams.
    return RESOLVED_REPLY.fullmatch(line) is not None


def resolver_outcomes(line):
    if reply := RESOLVED_REPLY.fullmatch(line):
        return ('fallback_success' if reply[1] == b'fallback' else 'primary_success',)
    if FALLBACK.fullmatch(line):
        return 'primary_failure', 'fallback_started'
    if failure := FAILED_LOOKUP.fullmatch(line):
        return ('fallback_failure' if failure[1] == b'fallback' else 'primary_failure',)
    return ()


def record_lookups(path, counts, *, unit='', outcomes=None):
    outcomes = outcomes or {}
    latest = max(max(counts, default=0), max((second for second, _ in outcomes), default=0))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=0.25)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS lookups (second INTEGER PRIMARY KEY, count INTEGER NOT NULL)')
        db.executemany('INSERT INTO lookups VALUES (?, ?) ON CONFLICT(second) DO UPDATE SET count = count + excluded.count',
                       counts.items())
        db.execute('DELETE FROM lookups WHERE second <= ?', (latest - DAY_SECONDS,))
        if unit:
            db.execute('CREATE TABLE IF NOT EXISTS resolver_outcomes (second INTEGER, unit TEXT, outcome TEXT, '
                       'count INTEGER NOT NULL, PRIMARY KEY (second, unit, outcome))')
            db.executemany('INSERT INTO resolver_outcomes VALUES (?, ?, ?, ?) '
                           'ON CONFLICT(second, unit, outcome) DO UPDATE SET count = count + excluded.count',
                           ((second, unit, outcome, count) for (second, outcome), count in outcomes.items()))
            db.execute('DELETE FROM resolver_outcomes WHERE second <= ?', (latest - DAY_SECONDS,))


def read_lookup_count(path, *, now=None):
    now = int(time()) if now is None else now
    try:
        with closing(sqlite3.connect(f'{path.absolute().as_uri()}?mode=ro', uri=True, timeout=0.25)) as db:
            return db.execute('SELECT COALESCE(SUM(count), 0) FROM lookups WHERE second > ? AND second <= ?',
                              (now - DAY_SECONDS, now)).fetchone()[0]
    except (OSError, sqlite3.Error):
        return None


def read_resolver_outcomes(path, unit, *, now=None):
    now = int(time()) if now is None else now
    try:
        with closing(sqlite3.connect(f'{path.absolute().as_uri()}?mode=ro', uri=True, timeout=0.25)) as db:
            return dict(db.execute('SELECT outcome, SUM(count) FROM resolver_outcomes '
                                   'WHERE second > ? AND second <= ? AND unit = ? GROUP BY outcome',
                                   (now - DAY_SECONDS, now, unit))) or None
    except (OSError, sqlite3.Error):
        return None


def flush_lookups(path, counts, unit, outcomes):
    if counts or outcomes:
        try:
            record_lookups(path, counts, unit=unit, outcomes=outcomes)
        except (OSError, sqlite3.Error):
            # DNS continues serving even if accounting storage is unavailable.
            pass
        counts.clear()
        outcomes.clear()


def run_accounted_proxy(path, arguments, *, unit=''):
    with Popen(arguments, stdin=DEVNULL, stdout=PIPE, stderr=STDOUT) as proxy, DefaultSelector() as selector:
        signal(SIGTERM, lambda *_args: proxy.terminate())
        selector.register(proxy.stdout, EVENT_READ)
        counts = Counter()
        outcomes = Counter()
        partial = b''
        flush_at = monotonic() + 1
        while True:
            timeout = max(0, flush_at - monotonic()) if counts or outcomes else None
            if selector.select(timeout):
                data = os.read(proxy.stdout.fileno(), READ_SIZE)
                if not data:
                    break
                lines = (partial + data).split(b'\n')
                partial = lines.pop()
                if len(partial) > READ_SIZE:
                    # Skip the rest of this oversized line without losing the next record.
                    partial = b' '
                second = int(time())
                for line in lines:
                    for outcome in resolver_outcomes(line):
                        if outcome in SUCCESS_OUTCOMES:
                            counts[second] += 1
                        if unit:
                            outcomes[second, outcome] += 1
            if (counts or outcomes) and monotonic() >= flush_at:
                flush_lookups(path, counts, unit, outcomes)
                flush_at = monotonic() + 1
        flush_lookups(path, counts, unit, outcomes)
        return proxy.wait()


if __name__ == '__main__':
    arguments = sys.argv[2:]
    unit = ''
    if arguments[0] == '--metrics-unit':
        unit, *arguments = arguments[1:]
    sys.exit(run_accounted_proxy(Path(sys.argv[1]), arguments, unit=unit))
