import ctypes
import gc
import json
import os
import sqlite3
import sys
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from enum import Enum, auto
from itertools import groupby
from pathlib import Path
from time import monotonic, time
from uuid import uuid4

from gi.repository import GLib

from .connections import Connection, Place, ProcessOwner
from .firewall import Rule
from .live import HIDDEN_CONNECTION, TrafficBucket
from .preferences import DEFAULT_TRAFFIC_HISTORY_SECONDS
from .traffic_encryption import HistoryCipher, TrafficEncryptionError, history_key
from .traffic_history import (
    ARCHIVE_INTERVAL_SECONDS,
    ARCHIVE_RECORD_LIMIT,
    EXTENDED_RETENTION_SECONDS,
    HISTORY_RECORD_LIMIT,
    HOURLY_INTERVAL_SECONDS,
    HOURLY_THRESHOLD_SECONDS,
    archive_bin,
    archive_cutoff,
    archive_samples,
    history_sample_limit,
)

SAVE_INTERVAL = 10
LOAD_RETRY_INTERVAL = 60
LOAD_SWITCH_SECONDS = .0002
CLOCK_SETTLE_SECONDS = 3600
CLOCK_UNSYNCHRONIZED = 5
HISTORY_BYTES = 32 * 1024 * 1024
ARCHIVE_BYTES = 128 * 1024 * 1024
ENCRYPTION_VERSION = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS samples (
    ended_at REAL PRIMARY KEY,
    boot TEXT NOT NULL,
    records INTEGER NOT NULL,
    payload BLOB NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0
)
"""


class ClockTrust(Enum):
    SETTLING = auto()  # Time sync may still correct the clock, so it cannot decide what to delete.
    UNSYNCHRONIZED = auto()
    SYNCHRONIZED = auto()


def adjtimex():
    # A zeroed timex request reads the state without changing the clock. The buffer exceeds its size.
    return ctypes.CDLL(None).adjtimex(ctypes.create_string_buffer(1024))


def clock_trust(uptime=None):
    if 0 <= adjtimex() < CLOCK_UNSYNCHRONIZED:
        return ClockTrust.SYNCHRONIZED
    # A computer without time sync still has to expire its history.
    uptime = monotonic() if uptime is None else uptime
    return ClockTrust.SETTLING if uptime < CLOCK_SETTLE_SECONDS else ClockTrust.UNSYNCHRONIZED


def traffic_store_path():
    root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    return root / 'gtksnitch' / 'traffic.sqlite3'


def current_boot_id():
    try:
        return Path('/proc/sys/kernel/random/boot_id').read_text().strip() or uuid4().hex
    except OSError:
        return uuid4().hex


def encode_row(row):
    rule = row.firewall_rule
    if rule is not None and (rule.prefixes or rule.notes or rule.modified_at):
        # Traffic history needs the matched rule, without its full CIDR list or editable notes.
        row = replace(row, firewall_rule=replace(rule, prefixes=(), notes='', modified_at=0))
    return asdict(row)


def decode_row(data, boot_prefix):
    if data['place'] is not None:
        data['place'] = Place(**data['place'])
    if data.get('vpn_exit') is not None:
        data['vpn_exit'] = Place(**data['vpn_exit'])
    data['owners'] = tuple(ProcessOwner.from_record(owner) for owner in data['owners'])
    if data['firewall_rule'] is not None:
        data['firewall_rule'] = Rule(**data['firewall_rule'])
    data['domain_matches'] = tuple(tuple(match) for match in data['domain_matches'])
    data['blocklist_keys'] = tuple(data['blocklist_keys'])
    if not data['observed_verdict'] and data['key'] != HIDDEN_CONNECTION.key:
        data['key'] = boot_prefix + data['key']
    return Connection(**data)


def encode_sample(sample):
    record = {
        'started_at': sample.started_at, 'sampled_at': sample.sampled_at,
        'rows': [encode_row(row) for row in sample.rows],
        'events': [encode_row(row) for row in sample.events],
        'deltas': sample.deltas, 'activity': sample.activity,
    }
    return zlib.compress(json.dumps(record, separators=(',', ':')).encode(), level=1)


def decode_sample(payload, boot_prefix, tick, ended_at, *, resolution=0):
    record = json.loads(zlib.decompress(payload))
    tick = record['sampled_at'] if tick is None else tick
    rows = tuple(decode_row(row, boot_prefix) for row in record['rows'])
    events = tuple(decode_row(row, boot_prefix) for row in record['events'])
    def restored_key(key):
        return key if key == HIDDEN_CONNECTION.key else boot_prefix + key

    deltas = {restored_key(key): tuple(counts) for key, counts in record['deltas'].items()}
    activity = {}
    for key in record['deltas']:
        up, down = record['activity'].get(key, (0, 0))
        # A previous boot can map to negative monotonic times. Keep activity relative to its sample.
        activity[restored_key(key)] = (tick + int(up > record['sampled_at']), tick + int(down > record['sampled_at']))
    # A value of 1 is the archived flag written before resolution was recorded.
    resolution = ARCHIVE_INTERVAL_SECONDS if resolution == 1 else resolution
    return TrafficBucket(rows, deltas, activity, tick, record['started_at'], ended_at, events,
                         bool(resolution), resolution)


class TrafficStore:
    def __init__(self, path=None, *, boot_id=None, key_provider=history_key):
        self.path = traffic_store_path() if path is None else path
        self.boot_id = current_boot_id() if boot_id is None else boot_id
        self.key_provider = key_provider
        self.cipher = None
        self.unreadable = 0

    @contextmanager
    def open(self):
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute('PRAGMA secure_delete = ON')
            db.execute('BEGIN IMMEDIATE')
            version, = db.execute('PRAGMA user_version').fetchone()
            if version not in (0, ENCRYPTION_VERSION):
                raise TrafficEncryptionError('This version of GTKSnitch cannot open the saved traffic history format.')
            cipher = self.cipher or HistoryCipher(self.key_provider(create=version == 0))
            if version == 0:
                self.migrate(db, cipher)
            else:
                self.verify_key(cipher, db.execute('SELECT proof FROM history_encryption').fetchone())
            self.cipher = cipher
            yield db

    @staticmethod
    def verify_key(cipher, proof):
        if proof is None or cipher.decrypt(proof[0], cipher.proof_context) != b'':
            raise TrafficEncryptionError('The saved traffic history key check is invalid.')

    @staticmethod
    def migrate(db, cipher):
        db.execute(SCHEMA)
        if 'archived' not in {column[1] for column in db.execute('PRAGMA table_info(samples)')}:
            db.execute('ALTER TABLE samples ADD COLUMN archived INTEGER NOT NULL DEFAULT 0')
        db.execute('CREATE INDEX IF NOT EXISTS samples_resolution ON samples(archived, ended_at)')
        for ended, boot, records, payload, resolution in db.execute(
            'SELECT ended_at, boot, records, payload, archived FROM samples ORDER BY ended_at',
        ):
            context = cipher.sample_context(ended, boot, records, resolution)
            db.execute('UPDATE samples SET payload = ? WHERE ended_at = ?',
                       (cipher.encrypt(payload, context), ended))
        db.execute('CREATE TABLE history_encryption (proof BLOB NOT NULL)')
        proof = cipher.encrypt(b'', cipher.proof_context)
        db.execute('INSERT INTO history_encryption VALUES (?)', (proof,))
        db.execute(f'PRAGMA user_version = {ENCRYPTION_VERSION}')

    def record(self, sample, boot):
        resolution = sample.resolution_seconds or int(sample.archived)
        records = len(sample.rows) + len(sample.events)
        context = self.cipher.sample_context(sample.ended_at, boot, records, resolution)
        return sample.ended_at, boot, records, self.cipher.encrypt(encode_sample(sample), context), resolution

    def restore_sample(self, row, *, prefix='', tick=None):
        ended, boot, records, payload, resolution = row
        context = self.cipher.sample_context(ended, boot, records, resolution)
        return decode_sample(self.cipher.decrypt(payload, context), prefix, tick, ended, resolution=resolution)

    def compact(self, db, cutoff, interval, resolutions):
        placeholders = ','.join('?' for _ in resolutions)
        condition = f'archived IN ({placeholders}) AND ended_at <= ?'
        params = (*resolutions, cutoff)
        batches = []
        summarized = []
        samples = db.execute(
            f'SELECT ended_at, boot, records, payload, archived FROM samples WHERE {condition} ORDER BY ended_at',
            params,
        )
        for (boot, _), group in groupby(samples, key=lambda row: (row[1], archive_bin(row[0], interval))):
            raw = []
            for row in group:
                try:
                    raw.append(self.restore_sample(row))
                except (TrafficEncryptionError, KeyError, TypeError, ValueError, zlib.error):
                    continue
            if raw:
                summarized.extend((sample.ended_at,) for sample in raw)
                batches.append(self.record(archive_samples(raw, interval), boot))
        if batches:
            db.executemany('DELETE FROM samples WHERE ended_at = ?', summarized)
            db.executemany('INSERT OR REPLACE INTO samples VALUES (?, ?, ?, ?, ?)', batches)

    def prune(self, db, now, retention_seconds, trust):
        if trust is ClockTrust.SETTLING:
            return
        db.execute('DELETE FROM samples WHERE ended_at <= ?', (now - retention_seconds,))
        if trust is ClockTrust.SYNCHRONIZED:
            db.execute('DELETE FROM samples WHERE ended_at > ?', (now,))
        extended = retention_seconds > EXTENDED_RETENTION_SECONDS
        if extended:
            self.compact(db, archive_cutoff(now), ARCHIVE_INTERVAL_SECONDS, (0,))
        if retention_seconds > HOURLY_THRESHOLD_SECONDS:
            cutoff = archive_cutoff(now, HOURLY_INTERVAL_SECONDS, HOURLY_THRESHOLD_SECONDS)
            self.compact(db, cutoff, HOURLY_INTERVAL_SECONDS, (1, ARCHIVE_INTERVAL_SECONDS))
        summarized = 0
        while expired := self.over_limit(db, now, retention_seconds):
            # Summarize full intervals before giving up any traffic.
            complete = archive_cutoff(now, keep=0)
            oldest, = db.execute('SELECT min(ended_at) FROM samples WHERE archived = 0 AND ended_at > ? AND ended_at <= ?',
                                 (summarized, complete)).fetchone()
            if oldest is not None:
                summarized = archive_bin(oldest) * ARCHIVE_INTERVAL_SECONDS
                self.compact(db, summarized, ARCHIVE_INTERVAL_SECONDS, (0,))
            else:
                db.executemany('DELETE FROM samples WHERE ended_at = ?', expired)
                break

    @staticmethod
    def over_limit(db, now, retention_seconds):
        extended = retention_seconds > EXTENDED_RETENTION_SECONDS
        limit = history_sample_limit(retention_seconds)
        record_limit = ARCHIVE_RECORD_LIMIT if extended else HISTORY_RECORD_LIMIT
        byte_limit = ARCHIVE_BYTES if extended else HISTORY_BYTES
        count = stored_bytes = 0
        expired = []
        for index, (ended, records, size) in enumerate(db.execute(
            'SELECT ended_at, records, length(payload) FROM samples WHERE ended_at <= ? ORDER BY ended_at DESC', (now,),
        )):
            count += records
            stored_bytes += size
            if index >= limit or stored_bytes > byte_limit or (index and count > record_limit):
                expired.append((ended,))
        return expired

    def write(self, samples, *, now, retention_seconds=DEFAULT_TRAFFIC_HISTORY_SECONDS, trust=ClockTrust.SYNCHRONIZED):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.touch(mode=0o600)
        with self.open() as db:
            rows = (self.record(sample, self.boot_id) for sample in samples)
            db.executemany('INSERT OR REPLACE INTO samples VALUES (?, ?, ?, ?, ?)', rows)
            self.prune(db, now, retention_seconds, trust)

    def load(self, *, now, monotonic_now, retention_seconds=DEFAULT_TRAFFIC_HISTORY_SECONDS,
             trust=ClockTrust.SYNCHRONIZED):
        samples = []
        self.unreadable = 0
        if not self.path.exists():
            return samples
        with self.open() as db:
            self.prune(db, now, retention_seconds, trust)
            for row in db.execute(
                'SELECT ended_at, boot, records, payload, archived FROM samples '
                'WHERE ended_at > ? AND ended_at <= ? ORDER BY ended_at', (now - retention_seconds, now),
            ):
                ended_at, boot_id = row[:2]
                tick = monotonic_now - max(1, round((now - ended_at) * GLib.USEC_PER_SEC))
                if samples and tick <= samples[-1].sampled_at:
                    continue
                prefix = '' if boot_id == self.boot_id else f'boot/{boot_id}/'
                try:
                    sample = self.restore_sample(row, prefix=prefix, tick=tick)
                except TrafficEncryptionError:
                    # The key was verified on opening, so only this sample is damaged.
                    self.unreadable += 1
                    continue
                except (KeyError, TypeError, ValueError, zlib.error):
                    continue
                samples.append(sample)
        return samples

    def read_recorded(self, after, through, *, limit=128):
        if not self.path.is_file():
            return []
        uri = self.path.absolute().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute('BEGIN')
            version, = db.execute('PRAGMA user_version').fetchone()
            if version == 0 and db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'samples'").fetchone() is None:
                return []  # The recorder can create the file before its first write commits.
            if version != ENCRYPTION_VERSION:
                raise TrafficEncryptionError('Open GTKSnitch to upgrade legacy traffic history before exporting it.'
                                             if version == 0 else
                                             'This version of GTKSnitch cannot open the saved traffic history format.')
            rows = db.execute(
                'SELECT ended_at, boot, records, payload, archived FROM samples '
                'WHERE ended_at > ? AND ended_at <= ? ORDER BY ended_at LIMIT ?', (after, through, limit),
            ).fetchall()
            if not rows:
                return []
            proof = db.execute('SELECT proof FROM history_encryption').fetchone()

        cipher = self.cipher or HistoryCipher(self.key_provider(create=False))
        self.verify_key(cipher, proof)
        self.cipher = cipher
        return [self.restore_sample(row, prefix='' if row[1] == self.boot_id else f'boot/{row[1]}/')
                for row in rows]

    def trim(self, *, now, retention_seconds, trust=ClockTrust.SYNCHRONIZED):
        if self.path.exists():
            with self.open() as db:
                self.prune(db, now, retention_seconds, trust)

    def clear(self):
        if self.path.exists():
            with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
                db.execute('PRAGMA secure_delete = ON')
                db.execute('BEGIN IMMEDIATE')
                if db.execute("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'samples'").fetchone():
                    db.execute('DELETE FROM samples')

    def delete(self, request):
        if not self.path.exists():
            return
        with self.open() as db:
            for row in db.execute(
                'SELECT ended_at, boot, records, payload, archived FROM samples WHERE ended_at <= ? ORDER BY ended_at',
                (request.through,),
            ):
                ended, boot = row[:2]
                try:
                    sample = self.restore_sample(row)
                except (KeyError, TypeError, ValueError, zlib.error):
                    continue
                prefix = '' if boot == self.boot_id else f'boot/{boot}/'
                if (updated := request.apply(sample, boot_prefix=prefix)) is not sample:
                    _, _, records, payload, resolution = self.record(updated, boot)
                    db.execute('UPDATE samples SET records = ?, payload = ?, archived = ? WHERE ended_at = ?',
                               (records, payload, resolution, ended))


def load_history(store, **options):
    """Load saved history on a worker thread without holding up the window."""
    collecting = gc.isenabled()
    interval = sys.getswitchinterval()
    # Each collection stops every thread to examine all of the rows loaded so far.
    gc.disable()
    # GTK calls take the interpreter back after each one. The default wait of 5 ms adds up in a single redraw.
    sys.setswitchinterval(LOAD_SWITCH_SECONDS)
    try:
        samples = store.load(**options)
        # History has no reference cycles, so later collections can skip it. Expired rows are still freed.
        gc.freeze()
        return samples
    finally:
        sys.setswitchinterval(interval)
        if collecting:
            gc.enable()


class TrafficRecorder:
    def __init__(self, on_loaded, retention_seconds=DEFAULT_TRAFFIC_HISTORY_SECONDS, *, on_error):
        self.store = TrafficStore()
        self.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix='traffic-history')
        self.on_loaded = on_loaded
        self.on_error = on_error
        self.error = ''
        self.notice = ''
        self.pending = []
        self.writing = None
        self.closed = self.cleared = False
        self.retention_seconds = retention_seconds
        self.restore_cutoff = 0
        self.history_loaded = False
        self.next_load_attempt = 0
        self.start_load()
        self.timer = GLib.timeout_add_seconds(SAVE_INTERVAL, self.flush)

    def start_load(self):
        # Judge the clock along with reading it. Time sync can correct it before the worker runs.
        trust = clock_trust()
        load = self.worker.submit(load_history, self.store, trust=trust, now=time(),
                                  monotonic_now=GLib.get_monotonic_time(), retention_seconds=self.retention_seconds)
        self.next_load_attempt = GLib.get_monotonic_time() + LOAD_RETRY_INTERVAL * GLib.USEC_PER_SEC
        load.add_done_callback(lambda result: GLib.idle_add(self.finish_load, result))

    def set_error(self, error):
        if not self.closed and error != self.error:
            self.error = error
            if error:
                print(f'Could not access saved traffic history: {error}', file=sys.stderr)
            self.on_error(error)
        return GLib.SOURCE_REMOVE

    def finished_write(self, future):
        try:
            future.result()
        except (OSError, sqlite3.Error, TypeError, ValueError) as error:
            GLib.idle_add(self.set_error, str(error))
        else:
            GLib.idle_add(self.set_error, self.notice)

    def finish_load(self, future):
        if not self.closed and not self.cleared:
            try:
                samples = future.result()
            except (OSError, sqlite3.Error, TypeError, ValueError) as error:
                self.set_error(str(error))
            else:
                self.history_loaded = True
                if count := self.store.unreadable:
                    self.notice = f'{count} saved {"sample" if count == 1 else "samples"} could not be read.'
                self.set_error(self.notice)
                self.on_loaded([sample for sample in samples if sample.ended_at > self.restore_cutoff])
        return GLib.SOURCE_REMOVE

    def record(self, sample):
        self.pending.append(sample)
        limit = history_sample_limit(self.retention_seconds)
        records = 0
        for index in range(len(self.pending) - 1, -1, -1):
            records += len(self.pending[index].rows) + len(self.pending[index].events)
            if index < len(self.pending) - 1 and records > HISTORY_RECORD_LIMIT:
                del self.pending[:index + 1]
                break
        del self.pending[:-limit]

    def set_retention(self, seconds):
        previous = self.retention_seconds
        self.retention_seconds = seconds
        trust = clock_trust()
        now = time()
        if seconds < previous:
            self.restore_cutoff = max(self.restore_cutoff, now - seconds)
            self.pending = [sample for sample in self.pending if sample.ended_at > self.restore_cutoff]
        if (seconds < previous or previous <= EXTENDED_RETENTION_SECONDS < seconds
                or previous <= HOURLY_THRESHOLD_SECONDS < seconds):
            self.writing = self.worker.submit(self.store.trim, now=now, retention_seconds=seconds, trust=trust)
            self.writing.add_done_callback(self.finished_write)

    def flush(self, *, final=False):
        if not (final or self.history_loaded or self.cleared):
            if GLib.get_monotonic_time() >= self.next_load_attempt:
                self.start_load()
            return GLib.SOURCE_CONTINUE
        if self.pending and (final or self.writing is None or self.writing.done()):
            pending, self.pending = self.pending, []
            trust = clock_trust()
            self.writing = self.worker.submit(self.store.write, pending, trust=trust, now=time(),
                                              retention_seconds=self.retention_seconds)
            self.writing.add_done_callback(self.finished_write)
        return GLib.SOURCE_CONTINUE

    def clear(self):
        self.pending.clear()
        self.cleared = True
        self.notice = ''
        self.writing = self.worker.submit(self.store.clear)
        self.writing.add_done_callback(self.finished_write)

    def delete(self, request, finished):
        # Queue buffered samples before the deletion. Later captures can keep recording normally.
        self.flush(final=True)
        self.writing = self.worker.submit(self.store.delete, request)

        def done(future):
            try:
                future.result()
            except (OSError, sqlite3.Error, TypeError, ValueError) as error:
                finished(str(error))
            else:
                finished('')
            return GLib.SOURCE_REMOVE

        self.writing.add_done_callback(lambda future: GLib.idle_add(done, future))

    def close(self):
        self.closed = True
        GLib.source_remove(self.timer)
        self.flush(final=True)
        self.worker.shutdown(wait=True)
