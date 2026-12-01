import sqlite3
import zlib
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from gtksnitch.connections import Place
from gtksnitch.live import TrafficBucket, parse_sockets
from gtksnitch.traffic_history import (
    ARCHIVE_INTERVAL_SECONDS,
    HistoryDeletion,
    TrafficHistory,
)
from gtksnitch.traffic_range import TrafficRange
from gtksnitch.traffic_store import TrafficEncryptionError, TrafficStore, encode_sample


class TrafficStoreTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / 'traffic.sqlite3'
        self.socket, = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa bytes_sent:20 bytes_received:3 '
            'users:(("firefox",pid=42,fd=1))',
        )

    def sample(self, end):
        earlier = self.socket
        later = replace(earlier, sent=50, place=Place('Berlin', 'DE', 52.52, 13.4))
        denied = replace(later, key='denied', observed_verdict='deny', observed_rule='example-rule', last_seen=end - 1)
        return TrafficBucket.capture([earlier], [later, denied], {later.key: (450, 0)}, 300,
                                     started_at=end - 2, ended_at=end)

    def store(self, boot='boot', key_provider=lambda *, create: b'k' * 32):
        return TrafficStore(self.path, boot_id=boot, key_provider=key_provider)

    def stored_payloads(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [payload for payload, in db.execute('SELECT payload FROM samples ORDER BY ended_at')]

    def test_payload_is_encrypted_and_rewriting_uses_a_new_nonce(self):
        store = self.store()
        sample = self.sample(1000)
        store.write([sample], now=1000)
        first, = self.stored_payloads()
        with self.assertRaises(zlib.error):
            zlib.decompress(first)
        store.write([sample], now=1000)
        second, = self.stored_payloads()
        self.assertNotEqual(first, second)
        self.assertEqual(len(self.store().load(now=1001, monotonic_now=2_000_000)), 1)

    def test_read_recorded_obeys_cursor_and_end_time_without_modifying_history(self):
        self.store('prior').write([self.sample(1000), self.sample(1002), self.sample(1004)], now=1004)
        before = self.path.read_bytes()
        requested = []

        def key(*, create):
            requested.append(create)
            return b'k' * 32

        reader = self.store(key_provider=key)
        self.assertEqual([row.ended_at for row in reader.read_recorded(1000, 1004, limit=1)], [1002])
        found, = reader.read_recorded(1002, 1004)
        self.assertTrue(found.rows[0].key.startswith('boot/prior/'))
        self.assertEqual(found.ended_at, 1004)
        self.assertEqual(requested, [False])
        self.assertEqual(self.path.read_bytes(), before)

    def test_reading_missing_history_does_not_create_database_or_request_a_key(self):
        def fail(*, create):
            self.fail('A missing database should not need a key.')

        self.assertEqual(self.store(key_provider=fail).read_recorded(0, 1000), [])
        self.assertFalse(self.path.exists())

    def test_read_recorded_leaves_legacy_history_for_the_app_to_upgrade(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE samples (ended_at REAL PRIMARY KEY, boot TEXT, records INTEGER, payload BLOB)')
        before = self.path.read_bytes()
        with self.assertRaisesRegex(TrafficEncryptionError, 'upgrade legacy traffic history'):
            self.store().read_recorded(0, 1000)
        self.assertEqual(self.path.read_bytes(), before)

    def test_missing_or_wrong_key_preserves_history_and_cannot_create_a_replacement_key(self):
        self.store().write([self.sample(1000)], now=1000)
        original = self.path.read_bytes()
        calls = []

        def missing(*, create):
            calls.append(create)
            raise TrafficEncryptionError('keyring locked')

        with self.assertRaisesRegex(TrafficEncryptionError, 'keyring locked'):
            self.store(key_provider=missing).write([self.sample(1000)], now=1000)
        self.assertEqual(calls, [False])
        with self.assertRaises(TrafficEncryptionError):
            self.store(key_provider=lambda *, create: b'x' * 32).write([self.sample(1001)], now=1001)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(len(self.store().load(now=1001, monotonic_now=2_000_000)), 1)

    def test_moving_encrypted_payload_to_another_sample_is_detected(self):
        self.store().write([self.sample(1000), self.sample(1001)], now=1001)
        first, _ = self.stored_payloads()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE samples SET payload = ? WHERE ended_at = 1001', (first,))
        with self.assertRaises(TrafficEncryptionError):
            self.store().load(now=1002, monotonic_now=3_000_000)

    def test_failed_migration_preserves_legacy_history_and_can_retry(self):
        original = [encode_sample(self.sample(end)) for end in (1000, 1001)]
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE samples (ended_at REAL PRIMARY KEY, boot TEXT, records INTEGER, payload BLOB)')
            db.executemany('INSERT INTO samples VALUES (?, ?, ?, ?)',
                           [(end, 'boot', 2, payload) for end, payload in zip((1000, 1001), original)])
            db.execute("""
                CREATE TRIGGER fail_migration BEFORE UPDATE ON samples
                WHEN OLD.ended_at = 1001 BEGIN SELECT RAISE(ABORT, 'write failed'); END
            """)
        store = self.store()
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'write failed'):
            store.load(now=1002, monotonic_now=3_000_000)
        self.assertEqual(self.stored_payloads(), original)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DROP TRIGGER fail_migration')
        self.assertEqual(len(store.load(now=1002, monotonic_now=3_000_000)), 2)
        self.assertTrue(all(payload not in self.path.read_bytes() for payload in original))

    def test_deleting_details_in_a_legacy_archive_keeps_its_new_payload_readable(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE samples (ended_at REAL PRIMARY KEY, boot TEXT, records INTEGER, payload BLOB, '
                       'archived INTEGER)')
            db.execute('INSERT INTO samples VALUES (?, ?, ?, ?, ?)', (1000, 'boot', 2, encode_sample(self.sample(1000)), 1))
        store = self.store()
        store.delete(HistoryDeletion.capture((self.socket,), through=1000))
        restored, = self.store().load(now=1001, monotonic_now=2_000_000)
        self.assertEqual(restored.resolution_seconds, ARCHIVE_INTERVAL_SECONDS)
        self.assertEqual(restored.rows, ())
        self.assertEqual(restored.events[0].key, 'denied')

    def test_reset_can_remove_samples_if_the_key_is_missing(self):
        self.store().write([self.sample(1000)], now=1000)

        def unavailable(*, create):
            self.fail('Clearing history should not need the key')

        self.store(key_provider=unavailable).clear()
        self.assertEqual(self.stored_payloads(), [])

    def test_recent_history_reopens_with_details_and_no_new_live_baseline(self):
        self.store().write([self.sample(1000)], now=1000)
        restored, = self.store().load(now=1100, monotonic_now=200_000_000)
        self.assertEqual(restored.sampled_at, 100_000_000)
        self.assertEqual(restored.rows[0].place.city, 'Berlin')
        self.assertEqual(restored.rows[0].owners[0].pid, '42')
        self.assertEqual(restored.deltas[self.socket.key], (30, 0))
        selected = TrafficRange.capture([restored], 0, 0)
        self.assertEqual({row.key for row in selected.entries([])}, {self.socket.key, 'denied'})
        self.assertEqual(next(row for row in selected.entries([]) if row.key == 'denied').observed_rule, 'example-rule')
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_delete_removes_transfers_and_summaries_through_cutoff_and_keeps_unrelated_events(self):
        store = self.store()
        store.write([self.sample(1000), self.sample(4000), self.sample(4002)], now=4002,
                    retention_seconds=604_800)
        deletion = HistoryDeletion.capture((self.socket,), through=4000)
        store.delete(deletion)
        samples = store.load(now=4005, monotonic_now=9_000_000_000, retention_seconds=604_800)
        self.assertEqual([sample.ended_at for sample in samples], [1000, 4000, 4002])
        self.assertEqual([sample.deltas for sample in samples[:2]], [{}, {}])
        self.assertEqual([sample.rows for sample in samples[:2]], [(), ()])
        self.assertTrue(all(any(event.key == 'denied' for event in sample.events) for sample in samples))
        self.assertEqual(samples[-1].deltas[self.socket.key], (30, 0))

    def test_history_delete_recounts_selected_transfers_and_preserves_later_captures(self):
        history = TrafficHistory()
        history.append(self.sample(1000))
        history.append(replace(self.sample(1010), sampled_at=400))
        before = history.record_count
        history.delete(HistoryDeletion.capture((self.socket,), through=1000))
        selected = TrafficRange.capture(history.samples, 0, 1)
        self.assertEqual(selected.transferred, {self.socket.key: (30, 0)})
        self.assertEqual(history.record_count, before - 1)
        self.assertEqual(history.samples[0].activity, {})

    def test_partial_disk_failure_rolls_back_all_history_deletions(self):
        store = self.store()
        store.write([self.sample(1000), self.sample(1200)], now=1200)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TRIGGER fail_second_update BEFORE UPDATE ON samples
                WHEN OLD.ended_at = 1200 BEGIN SELECT RAISE(ABORT, 'write failed'); END
            """)
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'write failed'):
            store.delete(HistoryDeletion.capture((self.socket,), through=1200))
        restored = store.load(now=1300, monotonic_now=500_000_000)
        self.assertEqual([sample.deltas for sample in restored], [{self.socket.key: (30, 0)}] * 2)

    def test_socket_identity_after_reboot_is_distinct_from_a_live_socket(self):
        self.store('previous').write([self.sample(1000)], now=1000)
        restored, = self.store('current').load(now=1100, monotonic_now=5_000_000)
        key = restored.rows[0].key
        self.assertNotEqual(key, self.socket.key)
        self.assertEqual(restored.deltas[key], (30, 0))
        self.assertGreater(restored.activity[key][0], restored.sampled_at)
        self.assertLessEqual(restored.activity[key][1], restored.sampled_at)

    def test_stale_samples_expire_and_reset_removes_saved_history(self):
        store = self.store()
        store.write([self.sample(1000), self.sample(4000)], now=4000)
        recent, = store.load(now=4601, monotonic_now=900_000_000)
        self.assertEqual(recent.ended_at, 4000)
        store.clear()
        self.assertEqual(store.load(now=4601, monotonic_now=900_000_000), [])

    def test_reducing_retention_deletes_old_samples_from_disk(self):
        store = self.store()
        store.write([self.sample(1000), self.sample(8000)], now=8100, retention_seconds=21_600)
        restored = store.load(now=8120, monotonic_now=9_000_000_000, retention_seconds=21_600)
        self.assertEqual([sample.ended_at for sample in restored], [1000, 8000])
        store.trim(now=8120, retention_seconds=900)
        restored = store.load(now=8120, monotonic_now=9_000_000_000, retention_seconds=21_600)
        self.assertEqual([sample.ended_at for sample in restored], [8000])

    def test_opening_legacy_history_archives_samples_older_than_one_day(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE samples (ended_at REAL PRIMARY KEY, boot TEXT, records INTEGER, payload BLOB)')
            samples = [self.sample(90_002), self.sample(90_004), self.sample(270_000)]
            db.executemany('INSERT INTO samples VALUES (?, ?, ?, ?)',
                           [(sample.ended_at, 'boot', 2, encode_sample(sample)) for sample in samples])

        store = self.store()
        archived, recent = store.load(now=270_001, monotonic_now=300_000_000_000, retention_seconds=604_800)
        self.assertEqual(archived.ended_at, 90_004)
        self.assertEqual(recent.ended_at, 270_000)
        self.assertTrue(archived.archived)
        self.assertFalse(recent.archived)
        self.assertEqual(list(archived.deltas.values()), [(60, 0)])
        self.assertEqual(archived.events[0].observed_rule, 'example-rule')
        self.assertEqual([event.last_seen for event in archived.events], [90_001, 90_003])
        store.trim(now=270_001, retention_seconds=86_400)
        restored, = store.load(now=270_001, monotonic_now=300_000_000_000, retention_seconds=604_800)
        self.assertEqual(restored.ended_at, 270_000)

    def test_year_retention_rolls_quarter_hour_records_up_once_across_reload(self):
        store = self.store()
        store.write([self.sample(90_002), self.sample(90_904)], now=93_000, retention_seconds=31_536_000)
        self.assertEqual(len(store.load(now=93_000, monotonic_now=100_000_000_000,
                                        retention_seconds=31_536_000)), 2)
        for now in (700_000, 700_010):
            archived, = store.load(now=now, monotonic_now=720_000_000_000, retention_seconds=31_536_000)
            self.assertEqual(archived.resolution_seconds, 3600)
            self.assertEqual(list(archived.deltas.values()), [(60, 0)])
            self.assertEqual(archived.events[0].last_seen, 90_903)
        self.assertEqual(store.load(now=31_626_905, monotonic_now=900_000_000_000,
                                    retention_seconds=31_536_000), [])
