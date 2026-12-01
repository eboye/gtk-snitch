from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import json

from gtksnitch.connections import ORIGIN, SAMPLE_CONNECTIONS
from gtksnitch.route_trace import Hop, Trace
from gtksnitch.trace_store import SavedTrace, TraceStore


class TraceStoreTests(TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / 'traced-routes.json'
        self.store = TraceStore(self.path, boot_id='first')
        self.connection = replace(SAMPLE_CONNECTIONS[0], key='TCP/socket-a', state='Closed', last_seen=123)
        self.trace = Trace((Hop(1, '192.168.1.1', .4, None), Hop(2, None, None, None),
                            Hop(3, '8.8.8.8', 12, ORIGIN)), False)

    def test_reopen_preserves_hops_and_separate_visibility_for_same_destination(self):
        first = SavedTrace(self.connection, self.trace, True)
        other_connection = replace(self.connection, key='TCP/socket-b')
        hidden = SavedTrace(other_connection, Trace((Hop(1, None, None, None),), False), False)
        records = {self.connection.key: first, other_connection.key: hidden}
        self.store.save(records)
        self.assertEqual(TraceStore(self.path, boot_id='first').load(), records)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_previous_boot_routes_keep_distinct_keys_and_can_be_resaved(self):
        self.store.save({self.connection.key: SavedTrace(self.connection, self.trace, True)})
        second = TraceStore(self.path, boot_id='second')
        saved = second.load()
        previous = f'boot/first/{self.connection.key}'
        self.assertEqual(list(saved), [previous])
        self.assertEqual(saved[previous].connection.key, previous)
        saved[previous] = replace(saved[previous], on_map=False)
        saved[self.connection.key] = SavedTrace(self.connection, self.trace, True)
        second.save(saved)
        self.assertEqual(second.load(), saved)

    def test_invalid_entries_do_not_hide_valid_routes_and_reset_removes_saved_routes(self):
        saved = {self.connection.key: SavedTrace(self.connection, self.trace, True)}
        self.store.save(saved)
        entries = json.loads(self.path.read_text())
        self.path.write_text(json.dumps([{'connection': None}, *entries]))
        self.assertEqual(self.store.load(), saved)
        self.store.clear()
        self.store.clear()
        self.assertEqual(self.store.load(), {})
