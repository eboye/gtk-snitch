import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.app_hash_watch import AppHashWatches
from gtksnitch.executable_identity import executable_digest
from gtksnitch.firewall import FirewallError, FirewallRules

FIREFOX = 'org.mozilla.firefox'


class AppHashWatchTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.executable = root / 'firefox-bin'
        self.executable.write_bytes(b'original Firefox')
        self.executable.chmod(0o700)
        self.path = root / 'watches.json'
        self.service = Mock()
        self.catalogue = {FIREFOX: {executable_digest(self.executable)}}
        self.notify = Mock(return_value=True)
        self.watches = self.open_watches()

    def open_watches(self):
        return AppHashWatches(self.path, manage_service=self.service, read_catalogue=lambda: self.catalogue,
                              notify=self.notify)

    def test_unapproved_updates_notify_once_across_service_restarts(self):
        self.watches.configure(FIREFOX, str(self.executable), True)
        self.service.assert_called_once_with(True)
        self.watches.poll()
        self.notify.assert_not_called()
        self.executable.write_bytes(b'new Firefox')
        updated = executable_digest(self.executable)
        self.watches.poll()
        self.notify.assert_called_once_with(FIREFOX, str(self.executable), updated)
        self.open_watches().poll()
        self.notify.assert_called_once()
        self.catalogue[FIREFOX].add(updated)
        self.open_watches().poll()
        self.executable.write_bytes(b'the next Firefox release')
        self.open_watches().poll()
        self.assertEqual(self.notify.call_count, 2)

    def test_service_retries_delivery_and_skips_missing_files_and_unregistered_ids(self):
        self.watches.configure(FIREFOX, str(self.executable), True)
        self.executable.unlink()
        self.watches.poll()
        self.notify.assert_not_called()
        self.executable.write_bytes(b'installed Firefox update')
        self.executable.chmod(0o700)
        self.notify.return_value = False
        self.watches.poll()
        self.assertEqual(self.notify.call_count, 1)
        self.notify.return_value = True
        self.open_watches().poll()
        self.open_watches().poll()
        self.assertEqual(self.notify.call_count, 2)
        self.executable.write_bytes(b'Firefox newer')
        self.catalogue.clear()
        self.watches.poll()
        self.assertEqual(self.notify.call_count, 2)

    def test_disabling_watch_stops_alerts_and_failed_enable_is_rolled_back(self):
        self.service.side_effect = OSError('No user service')
        with self.assertRaisesRegex(OSError, 'No user service'):
            self.watches.configure(FIREFOX, str(self.executable), True)
        self.assertEqual(self.watches.read(), {})
        self.service.side_effect = None
        self.watches.configure(FIREFOX, str(self.executable), True)
        self.watches.configure(FIREFOX, '', False)
        self.service.assert_called_with(False)
        self.executable.write_bytes(b'Firefox update after disabling')
        self.open_watches().poll()
        self.notify.assert_not_called()

    def test_opening_a_review_reads_the_latest_hash_from_the_watched_path(self):
        # Existing watch records lack the approved baseline until the next successful poll.
        self.path.write_text(json.dumps({FIREFOX: {'executable': str(self.executable), 'notified': ''}}))
        old = executable_digest(self.executable)
        self.catalogue[FIREFOX].add('f' * 64)
        self.watches.poll()
        self.assertEqual(self.open_watches().read()[FIREFOX].last_approved, old)
        rules = FirewallRules(path=self.path.with_name('firewall-rules.json'))
        rules.app_hash_watches = self.open_watches()
        self.executable.write_bytes(b'newer Firefox since the notification')
        with (patch('gtksnitch.stable_app_identity.read_app_identities', return_value=self.catalogue),
              patch('gtksnitch.firewall.FirewallRules.app_hash_authorization', return_value=([], '')),
              patch('gtksnitch.firewall.managed_controls.require_editing')):
            review = rules.review_watched_app_hash(FIREFOX)
            self.assertEqual(review['executable'], str(self.executable))
            self.assertEqual(review['sha256'], executable_digest(self.executable))
            self.assertFalse(review['approved'])
            self.assertEqual(review['previous_sha256'], old)
            self.assertEqual(review['reference_sha256'], '')
            self.catalogue[FIREFOX].remove(old)
            review = rules.review_watched_app_hash(FIREFOX)
            self.assertEqual(review['previous_sha256'], '')
            self.assertEqual(review['reference_sha256'], 'f' * 64)
            self.watches.configure(FIREFOX, '', False)
            with self.assertRaisesRegex(FirewallError, 'watch'):
                rules.review_watched_app_hash(FIREFOX)
