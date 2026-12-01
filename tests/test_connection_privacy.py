import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.connection_privacy import EndpointSharing, visible_connections
from gtksnitch.host import HostService
from gtksnitch.host_client import HostClient, UnsupportedHostMethod
from gtksnitch.live import TrafficBucket, parse_sockets


class EndpointSharingTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.sharing = EndpointSharing(self.root)
        self.uid = os.getuid()
        self.marker = self.sharing.marker(self.uid)

    def test_owner_can_share_and_revoke_a_boot_scoped_grant(self):
        self.assertFalse(self.sharing.allows(self.uid))
        self.sharing.set_enabled(True)
        self.assertTrue(self.sharing.allows(self.uid))
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o644)
        self.marker.write_bytes(b'old boot')
        self.assertFalse(self.sharing.allows(self.uid))
        self.sharing.set_enabled(False)
        self.assertFalse(self.marker.exists())

    def test_symlink_and_writable_grants_are_ignored(self):
        self.sharing.set_enabled(True)
        real = self.root / 'elsewhere'
        self.marker.rename(real)
        self.marker.symlink_to(real)
        self.assertFalse(self.sharing.allows(self.uid))
        self.marker.unlink()
        real.rename(self.marker)
        self.marker.chmod(0o666)
        self.assertFalse(self.sharing.allows(self.uid))

    def test_marker_named_for_another_uid_does_not_grant_access(self):
        self.sharing.set_enabled(True)
        other_uid = self.uid + 1
        self.marker.rename(self.sharing.marker(other_uid))
        self.assertFalse(self.sharing.allows(other_uid))


class ConnectionPrivacyTests(TestCase):
    def setUp(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 sk:aa ino:13')
        self.local, self.system, self.shared, self.private, self.unknown = (
            replace(row, key=key, uid=uid) for key, uid in (
                ('own', 1000), ('system', 0), ('shared', 1001), ('private', 1002), ('unknown', None),
            )
        )
        self.rows = (self.local, self.system, self.shared, self.private, self.unknown)

    def test_viewer_and_owner_both_opt_in_before_any_shared_endpoint_is_returned(self):
        requests = []

        def shares(uid):
            requests.append(uid)
            return uid == 1001

        self.assertEqual(visible_connections(self.rows, 1000), [self.local, self.system])
        local, system, shared = visible_connections((*self.rows, self.private), 1000, shared_by=shares)
        self.assertEqual((local, system), (self.local, self.system))
        self.assertEqual((shared.uid, shared.ip, shared.port), (self.shared.uid, self.shared.ip, self.shared.port))
        self.assertTrue(shared.key.startswith('shared/'))
        self.assertEqual((shared.local_endpoint, shared.pid, shared.owners), ('', '', ()))
        self.assertEqual(requests, [1001, 1002])

    def test_shared_and_unattributed_data_is_removed_from_restored_history(self):
        keys = [row.key for row in self.rows]
        sample = TrafficBucket(self.rows, dict.fromkeys(keys, (4, 8)), dict.fromkeys(keys, (1, 2)),
                               1, events=self.rows)
        cleaned = sample.for_local_accounts(1000)
        self.assertEqual(cleaned.rows, (self.local, self.system))
        self.assertEqual(cleaned.events, cleaned.rows)
        self.assertEqual(set(cleaned.deltas), {'own', 'system'})
        self.assertEqual(set(cleaned.activity), {'own', 'system'})

    def test_socket_owner_comes_from_kernel_fields_and_not_process_or_cgroup_text(self):
        first, second = parse_sockets(
            'tcp ESTAB 0 0 10.0.0.2:5000 8.8.8.8:443 users:(("uid:999",pid=48,fd=4)) uid:1001 ino:18 sk:aa '
            'cgroup:/test uid:999\n'
            'tcp ESTAB 0 0 10.0.0.2:5001 8.8.8.8:443 ino:19 sk:ab'
        )
        self.assertEqual((first.uid, second.uid), (1001, 0))

    def test_host_filters_before_serializing_and_viewer_supports_older_helper(self):
        service = HostService.__new__(HostService)
        service.snapshot_lock = Lock()
        service.capture = Mock()
        service.capture.read.return_value = self.rows
        service.resolver = Mock()
        service.endpoint_sharing = Mock()
        service.endpoint_sharing.allows.side_effect = lambda uid: uid == self.shared.uid
        client = HostClient()
        with patch('gtksnitch.host.os.getuid', return_value=1000):
            default = service.snapshot(include_capture=True)
            shared = service.snapshot(include_capture=True, include_shared=True)
            self.assertEqual([row['uid'] for row in default], [1000, 0])
            self.assertEqual([row['uid'] for row in shared], [1000, 0, 1001])
            with patch.object(client, 'call', side_effect=(UnsupportedHostMethod(), shared)):
                self.assertEqual([row.uid for row in client.snapshot(include_shared=True)], [1000, 0])
