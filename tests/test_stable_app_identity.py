import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from stat import S_IMODE
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from gtksnitch.app_identity_admin import (
    approve_app_digest,
    replace_app_digest,
    revoke_app_digest,
)
from gtksnitch.executable_identity import executable_digest
from gtksnitch.firewall import FirewallError, FirewallRules, Rule
from gtksnitch.stable_app_identity import approved_running_app, read_app_identities

APP = 'org.example.Client'


class StableAppIdentityTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.executable = self.root / 'client'
        self.executable.write_bytes(b'first version')
        self.executable.chmod(0o700)
        self.catalogue = self.root / 'app-identities.json'
        self.firewall = FirewallRules(path=self.root / 'rules.json')

    def approve(self, *executables):
        self.catalogue.write_text(json.dumps({'apps': {APP: [executable_digest(path) for path in executables]}}))

    def identities(self):
        return read_app_identities(self.catalogue, owner=os.getuid())

    def test_catalogue_rejects_writable_and_replaced_paths(self):
        self.approve(self.executable)
        self.assertIn(APP, self.identities())
        self.catalogue.chmod(0o666)
        self.assertEqual(self.identities(), {})
        self.catalogue.unlink()
        self.catalogue.symlink_to(self.executable)
        self.assertEqual(self.identities(), {})

    def test_running_process_follows_moved_and_approved_executable_versions(self):
        self.approve(self.executable)
        process = self.root / '123'
        process.mkdir()
        link = process / 'exe'
        moved = self.executable.rename(self.root / 'different-path')
        link.symlink_to(moved)
        with patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities):
            self.assertTrue(approved_running_app(APP, str(moved), 123, os.getuid(), proc=self.root))
            moved.write_bytes(b'second version')
            self.assertFalse(approved_running_app(APP, str(moved), 123, os.getuid(), proc=self.root))
            self.approve(moved)
            self.assertTrue(approved_running_app(APP, str(moved), 123, os.getuid(), proc=self.root))
            self.assertFalse(approved_running_app(APP, str(moved), 123, os.getuid() + 1, proc=self.root))
            self.assertFalse(approved_running_app(APP, str(self.executable), 123, os.getuid(), proc=self.root))

    def test_stable_rule_uses_verified_identity_and_keeps_destination_scope(self):
        self.approve(self.executable)
        with patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities):
            rule = self.firewall.change(Rule('opensnitch', 'allow', 'always', executable=str(self.executable),
                                             app_identity=APP, address='1.1.1.1', protocol='tcp', port=443))
        self.assertTrue(rule.handled_locally)
        self.assertEqual(self.firewall.read_policy().rules, (rule,))
        moved = str(self.root / 'moved')
        request = SimpleNamespace(executable=moved, pid=123, address='1.1.1.1', port=443, protocol='tcp', hostname='')
        with patch('gtksnitch.firewall.stable_app_identity.running_app_ids', return_value={APP}):
            self.assertEqual(self.firewall.match_identity(request), rule)
            request.port = 8443
            self.assertIsNone(self.firewall.match_identity(request))
        request.port = 443
        with patch('gtksnitch.firewall.stable_app_identity.running_app_ids', return_value=set()):
            self.assertIsNone(self.firewall.match_identity(request))
            request.executable = str(self.executable)
            self.assertEqual(self.firewall.match_identity(request), rule)

    def test_new_rule_requires_a_reference_executable_approved_for_this_id(self):
        rule = Rule('opensnitch', 'allow', 'always', executable=str(self.executable), app_identity=APP)
        with patch('gtksnitch.stable_app_identity.read_app_identities', return_value={}):
            with self.assertRaisesRegex(FirewallError, 'approved'):
                self.firewall.change(rule)
        self.assertEqual(self.firewall.read_policy().rules, ())
        with self.assertRaises(ValueError):
            Rule('opensnitch', 'deny', 'always', executable=str(self.executable), app_identity=APP)

    def test_administrator_adds_only_the_reviewed_hash_and_retries_are_idempotent(self):
        old, new, unrelated = 'a' * 64, 'b' * 64, 'c' * 64
        self.catalogue.write_text(json.dumps({'apps': {APP: [old], 'org.example.Other': [unrelated]}}))
        self.catalogue.chmod(0o640)
        approve_app_digest(self.catalogue, APP, new, owner=os.getuid())
        self.assertEqual(json.loads(self.catalogue.read_text()), {
            'apps': {APP: [old, new], 'org.example.Other': [unrelated]},
        })
        self.assertEqual(S_IMODE(self.catalogue.stat().st_mode), 0o640)
        inode = self.catalogue.stat().st_ino
        approve_app_digest(self.catalogue, APP, new, owner=os.getuid())
        self.assertEqual(self.catalogue.stat().st_ino, inode)

    def test_approval_does_not_create_an_identity_or_overwrite_an_untrusted_catalogue(self):
        self.approve(self.executable)
        with self.assertRaisesRegex(ValueError, 'registered'):
            approve_app_digest(self.catalogue, 'org.example.Unknown', 'b' * 64, owner=os.getuid())
        contents = self.catalogue.read_bytes()
        with self.assertRaisesRegex(ValueError, 'SHA-256'):
            approve_app_digest(self.catalogue, APP, 'invalid', owner=os.getuid())
        self.assertEqual(self.catalogue.read_bytes(), contents)
        self.catalogue.chmod(0o666)
        with self.assertRaisesRegex(ValueError, 'untrusted'):
            approve_app_digest(self.catalogue, APP, 'b' * 64, owner=os.getuid())
        self.catalogue.unlink()
        self.catalogue.symlink_to(self.executable)
        with self.assertRaises(OSError):
            approve_app_digest(self.catalogue, APP, 'b' * 64, owner=os.getuid())
        self.assertEqual(self.executable.read_bytes(), b'first version')

    def test_concurrent_approvals_keep_both_hashes(self):
        self.approve(self.executable)
        old = executable_digest(self.executable)
        with ThreadPoolExecutor(max_workers=2) as workers:
            approvals = [workers.submit(approve_app_digest, self.catalogue, APP, digest, owner=os.getuid())
                         for digest in ('b' * 64, 'c' * 64)]
            for approval in approvals:
                approval.result(timeout=2)
        self.assertEqual(self.identities()[APP], {old, 'b' * 64, 'c' * 64})

    def test_revocation_stops_verifying_and_keeps_other_approvals(self):
        old = executable_digest(self.executable)
        new = 'b' * 64
        other = 'org.example.Other'
        self.catalogue.write_text(json.dumps({'apps': {APP: [old, old, new], other: [old]}}))
        process = self.root / '123'
        process.mkdir()
        (process / 'exe').symlink_to(self.executable)
        with patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities):
            self.assertTrue(approved_running_app(APP, str(self.executable), 123, os.getuid(), proc=self.root))
            revoke_app_digest(self.catalogue, APP, old, owner=os.getuid())
            self.assertFalse(approved_running_app(APP, str(self.executable), 123, os.getuid(), proc=self.root))
        self.assertEqual(self.identities(), {APP: {new}, other: {old}})
        inode = self.catalogue.stat().st_ino
        revoke_app_digest(self.catalogue, APP, old, owner=os.getuid())
        self.assertEqual(self.catalogue.stat().st_ino, inode)

    def test_can_revoke_final_hash_and_reapprove_for_the_same_id(self):
        self.approve(self.executable)
        digest = executable_digest(self.executable)
        revoke_app_digest(self.catalogue, APP, digest, owner=os.getuid())
        with (patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities),
              patch('gtksnitch.firewall.FirewallRules.app_hash_authorization', return_value=([], '')),
              patch('gtksnitch.firewall.managed_controls.require_editing')):
            self.assertEqual(self.firewall.list_app_hashes(APP, str(self.executable))['hashes'], [])
            self.assertEqual(self.firewall.list_app_hashes(APP, '/missing/executable')['current_sha256'], '')
            self.assertFalse(self.firewall.review_app_hash(APP, str(self.executable))['approved'])
        approve_app_digest(self.catalogue, APP, digest, owner=os.getuid())
        self.assertEqual(self.identities(), {APP: {digest}})

    def test_revocation_authorizes_only_the_selected_app_and_digest(self):
        self.approve(self.executable)
        digest = executable_digest(self.executable)
        command = ['/usr/bin/pkexec', '--disable-internal-agent', '/trusted/approver']
        with (patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities),
              patch('gtksnitch.firewall.FirewallRules.app_hash_authorization', return_value=(command, '')) as authorize,
              patch('gtksnitch.firewall.run_command') as execute,
              patch('gtksnitch.firewall.managed_controls.require_editing') as require_editing):
            self.assertTrue(self.firewall.revoke_app_hash(APP, 'b' * 64))
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                self.firewall.revoke_app_hash(APP, 'invalid')
            authorize.assert_not_called()
            execute.assert_not_called()
            execute.return_value.returncode = 126
            self.assertFalse(self.firewall.revoke_app_hash(APP, digest))
            require_editing.assert_called_with('rules')
            authorize.assert_called_once_with(revoke=True, replace_old=False)
            execute.assert_called_once_with([*command, 'revoke', APP, digest], timeout=120, allowed=(0, 126, 127))

    def test_approval_rechecks_the_reviewed_executable_before_authorization(self):
        self.approve(self.executable)
        self.executable.write_bytes(b'second version')
        with (patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities),
              patch('gtksnitch.firewall.FirewallRules.app_hash_authorization',
                    return_value=(['/usr/bin/pkexec', '--disable-internal-agent', '/trusted/approver'], '')),
              patch('gtksnitch.firewall.run_command') as execute,
              patch('gtksnitch.firewall.managed_controls.require_editing') as require_editing):
            review = self.firewall.review_app_hash(APP, str(self.executable))
            self.assertEqual(review, {'sha256': executable_digest(self.executable), 'approved': False,
                                      'authorization_error': '', 'previous_sha256': '',
                                      'reference_sha256': next(iter(self.identities()[APP])), 'replacement_error': ''})
            self.executable.write_bytes(b'third version')
            with self.assertRaisesRegex(FirewallError, 'changed'):
                self.firewall.approve_app_hash(APP, str(self.executable), review['sha256'])
            execute.assert_not_called()
            require_editing.assert_called_with('rules')
            self.executable.write_bytes(b'second version')
            execute.return_value.returncode = 126
            self.assertFalse(self.firewall.approve_app_hash(APP, str(self.executable), review['sha256']))
            execute.assert_called_once_with(
                ['/usr/bin/pkexec', '--disable-internal-agent', '/trusted/approver', APP, review['sha256']],
                timeout=120, allowed=(0, 126, 127),
            )

    def test_atomic_replacement_at_capacity_removes_only_the_selected_hash(self):
        old, new = 'e' * 64, 'f' * 64
        others = [f'{index:064x}' for index in range(63)]
        other_app = 'org.example.Other'
        self.catalogue.write_text(json.dumps({'apps': {APP: [old, *others], other_app: [old]}}))
        replace_app_digest(self.catalogue, APP, new, old, owner=os.getuid())
        self.assertEqual(self.identities(), {APP: {*others, new}, other_app: {old}})
        inode = self.catalogue.stat().st_ino
        replace_app_digest(self.catalogue, APP, new, old, owner=os.getuid())
        self.assertEqual(self.catalogue.stat().st_ino, inode)

    def test_replacement_with_stale_or_identical_old_hash_keeps_catalogue_intact(self):
        self.approve(self.executable)
        original = self.catalogue.read_bytes()
        with self.assertRaisesRegex(ValueError, 'no longer approved'):
            replace_app_digest(self.catalogue, APP, 'b' * 64, 'c' * 64, owner=os.getuid())
        with self.assertRaisesRegex(ValueError, 'different'):
            replace_app_digest(self.catalogue, APP, 'b' * 64, 'b' * 64, owner=os.getuid())
        self.assertEqual(self.catalogue.read_bytes(), original)

    def test_checked_approval_authorizes_one_replacement_for_the_reviewed_hash(self):
        old = executable_digest(self.executable)
        self.approve(self.executable)
        self.executable.write_bytes(b'second version')
        new = executable_digest(self.executable)
        command = ['/usr/bin/pkexec', '--disable-internal-agent', '/trusted/approver']
        with (patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=self.identities),
              patch('gtksnitch.firewall.managed_controls.require_editing'),
              patch('gtksnitch.firewall.FirewallRules.app_hash_authorization', return_value=(command, '')) as authorize,
              patch('gtksnitch.firewall.run_command') as execute):
            with self.assertRaisesRegex(FirewallError, 'changed'):
                self.firewall.approve_app_hash(APP, str(self.executable), 'a' * 64, old)
            execute.assert_not_called()
            execute.return_value.returncode = 0
            self.assertTrue(self.firewall.approve_app_hash(APP, str(self.executable), new, old))
            authorize.assert_called_once_with(revoke=False, replace_old=True)
            execute.assert_called_once_with([*command, 'replace', APP, new, old], timeout=120, allowed=(0, 126, 127))
