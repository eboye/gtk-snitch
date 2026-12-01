import json
import os
import sys
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch import flatpak_publisher as publisher
from gtksnitch.firewall import FirewallError, FirewallRules, Rule

APP = 'org.example.Client'
REF = f'app/{APP}/x86_64/stable'
EXECUTABLE = 'bin/client'
PUBLISHER = 'A' * 40
COMMIT = 'b' * 64


class FlatpakPublisherTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.installation = self.root / 'flatpak'
        self.deployment = self.installation / REF / COMMIT / 'files'
        self.binary = self.deployment / EXECUTABLE
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b'signed executable')
        self.binary.chmod(0o755)
        (self.deployment.parent.parent / 'active').symlink_to(COMMIT)
        self.process = self.root / '123'
        self.process.mkdir()
        (self.process / 'root').mkdir()
        (self.process / 'exe').symlink_to(self.binary)
        self.info = self.process / 'root/.flatpak-info'
        self.info.write_text(f'[Application]\nname={APP}\n[Instance]\narch=x86_64\nbranch=stable\n'
                             f'app-commit={COMMIT}\napp-path={self.deployment}\n')
        self.record = {'ref': REF, 'remote': 'example', 'fingerprint': PUBLISHER, 'executable': EXECUTABLE}
        self.read_publishers = publisher.read_publishers
        self.enterContext(patch.object(publisher, 'SYSTEM_FLATPAK', self.installation))
        self.enterContext(patch.object(publisher, 'trusted_path', return_value=True))
        self.enterContext(patch.object(publisher, 'read_publishers', return_value={APP: self.record}))

    def verify(self, signed_digest):
        readlink = os.readlink
        with (patch.object(publisher, 'signed_executable_digest', return_value=signed_digest),
              patch.object(publisher.os, 'readlink', wraps=readlink) as link):
            link.side_effect = lambda target: f'/app/{EXECUTABLE}' if target == self.process / 'exe' else readlink(target)
            return publisher.approved_running_flatpak(APP, f'/app/{EXECUTABLE}', 123, os.getuid(), proc=self.root)

    def test_signed_file_hash_closes_the_stream_and_does_not_cache_a_partial_digest(self):
        data = b'signed fixture\0' * 100_000
        budget = Mock(return_value=.1)
        stream = Mock()
        expire = True
        offset = 0

        def read_bytes(size):
            nonlocal offset
            chunk = data[offset:offset + size]
            offset += len(chunk)
            if expire:
                budget.return_value = 0
            return SimpleNamespace(get_data=lambda: chunk, get_size=lambda: len(chunk))

        stream.read_bytes.side_effect = read_bytes
        repo = Mock()
        tree = Mock()
        repo.read_commit.return_value = (True, tree, COMMIT)
        entry = tree.resolve_relative_path.return_value
        entry.read.return_value = stream
        info = entry.query_info.return_value
        info.get_size.return_value = len(data)
        info.get_file_type.return_value = 'regular'
        info.get_attribute_uint32.return_value = 0o755
        ostree = SimpleNamespace(Repo=SimpleNamespace(new=Mock(return_value=repo)))
        gio = SimpleNamespace(File=SimpleNamespace(new_for_path=str),
                              FileType=SimpleNamespace(REGULAR='regular'),
                              FileQueryInfoFlags=SimpleNamespace(NOFOLLOW_SYMLINKS=1))
        args = self.installation / 'repo', COMMIT, EXECUTABLE

        with patch.dict(sys.modules, {'gi.repository': SimpleNamespace(Gio=gio, OSTree=ostree)}):
            with self.assertRaises(TimeoutError):
                publisher.digest_signed_file(*args, verification_budget=budget)
            stream.read_bytes.assert_called_once()
            stream.close.assert_called_once()
            self.assertLess(offset, len(data))

            offset = 0
            expire = False
            budget.return_value = .1
            digest = publisher.digest_signed_file(*args, verification_budget=budget)
            self.assertEqual(digest, sha256(data).hexdigest())
            self.assertEqual(offset, len(data))
            self.assertEqual(stream.close.call_count, 2)
            self.assertEqual(ostree.Repo.new.call_count, 2)

            budget.return_value = 0
            with self.assertRaises(TimeoutError):
                publisher.digest_signed_file(*args, verification_budget=budget)
            budget.return_value = .1
            self.assertEqual(publisher.digest_signed_file(*args, verification_budget=budget), digest)
            self.assertEqual(ostree.Repo.new.call_count, 2)

    def test_runtime_verifies_the_executable_and_rejects_alternatives(self):
        digest = sha256(self.binary.read_bytes()).hexdigest()
        self.assertTrue(self.verify(digest))
        self.assertFalse(self.verify(''))
        self.assertFalse(self.verify('a' * 64))
        override = self.root / 'override'
        override.write_bytes(self.binary.read_bytes())
        override.chmod(0o755)
        (self.process / 'exe').unlink()
        (self.process / 'exe').symlink_to(override)
        self.assertFalse(self.verify(digest))

    def test_runtime_rejects_an_override_app_mount_and_another_ref(self):
        digest = sha256(self.binary.read_bytes()).hexdigest()
        original = self.info.read_text()
        for metadata in (original + 'original-app-path=/tmp/original\n', original.replace('stable', 'beta', 1)):
            with self.subTest(metadata=metadata):
                self.info.write_text(metadata)
                self.assertFalse(self.verify(digest))

    def test_helper_requires_explicit_catalogue_entry_and_a_signed_native_executable(self):
        helper = 'libexec/client-worker'
        binary = self.deployment / helper
        binary.parent.mkdir()
        binary.write_bytes(b'signed helper executable')
        binary.chmod(0o755)
        digest = sha256(binary.read_bytes()).hexdigest()
        (self.process / 'exe').unlink()
        (self.process / 'exe').symlink_to(binary)
        self.record['helpers'] = [helper]
        readlink = os.readlink
        with (patch.object(publisher.os, 'readlink', side_effect=lambda target:
                           f'/app/{helper}' if target == self.process / 'exe' else readlink(target)),
              patch.object(publisher, 'signed_executable_digest', return_value=digest) as signed):
            self.assertFalse(publisher.approved_running_flatpak(APP, f'/app/{helper}', 123, os.getuid(), proc=self.root))
            self.assertTrue(publisher.approved_running_flatpak(APP, f'/app/{helper}', 123, os.getuid(),
                                                               proc=self.root, allow_helpers=True,
                                                               reference=f'/app/{EXECUTABLE}'))
            self.assertEqual(signed.call_args.args[1]['executable'], helper)
            expired_budget = Mock(return_value=0)
            self.assertFalse(publisher.approved_running_flatpak(APP, f'/app/{helper}', 123, os.getuid(),
                                                                proc=self.root, allow_helpers=True,
                                                                verification_budget=expired_budget))
            self.assertIs(signed.call_args.kwargs['verification_budget'], expired_budget)
            self.assertFalse(publisher.approved_running_flatpak(APP, f'/app/{helper}', 123, os.getuid(),
                                                                proc=self.root, allow_helpers=True,
                                                                reference='/app/bin/old-client'))
            signed.return_value = 'a' * 64
            self.assertFalse(publisher.approved_running_flatpak(APP, f'/app/{helper}', 123, os.getuid(),
                                                                proc=self.root, allow_helpers=True))
            self.record['helpers'].clear()
            signed.return_value = digest
            self.assertFalse(publisher.approved_running_flatpak(APP, f'/app/{helper}', 123, os.getuid(),
                                                                proc=self.root, allow_helpers=True))

    def test_opted_in_rule_matches_a_listed_helper_only_within_its_endpoint_and_app(self):
        helper = 'libexec/client-worker'
        self.record['helpers'] = [helper]
        firewall = FirewallRules(path=self.root / 'rules.json')
        draft = Rule('opensnitch', 'allow', 'always', executable=f'/app/{EXECUTABLE}', app_identity=APP,
                     flatpak_publisher=True, address='192.0.2.7', protocol='tcp', port=443)
        request = SimpleNamespace(executable=f'/app/{helper}', pid=123, address=draft.address,
                                  port=443, protocol='tcp', hostname='')
        with (patch.object(publisher, 'approved_flatpak_reference', return_value=True),
              patch.object(publisher, 'claimed_app_id', return_value=APP)):
            saved = firewall.change(draft)
            self.assertIsNone(firewall.match_identity(request))
            saved = firewall.update_rule(saved, replace(saved, flatpak_helpers=True))
            self.assertEqual(FirewallRules(path=firewall.path).list_rules(), [saved])
            self.assertEqual(firewall.match_identity(request), saved)
            request.port = 8443
            self.assertIsNone(firewall.match_identity(request))
            request.port = 443
        with patch.object(publisher, 'claimed_app_id', return_value='org.example.Other'):
            self.assertIsNone(firewall.match_identity(request))
        self.record['helpers'].clear()
        with patch.object(publisher, 'claimed_app_id', return_value=APP):
            self.assertIsNone(firewall.match_identity(request))
        with patch.object(publisher, 'approved_flatpak_reference', return_value=False):
            self.assertFalse(firewall.update_rule(saved, replace(saved, flatpak_helpers=False)).flatpak_helpers)

    def test_catalogue_requires_full_signer_fingerprint_and_an_exact_app_ref(self):
        catalogue = self.root / 'publishers.json'
        catalogue.write_text(json.dumps({'apps': {APP: self.record}}))
        self.assertEqual(self.read_publishers(catalogue, owner=os.getuid()), {APP: self.record})
        self.record['helpers'] = ['libexec/client-worker']
        catalogue.write_text(json.dumps({'apps': {APP: self.record}}))
        self.assertEqual(self.read_publishers(catalogue, owner=os.getuid()), {APP: self.record})
        for invalid in ({'fingerprint': PUBLISHER[-16:]}, {'ref': REF.replace(APP, 'org.example.Other')},
                        {'executable': 'bin/../client'}, {'helpers': 'libexec/client-worker'},
                        {'helpers': [EXECUTABLE]}, {'helpers': ['../client']},
                        {'helpers': ['libexec/client-worker'] * 2},
                        {'helpers': [f'libexec/worker-{index}' for index in range(publisher.MAX_HELPERS + 1)]}):
            catalogue.write_text(json.dumps({'apps': {APP: self.record | invalid}}))
            self.assertEqual(self.read_publishers(catalogue, owner=os.getuid()), {})
        catalogue.write_text(json.dumps({'apps': {APP: self.record}}))
        catalogue.chmod(0o666)
        self.assertEqual(self.read_publishers(catalogue, owner=os.getuid()), {})

    def test_rule_saves_as_local_verification_and_matches_only_the_claimed_app(self):
        firewall = FirewallRules(path=self.root / 'rules.json')
        draft = Rule('opensnitch', 'allow', 'always', executable=f'/app/{EXECUTABLE}', app_identity=APP,
                     flatpak_publisher=True, address='192.0.2.7')
        request = SimpleNamespace(executable=draft.executable, pid=123, address=draft.address, port=443,
                                  protocol='tcp', hostname='')
        with self.assertRaises(FirewallError):
            firewall.change(draft)
        digest = sha256(self.binary.read_bytes()).hexdigest()
        with patch.object(publisher, 'signed_executable_digest', return_value=digest):
            saved = firewall.change(draft)
        self.assertTrue(saved.handled_locally)
        self.assertEqual(Rule(**saved.to_record()), saved)
        with patch.object(publisher, 'claimed_app_id', return_value=APP):
            self.assertEqual(firewall.match_identity(request), saved)
            request.address = '192.0.2.8'
            self.assertIsNone(firewall.match_identity(request))
            request.address = draft.address
        with patch.object(publisher, 'claimed_app_id', return_value='org.example.Other'):
            self.assertIsNone(firewall.match_identity(request))
        with patch.object(publisher, 'claimed_app_id', return_value=''):
            self.assertEqual(firewall.match_identity(request), saved)
        with self.assertRaises(ValueError):
            replace(draft, executable='/usr/bin/client')
