import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase


PUBLISH = Path(__file__).resolve().parents[1] / 'packaging/ci/publish-release'
PACKAGES = (
    'gtksnitch_1.2.3-1_all.deb',
    'gtksnitch-1.2.3-1.fedora.noarch.rpm',
    'gtksnitch-1.2.3-1.suse.noarch.rpm',
    'gtksnitch-1.2.3-1-any.pkg.tar.zst',
    'GTKSnitch-1.2.3-x86_64.AppImage',
    'GTKSnitch-1.2.3-aarch64.AppImage',
    'GTKSnitch-1.2.3-x86_64.flatpak',
    'GTKSnitch-1.2.3-aarch64.flatpak',
)


class PackageReleaseTests(TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.packages = self.root / 'packages'
        self.packages.mkdir()
        for name in PACKAGES:
            (self.packages / name).write_text(name)
        gh = self.root / 'gh'
        gh.write_text('''#!/bin/sh
printf '%s\\n' "$2" >> "$RELEASE_CALLS"
case "$2" in
    view)
        if [ "$RELEASE_STATE" = missing ]; then exit 1; fi
        if [ "$RELEASE_STATE" = published ]; then echo false; else echo true; fi
        ;;
    create)
        test "$4" = --verify-tag && test "$5" = --draft
        ;;
    upload)
        if [ "$RELEASE_STATE" = upload-fails ]; then exit 1; fi
        shift 4
        printf '%s\\n' "$@" > "$RELEASE_CALLS.assets"
        ;;
    edit)
        test "$4" = --draft=false
        ;;
esac
''')
        gh.chmod(0o755)
        self.log = self.root / 'calls'

    def publish(self, state='missing'):
        return subprocess.run(['bash', PUBLISH, 'v1.2.3', self.packages], capture_output=True, text=True,
                              env=dict(os.environ, PATH=f'{self.root}:{os.environ["PATH"]}',
                                       RELEASE_CALLS=str(self.log), RELEASE_STATE=state))

    def test_complete_packages_create_release_after_upload(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().splitlines(), ['view', 'create', 'upload', 'edit'])
        self.assertEqual(self.log.with_suffix('.assets').read_text().splitlines(), [*PACKAGES, 'SHA256SUMS'])
        checksum = self.packages / 'SHA256SUMS'
        self.assertEqual({line.split()[1] for line in checksum.read_text().splitlines()}, set(PACKAGES))
        subprocess.run(['sha256sum', '--check', checksum.name], cwd=self.packages, check=True, capture_output=True)

    def test_missing_package_prevents_release_changes(self):
        (self.packages / PACKAGES[-1]).unlink()
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(PACKAGES[-1], result.stderr)
        self.assertFalse(self.log.exists())

    def test_failed_upload_leaves_draft_for_retry(self):
        result = self.publish('upload-fails')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ['view', 'upload'])
        self.assertEqual(self.publish('draft').returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), ['view', 'upload', 'view', 'upload', 'edit'])

    def test_existing_public_release_stays_intact(self):
        result = self.publish('published')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.log.read_text().splitlines(), ['view'])
