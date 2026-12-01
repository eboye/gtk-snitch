import importlib.util
from importlib.machinery import SourceFileLoader
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

ROOT = Path(__file__).resolve().parents[1]


class PackageBuildTests(TestCase):
    def test_native_tree_contains_runtime_and_desktop_files(self):
        source = str(ROOT / 'packaging/build-packages')
        spec = importlib.util.spec_from_file_location('package_build', source,
                                                      loader=SourceFileLoader('package_build', source))
        self.assertIsNotNone(spec, 'The package builder must expose a native staging function')
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        with TemporaryDirectory() as work:
            root = Path(work)
            builder.stage_native(root)
            launcher = root / 'usr/bin/gtksnitch'
            self.assertTrue(os.access(launcher, os.X_OK))
            self.assertTrue((root / 'usr/lib/gtksnitch/gtksnitch/assets/map-detail.sqlite3').is_file())
            self.assertTrue((root / 'usr/share/applications/io.github.gtksnitch.Monitor.desktop').is_file())
            self.assertTrue((root / 'usr/share/metainfo/io.github.gtksnitch.Monitor.metainfo.xml').is_file())
            self.assertFalse(tuple(root.rglob('__pycache__')))
            self.assertFalse(tuple(root.rglob('*.mp4')))
            self.assertFalse(tuple((root / 'usr/share').rglob('io.github.gtksnitch.Host.service')))

    @skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb is needed to build the package')
    def test_debian_package_has_installable_metadata(self):
        with TemporaryDirectory() as work:
            subprocess.run([str(ROOT / 'packaging/build-packages'), 'deb', '--version', '1.2.3', '--output', work],
                           check=True, capture_output=True)
            package, = Path(work).glob('*.deb')
            self.assertEqual(subprocess.check_output(['dpkg-deb', '-f', package, 'Architecture'], text=True).strip(),
                             'all')
            self.assertEqual(subprocess.check_output(['dpkg-deb', '-f', package, 'Version'], text=True).strip(),
                             '1.2.3-1')
            dependencies = subprocess.check_output(['dpkg-deb', '-f', package, 'Depends'], text=True)
            self.assertIn('gir1.2-adw-1', dependencies)
            self.assertIn('python3-gi-cairo', dependencies)
