import os
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase


LAUNCHER = Path(__file__).resolve().parents[1] / 'run'


class SourceLauncherTests(TestCase):
    def run_demo(self, sitecustomize):
        with TemporaryDirectory() as directory:
            Path(directory, 'sitecustomize.py').write_text(sitecustomize, encoding='utf-8')
            return run(
                [LAUNCHER, '--demo'], capture_output=True, text=True, timeout=10,
                env={**os.environ, 'GTK_SNITCH_PYTHON': sys.executable, 'PYTHONPATH': directory},
            )

    def test_demo_explains_missing_numpy_in_the_selected_python(self):
        result = self.run_demo(
            'from importlib.machinery import PathFinder\n'
            'original_find_spec = PathFinder.find_spec\n'
            'PathFinder.find_spec = lambda name, path=None, target=None: (\n'
            '    None if name == "numpy" else original_find_spec(name, path, target)\n'
            ')\n'
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn('NumPy (numpy)', result.stderr)
        self.assertIn(sys.executable, result.stderr)
        self.assertIn('docs/user-guide.md#run', result.stderr)
        self.assertNotIn('Traceback', result.stderr)

    def test_demo_recommends_flatpak_for_older_system_libraries(self):
        result = self.run_demo(
            'import gi\n'
            'gi.require_version("Gtk", "4.0")\n'
            'gi.require_version("Adw", "1")\n'
            'from gi.repository import Adw, Gtk\n'
            'Gtk.get_minor_version = lambda: 14\n'
            'Adw.get_minor_version = lambda: 5\n'
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn('GTK 4.14 and libadwaita 1.5', result.stderr)
        self.assertIn('GTK 4.16 and libadwaita 1.7', result.stderr)
        self.assertIn('Flatpak', result.stderr)
