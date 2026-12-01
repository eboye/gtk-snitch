from pathlib import Path
from sys import byteorder
from tempfile import TemporaryDirectory
from unittest import TestCase

import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Gtk

from gtksnitch.ui import readable_icon


class SetupIconTests(TestCase):
    def test_broken_symlink_does_not_hide_the_next_icon(self):
        with TemporaryDirectory() as directory:
            theme_dir = Path(directory) / 'SetupIconTest'
            icons = theme_dir / '16x16' / 'actions'
            icons.mkdir(parents=True)
            (theme_dir / 'index.theme').write_text(
                '[Icon Theme]\nName=SetupIconTest\nDirectories=16x16/actions\n\n'
                '[16x16/actions]\nSize=16\nType=Fixed\nContext=Actions\n',
                encoding='utf-8',
            )
            (icons / 'setup-broken-symbolic.svg').symlink_to('missing.svg')
            valid = icons / 'setup-valid-symbolic.svg'
            valid.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">'
                '<path d="M2 2h12v12H2z"/></svg>',
                encoding='utf-8',
            )
            theme = Gtk.IconTheme.new()
            theme.set_search_path([directory])
            theme.set_theme_name('SetupIconTest')
            self.assertTrue(theme.has_icon('setup-broken-symbolic'))
            self.assertIsNone(readable_icon(theme, ('setup-broken-symbolic',), 16))
            resolved = readable_icon(theme, ('setup-broken-symbolic', 'setup-valid-symbolic'), 16)
            self.assertEqual(resolved.get_file().get_path(), str(valid))


    def test_readable_placeholder_is_rejected(self):
        from types import SimpleNamespace

        from gi.repository import Gio

        with TemporaryDirectory() as directory:
            missing = Path(directory) / 'image-missing.svg'
            missing.touch()
            icon = SimpleNamespace(get_file=lambda: Gio.File.new_for_path(str(missing)))
            theme = SimpleNamespace(has_icon=lambda _: True, lookup_icon=lambda *_: icon)
            self.assertIsNone(readable_icon(theme, ('object-select-symbolic',), 16))

    def test_ready_checkmark_draws_with_the_style_color(self):
        from types import SimpleNamespace

        import cairo

        from gtksnitch.setup_ui import draw_ready_checkmark

        color = SimpleNamespace(red=0, green=1, blue=0, alpha=1)
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, 16, 16)
        draw_ready_checkmark(SimpleNamespace(get_color=lambda: color), cairo.Context(surface), 16, 16)
        surface.flush()
        pixels = bytes(surface.get_data())
        for x, y in ((4, 8), (6, 10), (11, 6)):
            start = (y * 16 + x) * 4
            pixel = int.from_bytes(pixels[start:start + 4], byteorder)
            self.assertEqual(pixel & 0x00FF00FF, 0)
            self.assertGreater((pixel >> 8) & 0xFF, 170)
        self.assertEqual(pixels[0:4], bytes(4))
