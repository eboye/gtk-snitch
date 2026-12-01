from base64 import b64decode
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from gtksnitch.flatpak_icons import exported_app_icons


class FlatpakIconTests(TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.installation = Path(workspace.name)
        self.exports = self.installation / 'exports' / 'share'

    def install(self, app_id, icon_name, file_kind, data, *, size='scalable'):
        deployment = self.installation / 'app' / app_id / 'x86_64' / 'stable' / 'active' / 'export' / 'share'
        desktop = f'applications/{app_id}.desktop'
        icon = f'icons/hicolor/{size}/apps/{icon_name}.{file_kind}'
        for relative in (desktop, icon):
            (deployment / relative).parent.mkdir(parents=True, exist_ok=True)
            export = self.exports / relative
            export.parent.mkdir(parents=True, exist_ok=True)
            export.symlink_to(deployment / relative)
        (deployment / desktop).write_text(
            f'[Desktop Entry]\nType=Application\nName=Example\nIcon={icon_name}\nX-Flatpak={app_id}\n',
        )
        (deployment / icon).write_bytes(data)
        return self.exports / icon

    def test_reads_svg_and_png_exports_for_arbitrary_installed_ids(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg"/>'
        png = b'\x89PNG\r\n\x1a\nimage'
        self.install('io.example.App-A', 'io.example.App-A.Blue', 'svg', svg)
        self.install('org.example.Other', 'org.example.Other', 'png', png, size='64x64')
        icons = exported_app_icons(['io.example.App-A', 'org.example.Other'], (self.exports,))
        self.assertEqual({key: b64decode(value) for key, value in icons.items()}, {
            'io.example.App-A': svg,
            'org.example.Other': png,
        })

    def test_ignores_missing_icons_and_exports_pointing_outside_the_app(self):
        unsafe = self.install('io.example.App', 'io.example.App', 'svg', b'<svg/>')
        private = self.installation / 'private.svg'
        private.write_bytes(b'<svg/>')
        unsafe.unlink()
        unsafe.symlink_to(private)
        result = exported_app_icons(['io.example.App', 'io.example.Missing', '../private'], (self.exports,))
        self.assertEqual(result, {})
