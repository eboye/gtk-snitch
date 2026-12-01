from base64 import b64encode
from pathlib import Path
import re

from gi.repository import GLib


APP_ID = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_-]*\.){2,}[A-Za-z_][A-Za-z0-9_-]*')
ICON_BATCH_SIZE = 16
MAX_ICON_BYTES = 512 * 1024
ICON_SIZES = ('scalable', '64x64', '48x48', '128x128', '32x32', '256x256', '512x512', 'symbolic')


def is_app_id(value):
    return len(value) <= 255 and APP_ID.fullmatch(value) is not None


def flatpak_export_roots():
    roots = [Path(GLib.get_user_data_dir()) / 'flatpak/exports/share']
    roots.extend(Path(directory) for directory in GLib.get_system_data_dirs()
                 if Path(directory).parts[-2:] == ('exports', 'share'))
    roots.append(Path('/var/lib/flatpak/exports/share'))
    return tuple(dict.fromkeys(roots))


def exported_icon(desktop_id, share):
    try:
        apps = share.parent.parent.resolve() / 'app'
        entry = (share / 'applications' / f'{desktop_id}.desktop').resolve(strict=True)
        if not entry.is_relative_to(apps) or entry.parts[-4:-1] != ('export', 'share', 'applications'):
            return None
        desktop = GLib.KeyFile()
        desktop.load_from_file(str(entry), GLib.KeyFileFlags.NONE)
        app_id = desktop.get_string('Desktop Entry', 'X-Flatpak')
    except (OSError, RuntimeError, GLib.Error):
        return None
    if not is_app_id(app_id) or not entry.is_relative_to(apps / app_id):
        return None
    try:
        name = desktop.get_string('Desktop Entry', 'Icon').removesuffix('.svg').removesuffix('.png')
    except GLib.Error:
        name = app_id

    names = dict.fromkeys((name, app_id))
    theme = share / 'icons/hicolor'
    other_sizes = (directory.parent.name for directory in sorted(theme.glob('*/apps')))
    sizes = dict.fromkeys((*ICON_SIZES, *other_sizes))
    for name in names:
        if not is_app_id(name) or not (name == app_id or name.startswith((f'{app_id}.', f'{app_id}-'))):
            continue
        for size in sizes:
            kind = 'svg' if size in ('scalable', 'symbolic') else 'png'
            try:
                path = (theme / size / 'apps' / f'{name}.{kind}').resolve(strict=True)
                if (not path.is_relative_to(apps / app_id)
                        or path.parts[-7:-3] != ('export', 'share', 'icons', 'hicolor')
                        or not path.is_file()):
                    continue
                with path.open('rb') as stream:
                    data = stream.read(MAX_ICON_BYTES + 1)
                if data and len(data) <= MAX_ICON_BYTES:
                    return b64encode(data).decode('ascii')
            except (OSError, RuntimeError):
                continue
    return None


def exported_app_icons(desktop_ids, roots=None):
    if len(desktop_ids) > ICON_BATCH_SIZE:
        raise ValueError('Too many application icons requested.')
    shares = flatpak_export_roots() if roots is None else roots
    icons = {}
    for desktop_id in dict.fromkeys(desktop_ids):
        if not is_app_id(desktop_id):
            continue
        for share in shares:
            if icon := exported_icon(desktop_id, share):
                icons[desktop_id] = icon
                break
    return icons
