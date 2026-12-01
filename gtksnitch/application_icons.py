from pathlib import Path
import re
import shlex

from gi.repository import Gio

from .flatpak_icons import is_app_id


# Command names reused by many desktop entries cannot identify an application.
WRAPPERS = {'env', 'flatpak', 'snap', 'sh', 'bash', 'java', 'electron'}
PYTHON_COMMAND = re.compile(r'python(?:[23](?:\.[0-9]+)*t?)?')
PHP_COMMAND = re.compile(r'php(?:[0-9]+(?:\.[0-9]+)*)?(?:-(?:fpm|cgi)(?:[0-9]+(?:\.[0-9]+)*)?)?')
ICON_DIRECTORY = Path(__file__).resolve().parent / 'assets' / 'application-icons'


def themed(*names):
    return tuple(('theme', name) for name in names)


def bundled(filename, *names):
    return (*themed(*names), ('file', str(ICON_DIRECTORY / filename)))


NORDVPN_ICONS = themed('nordvpn', 'nordvpn-gui', 'network-vpn-symbolic')
PYTHON_ICONS = bundled('python.svg', 'python', 'python3')
PHP_ICONS = bundled('php.svg', 'php')
NPM_ICONS = bundled('npm.svg', 'npm')
NODE_ICONS = bundled('node-js.svg', 'nodejs', 'node')
KNOWN_ICONS = {
    'firefox': themed('firefox', 'org.mozilla.firefox'),
    'firefox-bin': themed('firefox', 'org.mozilla.firefox'),
    'firefox-dev': themed('firefox-developer-edition', 'firefox'),
    'spotify': themed('com.spotify.Client', 'spotify'),
    'com.spotify.client': themed('com.spotify.Client', 'spotify'),
    'steam': themed('steam', 'com.valvesoftware.Steam'),
    'code': themed('visual-studio-code', 'com.visualstudio.code', 'code'),
    'chromium': themed('chromium', 'org.chromium.Chromium'),
    'google-chrome': themed('google-chrome', 'com.google.Chrome'),
    'nordvpnd': NORDVPN_ICONS,
    'nordvpnd.service': NORDVPN_ICONS,
    'nordvpn.service': NORDVPN_ICONS,
    'snap.nordvpn.nordvpnd.service': NORDVPN_ICONS,
}


def is_wrapper(name):
    return name in WRAPPERS or PYTHON_COMMAND.fullmatch(name) is not None


def runtime_icons(process):
    if PYTHON_COMMAND.fullmatch(process):
        return PYTHON_ICONS
    if PHP_COMMAND.fullmatch(process.partition(':')[0]):
        return PHP_ICONS
    if process == 'npx' or process.partition(' ')[0] == 'npm':
        return NPM_ICONS
    if process in ('node', 'nodejs', 'node.js'):
        return NODE_ICONS
    return ()


def executable_name(app):
    binary = Path(app.get_executable() or '').name.casefold()
    if binary == 'env' and hasattr(app, 'get_string'):
        try:
            args = shlex.split(app.get_string('Exec') or '')
        except ValueError:
            return ''
        binary = next((Path(arg).name.casefold() for arg in args[1:]
                       if '=' not in arg and not arg.startswith('-')), '')
    return '' if is_wrapper(binary) else binary


def installed_app_icons():
    records = []
    for app in Gio.AppInfo.get_all():
        desktop_id = (app.get_id() or '').removesuffix('.desktop')
        icon = app.get_icon()
        if not desktop_id or icon is None or (hasattr(app, 'get_is_hidden') and app.get_is_hidden()):
            continue
        wm_class = app.get_startup_wm_class() if hasattr(app, 'get_startup_wm_class') else None
        if isinstance(icon, Gio.ThemedIcon):
            names, filename = list(icon.get_names()), ''
        elif isinstance(icon, Gio.FileIcon):
            names, filename = [], icon.get_file().get_path() or ''
        else:
            continue
        records.append((desktop_id, app.get_name() or '', executable_name(app), wm_class or '', names, filename))
    return records


class ApplicationIcons:
    def __init__(self, records=()):
        self.ids = {}
        self.commands = {}
        self.names = {}
        for desktop_id, display_name, command, wm_class, themes, filename in records:
            candidates = [('theme', name) for name in themes]
            if filename:
                candidates.append(('file', filename))
            candidates.extend((('theme', desktop_id), ('theme', command)))
            if is_app_id(desktop_id):
                candidates.append(('export', desktop_id))
            icon = tuple(dict.fromkeys((kind, name) for kind, name in candidates if name))
            self.ids[desktop_id.casefold()] = icon
            self.add_match(self.commands, command, icon)
            for name in (display_name, wm_class):
                self.add_match(self.names, name.casefold(), icon)

    @staticmethod
    def add_match(index, key, icon):
        if key:
            index.setdefault(key, set()).add(icon)

    def candidates(self, process, executables=(), desktop_ids=()):
        process = process.casefold()
        # Explicit runtime names are useful even when the process was launched by an IDE.
        if icons := runtime_icons(process):
            return icons

        result = []
        commands = sorted({Path(exe.removesuffix(' (deleted)')).name.casefold() for exe in executables})
        for name in (*commands, process):
            if not name or is_wrapper(name):
                continue
            result.extend(self.ids.get(name, ()))
            for index in (self.commands, self.names):
                matches = index.get(name, ())
                if len(matches) == 1:
                    result.extend(next(iter(matches)))
            result.extend(KNOWN_ICONS.get(name, ()))
        if result:
            return tuple(dict.fromkeys(result))

        # Launched apps can inherit another app's scope, so only use it as a fallback.
        scoped = {self.scope_candidates(desktop_id) for desktop_id in desktop_ids}
        scoped.discard(())
        return tuple(dict.fromkeys(next(iter(scoped)))) if len(scoped) == 1 else ()

    def scope_candidates(self, desktop_id):
        key = desktop_id.casefold()
        candidates = (*self.ids.get(key, ()), *KNOWN_ICONS.get(key, ()))
        if not candidates and is_app_id(desktop_id):
            return ('theme', desktop_id), ('export', desktop_id)
        return candidates
