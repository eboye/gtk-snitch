"""Guided removal of a per-user GTKSnitch installation."""

import argparse
import os
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from shutil import rmtree, which
from subprocess import CalledProcessError, run
from time import monotonic, sleep

from gi.repository import Gio, GLib

from .app_hash_watch import APP_HASH_WATCH_UNIT
from .encrypted_dns import EncryptedDNS
from .firewall import FirewallError, FirewallRules
from .host_client import HOST_NAME, HostClient

APP_ID = 'io.github.gtksnitch.Monitor'
APP_NAMES = (APP_ID, f'{APP_ID}.Demo', 'io.github.gtksnitch.Concept')


@dataclass(frozen=True)
class UninstallPaths:
    config: Path
    data: Path
    state: Path
    cache: Path
    runtime: Path
    flatpak: Path

    @classmethod
    def load(cls):
        home = Path.home()

        def root(key, fallback):
            directory = Path(os.environ.get(key) or fallback)
            if not directory.is_absolute() or directory == Path('/') or '..' in directory.parts:
                raise ValueError(f'{key} must point to an absolute user directory.')
            return directory / 'gtksnitch'

        return cls(root('XDG_CONFIG_HOME', home / '.config'),
                   root('XDG_DATA_HOME', home / '.local/share'),
                   root('XDG_STATE_HOME', home / '.local/state'),
                   root('XDG_CACHE_HOME', home / '.cache'),
                   root('XDG_RUNTIME_DIR', Path(f'/run/user/{os.getuid()}')),
                   home / f'.var/app/{APP_ID}')

    @property
    def app_data(self):
        return self.config, self.data, self.state, self.cache, self.runtime, self.flatpak

    @property
    def helper(self):
        return self.data / 'host'

    @property
    def unit(self):
        return self.config.parent / 'systemd/user/gtksnitch-host.service'

    @property
    def activation(self):
        return self.data.parent / f'dbus-1/services/{HOST_NAME}.service'

    @property
    def hash_watch_unit(self):
        return self.unit.with_name(APP_HASH_WATCH_UNIT)

    @property
    def helper_installed(self):
        return self.unit.exists() or self.activation.exists()


def command(*args):
    return run(args, check=True)


def command_output(*args):
    return run(args, check=True, capture_output=True, text=True).stdout


def flatpak_installations():
    if not which('flatpak'):
        return False, False
    return tuple(APP_ID in command_output('flatpak', 'list', scope, '--app', '--columns=application').splitlines()
                 for scope in ('--user', '--system'))


def name_has_owner(bus, name):
    reply = bus.call_sync(
        'org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'NameHasOwner',
        GLib.Variant('(s)', (name,)), None, Gio.DBusCallFlags.NONE, 3000, None,
    )
    return reply.unpack()[0]


def stop_apps():
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    for name in APP_NAMES:
        if name_has_owner(bus, name):
            bus.call_sync(name, '/' + name.replace('.', '/'), 'org.gtk.Actions', 'Activate',
                          GLib.Variant('(sava{sv})', ('quit', [], {})), None,
                          Gio.DBusCallFlags.NO_AUTO_START, 5000, None)
    deadline = monotonic() + 10
    while monotonic() < deadline:
        active = any(name_has_owner(bus, name) for name in APP_NAMES)
        sandbox = which('flatpak') and APP_ID in command_output('flatpak', 'ps', '--columns=application').splitlines()
        if not (active or sandbox):
            return
        sleep(.2)
    raise OSError('GTKSnitch is still running. Quit it and try again.')


@contextmanager
def network_services(paths, *, remove_data):
    if paths.helper_installed:
        host = HostClient()
        yield host, host
        return
    firewall = FirewallRules(path=paths.state / 'firewall-rules.json')
    policy = firewall.read_policy()
    needs_bridge = (remove_data or policy.enabled or policy.pause_until) and any(
        rule.backend == 'opensnitch' and not rule.handled_locally for rule in policy.rules
    )
    bridge = None
    try:
        if needs_bridge:
            from .opensnitch import OpenSnitch

            bridge = OpenSnitch()
            firewall = FirewallRules(bridge, firewall.path)
            deadline = monotonic() + 8
            while not bridge.available() and monotonic() < deadline:
                sleep(.2)
            if not bridge.available():
                raise FirewallError('Connect OpenSnitch before removing its GTKSnitch rules.')
        yield firewall, EncryptedDNS()
    finally:
        if bridge is not None:
            bridge.close()


def prepare_network(paths, *, remove_data):
    with network_services(paths, remove_data=remove_data) as (firewall, dns):
        report = dns.read_dns_settings()
        if report['managed']:
            if not remove_data and report.get('settings'):
                EncryptedDNS.write_json(paths.state / 'encrypted-dns-before-uninstall.json', report['settings'])
            if dns.configure_dns(None)['managed']:
                raise FirewallError('GTKSnitch DNS cleanup is incomplete. Restore system DNS and retry.')
        if (paths.state / 'firewall-rules.json').exists():
            if remove_data:
                firewall.reset()
            else:
                firewall.set_enabled(False)


def relay_present():
    uid = os.getuid()
    if not which('systemctl'):
        return False
    checks = (('is-enabled', f'gtksnitch-udp@{uid}.socket'),
              ('is-active', f'gtksnitch-udp@{uid}.socket', f'gtksnitch-udp@{uid}.service'))
    return any(run(('systemctl', *args, '--quiet'), check=False).returncode == 0 for args in checks)


def remove_tree(target):
    if target.is_symlink():
        target.unlink()
    elif target.exists():
        rmtree(target)


def uninstall(paths, *, remove_data, flatpak_installed, stop_relay):
    stop_apps()
    prepare_network(paths, remove_data=remove_data)
    if stop_relay:
        uid = os.getuid()
        command('sudo', 'systemctl', 'disable', '--now', f'gtksnitch-udp@{uid}.socket')
        command('sudo', 'systemctl', 'stop', f'gtksnitch-udp@{uid}.service')
    if paths.helper_installed:
        command('systemctl', '--user', 'stop', 'gtksnitch-host.service')
    has_watch_unit = paths.hash_watch_unit.exists()
    if has_watch_unit:
        command('systemctl', '--user', 'disable', '--now', APP_HASH_WATCH_UNIT)
    if flatpak_installed:
        flags = ('--delete-data',) if remove_data else ()
        command('flatpak', 'uninstall', '--user', '--app', '--assumeyes', *flags, APP_ID)
    elif remove_data and which('flatpak'):
        command('flatpak', 'permission-reset', APP_ID)
    if paths.helper_installed or has_watch_unit:
        paths.activation.unlink(missing_ok=True)
        paths.unit.unlink(missing_ok=True)
        paths.hash_watch_unit.unlink(missing_ok=True)
        command('systemctl', '--user', 'daemon-reload')
    remove_tree(paths.helper)
    if remove_data:
        for path in paths.app_data:
            remove_tree(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Uninstall GTKSnitch for the current user.')
    parser.add_argument('--dry-run', action='store_true', help='Show the removal scope.')
    args = parser.parse_args(argv)
    try:
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            raise ValueError('Run the guide as your desktop user.')
        paths = UninstallPaths.load()
        installed, system_installed = flatpak_installations()
        if system_installed:
            raise ValueError('A system-wide GTKSnitch installation shares this account’s helper and data. '
                             'Use your system’s installation tools for that copy first.')
        relay = relay_present()
        print('GTKSnitch uninstall for this account')
        print('The guide quits GTKSnitch, restores DNS settings it manages, and removes the user Flatpak and native helper.')
        print('Keeping data retains settings and history and disables GTKSnitch rules. Removing data also deletes these paths.')
        for path in dict.fromkeys(paths.app_data):
            print(f'  {path}')
        if relay:
            print('You can also turn off this account’s optional UDP accounting relay.')
        if args.dry_run:
            return 0
        print('\n1. Keep GTKSnitch data\n2. Remove GTKSnitch data')
        selection = input('Choose 1 or 2, or press Enter to cancel. ').strip()
        if selection not in ('1', '2'):
            print('Uninstall cancelled.')
            return 0
        stop_relay = relay and input('Turn off the UDP relay for this account? [y/N] ').strip().lower() == 'y'
        if input('Type uninstall to proceed. ').strip() != 'uninstall':
            print('Uninstall cancelled.')
            return 0
        uninstall(paths, remove_data=selection == '2', flatpak_installed=installed, stop_relay=stop_relay)
    except EOFError:
        print('Uninstall cancelled.')
    except (CalledProcessError, GLib.Error, ImportError, OSError, RuntimeError, ValueError) as error:
        print(f'Uninstall stopped. {error}', file=sys.stderr)
        return 1
    else:
        print('GTKSnitch uninstall finished.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
