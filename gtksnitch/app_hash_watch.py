"""Notify the user when a watched executable needs catalogue approval."""

import json
import os
import sys
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from fcntl import LOCK_EX, flock
from pathlib import Path
from subprocess import TimeoutExpired, run
from tempfile import NamedTemporaryFile
from threading import Thread
from time import sleep

from .app_identity_admin import SHA256, valid_app_identity
from .executable_identity import executable_digest
from .stable_app_identity import read_app_identities

APP_HASH_WATCH_UNIT = 'gtksnitch-app-hash-watch.service'
MAX_WATCHES = 64
POLL_INTERVAL = 30


@dataclass(frozen=True)
class Watch:
    executable: str
    notified: str = ''
    last_approved: str = ''


def valid_watch_executable(executable):
    return isinstance(executable, str) and 0 < len(executable) <= 4096 and (
        executable.startswith('/') and executable.isprintable()
    )


def manage_watch_service(enabled):
    action = 'enable' if enabled else 'disable'
    try:
        result = run(['systemctl', '--user', action, '--now', APP_HASH_WATCH_UNIT],
                     capture_output=True, text=True, errors='replace', timeout=12)
    except (OSError, TimeoutExpired) as error:
        raise OSError('Could not configure background hash alerts. Check that the GTKSnitch host helper is installed.') from error
    if result.returncode:
        raise OSError('Could not configure background hash alerts. Install or update the GTKSnitch host helper.\n'
                      + result.stderr.strip()[-450:])


def notify_app_hash(identifier, executable, digest):
    from .app_hash_notifications import app_hash_notice
    from .desktop_notifications import send_desktop_notification

    return send_desktop_notification(*app_hash_notice(identifier, executable, digest))


class AppHashWatches:
    def __init__(self, path=None, *, manage_service=manage_watch_service, read_catalogue=read_app_identities,
                 notify=notify_app_hash):
        state = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
        self.path = path if path is not None else state / 'gtksnitch' / 'app-hash-watches.json'
        self.manage_service = manage_service
        self.read_catalogue = read_catalogue
        self.notify = notify

    def read(self):
        try:
            records = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return {}
        except (ValueError, RecursionError) as error:
            raise ValueError('The app hash alert settings are invalid.') from error
        if not isinstance(records, dict) or len(records) > MAX_WATCHES:
            raise ValueError('The app hash alert settings are invalid.')
        watches = {}
        for identifier, record in records.items():
            if not valid_app_identity(identifier) or not isinstance(record, dict) or (
                not {'executable', 'notified'} <= record.keys() <= {'executable', 'notified', 'last_approved'}
                or not valid_watch_executable(record['executable'])
                or any(not isinstance(digest, str) or (digest and not SHA256.fullmatch(digest))
                       for digest in (record['notified'], record.get('last_approved', '')))
            ):
                raise ValueError('The app hash alert settings are invalid.')
            watches[identifier] = Watch(**record)
        return watches

    @contextmanager
    def transaction(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.path.with_suffix('.lock').open('a') as handle:
            flock(handle, LOCK_EX)
            yield

    def write(self, watches):
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.path.parent, delete=False) as staged:
            temporary = Path(staged.name)
            try:
                json.dump({identifier: asdict(watch) for identifier, watch in watches.items()}, staged)
                staged.close()
                temporary.replace(self.path)
            finally:
                temporary.unlink(missing_ok=True)

    def configure(self, identifier, executable, enabled):
        if not valid_app_identity(identifier):
            raise ValueError('Enter a valid managed app ID.')
        if enabled and not valid_watch_executable(executable):
            raise ValueError('Enter an absolute executable path to watch.')
        with self.transaction():
            before = self.read()
            updated = dict(before)
            if enabled:
                if identifier not in self.read_catalogue():
                    raise ValueError('This managed app ID is not registered in the administrator catalogue.')
                if len(before) >= MAX_WATCHES and identifier not in before:
                    raise ValueError('You can watch up to 64 managed app IDs.')
                if identifier not in before or before[identifier].executable != executable:
                    updated[identifier] = Watch(executable)
            elif identifier in before:
                updated.pop(identifier)
            else:
                return ''
            self.save_configuration(before, updated, service=enabled if enabled or not updated else None)
        return executable if enabled else ''

    def save_configuration(self, before, updated, *, service):
        if updated != before:
            self.write(updated)
        if service is not None:
            try:
                self.manage_service(service)
            except OSError:
                if updated != before:
                    self.write(before)
                raise

    def reset(self):
        if not self.path.exists():
            return
        with self.transaction():
            watches = self.read()
            if watches:
                self.save_configuration(watches, {}, service=False)

    def poll(self):
        with self.transaction():
            watches = self.read()
            if not watches:
                return
            catalogue = self.read_catalogue()
            updated = dict(watches)
            for identifier, watch in watches.items():
                if identifier not in catalogue:
                    continue
                try:
                    digest = executable_digest(watch.executable)
                except (OSError, ValueError):
                    continue
                if digest in catalogue[identifier]:
                    if watch.notified or watch.last_approved != digest:
                        updated[identifier] = replace(watch, notified='', last_approved=digest)
                elif digest != watch.notified and self.notify(identifier, watch.executable, digest):
                    updated[identifier] = replace(watch, notified=digest)
            if updated != watches:
                self.write(updated)


def monitor_watches(watches):
    last_error = ''
    while True:
        try:
            watches.poll()
        except (OSError, ValueError) as error:
            if str(error) != last_error:
                print(f'Could not check app hashes: {error}', file=sys.stderr)
            last_error = str(error)
        else:
            last_error = ''
        sleep(POLL_INTERVAL)


def main(native_launcher=''):
    from gi.repository import Gio, GLib

    from .app_hash_notifications import HashAlertNotifications, activate_hash_review

    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    alerts = HashAlertNotifications(bus, lambda identifier, token: activate_hash_review(
        bus, identifier, token, native_launcher,
    ))
    watches = AppHashWatches(notify=alerts.post)
    Thread(target=monitor_watches, args=(watches,), daemon=True, name='gtksnitch-app-hashes').start()
    GLib.MainLoop().run()


if __name__ == '__main__':
    if sys.argv[1:] == ['--has-watches']:
        sys.exit(0 if AppHashWatches().read() else 1)
    main(sys.argv[1] if len(sys.argv) == 2 else '')
