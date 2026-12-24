"""Host identities used to bound decisions handled by the OpenSnitch bridge."""

import os
import re
import select
from contextlib import contextmanager
from pathlib import Path

PROCESS_ANCHOR = re.compile(r'[1-9][0-9]{0,9}(?::[0-9]{1,20}){3}')
SESSION_ANCHOR = re.compile(r'[A-Za-z0-9_]{1,128}:[1-9][0-9]{0,19}')
LOGIN_SERVICE = 'org.freedesktop.login1'
LOGIN_MANAGER = '/org/freedesktop/login1'
SESSION_PREFIX = f'{LOGIN_MANAGER}/session/'


class SessionCheckError(Exception):
    """logind did not answer, so the session may still be open."""


@contextmanager
def watch_process(pid):
    """Yield a liveness check tied to one kernel process, or None if unavailable."""
    descriptor = None
    if 0 < pid < 2**31:
        try:
            descriptor = os.pidfd_open(pid)
        except (AttributeError, OSError):
            pass
    if descriptor is None:
        yield None
        return

    try:
        poller = select.poll()
        poller.register(descriptor, select.POLLIN)

        def alive():
            return not poller.poll(0)

        yield alive
    finally:
        os.close(descriptor)


def process_anchor(pid, executable, uid, *, proc=Path('/proc')):
    if not executable or not 0 < pid < 2**31:
        return ''
    directory = proc / str(pid)
    path = directory / 'exe'

    def running_start():
        # comm is parenthesized and can itself contain closing parentheses.
        fields = (directory / 'stat').read_text(errors='replace').rsplit(')', 1)[1].split()
        return '' if fields[0] in ('Z', 'X', 'x') else str(int(fields[19]))

    try:
        owner = directory.stat()
        if owner.st_uid != uid or str(path.readlink()) != executable:
            return ''
        start = running_start()
        binary = path.stat()
        current = directory.stat()
        if (not start or running_start() != start or str(path.readlink()) != executable
                or (current.st_dev, current.st_ino, current.st_uid) != (owner.st_dev, owner.st_ino, uid)):
            return ''
        latest = path.stat()
        if (latest.st_dev, latest.st_ino) == (binary.st_dev, binary.st_ino):
            return f'{pid}:{start}:{binary.st_dev}:{binary.st_ino}'
    except (OSError, IndexError, ValueError):
        pass
    return ''


def session_anchor(uid, session=None):
    """Identify an open graphical login, or return '' when logind reports none."""
    # The host helper can run without XDG_SESSION_ID. logind supplies the user's
    # primary graphical session even for a helper started by the user bus.
    from gi.repository import Gio, GLib

    try:
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)

        def call(path, interface, method, arguments):
            return bus.call_sync(LOGIN_SERVICE, path, interface, method, arguments, None,
                                 Gio.DBusCallFlags.NO_AUTO_START, 500, None).unpack()[0]

        if session is None:
            user = call(LOGIN_MANAGER, f'{LOGIN_SERVICE}.Manager', 'GetUser', GLib.Variant('(u)', (uid,)))
            _, path = call(user, 'org.freedesktop.DBus.Properties', 'Get',
                           GLib.Variant('(ss)', (f'{LOGIN_SERVICE}.User', 'Display')))
            if not path.startswith(SESSION_PREFIX):
                return ''
            session = path.removeprefix(SESSION_PREFIX)
        if not re.fullmatch(r'[A-Za-z0-9_]{1,128}', session):
            return ''
        properties = call(f'{SESSION_PREFIX}{session}', 'org.freedesktop.DBus.Properties', 'GetAll',
                          GLib.Variant('(s)', (f'{LOGIN_SERVICE}.Session',)))
        if (properties.get('User', (None,))[0] == uid and properties.get('Type') in ('wayland', 'x11', 'mir')
                and properties.get('State') in ('active', 'online')
                and (started := properties.get('TimestampMonotonic', 0)) > 0):
            return f'{session}:{started}'
    except GLib.Error as error:
        if not error.matches(Gio.DBusError.quark(), Gio.DBusError.UNKNOWN_OBJECT):
            raise SessionCheckError(error.message) from error
    return ''
