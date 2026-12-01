import sys
from threading import Lock

from gi.repository import Gio, GLib

from .desktop_notifications import (
    DESKTOP_ID,
    NOTIFICATIONS,
    NOTIFICATIONS_PATH,
    post_desktop_notification,
)


def app_hash_notice(identifier, executable, digest):
    name = identifier.rsplit('.', 1)[-1]
    name = name[0].upper() + name[1:]
    return (f'{name} needs hash approval',
            f'{executable} has an unapproved SHA-256 ({digest[:12]}…). Click to review it in GTKSnitch.')


def activate_hash_review(bus, identifier, token, native_launcher):
    platform_data = {key: GLib.Variant('s', token) for key in ('activation-token', 'desktop-startup-id')} if token else {}
    application_path = '/' + DESKTOP_ID.replace('.', '/')
    parameters = GLib.Variant('(sava{sv})', ('review-app-hash', [GLib.Variant('s', identifier)], platform_data))

    def activated(connection, result):
        try:
            connection.call_finish(result)
        except GLib.Error as error:
            remote = Gio.DBusError.get_remote_error(error)
            if native_launcher and remote in ('org.freedesktop.DBus.Error.ServiceUnknown',
                                                'org.freedesktop.DBus.Error.NameHasNoOwner'):
                try:
                    launcher = Gio.SubprocessLauncher.new(Gio.SubprocessFlags.NONE)
                    if token:
                        launcher.setenv('XDG_ACTIVATION_TOKEN', token, True)
                        launcher.setenv('DESKTOP_STARTUP_ID', token, True)
                    launcher.spawnv([native_launcher, f'--review-app-hash={identifier}'])
                    return
                except GLib.Error as launch_error:
                    error = launch_error
            print(f'Could not open the GTKSnitch hash review: {error.message}', file=sys.stderr)

    bus.call(DESKTOP_ID, application_path, 'org.freedesktop.Application', 'ActivateAction',
             parameters, None, Gio.DBusCallFlags.NONE, 20000, None, activated)


class HashAlertNotifications:
    def __init__(self, bus, launch_review):
        self.bus = bus
        self.launch_review = launch_review
        self.lock = Lock()
        self.alerts = {}
        for signal in ('ActionInvoked', 'ActivationToken', 'NotificationClosed'):
            bus.signal_subscribe(NOTIFICATIONS, NOTIFICATIONS, signal, NOTIFICATIONS_PATH, None,
                                 Gio.DBusSignalFlags.NONE, self.handle_signal)

    def post(self, identifier, executable, digest):
        with self.lock:
            notification = post_desktop_notification(
                *app_hash_notice(identifier, executable, digest), actions=('default', 'Review Hash'), bus=self.bus,
            )
            if notification is None:
                return False
            try:
                server, = self.bus.call_sync(
                    'org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus', 'GetNameOwner',
                    GLib.Variant('(s)', (NOTIFICATIONS,)), GLib.VariantType.new('(s)'), Gio.DBusCallFlags.NONE, 1500,
                ).unpack()
            except GLib.Error:
                return False
            self.alerts[server, notification] = identifier, ''
            while len(self.alerts) > 128:
                self.alerts.pop(next(iter(self.alerts)))
        return True

    def handle_signal(self, _bus, sender, _path, _interface, signal, args):
        notification, value = args.unpack()
        key = sender, notification
        with self.lock:
            alert = self.alerts.get(key)
            if alert is None:
                return
            if signal == 'ActivationToken':
                self.alerts[key] = alert[0], value
                return
            if signal == 'NotificationClosed':
                self.alerts.pop(key)
                return
            if signal != 'ActionInvoked' or value != 'default':
                return
            self.alerts.pop(key)
        self.launch_review(*alert)
