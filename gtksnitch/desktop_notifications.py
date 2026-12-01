from gi.repository import Gio, GLib

NOTIFICATIONS = 'org.freedesktop.Notifications'
NOTIFICATIONS_PATH = '/org/freedesktop/Notifications'
DESKTOP_ID = 'io.github.gtksnitch.Monitor'


def post_desktop_notification(summary, body, *, actions=(), bus=None):
    try:
        bus = bus or Gio.bus_get_sync(Gio.BusType.SESSION)
        return bus.call_sync(
            NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, 'Notify',
            GLib.Variant('(susssasa{sv}i)', ('GTKSnitch', 0, DESKTOP_ID, summary, GLib.markup_escape_text(body),
                                             actions, {'desktop-entry': GLib.Variant('s', DESKTOP_ID)}, -1)),
            GLib.VariantType.new('(u)'), Gio.DBusCallFlags.NONE, 1500,
        ).unpack()[0]
    except GLib.Error:
        return None


def send_desktop_notification(summary, body):
    return post_desktop_notification(summary, body) is not None
