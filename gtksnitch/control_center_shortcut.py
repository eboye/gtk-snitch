from uuid import uuid4

import gi
from gi.repository import Adw, Gio, GLib, Gtk

from .ui import content_box, dialog_layout, set_feedback, wrap_label

SHORTCUT_ID = 'open-control-center'
PREFERRED_TRIGGER = 'CTRL+ALT+m'
PORTAL_NAME = 'org.freedesktop.portal.Desktop'
PORTAL_PATH = '/org/freedesktop/portal/desktop'


def register_native_shortcut_app(app_id):
    # GTK may already have used a portal on the shared connection without an app ID.
    address = Gio.dbus_address_get_for_bus_sync(Gio.BusType.SESSION)
    bus = Gio.DBusConnection.new_for_address_sync(
        address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None, None,
    )
    try:
        bus.call_sync(
            PORTAL_NAME, PORTAL_PATH, 'org.freedesktop.host.portal.Registry', 'Register',
            GLib.Variant('(sa{sv})', (app_id, {})), None, Gio.DBusCallFlags.NONE, 1500, None,
        )
    except GLib.Error:
        pass  # The portal may already have inferred the app ID from the launcher.
    return bus


SHORTCUTS = 'org.freedesktop.portal.GlobalShortcuts'
BACKGROUND = 'org.freedesktop.portal.Background'
REQUEST = 'org.freedesktop.portal.Request'
SESSION = 'org.freedesktop.portal.Session'
DBUS_FLAGS = Gio.DBusCallFlags.NONE


def sender_directory(bus):
    return bus.get_unique_name().removeprefix(':').replace('.', '_')


def close_portal_object(bus, path, interface):
    bus.call(PORTAL_NAME, path, interface, 'Close', None, None, DBUS_FLAGS, 2000, None, None)


class PortalRequest:
    def __init__(self, bus, interface, method, signature, args, options, finished):
        self.bus = bus
        self.finished = finished
        token = 'gtksnitch_' + uuid4().hex
        self.path = f'{PORTAL_PATH}/request/{sender_directory(bus)}/{token}'
        self.subscription = bus.signal_subscribe(
            PORTAL_NAME, REQUEST, 'Response', self.path, None, Gio.DBusSignalFlags.NONE, self.response,
        )
        options = {**options, 'handle_token': GLib.Variant('s', token)}
        bus.call(PORTAL_NAME, PORTAL_PATH, interface, method,
                 GLib.Variant(signature, (*args, options)), GLib.VariantType.new('(o)'),
                 DBUS_FLAGS, 10_000, None, self.method_finished)

    def method_finished(self, bus, result):
        try:
            returned, = bus.call_finish(result).unpack()
        except GLib.Error as error:
            self.complete({}, error.message)
            return
        if returned != self.path:
            close_portal_object(bus, returned, REQUEST)
            self.complete({}, 'The desktop returned an unexpected request handle.')

    def response(self, _bus, _sender, _path, _interface, _signal, parameters):
        status, values = parameters.unpack()
        self.complete(values, '' if status == 0 else 'The desktop did not approve the shortcut request.')

    def complete(self, values, error):
        if self.subscription:
            self.bus.signal_unsubscribe(self.subscription)
            self.subscription = 0
            self.finished(values, error)

    def cancel(self):
        if self.subscription:
            self.bus.signal_unsubscribe(self.subscription)
            self.subscription = 0
            close_portal_object(self.bus, self.path, REQUEST)


def with_parent_handle(window, ready):
    surface = window.get_surface() if window is not None else None
    if surface is not None:
        try:
            gi.require_version('GdkWayland', '4.0')
            from gi.repository import GdkWayland
        except (ImportError, ValueError):
            pass
        else:
            if isinstance(surface, GdkWayland.WaylandToplevel):
                def exported(toplevel, handle, *_data):
                    if handle:
                        ready(f'wayland:{handle}', lambda: toplevel.drop_exported_handle(handle))
                    else:
                        ready(None, lambda: None)

                if surface.export_handle(exported):
                    return
        try:
            gi.require_version('GdkX11', '4.0')
            from gi.repository import GdkX11
        except (ImportError, ValueError):
            pass
        else:
            if isinstance(surface, GdkX11.X11Surface):
                ready(f'x11:{surface.get_xid():x}', lambda: None)
                return
    ready(None, lambda: None)


class ControlCenterShortcut:
    def __init__(self, activate, changed, *, app_id='io.github.gtksnitch.Monitor', flatpak=False, bus=None):
        self.activate = activate
        self.changed = changed
        self.app_id = app_id
        self.flatpak = flatpak
        self.bus = bus
        self.session = self.request = self.operation = self.release_parent = None
        self.subscriptions = []
        self.enabled = self.registered = self.configuring = False
        self.trigger = self.error = ''

    @property
    def active(self):
        return self.registered and bool(self.trigger)

    @property
    def connecting(self):
        return self.operation is not None

    @property
    def busy(self):
        return self.connecting or self.configuring

    def restore(self, enabled):
        self.enabled = enabled
        if enabled:
            self.start()

    def start(self, window=None, *, interactive=False):
        if self.busy or self.session is not None:
            return
        self.error = ''
        try:
            if self.bus is None:
                self.bus = (Gio.bus_get_sync(Gio.BusType.SESSION) if self.flatpak
                            else register_native_shortcut_app(self.app_id))
        except GLib.Error as error:
            self.fail(error.message)
            return
        operation = self.operation = object()
        self.subscriptions.append(self.bus.signal_subscribe(
            'org.freedesktop.DBus', 'org.freedesktop.DBus', 'NameOwnerChanged', '/org/freedesktop/DBus',
            PORTAL_NAME, Gio.DBusSignalFlags.NONE, self.portal_owner_changed,
        ))
        self.changed()

        def start_with_parent(parent, release):
            if self.operation is not operation:
                release()
                return
            self.release_parent = release

            def background_ready(values):
                if values.get('background') is True:
                    self.create_session(parent)
                else:
                    self.fail('The desktop did not grant permission to run in the background.')

            if self.flatpak and interactive:
                self.request_portal(BACKGROUND, 'RequestBackground', '(sa{sv})', (parent or '',), {
                    'reason': GLib.Variant('s', 'Keep GTKSnitch available for its Control Center shortcut.'),
                }, background_ready)
            else:
                self.create_session(parent)

        with_parent_handle(window, start_with_parent)

    def request_portal(self, interface, method, signature, args, options, finished):
        operation = self.operation

        def done(values, error):
            if self.operation is operation:
                self.request = None
                if error:
                    self.fail(error)
                else:
                    finished(values)

        self.request = PortalRequest(self.bus, interface, method, signature, args, options, done)

    def create_session(self, parent):
        token = 'gtksnitch_' + uuid4().hex
        expected = f'{PORTAL_PATH}/session/{sender_directory(self.bus)}/{token}'
        self.session = expected

        def created(values):
            if values.get('session_handle') != expected:
                self.fail('The desktop returned an unexpected shortcut session.')
                return
            self.subscriptions.extend(
                self.bus.signal_subscribe(PORTAL_NAME, SHORTCUTS, signal, PORTAL_PATH, None,
                                          Gio.DBusSignalFlags.NONE, self.session_signal)
                for signal in ('Activated', 'ShortcutsChanged')
            )
            self.subscriptions.append(self.bus.signal_subscribe(
                PORTAL_NAME, SESSION, 'Closed', expected, None, Gio.DBusSignalFlags.NONE, self.session_signal,
            ))
            shortcut = (SHORTCUT_ID, {
                'description': GLib.Variant('s', 'Open GTKSnitch Control Center'),
                'preferred_trigger': GLib.Variant('s', PREFERRED_TRIGGER),
            })
            self.request_portal(SHORTCUTS, 'BindShortcuts', '(oa(sa{sv})sa{sv})',
                                (expected, [shortcut], parent or ''), {}, self.bound)

        self.request_portal(SHORTCUTS, 'CreateSession', '(a{sv})', (),
                            {'session_handle_token': GLib.Variant('s', token)}, created)

    def bound(self, values):
        release, self.release_parent = self.release_parent, None
        if release is not None:
            release()
        self.operation = None
        self.enabled = self.registered = True
        self.shortcuts_changed(self.session, values.get('shortcuts', ()))

    def session_signal(self, _bus, _sender, path, _interface, signal, parameters):
        if signal == 'Closed':
            if path == self.session:
                self.session = None
                self.fail('The desktop closed the shortcut session.')
        elif signal == 'Activated':
            self.activated(*parameters.unpack())
        else:
            self.shortcuts_changed(*parameters.unpack())

    def portal_owner_changed(self, _bus, _sender, _path, _interface, _signal, parameters):
        _, previous, _ = parameters.unpack()
        if previous and (self.connecting or self.registered):
            self.fail('The desktop shortcut portal restarted. Reconnect to use the shortcut again.')

    def activated(self, session, identifier, _timestamp, options):
        if session == self.session and identifier == SHORTCUT_ID and self.active:
            self.activate(options.get('activation_token', ''))

    def shortcuts_changed(self, session, shortcuts):
        if session == self.session and self.registered:
            self.trigger = next((data.get('trigger_description') or '' for identifier, data in shortcuts
                                 if identifier == SHORTCUT_ID), '')
            self.changed()

    def configure(self, window):
        session = self.session
        if not self.registered or self.busy:
            return
        self.error = ''
        self.configuring = True
        self.changed()

        def open_settings(parent, release):
            if session != self.session:
                release()
                return

            def finished(bus, result):
                release()
                try:
                    bus.call_finish(result)
                except GLib.Error as error:
                    if session == self.session:
                        self.error = f'Open your desktop’s keyboard settings to configure this shortcut. {error.message}'
                if session == self.session:
                    self.configuring = False
                    self.changed()

            self.bus.call(PORTAL_NAME, PORTAL_PATH, SHORTCUTS, 'ConfigureShortcuts',
                          GLib.Variant('(osa{sv})', (session, parent or '', {})), None,
                          DBUS_FLAGS, 10_000, None, finished)

        with_parent_handle(window, open_settings)

    def fail(self, error):
        self.close()
        self.error = error
        self.changed()

    def disable(self):
        self.close()
        self.enabled = False
        self.error = ''
        self.changed()

    def close(self):
        self.operation = None
        request, self.request = self.request, None
        session, self.session = self.session, None
        release, self.release_parent = self.release_parent, None
        self.registered = self.configuring = False
        self.trigger = ''
        if request is not None:
            request.cancel()
        for subscription in self.subscriptions:
            self.bus.signal_unsubscribe(subscription)
        self.subscriptions.clear()
        if session is not None:
            close_portal_object(self.bus, session, SESSION)
        if release is not None:
            release()


class ControlCenterShortcutDialog(Adw.Dialog):
    def __init__(self, window, shortcut, launcher):
        super().__init__(title='Control Center shortcut', content_width=460)
        self.window = window
        self.shortcut = shortcut
        self.syncing = False
        content = content_box()
        group = Adw.PreferencesGroup()
        self.toggle = Adw.SwitchRow(title='System-wide shortcut', use_markup=False)
        self.toggle.connect('notify::active', self.toggled)
        group.add(self.toggle)
        content.append(group)
        content.append(wrap_label(
            'Closing its windows leaves GTKSnitch running so the shortcut can reopen Control Center. '
            'Use Quit GTKSnitch to end the session.', 'dim-label',
        ))
        actions = Gtk.Box(spacing=6)
        self.configure_button = Gtk.Button(label='Configure in desktop settings…')
        self.configure_button.connect('clicked', lambda _button: shortcut.configure(window))
        actions.append(self.configure_button)
        self.retry = Gtk.Button(label='Retry')
        self.retry.connect('clicked', lambda _button: shortcut.start(window, interactive=True))
        actions.append(self.retry)
        content.append(actions)
        self.feedback = wrap_label()
        content.append(self.feedback)
        self.fallback = Adw.PreferencesGroup(description='You can also assign this command in your desktop’s keyboard settings.')
        command = Adw.EntryRow(title='Launch command', editable=False)
        command.set_text(launcher)
        self.fallback.add(command)
        content.append(self.fallback)
        dialog_layout(self, content)
        self.refresh()

    def toggled(self, row, _property):
        if not self.syncing:
            if row.get_active():
                self.shortcut.start(self.window, interactive=True)
            else:
                self.shortcut.disable()

    def refresh(self):
        shortcut = self.shortcut
        self.syncing = True
        self.toggle.set_active(shortcut.enabled or shortcut.connecting)
        self.toggle.set_sensitive(not shortcut.busy)
        self.syncing = False
        status = shortcut.trigger
        if not status:
            status = ('Waiting for desktop approval…' if shortcut.connecting else
                      'Choose a key combination in desktop settings.' if shortcut.registered else
                      'Shortcut unavailable' if shortcut.enabled else 'Disabled')
        self.toggle.set_subtitle(status)
        self.configure_button.set_sensitive(shortcut.registered and not shortcut.busy)
        self.retry.set_visible(shortcut.enabled and not shortcut.registered and not shortcut.busy)
        self.fallback.set_visible(bool(shortcut.error))
        set_feedback(self.feedback, shortcut.error, error=True)
