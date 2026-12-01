from gi.repository import Gio, GLib

from .traffic_chart import format_transfer

WATCHER = 'org.kde.StatusNotifierWatcher'
WATCHER_PATH = '/StatusNotifierWatcher'
ITEM = 'org.kde.StatusNotifierItem'
ITEM_PATH = '/StatusNotifierItem'
MENU = 'com.canonical.dbusmenu'
MENU_PATH = '/MenuBar'
PROPERTIES = 'org.freedesktop.DBus.Properties'
MENU_LABELS = {2: 'Open Control Center', 3: 'Open Dashboard', 4: 'Quit GTKSnitch'}
ITEM_INFO, MENU_INFO = Gio.DBusNodeInfo.new_for_xml(f'''
<node>
  <interface name="{ITEM}">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="u" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
    <method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
    <method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
    <method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method>
    <signal name="NewStatus"><arg type="s"/></signal>
    <signal name="NewIcon"/>
    <signal name="NewToolTip"/>
  </interface>
  <interface name="{MENU}">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/>
      <arg type="u" direction="out"/><arg type="(ia{{sv}}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg type="ai" direction="in"/><arg type="as" direction="in"/>
      <arg type="a(ia{{sv}})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/>
    </method>
    <method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method>
    <method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
    <method name="AboutToShowGroup">
      <arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/>
    </method>
    <signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
    <signal name="ItemsPropertiesUpdated"><arg type="a(ia{{sv}})"/><arg type="a(ias)"/></signal>
  </interface>
</node>
''').interfaces


def traffic_indicator(rates):
    if rates is None:
        return 'io.github.gtksnitch.Monitor', 'Traffic rates unavailable'
    up, down = rates
    direction = 'transmit-receive' if up and down else 'transmit' if up else 'receive' if down else 'idle'
    return f'network-{direction}-symbolic', f'↑ {format_transfer(up, rate=True)}   ↓ {format_transfer(down, rate=True)}'


class TrafficTray:
    def __init__(self, bus, app_id, *, open_center, open_dashboard, quit_app, active_changed):
        self.bus = bus
        self.app_id = app_id
        self.actions = {2: open_center, 3: open_dashboard, 4: quit_app}
        self.active_changed = active_changed
        self.icon, self.label = traffic_indicator(None)
        self.enabled = self.active = self.registered = self.registering = self.has_host = False
        self.owner = ''
        self.watch = self.host_signals = 0
        self.objects = ()

    def set_enabled(self, enabled):
        self.enabled = enabled
        if enabled and not self.watch:
            self.objects = (
                self.bus.register_object(ITEM_PATH, ITEM_INFO, self.item_call, self.item_property, None),
                self.bus.register_object(MENU_PATH, MENU_INFO, self.menu_call, self.menu_property, None),
            )
            self.host_signals = self.bus.signal_subscribe(
                WATCHER, WATCHER, None, WATCHER_PATH, None, Gio.DBusSignalFlags.NONE, self.host_changed,
            )
            self.watch = Gio.bus_watch_name_on_connection(
                self.bus, WATCHER, Gio.BusNameWatcherFlags.NONE, self.watcher_appeared, self.watcher_vanished,
            )
        self.sync_registration()
        self.sync_active()

    def watcher_appeared(self, _bus, _name, owner):
        self.owner = owner
        self.read_host()
        self.sync_registration()

    def watcher_vanished(self, *_args):
        self.owner = ''
        self.registered = self.registering = self.has_host = False
        self.sync_active()

    def host_changed(self, _bus, _sender, _path, _interface, signal, _args):
        if signal in ('StatusNotifierHostRegistered', 'StatusNotifierHostUnregistered'):
            self.read_host()

    def read_host(self):
        if not (owner := self.owner):
            return

        def read(bus, result):
            try:
                available, = bus.call_finish(result).unpack()
            except GLib.Error:
                available = False
            if self.owner == owner:
                self.has_host = available is True
                self.sync_active()

        self.bus.call(WATCHER, WATCHER_PATH, PROPERTIES, 'Get',
                      GLib.Variant('(ss)', (WATCHER, 'IsStatusNotifierHostRegistered')),
                      None, Gio.DBusCallFlags.NONE, 3000, None, read)

    def sync_registration(self):
        if not self.enabled or not self.owner or self.registered or self.registering:
            return
        owner = self.owner
        self.registering = True

        def registered(bus, result):
            try:
                bus.call_finish(result)
            except GLib.Error:
                success = False
            else:
                success = True
            if self.owner == owner:
                self.registering = False
                self.registered = success
                self.sync_active()

        self.bus.call(WATCHER, WATCHER_PATH, WATCHER, 'RegisterStatusNotifierItem',
                      GLib.Variant('(s)', (self.app_id,)), None,
                      Gio.DBusCallFlags.NONE, 3000, None, registered)

    def sync_active(self):
        active = self.enabled and self.registered and self.has_host
        if active == self.active:
            return
        self.active = active
        status = self.item_value('Status')
        self.changed_properties({'Status': status})
        self.bus.emit_signal(None, ITEM_PATH, ITEM, 'NewStatus', GLib.Variant('(s)', (status.unpack(),)))
        self.active_changed()

    def update(self, rates):
        icon, label = traffic_indicator(rates)
        if (icon, label) == (self.icon, self.label):
            return
        icon_changed = icon != self.icon
        self.icon, self.label = icon, label
        if not self.active:
            return
        updates = {'ToolTip': self.item_value('ToolTip')}
        if icon_changed:
            updates['IconName'] = self.item_value('IconName')
            self.bus.emit_signal(None, ITEM_PATH, ITEM, 'NewIcon', None)
        self.changed_properties(updates)
        self.bus.emit_signal(None, ITEM_PATH, ITEM, 'NewToolTip', None)
        changes = [(1, {'label': GLib.Variant('s', label)})]
        self.bus.emit_signal(None, MENU_PATH, MENU, 'ItemsPropertiesUpdated',
                             GLib.Variant('(a(ia{sv})a(ias))', (changes, [])))

    def changed_properties(self, properties):
        self.bus.emit_signal(None, ITEM_PATH, PROPERTIES, 'PropertiesChanged',
                             GLib.Variant('(sa{sv}as)', (ITEM, properties, [])))

    def item_value(self, name):
        kind, value = {
            'Category': ('s', 'SystemServices'), 'Id': ('s', self.app_id), 'Title': ('s', 'GTKSnitch'),
            'Status': ('s', 'Active' if self.active else 'Passive'), 'WindowId': ('u', 0),
            'IconName': ('s', self.icon), 'IconPixmap': ('a(iiay)', []),
            'OverlayIconName': ('s', ''), 'AttentionIconName': ('s', ''),
            'ToolTip': ('(sa(iiay)ss)', (self.icon, [], 'GTKSnitch', self.label)),
            'ItemIsMenu': ('b', False), 'Menu': ('o', MENU_PATH),
        }[name]
        return GLib.Variant(kind, value)

    def item_property(self, _bus, _sender, _path, _interface, name):
        return self.item_value(name)

    def item_call(self, _bus, _sender, _path, _interface, method, _args, invocation):
        invocation.return_value(None)
        if method in ('Activate', 'SecondaryActivate', 'ContextMenu'):
            self.activate(3 if method == 'SecondaryActivate' else 2)

    def activate(self, item_id):
        if self.active and (action := self.actions.get(item_id)):
            action()

    @staticmethod
    def menu_property(_bus, _sender, _path, _interface, name):
        kind, value = {'Version': ('u', 4), 'TextDirection': ('s', 'ltr'),
                       'Status': ('s', 'normal'), 'IconThemePath': ('as', [])}[name]
        return GLib.Variant(kind, value)

    def menu_values(self, item_id, names):
        if item_id == 0:
            values = {'children-display': GLib.Variant('s', 'submenu')}
        elif item_id == 1:
            values = {'label': GLib.Variant('s', self.label), 'enabled': GLib.Variant('b', False)}
        else:
            values = {'label': GLib.Variant('s', MENU_LABELS[item_id])} if item_id in MENU_LABELS else {}
        return {key: value for key, value in values.items() if not names or key in names}

    def menu_layout(self, item_id, depth, names):
        children = [GLib.Variant('(ia{sv}av)', (key, self.menu_values(key, names), []))
                    for key in (1, *MENU_LABELS)] if item_id == 0 and depth else []
        return item_id, self.menu_values(item_id, names), children

    def menu_call(self, _bus, _sender, _path, _interface, method, parameters, invocation):
        args = parameters.unpack()
        if method == 'GetLayout':
            invocation.return_value(GLib.Variant('(u(ia{sv}av))', (1, self.menu_layout(*args))))
        elif method == 'GetGroupProperties':
            ids, names = args
            ids = ids or [0, 1, *MENU_LABELS]
            invocation.return_value(GLib.Variant('(a(ia{sv}))', ([(key, self.menu_values(key, names)) for key in ids],)))
        elif method == 'GetProperty':
            key, name = args
            value = self.menu_values(key, (name,)).get(name)
            if value is None:
                invocation.return_dbus_error('org.freedesktop.DBus.Error.InvalidArgs', 'Unknown menu property.')
            else:
                invocation.return_value(GLib.Variant('(v)', (value,)))
        elif method in ('Event', 'EventGroup'):
            invocation.return_value(None if method == 'Event' else GLib.Variant('(ai)', ([],)))
            for key, event, _value, _time in (args,) if method == 'Event' else args[0]:
                if event == 'clicked':
                    self.activate(key)
        elif method == 'AboutToShow':
            invocation.return_value(GLib.Variant('(b)', (False,)))
        else:
            invocation.return_value(GLib.Variant('(aiai)', ([], [])))

    def close(self):
        self.owner = ''
        self.enabled = self.active = False
        if self.watch:
            Gio.bus_unwatch_name(self.watch)
            self.bus.signal_unsubscribe(self.host_signals)
            for key in self.objects:
                self.bus.unregister_object(key)
            self.watch = self.host_signals = 0
            self.objects = ()
