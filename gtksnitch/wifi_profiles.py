"""Select firewall profiles from locally saved NetworkManager Wi-Fi connections."""

from dataclasses import asdict, dataclass, replace
from threading import Event, Thread

from gi.repository import Gio, GLib

from . import managed_controls
from .desktop_notifications import send_desktop_notification
from .firewall import WIFI_CONNECTION_ID, FirewallError
from .network_history import NETWORK_KINDS, NetworkHistory, read_network_history

NM = 'org.freedesktop.NetworkManager'
NM_PATH = '/org/freedesktop/NetworkManager'
PROPERTIES = 'org.freedesktop.DBus.Properties'
WIRELESS = '802-11-wireless'
ETHERNET = '802-3-ethernet'
VPN_TYPES = ('vpn', 'wireguard')
PROFILE_NETWORKS = (WIRELESS, ETHERNET, *VPN_TYPES)
ACTIVATED = 2


@dataclass(frozen=True)
class WifiNetwork:
    uuid: str
    name: str


@dataclass(frozen=True)
class WifiStatus:
    network: WifiNetwork | None = None
    error: str = ''


def active_wifi_network(connections):
    networks = {}
    default = set()
    for connection in connections:
        if connection['Type'] != WIRELESS or connection['State'] != ACTIVATED:
            continue
        identifier = connection['Uuid']
        if not WIFI_CONNECTION_ID.fullmatch(identifier):
            raise FirewallError('NetworkManager returned an invalid Wi-Fi identifier.')
        networks[identifier] = WifiNetwork(identifier, connection['Id'])
        if connection.get('Default') or connection.get('Default6'):
            default.add(identifier)
    choices = default or networks.keys()
    if len(choices) > 1:
        raise FirewallError('Multiple Wi-Fi networks are active. Waiting for a single primary Wi-Fi connection.')
    return networks[next(iter(choices))] if choices else None


def active_profile_network(connections):
    active = [item for item in connections if item['Type'] in PROFILE_NETWORKS and item['State'] == ACTIVATED]
    vpn = [item for item in active if item['Type'] in VPN_TYPES]
    options = vpn or active
    primary = [item for item in options if item.get('Default') or item.get('Default6')]
    candidates = primary or options
    if not candidates:
        return None
    if len(candidates) > 1:
        raise FirewallError('Multiple networks are active. Waiting for one primary connection.')
    network = candidates[0]
    if not WIFI_CONNECTION_ID.fullmatch(network['Uuid']):
        raise FirewallError('NetworkManager returned an invalid connection identifier.')
    return WifiNetwork(network['Uuid'], network['Id'])


def nm_call(path, interface, method, args=None, *, destination=NM):
    try:
        return Gio.bus_get_sync(Gio.BusType.SYSTEM).call_sync(
            destination, path, interface, method, args, None, Gio.DBusCallFlags.NO_AUTO_START, 1500,
        ).unpack()[0]
    except GLib.Error as error:
        if Gio.DBusError.get_remote_error(error) in (
            'org.freedesktop.DBus.Error.ServiceUnknown', 'org.freedesktop.DBus.Error.NameHasNoOwner',
        ):
            raise FirewallError('NetworkManager is unavailable.') from error
        raise FirewallError('Could not read Wi-Fi connections from NetworkManager.') from error


def read_active_connections():
    dbus = 'org.freedesktop.DBus'
    owner = nm_call('/org/freedesktop/DBus', dbus, 'GetNameOwner', GLib.Variant('(s)', (NM,)), destination=dbus)
    paths = nm_call(NM_PATH, PROPERTIES, 'Get', GLib.Variant('(ss)', (NM, 'ActiveConnections')), destination=owner)
    connections = []
    for path in paths:
        data = nm_call(path, PROPERTIES, 'GetAll', GLib.Variant('(s)', (f'{NM}.Connection.Active',)), destination=owner)
        if not {'Uuid', 'Id', 'State', 'Type'} <= data.keys():
            raise FirewallError('NetworkManager is updating its active connections.')
        connections.append({**data, 'Activation': f'{owner}/{path.rsplit("/", 1)[-1]}'})
    return connections


def current_wifi_network():
    return active_profile_network(read_active_connections())


def saved_network_records():
    networks = []
    paths = nm_call(f'{NM_PATH}/Settings', f'{NM}.Settings', 'ListConnections')
    for path in paths:
        # GetSettings returns connection metadata. NetworkManager has a separate method for secrets.
        try:
            connection = nm_call(path, f'{NM}.Settings.Connection', 'GetSettings').get('connection', {})
        except FirewallError:
            continue  # Removed during enumeration or inaccessible to this user.
        identifier = connection.get('uuid', '')
        if connection.get('type') in PROFILE_NETWORKS and WIFI_CONNECTION_ID.fullmatch(identifier):
            networks.append({'Uuid': identifier, 'Id': connection.get('id') or identifier, 'Type': connection['type']})
    return sorted(networks, key=lambda network: (network['Id'].casefold(), network['Uuid']))


def saved_wifi_networks():
    return [WifiNetwork(row['Uuid'], row['Id']) for row in saved_network_records()]


def activated_networks(connections):
    return [item for item in connections if item['State'] == ACTIVATED and item['Type'] in NETWORK_KINDS
            and WIFI_CONNECTION_ID.fullmatch(item['Uuid'])]


def notify_profile_switch(profile, network):
    summary = f'Switched to {profile}'
    body = (f'Firewall profile changed automatically when connected to {network.name}.' if network
            else 'Firewall profile changed automatically with no active connection.')
    send_desktop_notification(summary, body)


class WifiProfileMonitor:
    def __init__(self, firewall, current_network=current_wifi_network, *, notify=notify_profile_switch,
                 read_active=read_active_connections):
        self.firewall = firewall
        self.current_network = current_network
        self.read_active = read_active
        self.history = NetworkHistory(firewall)
        self.history_error = ''
        self.notify = notify
        self.context = None
        self.failure = ''
        self.status = WifiStatus()
        self.wake = Event()
        self.closed = Event()

    def start(self):
        Thread(target=self.run, name='gtksnitch-wifi-profiles', daemon=True).start()

    def close(self):
        self.closed.set()
        self.wake.set()

    def run(self):
        while not self.closed.is_set():
            if self.wake.is_set():
                self.wake.clear()
                self.context = None
            self.poll()
            self.wake.wait(2)

    def poll(self):
        try:
            connections = self.read_active()
        except (FirewallError, OSError) as error:
            self.check(connection_error=str(error))
            return
        try:
            self.history.observe(activated_networks(connections))
        except OSError:
            self.history_error = 'Could not save network history.'
        else:
            self.history_error = ''
        self.check(connections=connections)

    def check(self, *, connections=None, connection_error=''):
        try:
            settings = self.firewall.read_policy().wifi
            if not settings.enabled:
                self.context = None
                self.status = WifiStatus()
                return
            if connection_error:
                self.status = WifiStatus(error=connection_error)
                return
            network = self.current_network() if connections is None else active_profile_network(connections)
        except (FirewallError, OSError) as error:
            self.status = WifiStatus(error=str(error))
            return
        identifier = network.uuid if network else ''
        context = (identifier, settings.bindings.get(identifier, settings.fallback))
        if self.context != context:
            self.failure = ''
            try:
                synchronized = self.firewall.synchronize_wifi_profile(identifier, settings)
            except (FirewallError, OSError) as error:
                self.failure = str(error)
                self.context = context  # An authorization error needs a user decision before retrying.
            else:
                if synchronized is not None and synchronized.complete:
                    self.context = context
                    if synchronized.changed_to and settings.show_notifications:
                        self.notify(synchronized.changed_to, network)
                elif synchronized is not None:
                    self.failure = 'Waiting for the OpenSnitch daemon to connect.'
        self.status = WifiStatus(network, self.failure)

    def read_wifi_profiles(self):
        policy = self.firewall.read_policy()
        status = self.status
        if not policy.wifi.enabled:
            try:
                status = WifiStatus(self.current_network())
            except FirewallError as error:
                status = WifiStatus(error=str(error))
        networks = {status.network.uuid: status.network} if status.network else {}
        try:
            networks.update((network.uuid, network) for network in saved_wifi_networks())
        except FirewallError as error:
            status = replace(status, error=status.error or str(error))
        for identifier in policy.wifi.bindings:
            networks.setdefault(identifier, WifiNetwork(identifier, f'Unavailable network ({identifier[-8:]})'))
        return asdict(policy.wifi), [asdict(network) for network in networks.values()], asdict(status)

    def configure_wifi_profiles(self, enabled, fallback, bindings, show_notifications=None):
        if self.firewall.configure_wifi_profiles(enabled, fallback, bindings, show_notifications):
            self.wake.set()

    def assign_known_network(self, identifier, profile):
        self.firewall.assign_network_profile(identifier, profile)

    def read_known_networks(self):
        policy = self.firewall.read_policy()
        notices = []
        networks = {}

        def network(identifier):
            return networks.setdefault(identifier, {
                'uuid': identifier, 'name': f'Unavailable network ({identifier[-8:]})',
                'kind': '', 'saved': False, 'active': False, 'visits': [],
                'profile': policy.wifi.bindings.get(identifier, ''),
            })

        try:
            history = read_network_history(self.firewall.network_history_path)
        except OSError:
            history = []
            notices.append('Could not read network history.')
        for visit in history:
            row = network(visit['uuid'])
            row.update(name=visit['name'], kind=NETWORK_KINDS[visit['type']])
            row['visits'].append(visit['time'])
        for get_rows, status in ((saved_network_records, 'saved'), (lambda: activated_networks(self.read_active()), 'active')):
            try:
                for row in get_rows():
                    network(row['Uuid']).update({status: True, 'name': row['Id'],
                                                 'kind': NETWORK_KINDS[row['Type']]})
            except (FirewallError, OSError) as error:
                notices.append(str(error))
        for identifier in policy.wifi.bindings:
            network(identifier)
        controls = managed_controls.read_managed_controls()
        if controls.mode_locked:
            notices.append(controls.notice)
        return {'networks': sorted(networks.values(), key=lambda row: (not row['active'],
                                                                      -max(row['visits'], default=0),
                                                                      row['name'].casefold(), row['uuid'])),
                'profiles': policy.profiles, 'enabled': policy.wifi.enabled,
                'assignments_locked': controls.mode_locked,
                'notice': ' '.join(dict.fromkeys(filter(None, (*notices, self.history_error))))}
