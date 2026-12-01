"""Inspect live socket-activation identity without starting a unit or changing policy."""

import argparse
import json
import os
import re
import subprocess
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from shutil import which

from .executable_identity import trusted_path
from .listener_endpoints import CGROUP_ROOT, listener_endpoint, valid_socket_invocation
from .live import CGROUP, SOCKET_COOKIE, SOCKET_DETAILS

SYSTEMD = 'org.freedesktop.systemd1'
PROPERTIES = 'org.freedesktop.DBus.Properties'
MANAGER_PATH = '/org/freedesktop/systemd1'
PROPERTY = 'GTKSnitchLiveListeners'
PROTOCOLS = {'tcp': 6, 'udp': 17}
COMMAND_PATH = '/usr/bin:/usr/sbin:/bin:/sbin'
COMMAND_ENV = {
    'LC_ALL': 'C', 'PATH': COMMAND_PATH, 'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/run/dbus/system_bus_socket',
}
UNIT_NAME = re.compile(r'(?:[A-Za-z0-9_.:@-]|\\x[0-9a-fA-F]{2})+\.socket')
Address = IPv4Address | IPv6Address


class ListenerIdentityError(RuntimeError):
    pass


@dataclass(frozen=True)
class ManagerListener:
    protocol: int
    address: Address
    port: int
    cookie: int
    interface_bound: bool


@dataclass(frozen=True)
class Snapshot:
    invocation: str
    listeners: tuple[ManagerListener, ...]


@dataclass(frozen=True)
class Listener:
    cookie: int
    address: Address
    uid: int
    cgroup: str
    ipv6_only: bool | None


def decode_snapshot(invocation, rows):
    if not valid_socket_invocation(invocation):
        raise ListenerIdentityError('The socket unit has no active invocation.')
    listeners = {}
    for protocol, endpoint, cookie in rows:
        # Systemd appends an IPv6 scope after the port. ss prints it with the address.
        endpoint, scope, _ = endpoint.partition('%')
        try:
            address, port, interface_bound = listener_endpoint(endpoint)
        except ValueError as error:
            raise ListenerIdentityError('The manager returned an invalid listener endpoint.') from error
        if (protocol not in PROTOCOLS.values() or not 0 < port < 65536
                or not 0 < cookie < 2**64 - 1 or cookie in listeners):
            raise ListenerIdentityError('The manager returned invalid or duplicate listener identities.')
        listeners[cookie] = ManagerListener(protocol, address, port, cookie, interface_bound or bool(scope))
    return Snapshot(invocation, tuple(listeners[cookie] for cookie in sorted(listeners)))


def diagnostic_command(tool, *args):
    executable = which(tool, path=COMMAND_PATH)
    if not executable:
        raise ListenerIdentityError(f'Install {tool} to inspect listener identity.')
    try:
        result = subprocess.run([executable, *args], check=False, capture_output=True, text=True,
                                errors='replace', env=COMMAND_ENV, timeout=5)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ListenerIdentityError(f'Could not run {tool} to inspect listener identity.') from error
    if result.returncode:
        detail = result.stderr.strip()
        raise ListenerIdentityError(detail[-900:] if detail else f'{tool} could not inspect listener identity.')
    return result.stdout


def manager_target(user):
    uid = os.geteuid()
    if not user:
        if uid != 0:
            raise ListenerIdentityError('System listener inspection requires the system manager’s root-only connection.')
        return '/run/systemd/private', 1, 0, ''
    if uid == 0:
        raise ListenerIdentityError('Run user listener inspection as the account that owns the unit.')

    unit = f'user@{uid}.service'
    root = f'/user.slice/user-{uid}.slice/{unit}'
    output = diagnostic_command('systemctl', '--system', 'show', '--property=ActiveState', '--property=MainPID',
                                '--property=ControlGroup', '--', unit)
    data = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
    pid = data.get('MainPID', '')
    if (not re.fullmatch(r'[1-9][0-9]{0,9}', pid)
            or data.get('ControlGroup') != root or data.get('ActiveState') != 'active'):
        raise ListenerIdentityError('Systemd did not identify an active manager for this account.')
    return f'/run/user/{uid}/systemd/private', int(pid), uid, root


@contextmanager
def private_connection(path, pid, uid):
    from gi.repository import Gio, GLib

    client = Gio.SocketClient.new()
    client.set_timeout(3)
    try:
        stream = client.connect(Gio.UnixSocketAddress.new(path), None)
        try:
            peer = stream.get_socket().get_credentials()
            if (peer.get_unix_pid(), peer.get_unix_user()) != (pid, uid):
                raise ListenerIdentityError('The private systemd connection has an unexpected owner.')
            bus = Gio.DBusConnection.new_sync(stream, None, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT)
            try:
                yield bus
            finally:
                bus.close_sync(None)
        finally:
            stream.close(None)
    except GLib.Error as error:
        raise ListenerIdentityError('Could not connect to the private systemd manager.') from error


def read_snapshot(bus, unit):
    from gi.repository import Gio, GLib

    def call(path, interface, method, arguments, reply_type):
        return bus.call_sync(None, path, interface, method, arguments, GLib.VariantType.new(reply_type),
                             Gio.DBusCallFlags.NO_AUTO_START, 2000, None)

    try:
        path, = call(MANAGER_PATH, f'{SYSTEMD}.Manager', 'GetUnit', GLib.Variant('(s)', (unit,)), '(o)').unpack()
    except GLib.Error as error:
        raise ListenerIdentityError('The systemd manager could not read the selected socket unit.') from error
    try:
        reply = call(path, PROPERTIES, 'Get', GLib.Variant('(ss)', (f'{SYSTEMD}.Socket', PROPERTY)), '(v)')
    except GLib.Error as error:
        remote_error = Gio.DBusError.get_remote_error(error)
        if remote_error == 'org.freedesktop.DBus.Error.UnknownProperty':
            raise ListenerIdentityError('This systemd manager does not expose live listener identities.') from error
        raise ListenerIdentityError('The systemd manager could not read its live listener descriptors.') from error
    snapshot = reply.get_child_value(0).get_variant()
    if snapshot.get_type_string() != '(sa(ist))':
        raise ListenerIdentityError('The systemd manager returned an invalid listener snapshot.')
    return decode_snapshot(*snapshot.unpack())


def kernel_listeners(protocol, port):
    result = []
    state = 'LISTEN' if protocol == 'tcp' else 'UNCONN'
    flags = '-HnlteO' if protocol == 'tcp' else '-HnaueO'
    output = diagnostic_command('ss', flags, f'sport = :{port}')
    for line in output.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or fields[0] != state:
            continue
        details = fields[5]
        owner = SOCKET_DETAILS.match(details)
        cgroup = CGROUP.search(details)
        cookie = SOCKET_COOKIE.search(details)
        if not owner or not int(owner[2]) or not cgroup or not cookie:
            continue
        try:
            address, local_port, interface_bound = listener_endpoint(fields[3])
        except ValueError:
            continue
        # The existing listener rule scopes cannot preserve an interface binding.
        if local_port != port or interface_bound:
            continue
        family = {'v6only:0', 'v6only:1'}.intersection(details.split())
        ipv6_only = None if len(family) != 1 else family == {'v6only:1'}
        result.append(Listener(int(cookie[1], 16), address, int(owner[1] or 0), cgroup[1], ipv6_only))
    return tuple(result)


def verify_listeners(snapshot, inventory, protocol, port, uid, user_root):
    expected = {row.cookie: row for row in snapshot.listeners
                if row.protocol == PROTOCOLS[protocol] and row.port == port}
    if not expected:
        raise ListenerIdentityError('The socket unit has no live listeners for this transport and port.')
    matched = {}
    for row in inventory:
        selected = expected.get(row.cookie)
        if not selected:
            continue
        group = Path(row.cgroup)
        if (row.cookie in matched or row.address != selected.address or row.uid != uid or selected.interface_bound
                or group.anchor != '/' or '..' in group.parts
                or user_root and not row.cgroup.startswith(f'{user_root}/')):
            raise ListenerIdentityError('The manager and kernel listener identities disagree.')
        if isinstance(row.address, IPv6Address) and row.address.is_unspecified and row.ipv6_only is None:
            raise ListenerIdentityError('The kernel did not report whether the IPv6 wildcard accepts IPv4.')
        matched[row.cookie] = row
    if matched.keys() != expected.keys():
        raise ListenerIdentityError('Some manager descriptors could not be verified in the kernel listener inventory.')
    return tuple(matched[cookie] for cookie in expected)


def verify_snapshot(bus, unit, protocol, port, uid, user_root):
    first = read_snapshot(bus, unit)
    inventory = kernel_listeners(protocol, port)
    if read_snapshot(bus, unit) != first:
        raise ListenerIdentityError('The socket unit changed during listener verification.')
    return first.invocation, verify_listeners(first, inventory, protocol, port, uid, user_root)


def inspect_listeners(unit, protocol, port, *, user=False):
    if len(unit) > 255 or not UNIT_NAME.fullmatch(unit):
        raise ListenerIdentityError('Choose a systemd .socket unit.')
    if protocol not in PROTOCOLS or type(port) is not int or not 0 < port < 65536:
        raise ListenerIdentityError('Choose TCP or UDP and a port from 1 to 65535.')
    target = manager_target(user)
    path, pid, uid, user_root = target
    with private_connection(path, pid, uid) as bus:
        invocation, listeners = verify_snapshot(bus, unit, protocol, port, uid, user_root)
    if user and manager_target(user) != target:
        raise ListenerIdentityError('The account’s systemd manager changed during listener verification.')
    if not user:
        try:
            protected = all(trusted_path(CGROUP_ROOT / row.cgroup[1:] / name)
                            for row in listeners for name in ('cgroup.procs', 'cgroup.threads'))
        except OSError:
            protected = False
        if not protected:
            raise ListenerIdentityError('The system manager’s listeners need root-managed cgroups.')
    return invocation, listeners


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('unit', help='An active .socket unit')
    parser.add_argument('protocol', choices=PROTOCOLS)
    parser.add_argument('port', type=int)
    parser.add_argument('--user', action='store_true', help='Inspect the invoking account’s systemd manager')
    args = parser.parse_args()
    try:
        invocation, listeners = inspect_listeners(args.unit, args.protocol, args.port, user=args.user)
    except (ListenerIdentityError, ImportError) as error:
        parser.exit(1, f'{error}\n')
    print(json.dumps({
        'unit': args.unit, 'protocol': args.protocol, 'port': args.port, 'invocation': invocation,
        'listeners': [dict(asdict(row), address=str(row.address), cookie=f'{row.cookie:016x}') for row in listeners],
    }))


if __name__ == '__main__':
    main()
