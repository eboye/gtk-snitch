"""Host checks and package installation for the setup wizard."""

import os
from importlib.util import find_spec
from pathlib import Path
from platform import freedesktop_os_release
from shutil import which
from subprocess import DEVNULL, run
from threading import Lock

from .firewall import binary

PACKAGE_MANAGERS = {
    'arch': 'sudo pacman -S --needed',
    'debian': 'sudo apt install',
    'fedora': 'sudo dnf install',
}
PACKAGE_INSTALLERS = {
    'arch': ('pacman', '-S', '--needed', '--noconfirm', '--'),
    'debian': ('apt-get', '-y', '--no-remove', '-o', 'Dpkg::Use-Pty=0',
               '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', 'install', '--'),
    'fedora': ('dnf', '-y', 'install', '--'),
}
PACKAGES = {
    'arch': {'monitor': 'iproute2', 'opensnitch': 'opensnitch', 'python': 'python-grpcio python-protobuf',
             'ip_rules': 'nftables polkit', 'capture': 'tcpdump', 'trace': 'traceroute', 'dns': 'dnsproxy'},
    'debian': {'monitor': 'iproute2', 'opensnitch': 'opensnitch', 'python': 'python3-grpcio python3-protobuf',
               'ip_rules': 'nftables pkexec', 'capture': 'tcpdump', 'trace': 'traceroute'},
    'fedora': {'monitor': 'iproute', 'python': 'python3-grpcio python3-protobuf',
               'ip_rules': 'nftables polkit', 'capture': 'tcpdump', 'trace': 'traceroute'},
}


def distribution_family(release=None):
    if release is None:
        try:
            release = freedesktop_os_release()
        except OSError:
            return ''
    identifiers = (release.get('ID', ''), *release.get('ID_LIKE', '').split())
    aliases = {'ubuntu': 'debian', 'linuxmint': 'debian', 'manjaro': 'arch', 'endeavouros': 'arch',
               'rhel': 'fedora'}
    for identifier in identifiers:
        family = aliases.get(identifier, identifier)
        if family in PACKAGES:
            return family
    return ''


def install_command(family, feature):
    packages = PACKAGES.get(family, {}).get(feature)
    return f'{PACKAGE_MANAGERS[family]} {packages}' if packages else None


def installer_prefix(family):
    manager, *arguments = PACKAGE_INSTALLERS[family]
    if not (executable := binary(manager)):
        raise OSError('The system package manager is unavailable. Use the terminal instructions.')
    if os.geteuid() == 0:
        return executable, *arguments
    if not (pkexec := binary('pkexec')):
        raise OSError('Direct installation requires Polkit. Use the terminal instructions.')
    return pkexec, '--disable-internal-agent', executable, *arguments


def package_install_argv(feature):
    family = distribution_family()
    packages = PACKAGES.get(family, {}).get(feature) if isinstance(feature, str) else None
    if not packages:
        raise ValueError('This tool has no supported package install on this distribution.')
    return (*installer_prefix(family), *packages.split())


_install_lock = Lock()


def install_setup_tool(feature):
    command = package_install_argv(feature)
    if not _install_lock.acquire(blocking=False):
        raise OSError('An installation is already running. Wait for it to finish and check again.')
    try:
        result = run(command, cwd='/', stdin=DEVNULL, capture_output=True, text=True, errors='replace', check=False)
    finally:
        _install_lock.release()
    if result.returncode == 0:
        return True
    if command[1] == '--disable-internal-agent':
        if result.returncode == 126:
            return False
        if result.returncode == 127:
            raise OSError('Administrator authorization was unavailable or denied. You can use the terminal command.')
    details = (result.stderr.strip() or result.stdout.strip()).splitlines()
    error = 'The package manager could not finish the install.'
    if details:
        error += '\n' + '\n'.join(details[-4:])[-1000:]
    raise OSError(error)


def installable_packages(family):
    if family not in PACKAGES:
        return {}
    try:
        installer_prefix(family)
    except OSError:
        return {}
    return {feature: packages.split() for feature, packages in PACKAGES[family].items()}


def terminal_command():
    for terminal in ('xdg-terminal-exec', 'gnome-terminal', 'ptyxis', 'kgx', 'konsole', 'xfce4-terminal',
                     'mate-terminal', 'x-terminal-emulator', 'xterm'):
        if executable := which(terminal):
            return (executable,)
    return None


def open_setup_terminal():
    from gi.repository import Gio, GLib

    if not (command := terminal_command()):
        raise OSError('Open a terminal from your application launcher and paste the copied command.')
    try:
        Gio.Subprocess.new(command, Gio.SubprocessFlags.NONE)
    except GLib.Error as error:
        raise OSError('Could not open a terminal. Open one from your application launcher.') from error
    return True


def opensnitch_python_available():
    try:
        return bool(find_spec('grpc') and find_spec('google.protobuf'))
    except (ImportError, ValueError):
        return False


def resolved_stub_detected():
    try:
        return (Path('/run/systemd/resolve/stub-resolv.conf').is_file()
                and any(line.split() == ['nameserver', '127.0.0.53']
                        for line in Path('/etc/resolv.conf').read_text(encoding='utf-8', errors='replace').splitlines()))
    except OSError:
        return False


def read_setup_status(firewall):
    uid = os.getuid()
    runtime = Path(os.environ.get('XDG_RUNTIME_DIR') or f'/run/user/{uid}')
    bridge = firewall.opensnitch
    family = distribution_family()
    return {
        'distribution': family,
        'installable': installable_packages(family),
        'monitor': bool(which('ss')),
        'opensnitch': bool(binary('opensnitchd')),
        'opensnitch_python': opensnitch_python_available(),
        'opensnitch_bridge': bridge is not None,
        'opensnitch_connected': bridge is not None and bridge.available(),
        'opensnitch_socket': f'unix:{runtime}/gtksnitch-opensnitch.sock',
        'ip_rules': bool(binary('nft') and (binary('pkexec') or firewall.is_root)),
        'firewalld': bool(binary('firewall-cmd')),
        'capture': bool(binary('tcpdump')),
        'trace': bool(which('traceroute')),
        'dnsproxy': bool(which('dnsproxy')),
        'resolved': resolved_stub_detected(),
        'udp': Path(f'/run/gtksnitch-udp-{uid}.sock').is_socket(),
        'terminal': terminal_command() is not None,
    }
