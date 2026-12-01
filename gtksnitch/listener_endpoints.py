import re
from ipaddress import ip_address
from pathlib import Path

CGROUP_ROOT = Path('/sys/fs/cgroup')


def listener_endpoint(value):
    host, separator, port = value.rpartition(':')
    if not separator or not port.isascii() or not port.isdecimal() or len(port) > 5:
        raise ValueError('Expected a numeric listener endpoint.')
    host, interface_separator, _ = host.partition('%')
    host = host.removeprefix('[').removesuffix(']')
    # ss prints an IPv6 dual-stack wildcard as *. Systemd uses [::].
    return ip_address('::' if host == '*' else host), int(port), bool(interface_separator)


def valid_socket_invocation(value):
    return bool(re.fullmatch(r'[0-9a-f]{32}', value)) and value != '0' * 32
