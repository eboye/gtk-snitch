import os
import socket
from ipaddress import ip_address
from struct import unpack

import pytest

from gtksnitch import listener_identity as identity

INVOCATION = '1234567890abcdef1234567890abcdef'
USER_ROOT = '/user.slice/user-1000.slice/user@1000.service'
USER_GROUP = f'{USER_ROOT}/init.scope'
PORT = 46000


def listener(cookie, address='127.0.0.1', uid=1000, cgroup=USER_GROUP, ipv6_only=None):
    return identity.Listener(cookie, ip_address(address), uid, cgroup, ipv6_only)


def test_matches_cookies_when_listeners_share_endpoint_and_cgroup():
    selected = (listener(11), listener(12, '::', ipv6_only=False))
    snapshot = identity.decode_snapshot(INVOCATION, ((6, '127.0.0.1:46000', 11), (6, '[::]:46000', 12)))
    result = identity.verify_listeners(
        snapshot, (listener(21), *selected, listener(22, '::', ipv6_only=True)),
        'tcp', PORT, 1000, USER_ROOT,
    )
    assert result == selected


@pytest.mark.parametrize('candidate', [
    {},
    {'cookie': 99},
    {'address': '127.0.0.2'},
    {'uid': 0},
    {'cgroup': '/init.scope'},
    {'cgroup': f'{USER_ROOT}-lookalike/init.scope'},
])
def test_rejects_missing_mismatched_or_ambiguous_live_evidence(candidate):
    expected = listener(11)
    snapshot = identity.decode_snapshot(INVOCATION, ((17, '127.0.0.1:46000', 11),))
    altered = identity.Listener(
        candidate.get('cookie', 11), ip_address(candidate.get('address', '127.0.0.1')),
        candidate.get('uid', 1000), candidate.get('cgroup', USER_GROUP), None,
    )
    # In the identical case the same cookie occurs in two diagnostic rows.
    inventory = (expected, altered) if not candidate else (altered,)
    with pytest.raises(identity.ListenerIdentityError):
        identity.verify_listeners(snapshot, inventory, 'udp', PORT, 1000, USER_ROOT)


@pytest.mark.parametrize('invocation, rows', [
    ('0' * 32, ((6, '127.0.0.1:46000', 11),)),
    (INVOCATION, ((6, '127.0.0.1:46000', 0),)),
    (INVOCATION, ((6, '127.0.0.1:46000', 2**64 - 1),)),
    (INVOCATION, ((6, '127.0.0.1:46000', 11), (17, '127.0.0.1:46000', 11))),
    (INVOCATION, ((6, '127.0.0.1:0', 11),)),
])
def test_rejects_invalid_manager_evidence(invocation, rows):
    with pytest.raises(identity.ListenerIdentityError):
        identity.decode_snapshot(invocation, rows)


def test_rejects_manager_snapshot_change_during_kernel_read(monkeypatch):
    first = identity.decode_snapshot(INVOCATION, ((6, '127.0.0.1:46000', 11),))
    restarted = identity.decode_snapshot('a' * 32, ((6, '127.0.0.1:46000', 12),))
    replies = iter((first, restarted))
    monkeypatch.setattr(identity, 'read_snapshot', lambda *args: next(replies))
    monkeypatch.setattr(identity, 'kernel_listeners', lambda *args: (listener(11),))
    with pytest.raises(identity.ListenerIdentityError, match='changed'):
        identity.verify_snapshot(object(), 'example.socket', 'tcp', PORT, 1000, USER_ROOT)


@pytest.mark.parametrize('protocol,kind', [('tcp', socket.SOCK_STREAM), ('udp', socket.SOCK_DGRAM)])
@pytest.mark.parametrize('family,address', [(socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')])
def test_live_kernel_cookie_matches_so_cookie_and_distinguishes_same_port(protocol, kind, family, address):
    if not identity.which('ss', path=identity.COMMAND_PATH):
        pytest.skip('The live kernel diagnostic requires iproute2.')
    with socket.socket(family, kind) as first, socket.socket(family, kind) as other:
        for endpoint in (first, other):
            endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            endpoint.bind((address, first.getsockname()[1]))
            if kind == socket.SOCK_STREAM:
                endpoint.listen()
        cookies = {unpack('=Q', endpoint.getsockopt(socket.SOL_SOCKET, 57, 8))[0] for endpoint in (first, other)}
        port = first.getsockname()[1]
        actual = {row.cookie for row in identity.kernel_listeners(protocol, port)
                  if row.uid == os.geteuid() and row.address == ip_address(address)}
        assert len(cookies) == 2
        assert cookies == actual


@pytest.mark.parametrize('pid_offset,uid_offset', [(1, 0), (0, 1)])
def test_private_connection_rejects_unexpected_kernel_peer_before_authentication(tmp_path, pid_offset, uid_offset):
    pytest.importorskip('gi')
    address = str(tmp_path / 'private')
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(address)
        server.listen()
        with (
            pytest.raises(identity.ListenerIdentityError, match='unexpected owner'),
            identity.private_connection(address, os.getpid() + pid_offset, os.geteuid() + uid_offset),
        ):
            pytest.fail('An unexpected D-Bus peer must be rejected before authentication.')
