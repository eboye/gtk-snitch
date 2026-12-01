"""Temporarily block the verified live listeners of a systemd socket unit."""

import argparse
import json
import os
import re
import socket
from collections import defaultdict
from contextlib import ExitStack, contextmanager
from dataclasses import asdict
from functools import partial
from hashlib import sha256
from pathlib import Path
from pwd import getpwuid
from select import select
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from time import monotonic, sleep

from .executable_identity import trusted_path
from .listener_endpoints import CGROUP_ROOT, valid_socket_invocation
from .listener_identity import (
    PROTOCOLS,
    ListenerIdentityError,
    inspect_listeners,
    kernel_listeners,
)

LINK_HELPER = Path('/usr/local/libexec/gtksnitch-listener-link')
ADMIN_COMMAND = Path('/usr/local/sbin/gtksnitch-listener-guard')
MAX_USER_REPORT = 64 * 1024
SNAPSHOT_TOKEN = re.compile(r'[0-9a-f]{64}')


def listener_row(listener):
    return {**asdict(listener), 'address': str(listener.address)}


def listener_snapshot_token(invocation, listeners):
    rows = [listener_row(listener) for listener in sorted(listeners, key=lambda item: item.cookie)]
    payload = json.dumps([invocation, rows], sort_keys=True, separators=(',', ':')).encode()
    return sha256(payload).hexdigest()


def notify_ready():
    address = os.environ.get('NOTIFY_SOCKET', '')
    if not address.startswith(('/', '@')):
        raise ListenerIdentityError('A managed listener guard requires a systemd readiness socket.')
    if address.startswith('@'):
        address = '\0' + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notification:
        notification.settimeout(2)
        notification.sendto(b'READY=1', address)


def verify_user_listeners(report, inventory, uid):
    if not isinstance(report, dict):
        raise ListenerIdentityError('The user listener report is invalid.')
    invocation, rows = report.get('invocation'), report.get('listeners')
    if (not isinstance(invocation, str) or not valid_socket_invocation(invocation)
            or not isinstance(rows, list) or not 0 < len(rows) <= 256):
        raise ListenerIdentityError('The user listener report is invalid.')
    boundary = f'/user.slice/user-{uid}.slice/user@{uid}.service/'
    candidates = {row.cookie: row for row in inventory if row.uid == uid and row.cgroup.startswith(boundary)}
    verified = {}
    for row in rows:
        cookie = row.get('cookie') if isinstance(row, dict) else None
        actual = candidates.get(cookie) if type(cookie) is int else None
        if actual is None or row != listener_row(actual) or cookie in verified:
            raise ListenerIdentityError('The selected listeners could not be verified in the account’s cgroup.')
        verified[cookie] = actual
    return invocation, tuple(verified.values())


def inspect_user_listeners(unit, protocol, port, *, uid):
    if not trusted_path(ADMIN_COMMAND):
        raise ListenerIdentityError('The installed listener guard command could not be verified.')
    try:
        group = getpwuid(uid).pw_gid
    except KeyError as error:
        raise ListenerIdentityError('The selected Linux account does not exist.') from error
    command = [str(ADMIN_COMMAND), '--report-user-listeners', '--', unit, protocol, str(port)]
    process = Popen(command, stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL, cwd='/',
                    user=uid, group=group, extra_groups=[], env={'LC_ALL': 'C'})
    deadline = monotonic() + 10
    data = bytearray()
    try:
        while len(data) <= MAX_USER_REPORT:
            remaining = deadline - monotonic()
            if remaining <= 0 or not select([process.stdout], [], [], remaining)[0]:
                raise ListenerIdentityError('Timed out waiting for the user listener report.')
            chunk = os.read(process.stdout.fileno(), MAX_USER_REPORT + 1 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > MAX_USER_REPORT or process.wait(timeout=max(0, deadline - monotonic())):
            raise ListenerIdentityError('Could not read verified listeners from the selected user manager.')
    except TimeoutExpired as error:
        raise ListenerIdentityError('Timed out waiting for the user listener report.') from error
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.kill()
            process.wait()
    try:
        report = json.loads(data)
    except (ValueError, RecursionError) as error:
        raise ListenerIdentityError('The user listener report is invalid.') from error
    return verify_user_listeners(report, kernel_listeners(protocol, port), uid)


@contextmanager
def cgroup_fd(cgroup):
    parts = cgroup.split('/')
    if not parts or parts[0] != '' or not all(part and part not in ('.', '..') for part in parts[1:]):
        raise ListenerIdentityError('The verified listener cgroup path is invalid.')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(CGROUP_ROOT, flags)
    try:
        for part in parts[1:]:
            parent = descriptor
            descriptor = os.open(part, flags, dir_fd=parent)
            os.close(parent)
        yield descriptor
    finally:
        os.close(descriptor)


@contextmanager
def hold_link(cgroup, cookies):
    if not trusted_path(LINK_HELPER):
        raise ListenerIdentityError('The installed listener link helper could not be verified.')
    with cgroup_fd(cgroup) as descriptor:
        command = [str(LINK_HELPER), str(descriptor), *(f'{cookie:x}' for cookie in cookies)]
        process = Popen(command, stdin=PIPE, stdout=PIPE, pass_fds=(descriptor,), env={'LC_ALL': 'C'})
    try:
        if not select([process.stdout], [], [], 5)[0] or process.stdout.readline() != b'ready\n':
            raise ListenerIdentityError('Could not attach the selected listener block.')
        yield process
    finally:
        process.stdin.close()
        process.stdout.close()
        try:
            process.wait(timeout=2)
        except TimeoutExpired:
            process.kill()
            process.wait()


def listener_inspector(user_uid):
    return inspect_listeners if user_uid is None else partial(inspect_user_listeners, uid=user_uid)


@contextmanager
def guard_listener(unit, protocol, port, *, user_uid=None, expected_snapshot=None):
    inspect = listener_inspector(user_uid)
    invocation, listeners = inspect(unit, protocol, port)
    if expected_snapshot is not None and listener_snapshot_token(invocation, listeners) != expected_snapshot:
        raise ListenerIdentityError('The saved listener identity changed. Verify the socket unit again.')
    grouped = defaultdict(list)
    for listener in listeners:
        grouped[listener.cgroup].append(listener.cookie)
    with ExitStack() as links:
        processes = tuple(links.enter_context(hold_link(cgroup, cookies=tuple(cookies)))
                          for cgroup, cookies in grouped.items())
        current_invocation, current = inspect(unit, protocol, port)
        if current_invocation != invocation or set(current) != set(listeners):
            raise ListenerIdentityError('The socket unit changed while attaching the listener block.')
        yield invocation, processes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument('--user', type=int, metavar='UID', help='Use the selected account’s user manager')
    selection.add_argument('--report-user-listeners', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--inspect', action='store_true', help='Print the verified listener snapshot without blocking')
    parser.add_argument('--expect-snapshot', metavar='SHA256', help='Require the previously verified snapshot')
    parser.add_argument('--notify', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('unit', help='Active .socket unit')
    parser.add_argument('protocol', choices=PROTOCOLS)
    parser.add_argument('port', type=int)
    args = parser.parse_args()
    try:
        if args.report_user_listeners:
            invocation, rows = inspect_listeners(args.unit, args.protocol, args.port, user=True)
            print(json.dumps({'invocation': invocation, 'listeners': [listener_row(row) for row in rows]}))
            return 0
        if os.geteuid():
            parser.exit(1, 'Listener blocking requires a system administrator.\n')
        if args.user is not None and not 0 < args.user < 2**32 - 1:
            parser.error('Choose a non-root Linux user ID.')
        if args.expect_snapshot is not None and not SNAPSHOT_TOKEN.fullmatch(args.expect_snapshot):
            parser.error('Provide a valid listener snapshot token.')
        if args.notify and args.expect_snapshot is None:
            parser.error('Managed listener activation requires a verified snapshot token.')
        if args.inspect:
            if args.notify or args.expect_snapshot is not None:
                parser.error('Inspection cannot start a managed listener block.')
            invocation, rows = listener_inspector(args.user)(args.unit, args.protocol, args.port)
            print(json.dumps({'invocation': invocation, 'snapshot': listener_snapshot_token(invocation, rows)}))
            return 0
        with guard_listener(args.unit, args.protocol, args.port, user_uid=args.user,
                            expected_snapshot=args.expect_snapshot) as (invocation, processes):
            if any(process.poll() is not None for process in processes):
                raise ListenerIdentityError('A listener link stopped before activation.')
            if args.notify:
                notify_ready()
            print(f'Blocking new traffic to {args.unit} {args.protocol.upper()} port {args.port} '
                  f'for invocation {invocation}. Press Ctrl+C to remove the block.', flush=True)
            while all(process.poll() is None for process in processes):
                sleep(.25)
            raise ListenerIdentityError('A listener link stopped. The temporary block ended.')
    except KeyboardInterrupt:
        return 0
    except (ListenerIdentityError, OSError) as error:
        parser.exit(1, f'{error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
