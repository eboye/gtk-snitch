"""Supervise the opt-in host TLS relay and its fail-closed firewall gate."""

import argparse
import fcntl
import json
import os
import signal
import socket
import stat
import subprocess
import sys
from ipaddress import ip_address
from pathlib import Path
from select import select
from shutil import which
from tempfile import NamedTemporaryFile
from threading import Event

from .executable_identity import trusted_path
from .tls_relay_worker import announce_ready, bounded_id, read_policy

CONFIG = Path('/etc/gtksnitch/tls-relay.json')
STATE = Path('/var/lib/gtksnitch-tls-relay')
RUNTIME = Path('/run/gtksnitch-tls-relay')
PINS = Path('/sys/fs/bpf/gtksnitch-tls-relay')
CGROUP = Path('/sys/fs/cgroup')
LIBEXEC = Path('/usr/local/libexec/gtksnitch-tls')
ENTRY = LIBEXEC / 'gtksnitch-tls'
TABLE = 'gtksnitch_tls'
PIN_NAMES = {
    'connect-evidence', 'relay-handshakes', 'write-grants', 'measure-live-task',
    'verify_write_caller', 'verify_read_caller', 'verify_socket_file_caller', 'record_connect',
    'enforce_tls_redirect',
}


def firewall_transaction(targets, *, mode, port=0, keep_existing=False):
    lines = [] if keep_existing else [f'destroy table inet {TABLE}']
    if mode == 'clear':
        return '\n'.join(lines) + '\n'
    if mode == 'gate':
        hook, verdict = 'type filter hook output priority -151', 'reject with tcp reset'
    elif mode == 'relay':
        hook, verdict = 'type nat hook output priority -100', f'redirect to :{port}'
    else:
        raise ValueError('Unknown TLS firewall mode.')
    lines += [f'table inet {TABLE} {{', f' chain output {{ {hook}; policy accept;']
    for family, address, destination_port, uid in sorted(targets):
        network = 'ip' if family == socket.AF_INET else 'ip6'
        lines.append(f'  meta skuid {uid} {network} daddr {address} tcp dport {destination_port} {verdict}')
    return '\n'.join([*lines, ' }', '}', ''])


def install_firewall(targets, *, mode, port=0, keep_existing=False):
    executable = which('nft', path='/usr/sbin:/usr/bin:/sbin:/bin')
    if not executable or not trusted_path(Path(executable).resolve()):
        raise ValueError('The TLS relay requires a trusted nft executable.')
    script = firewall_transaction(targets, mode=mode, port=port, keep_existing=keep_existing)
    subprocess.run([executable, '-f', '-'], input=script, text=True, check=True, timeout=10)


def protected_targets(policy):
    return {(*endpoint, route.uid) for endpoint, route in policy.routes.items()}


def host_directory(path, *, gid=0, mode=0o700):
    path.mkdir(mode=mode, exist_ok=True)
    if not trusted_path(path, directory=True):
        raise ValueError(f'Use a root-owned directory for {path}.')
    os.chmod(path, mode)
    os.chown(path, 0, gid)


def write_json(path, payload, *, gid=0, mode=0o600):
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        source = Path(temporary.name)
        try:
            os.fchown(temporary.fileno(), 0, gid)
            os.fchmod(temporary.fileno(), mode)
            temporary.write(json.dumps(payload).encode())
            temporary.flush()
            os.fsync(temporary.fileno())
            source.replace(path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            source.unlink(missing_ok=True)


def previous_targets(journal):
    if not journal.exists():
        return set()
    if not trusted_path(journal) or journal.stat().st_size > 65536:
        raise ValueError('The TLS relay gate record is invalid.')
    rows = json.loads(journal.read_bytes())
    if not isinstance(rows, list):
        raise TypeError('The TLS relay gate record must contain a list of protected endpoints.')
    targets = set()
    for family, address, port, uid in rows:
        parsed = ip_address(address)
        expected = socket.AF_INET if parsed.version == 4 else socket.AF_INET6
        if family != expected or str(parsed) != address or getattr(parsed, 'scope_id', None):
            raise ValueError('The TLS relay gate record contains a mismatched address.')
        targets.add((family, address, bounded_id(port, minimum=1, maximum=65535), bounded_id(uid)))
    return targets


def read_guarded_policy(config, journal):
    try:
        return read_policy(config)
    except Exception as error:
        # A restart clears the firewall table. The gate record still names the endpoints to block.
        targets = previous_targets(journal)
        if not targets:
            raise
        install_firewall(targets, mode='gate')
        raise ValueError(f'The TLS relay policy cannot be used. The endpoints it protected before stay blocked. '
                         f'{error}') from error


def place_gate(policy, journal):
    targets = protected_targets(policy)
    try:
        targets = targets | previous_targets(journal)
    except Exception as error:
        # Block the current endpoints without releasing the ones only the damaged record names.
        install_firewall(targets, mode='gate', keep_existing=True)
        raise ValueError(f'The TLS relay gate record {journal} cannot be read. {error}') from error
    try:
        # Persist the union before either generation's kernel protection can change.
        write_json(journal, sorted(targets))
    finally:
        install_firewall(targets, mode='gate')
    return targets


def snapshot_policy(policy):
    routes = []
    for (_, address, port), route in sorted(policy.routes.items()):
        entry = {'address': address, 'port': port, 'uid': route.uid,
                 'hostname': route.hostname, 'executable': route.executable}
        if route.launch_proof:
            socket_name, launcher, helper = route.launch_proof
            entry['launch'] = {'socket': socket_name, 'launcher_sha256': launcher, 'helper_sha256': helper}
        routes.append(entry)
    return {'relay_uid': policy.uid, 'relay_gid': policy.gid, 'listen_port': policy.port,
            'broker_socket': os.fspath(policy.broker), 'routes': routes}


def remove_pins():
    if not PINS.exists():
        return
    if not trusted_path(PINS, directory=True):
        raise ValueError('Use the private root-owned TLS relay BPF directory.')
    entries = list(PINS.iterdir())
    if any(entry.name not in PIN_NAMES for entry in entries):
        raise ValueError('The TLS relay BPF directory contains unrelated objects.')
    for entry in entries:
        entry.unlink()
    PINS.rmdir()


def install_guards(policy):
    loader, bpf = LIBEXEC / 'tls-relay-load', LIBEXEC / 'tls-relay.bpf.o'
    if not all(trusted_path(entry) for entry in (loader, bpf, ENTRY)):
        raise ValueError('Use the installed root-owned TLS relay programs.')
    remove_pins()
    PINS.mkdir(mode=0o700)
    arguments = [loader, bpf, PINS, CGROUP, str(policy.port)]
    for (_, address, port), route in sorted(policy.routes.items()):
        arguments += [address, str(port), str(route.uid)]
    subprocess.run(arguments, check=True, timeout=15)


def remove_stale_broker(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if info.st_uid != 0 or not stat.S_ISSOCK(info.st_mode):
        raise ValueError('The TLS relay broker path belongs to an unexpected file.')
    path.unlink()


def stop_worker(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def start_worker(policy_snapshot, role, *arguments, uid=0, gid=0):
    command = [ENTRY, 'worker', policy_snapshot, 'verify' if role == 'verifier' else role, *arguments]
    process = subprocess.Popen(command, user=uid, group=gid, extra_groups=(), stdout=subprocess.PIPE,
                               env={'PATH': '/usr/sbin:/usr/bin', 'PYTHONUNBUFFERED': '1'})
    try:
        with process.stdout as output:
            if not select((output,), (), (), 20)[0] or output.readline(128) != f'READY {role}\n'.encode():
                raise OSError(f'The TLS relay {role} worker did not become ready.')
        if process.poll() is not None:
            raise OSError(f'The TLS relay {role} worker stopped during startup.')
        return process
    except BaseException:
        stop_worker(process)
        raise


def supervise(policy, journal, stopping):
    guarded = place_gate(policy, journal)
    active = protected_targets(policy)
    relay = verifier = None
    try:
        if policy.broker != RUNTIME / 'broker.sock':
            raise ValueError(f'Set the broker socket to {RUNTIME / "broker.sock"}.')
        host_directory(RUNTIME, gid=policy.gid, mode=0o750)
        remove_stale_broker(policy.broker)
        worker_policy = RUNTIME / 'policy.json'
        write_json(worker_policy, snapshot_policy(policy), gid=policy.gid, mode=0o640)
        install_guards(policy)
        relay = start_worker(worker_policy, 'relay', uid=policy.uid, gid=policy.gid)
        verifier = start_worker(worker_policy, 'verifier', str(relay.pid), PINS, LIBEXEC / 'tls-relay-evidence.so')
        if stopping.is_set() or relay.poll() is not None or verifier.poll() is not None:
            raise OSError('The TLS relay stopped before the firewall switch.')
        install_firewall(active, mode='relay', port=policy.port)
        write_json(journal, sorted(active))
        guarded = active
        announce_ready('controller')
        while not stopping.wait(.2):
            if relay.poll() is not None or verifier.poll() is not None:
                raise OSError('The TLS relay or verifier stopped. Reapplying the transition gate.')
    finally:
        try:
            install_firewall(guarded, mode='gate')
        finally:
            stop_worker(verifier)
            stop_worker(relay)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'worker':
        from .tls_relay_worker import main as worker_main

        del sys.argv[1]
        worker_main()
        return

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('gate', 'run', 'clear'))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, 'TLS relay control requires the host administrator.\n')
    stopping = Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    os.umask(0o077)
    try:
        host_directory(STATE)
        journal = STATE / 'gate.json'
        with (STATE / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action == 'clear':
                install_firewall(previous_targets(journal), mode='gate')
                remove_pins()
                install_firewall((), mode='clear')
                journal.unlink(missing_ok=True)
            elif args.action == 'gate':
                place_gate(read_guarded_policy(CONFIG, journal), journal)
            else:
                supervise(read_guarded_policy(CONFIG, journal), journal, stopping)
    except (OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
