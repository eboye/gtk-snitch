"""Verify executables against signature-validated pacman installation records."""

import gzip
import os
import re
import subprocess
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from threading import Lock

from .app_identity_admin import valid_app_identity
from .executable_identity import (
    check_verification_budget,
    executable_digest,
    file_identity,
    running_executable_digest,
    trusted_path,
)
from .managed_controls import read_protected_json
from .rule_lifetime import process_anchor, watch_process

CATALOGUE = Path('/etc/gtksnitch/arch-packages.json')
PACKAGE_DB = Path('/var/lib/pacman/local')
CGROUP_ROOT = Path('/sys/fs/cgroup')
PACKAGE = re.compile(r'[a-zA-Z0-9@_+.][a-zA-Z0-9@_+.\-]{0,127}')
EXECUTABLE = re.compile(r'/usr(?:/[a-zA-Z0-9_][a-zA-Z0-9_.@+\-]*)+')
SERVICE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,239}\.service')
SCOPE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,239}\.scope')
SLICE = re.compile(r'(?:[A-Za-z0-9_.@-]|\\x[0-9a-fA-F]{2})+\.slice')
INVOCATION_ID = re.compile(r'[0-9a-f]{32}')
UNIT_PROPERTIES = ('Id', 'ActiveState', 'SubState', 'Delegate', 'ControlGroup', 'ControlGroupId', 'InvocationID')
SHA256 = re.compile(rb'[0-9a-f]{64}')
MAX_DESC_BYTES = 512 * 1024
MAX_MTREE_BYTES = 64 * 1024 * 1024
MAX_MTREE_LINE_BYTES = 64 * 1024
MAX_HELPERS = 16
_manifest_digests = OrderedDict()
_manifest_lock = Lock()


@dataclass(frozen=True)
class ServiceInstance:
    cgroup: str
    cgroup_id: int
    main_pid: int
    invocation: str


@dataclass(frozen=True)
class UnitCgroup:
    cgroup: str
    cgroup_id: int
    invocation: str


def package_executable(path):
    return isinstance(path, str) and len(path) <= 512 and bool(EXECUTABLE.fullmatch(path))


def read_catalogue():
    try:
        data = read_protected_json(CATALOGUE)
        if not isinstance(data, dict) or data.keys() != {'apps'} or not isinstance(data['apps'], dict):
            return {}
        for identifier, entry in data['apps'].items():
            if (not valid_app_identity(identifier) or not isinstance(entry, dict)
                    or not {'package', 'executable'} <= entry.keys()
                    or entry.keys() - {'package', 'executable', 'service', 'scope', 'helpers'}
                    or not isinstance(entry['package'], str)
                    or not PACKAGE.fullmatch(entry['package']) or not package_executable(entry['executable'])):
                return {}
            units = entry.keys() & {'service', 'scope'}
            if units or 'helpers' in entry:
                if len(units) != 1:
                    return {}
                kind, = units
                unit, helpers = entry[kind], entry.get('helpers')
                pattern = SERVICE if kind == 'service' else SCOPE
                if (not isinstance(unit, str) or not pattern.fullmatch(unit) or unit == 'init.scope'
                        or not isinstance(helpers, list) or not 1 <= len(helpers) <= MAX_HELPERS
                        or not all(map(package_executable, helpers))
                        or len(set(helpers)) != len(helpers) or entry['executable'] in helpers):
                    return {}
        return data['apps']
    except (OSError, ValueError, RecursionError):
        return {}


def registered_helpers(identifier, reference):
    entry = read_catalogue().get(identifier)
    return tuple(entry.get('helpers', ())) if entry and entry['executable'] == reference else ()


def unit_cgroup(path, unit):
    if not path.startswith('/') or len(path) > 512:
        return False
    parts = path[1:].split('/')
    return parts[0] != 'user.slice' and parts[-1] == unit and all(map(SLICE.fullmatch, parts[:-1]))


def process_cgroup(pid, uid, *, proc=Path('/proc')):
    if not 0 < pid < 2**31:
        return ''
    directory = proc / str(pid)
    try:
        if directory.stat().st_uid == uid:
            for line in (directory / 'cgroup').read_text(encoding='ascii').splitlines():
                if line.startswith('0::'):
                    return line[3:]
    except (OSError, ValueError):
        pass
    return ''


def helper_candidate(identifier, reference, executable, pid, uid):
    entry = read_catalogue().get(identifier)
    return bool(entry and entry['executable'] == reference and executable in entry.get('helpers', ())
                and unit_cgroup(process_cgroup(pid, uid), entry.get('service') or entry.get('scope')))


def system_unit_properties(unit, *extra, timeout=1):
    if timeout <= 0:
        return {}
    keys = (*UNIT_PROPERTIES, *extra)
    result = subprocess.run(
        ['/usr/bin/systemctl', '--system', 'show', *(f'--property={key}' for key in keys), '--', unit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, timeout=min(1, timeout), check=True,
    )
    return dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)


def verified_unit_group(unit, properties):
    cgroup = properties.get('ControlGroup', '')
    invocation = properties.get('InvocationID', '')
    if (properties.get('Id') != unit or properties.get('ActiveState') != 'active'
            or properties.get('SubState') != 'running' or properties.get('Delegate') != 'no'
            or not unit_cgroup(cgroup, unit)
            or not INVOCATION_ID.fullmatch(invocation) or invocation == '0' * 32):
        return None
    identifier = int(properties['ControlGroupId'])
    group = CGROUP_ROOT / cgroup[1:]
    if (identifier > 0 and (CGROUP_ROOT / 'cgroup.controllers').is_file()
            and all(trusted_path(group / name) for name in ('cgroup.procs', 'cgroup.threads'))
            and group.stat().st_ino == identifier):
        return UnitCgroup(cgroup, identifier, invocation)
    return None


def active_service(service, *, timeout=1):
    if not SERVICE.fullmatch(service):
        return None
    try:
        properties = system_unit_properties(service, 'Type', 'KillMode', 'MainPID', 'ExecMainPID', timeout=timeout)
        if (properties.get('Type') not in ('exec', 'simple') or properties.get('KillMode') != 'control-group'
                or properties.get('MainPID') != properties.get('ExecMainPID')):
            return None
        pid = int(properties['MainPID'])
        if 0 < pid < 2**31 and (group := verified_unit_group(service, properties)):
            return ServiceInstance(group.cgroup, group.cgroup_id, pid, group.invocation)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    return None


def active_scope(scope, *, timeout=1):
    if scope == 'init.scope' or not SCOPE.fullmatch(scope):
        return None
    try:
        properties = system_unit_properties(scope, 'Transient', timeout=timeout)
        if properties.get('Transient') == 'yes':
            return verified_unit_group(scope, properties)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    return None


def process_parent(pid, proc):
    if not 0 < pid < 2**31:
        return 0
    try:
        fields = (proc / str(pid) / 'stat').read_text(errors='replace').rsplit(')', 1)[1].split()
        parent = int(fields[1])
        if fields[0] not in ('Z', 'X', 'x') and 1 < parent < 2**31 and parent != pid:
            return parent
    except (OSError, IndexError, ValueError):
        pass
    return 0


@lru_cache(maxsize=256)
def package_receipts(database, package, _database_identity):
    return tuple(database.glob(f'{package}-*'))


@lru_cache(maxsize=256)
def receipt_metadata(path, _identity):
    with path.open('rb') as stream:
        data = stream.read(MAX_DESC_BYTES + 1)
    if len(data) > MAX_DESC_BYTES:
        return {}
    fields = {}
    for block in data.split(b'\n\n'):
        if not (lines := block.splitlines()):
            continue
        name, *values = lines
        if name in fields:
            return {}
        fields[name] = values
    return fields


def manifest_digest(path, executable, identity, *, verification_budget=None):
    check_verification_budget(verification_budget)
    key = path, executable, identity
    with _manifest_lock:
        cached = key in _manifest_digests
        if cached:
            digest = _manifest_digests[key]
            _manifest_digests.move_to_end(key)
    if cached:
        check_verification_budget(verification_budget)
        return digest
    digest = _scan_manifest_digest(path, executable, verification_budget=verification_budget)
    check_verification_budget(verification_budget)
    with _manifest_lock:
        _manifest_digests[key] = digest
        _manifest_digests.move_to_end(key)
        if len(_manifest_digests) > 256:
            _manifest_digests.popitem(last=False)
    return digest


def _scan_manifest_digest(path, executable, *, verification_budget):
    filename = b'.' + executable.encode('ascii')
    default_type = b''
    digest = None
    remaining = MAX_MTREE_BYTES
    next_check = remaining
    with gzip.open(path, 'rb') as stream:
        while True:
            if remaining <= next_check:
                check_verification_budget(verification_budget)
                next_check = remaining - MAX_MTREE_LINE_BYTES
            line = stream.readline(min(remaining, MAX_MTREE_LINE_BYTES) + 1)
            if not line:
                break
            remaining -= len(line)
            if remaining < 0 or len(line) > MAX_MTREE_LINE_BYTES:
                return None
            if not (fields := line.split()):
                continue
            key, *tokens = fields
            if key == b'/unset' and (b'all' in tokens or b'type' in tokens):
                default_type = b''
            if key not in (b'/set', filename):
                continue
            attrs = dict(token.split(b'=', 1) for token in tokens if b'=' in token)
            if key == b'/set':
                default_type = attrs.get(b'type', default_type)
            else:
                value = attrs.get(b'sha256digest', b'')
                if digest or attrs.get(b'type', default_type) != b'file' or not SHA256.fullmatch(value):
                    return None
                digest = value.decode('ascii')
    return digest


def package_digest(package, executable, *, verification_budget=None):
    if not PACKAGE.fullmatch(package) or not package_executable(executable):
        return None
    try:
        check_verification_budget(verification_budget)
        if not trusted_path(PACKAGE_DB, directory=True):
            return None
        matches = []
        for receipt in package_receipts(PACKAGE_DB, package, file_identity(PACKAGE_DB.stat())):
            check_verification_budget(verification_budget)
            desc = receipt / 'desc'
            if not trusted_path(desc):
                continue
            fields = receipt_metadata(desc, file_identity(desc.stat()))
            if fields.get(b'%NAME%') == [package.encode('ascii')]:
                matches.append((receipt, fields))
        if len(matches) != 1:
            return None
        receipt, fields = matches[0]
        manifest = receipt / 'mtree'
        if b'pgp' in fields.get(b'%VALIDATION%', ()) and trusted_path(manifest):
            return manifest_digest(manifest, executable, file_identity(manifest.stat()),
                                   verification_budget=verification_budget)
    except (OSError, ValueError, EOFError):
        pass
    return None


def approved_digest(identifier, executable):
    entry = read_catalogue().get(identifier)
    if entry and entry['executable'] == executable and trusted_path(Path(executable)):
        return package_digest(entry['package'], executable)
    return None


def approved_arch_reference(identifier, executable):
    try:
        return bool((digest := approved_digest(identifier, executable)) and executable_digest(executable) == digest)
    except (OSError, ValueError):
        return False


def verify_running_binary(package, executable, pid, uid, *, proc=Path('/proc'), verification_budget=None):
    try:
        path = Path(executable)
        if not trusted_path(path) or not (digest := package_digest(package, executable,
                                                                  verification_budget=verification_budget)):
            return False
        identity = file_identity(path.stat())
        actual = running_executable_digest(executable, pid, uid, proc=proc, expected_identity=identity,
                                           verification_budget=verification_budget)
        return actual == digest and file_identity(path.stat()) == identity
    except (OSError, ValueError):
        return False


def approved_running_arch(identifier, executable, pid, uid, *, proc=Path('/proc'), verification_budget=None):
    entry = read_catalogue().get(identifier)
    return bool(entry and entry['executable'] == executable
                and verify_running_binary(entry['package'], executable, pid, uid, proc=proc,
                                          verification_budget=verification_budget))


def approved_running_arch_helper(identifier, reference, executable, pid, uid, *, proc=Path('/proc'),
                                 verification_budget=None):
    entry = read_catalogue().get(identifier)
    if (uid != os.getuid() or not entry or entry['executable'] != reference
            or executable not in entry.get('helpers', ())):
        return False
    scope = entry.get('scope')
    unit = scope or entry['service']
    read_instance = active_scope if scope else active_service

    def time_left():
        remaining = verification_budget() if verification_budget is not None else None
        return 1 if remaining is None else remaining

    instance = read_instance(unit, timeout=time_left())
    if not instance or time_left() <= 0:
        return False
    # A scope has no main PID. Check the live parent as well as protected
    # membership in the administrator's dedicated scope.
    parent = process_parent(pid, proc) if scope else instance.main_pid
    if not parent or pid == parent:
        return False
    with watch_process(parent) as alive:
        if alive is None or not alive():
            return False
        processes = ((parent, reference), (pid, executable))
        anchors = tuple(process_anchor(process, path, uid, proc=proc) for process, path in processes)
        if not all(anchors) or int(anchors[1].split(':')[1]) < int(anchors[0].split(':')[1]):
            return False
        for process, path in processes:
            if (time_left() <= 0 or process_cgroup(process, uid, proc=proc) != instance.cgroup
                    or not verify_running_binary(entry['package'], path, process, uid, proc=proc,
                                                 verification_budget=verification_budget)):
                return False
        return (read_instance(unit, timeout=time_left()) == instance and time_left() > 0
                and all(process_anchor(process, path, uid, proc=proc) == anchor
                        and process_cgroup(process, uid, proc=proc) == instance.cgroup
                        for (process, path), anchor in zip(processes, anchors))
                and (not scope or process_parent(pid, proc) == parent)
                and alive())
