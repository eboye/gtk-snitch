"""Verify a native Flatpak executable against an administrator-pinned OSTree signer."""

import os
import re
import stat
from collections import OrderedDict
from configparser import ConfigParser
from configparser import Error as ConfigError
from hashlib import sha256
from pathlib import Path
from threading import Lock

from .app_identity_admin import SHA256, valid_app_identity
from .executable_identity import (
    MAX_EXECUTABLE_BYTES,
    check_verification_budget,
    digest_open_executable,
    file_identity,
    open_executable,
    trusted_path,
)
from .managed_controls import MAX_POLICY_BYTES, read_protected_json

PUBLISHERS = Path('/etc/gtksnitch/flatpak-publishers.json')
SYSTEM_FLATPAK = Path('/var/lib/flatpak')
PART = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.@+-]*')
FINGERPRINT = re.compile(r'[0-9A-F]{40}')
MAX_HELPERS = 16
_signed_file_digests = OrderedDict()
_signed_file_lock = Lock()


def safe_parts(value):
    return isinstance(value, str) and 0 < len(value) <= 512 and all(PART.fullmatch(part) for part in value.split('/'))


def read_publishers(path=None, *, owner=0):
    try:
        data = read_protected_json(PUBLISHERS if path is None else path, owner=owner)
        if not isinstance(data, dict) or data.keys() != {'apps'} or not isinstance(data['apps'], dict):
            return {}
        for app, publisher in data['apps'].items():
            if (not valid_app_identity(app) or not isinstance(publisher, dict)
                    or publisher.keys() - {'ref', 'remote', 'fingerprint', 'executable', 'helpers'}
                    or not all(isinstance(publisher.get(key), str) for key in ('ref', 'remote', 'fingerprint', 'executable'))):
                return {}
            helpers = publisher.get('helpers', [])
            if (not isinstance(helpers, list) or len(helpers) > MAX_HELPERS or not all(map(safe_parts, helpers))
                    or len(set(helpers)) != len(helpers) or publisher['executable'] in helpers):
                return {}
            parts = publisher['ref'].split('/')
            if (len(parts) != 4 or parts[:2] != ['app', app] or not safe_parts(publisher['ref'])
                    or not PART.fullmatch(publisher['remote']) or len(publisher['remote']) > 128
                    or not FINGERPRINT.fullmatch(publisher['fingerprint']) or not safe_parts(publisher['executable'])):
                return {}
        return data['apps']
    except (OSError, ValueError, RecursionError):
        return {}


def registered_helpers(app):
    publisher = read_publishers().get(app)
    return tuple('/app/' + helper for helper in publisher.get('helpers', ())) if publisher else ()


def instance_metadata(process):
    path = process / 'root/.flatpak-info'
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('Invalid Flatpak metadata file')
        data = stream.read(MAX_POLICY_BYTES + 1)
    if len(data) > MAX_POLICY_BYTES:
        raise ValueError('Flatpak metadata is too large')
    config = ConfigParser(interpolation=None)
    config.read_string(data.decode())
    return config


def claimed_app_id(pid, uid, *, proc=Path('/proc')):
    process = proc / str(pid)
    try:
        if pid > 0 and uid == os.getuid() and process.stat().st_uid == uid:
            return instance_metadata(process)['Application']['name']
    except (OSError, ValueError, KeyError, ConfigError):
        pass
    return ''


def digest_signed_file(repo_path, commit, relative, *, verification_budget=None):
    # The caller authenticates the commit each time. Objects in this system repo are content-addressed.
    check_verification_budget(verification_budget)
    key = repo_path, commit, relative
    with _signed_file_lock:
        cached = _signed_file_digests.get(key)
        if cached is not None:
            _signed_file_digests.move_to_end(key)
    if cached is not None:
        check_verification_budget(verification_budget)
        return cached
    digest = _read_signed_file_digest(*key, verification_budget=verification_budget)
    check_verification_budget(verification_budget)
    if digest:
        with _signed_file_lock:
            _signed_file_digests[key] = digest
            _signed_file_digests.move_to_end(key)
            if len(_signed_file_digests) > 128:
                _signed_file_digests.popitem(last=False)
    return digest


def _read_signed_file_digest(repo_path, commit, relative, *, verification_budget):
    from gi.repository import Gio, OSTree

    repo = OSTree.Repo.new(Gio.File.new_for_path(str(repo_path)))
    repo.open()
    _, root, resolved = repo.read_commit(commit)
    if resolved != commit:
        return ''
    entry = root.resolve_relative_path(f'files/{relative}')
    kind = entry.query_info('standard::type,standard::size,unix::mode', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS)
    size = kind.get_size()
    if (kind.get_file_type() != Gio.FileType.REGULAR or not 0 < size <= MAX_EXECUTABLE_BYTES
            or not kind.get_attribute_uint32('unix::mode') & 0o111):
        return ''
    digest = sha256()
    check_verification_budget(verification_budget)
    stream = entry.read()
    try:
        remaining = size
        while remaining:
            check_verification_budget(verification_budget)
            chunk = stream.read_bytes(min(remaining, 1024 * 1024)).get_data()
            if not chunk:
                return ''
            remaining -= len(chunk)
            digest.update(chunk)
        check_verification_budget(verification_budget)
        return '' if stream.read_bytes(1).get_size() else digest.hexdigest()
    finally:
        stream.close()


def signed_executable_digest(commit, publisher, *, verification_budget=None):
    try:
        import gi
        gi.require_version('OSTree', '1.0')
        from gi.repository import Gio, GLib, OSTree
    except (ImportError, ValueError):
        return ''
    repo_path = SYSTEM_FLATPAK / 'repo'
    try:
        check_verification_budget(verification_budget)
        if not trusted_path(repo_path, directory=True):
            return ''
        repo = OSTree.Repo.new(Gio.File.new_for_path(str(repo_path)))
        repo.open()
        if repo.get_parent() is not None:
            return ''
        check_verification_budget(verification_budget)
        result = repo.verify_commit_for_remote(commit, publisher['remote'])
        check_verification_budget(verification_budget)
        attrs = OSTree.GpgSignatureAttr
        attributes = [attrs.VALID, attrs.SIG_EXPIRED, attrs.KEY_EXPIRED, attrs.KEY_REVOKED, attrs.FINGERPRINT_PRIMARY]
        if not any(result.get(index, attributes).unpack() == (True, False, False, False, publisher['fingerprint'])
                   for index in range(result.count_all())):
            return ''
        _, record, state = repo.load_commit(commit)
        refs = record.get_child_value(0).unpack().get('ostree.ref-binding')
        if state or not isinstance(refs, list) or publisher['ref'] not in refs:
            return ''
        return digest_signed_file(repo_path, commit, publisher['executable'], verification_budget=verification_budget)
    except (GLib.Error, OSError, ValueError, TypeError, AttributeError):
        return ''


def approved_flatpak_reference(app, executable):
    publisher = read_publishers().get(app)
    if not publisher or executable != '/app/' + publisher['executable']:
        return False
    branch = SYSTEM_FLATPAK / publisher['ref']
    try:
        active = branch / 'active'
        if not trusted_path(branch, directory=True):
            return False
        commit = os.readlink(active)
        if not SHA256.fullmatch(commit):
            return False
        binary = branch / commit / 'files' / publisher['executable']
        if trusted_path(binary) and (expected := signed_executable_digest(commit, publisher)):
            with open_executable(binary) as stream:
                return digest_open_executable(stream)[1] == expected
    except (OSError, ValueError):
        pass
    return False


def approved_running_flatpak(app, executable, pid, uid, *, proc=Path('/proc'), allow_helpers=False, reference=None,
                             verification_budget=None):
    publisher = read_publishers().get(app)
    if not publisher or pid <= 0 or uid != os.getuid() or not executable.startswith('/app/'):
        return False
    if reference is not None and reference != '/app/' + publisher['executable']:
        return False
    relative = executable.removeprefix('/app/')
    if relative != publisher['executable']:
        if not allow_helpers or relative not in publisher.get('helpers', ()):
            return False
        publisher = {**publisher, 'executable': relative}
    process = proc / str(pid)
    target = process / 'exe'
    try:
        process_info = process.stat()
        if process_info.st_uid != uid or os.readlink(target) != executable:
            return False
        config = instance_metadata(process)
        instance = config['Instance']
        ref = f"app/{config['Application']['name']}/{instance['arch']}/{instance['branch']}"
        commit = instance['app-commit']
        if ref != publisher['ref'] or not SHA256.fullmatch(commit) or 'original-app-path' in instance:
            return False
        deployment = SYSTEM_FLATPAK / ref / commit / 'files'
        binary = deployment / publisher['executable']
        if instance['app-path'] != str(deployment) or not trusted_path(binary):
            return False
        with open_executable(target) as stream:
            if not os.path.samestat(os.fstat(stream.fileno()), binary.stat()):
                return False
            expected = signed_executable_digest(commit, publisher, verification_budget=verification_budget)
            if not expected:
                return False
            identity, digest = digest_open_executable(stream, verification_budget=verification_budget)
            latest = process.stat()
            return (digest == expected and latest.st_uid == uid and os.path.samestat(latest, process_info)
                    and os.readlink(target) == executable and file_identity(target.stat()) == identity)
    except (OSError, ValueError, KeyError, ConfigError):
        return False
