#!/usr/bin/python3 -I
"""Limited host command for changing hashes in a managed app catalogue."""

import json
import os
import re
import stat
import sys
from fcntl import LOCK_EX, flock
from pathlib import Path
from tempfile import NamedTemporaryFile

APP_CATALOGUE = Path('/etc/gtksnitch/app-identities.json')
APP_HASH_APPROVER = Path('/usr/local/libexec/gtksnitch-approve-app-hash')
APP_ID = re.compile(r'[a-zA-Z][a-zA-Z0-9_-]{0,62}(?:\.[a-zA-Z0-9_-]{1,63}){1,5}')
SHA256 = re.compile(r'[0-9a-f]{64}')
MAX_CATALOGUE_BYTES = 64 * 1024
MAX_APP_HASHES = 64


def valid_app_identity(value):
    return len(value) <= 128 and APP_ID.fullmatch(value) is not None


def catalogue_apps(data):
    if not isinstance(data, dict) or data.keys() != {'apps'} or not isinstance(data['apps'], dict):
        raise ValueError('The managed app catalogue is invalid.')
    for identifier, digests in data['apps'].items():
        if (not valid_app_identity(identifier) or not isinstance(digests, list)
                or len(digests) > MAX_APP_HASHES
                or any(not isinstance(digest, str) or not SHA256.fullmatch(digest) for digest in digests)):
            raise ValueError('The managed app catalogue is invalid.')
    return data['apps']


def file_stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def approver_installed():
    try:
        executable = APP_HASH_APPROVER.lstat()
        if (not stat.S_ISREG(executable.st_mode) or executable.st_uid != 0
                or executable.st_mode & 0o022 or not os.access(APP_HASH_APPROVER, os.X_OK)):
            return False
        for directory in APP_HASH_APPROVER.parents:
            metadata = directory.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
                return False
    except OSError:
        return False
    return True


def approve_app_digest(catalogue, identifier, digest, *, owner=0):
    change_app_digest(catalogue, identifier, digest, owner=owner)


def revoke_app_digest(catalogue, identifier, digest, *, owner=0):
    change_app_digest(catalogue, identifier, digest, owner=owner, revoke=True)


def replace_app_digest(catalogue, identifier, digest, old_digest, *, owner=0):
    if not SHA256.fullmatch(old_digest) or digest == old_digest:
        raise ValueError('Choose a different, valid SHA-256 hash to revoke.')
    change_app_digest(catalogue, identifier, digest, owner=owner, old_digest=old_digest)


def change_app_digest(catalogue, identifier, digest, *, owner, revoke=False, old_digest=''):
    if not valid_app_identity(identifier) or not SHA256.fullmatch(digest):
        raise ValueError('Enter a valid managed app ID and SHA-256 hash.')
    parent = os.open(catalogue.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(parent)
        if metadata.st_uid != owner or metadata.st_mode & 0o022:
            raise ValueError('The managed app catalogue directory is untrusted.')
        flock(parent, LOCK_EX)
        descriptor = os.open(catalogue.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, 'rb') as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != owner or metadata.st_mode & 0o022:
                raise ValueError('The managed app catalogue is untrusted.')
            payload = stream.read(MAX_CATALOGUE_BYTES + 1)
        if len(payload) > MAX_CATALOGUE_BYTES:
            raise ValueError('The managed app catalogue exceeds its size limit.')
        apps = catalogue_apps(json.loads(payload))
        if identifier not in apps:
            raise ValueError('This managed app ID is not registered in the administrator catalogue.')
        approved = apps[identifier]
        if revoke:
            updated = [value for value in approved if value != digest]
        else:
            if old_digest and old_digest not in approved and digest not in approved:
                raise ValueError('The old hash is no longer approved. Review the executable hash again.')
            updated = [value for value in approved if value != old_digest]
            if digest not in updated:
                updated.append(digest)
            if len(updated) > MAX_APP_HASHES:
                raise ValueError('This app has 64 approved hashes. Remove an old hash before adding another.')
        if updated == approved:
            return
        apps[identifier] = updated
        content = (json.dumps({'apps': apps}, indent=2) + '\n').encode()
        if len(content) > MAX_CATALOGUE_BYTES:
            raise ValueError('The managed app catalogue exceeds its size limit.')
        with NamedTemporaryFile(dir=catalogue.parent, prefix='.app-identities.', delete=False) as stage:
            staging_name = Path(stage.name).name
            try:
                stage.write(content)
                stage.flush()
                if os.fstat(stage.fileno()).st_gid != metadata.st_gid:
                    os.fchown(stage.fileno(), owner, metadata.st_gid)
                os.fchmod(stage.fileno(), stat.S_IMODE(metadata.st_mode))
                os.fsync(stage.fileno())
                current = os.stat(catalogue.name, dir_fd=parent, follow_symlinks=False)
                if file_stamp(current) != file_stamp(metadata):
                    raise ValueError('The managed app catalogue changed. Review the executable hash again.')
                os.replace(staging_name, catalogue.name, src_dir_fd=parent, dst_dir_fd=parent)
            finally:
                try:
                    os.unlink(staging_name, dir_fd=parent)
                except FileNotFoundError:
                    pass
    finally:
        os.close(parent)


def main(arguments):
    if arguments in (['--supports-revocation'], ['--supports-replacement']):
        return
    if os.geteuid() != 0:
        sys.exit('Administrator authorization is required to change approved executable hashes.')
    try:
        if len(arguments) == 2:
            approve_app_digest(APP_CATALOGUE, *arguments)
        elif len(arguments) == 3 and arguments[0] == 'revoke':
            revoke_app_digest(APP_CATALOGUE, *arguments[1:])
        elif len(arguments) == 4 and arguments[0] == 'replace':
            replace_app_digest(APP_CATALOGUE, *arguments[1:])
        else:
            sys.exit('Provide an app ID and hash, revoke with an app ID and hash, or replace with an app ID and two hashes.')
    except (OSError, ValueError, RecursionError) as error:
        sys.exit(str(error))


if __name__ == '__main__':
    main(sys.argv[1:])
