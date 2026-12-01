import os
import stat
from dataclasses import replace
from functools import cache
from hashlib import blake2b
from pathlib import Path
from tempfile import NamedTemporaryFile

from .conntrack import accountable_uid


@cache
def grant_contents():
    boot = Path('/proc/sys/kernel/random/boot_id').read_bytes().strip()
    if not boot:
        raise OSError('Linux did not report a boot ID for connection sharing.')
    return b'GTKSnitch endpoint sharing v1 ' + boot + b'\n'


class EndpointSharing:
    def __init__(self, directory=Path('/tmp')):
        self.directory = directory

    def marker(self, uid):
        return self.directory / f'gtksnitch-share-endpoints-{uid}'

    def allows(self, uid):
        try:
            expected = grant_contents()
            fd = os.open(self.marker(uid), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                return (info.st_uid == uid and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022
                        and info.st_size == len(expected) and os.read(fd, len(expected) + 1) == expected)
            finally:
                os.close(fd)
        except OSError:
            return False

    def set_enabled(self, enabled):
        target = self.marker(os.getuid())
        if not enabled:
            try:
                target.unlink(missing_ok=True)
            except PermissionError:
                if self.allows(os.getuid()):
                    raise
            return
        with NamedTemporaryFile(dir=self.directory, prefix='.gtksnitch-share-', delete_on_close=False) as grant:
            grant.write(grant_contents())
            grant.flush()
            os.fchmod(grant.fileno(), 0o644)
            os.replace(grant.name, target)


def local_account(connection, uid):
    owner = connection.uid
    return owner is not None and 0 <= owner < 0xffffffff and accountable_uid(owner, uid)


def visible_connections(rows, uid, *, shared_by=None):
    if shared_by is None:
        return [row for row in rows if local_account(row, uid)]
    shares = cache(shared_by)
    visible = []
    for row in rows:
        if local_account(row, uid):
            visible.append(row)
        elif row.uid is not None and 0 <= row.uid < 0xffffffff and shares(row.uid):
            digest = blake2b(f'{row.uid}/{row.key}'.encode(), digest_size=16).hexdigest()
            visible.append(replace(row, key=f'shared/{digest}', local_endpoint='', pid='', owners=(),
                                   owner_source='', cgroup='', cookie='', inode=0, observed_rule='', review_mode=''))
    return visible
