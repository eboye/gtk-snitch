import os
from collections import OrderedDict
from hashlib import file_digest, sha256
from pathlib import Path
from stat import S_ISDIR, S_ISREG
from threading import Lock

MAX_EXECUTABLE_BYTES = 1024 ** 3
HASH_CHUNK_BYTES = 256 * 1024
_digest_cache = OrderedDict()
_cache_lock = Lock()


def file_identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def trusted_path(path, *, directory=False):
    for entry in (path, *path.parents):
        mode_check = S_ISDIR if directory or entry != path else S_ISREG
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or not mode_check(info.st_mode):
            return False
    return True


def check_verification_budget(verification_budget):
    if verification_budget is not None:
        remaining = verification_budget()
        if remaining is not None and remaining <= 0:
            raise TimeoutError('The executable fingerprint could not be completed in time.')


def digest_open_executable(stream, *, verification_budget=None):
    check_verification_budget(verification_budget)
    info = os.fstat(stream.fileno())
    if not S_ISREG(info.st_mode) or not info.st_mode & 0o111 or not 0 < info.st_size <= MAX_EXECUTABLE_BYTES:
        raise ValueError('Choose a regular executable file up to 1 GiB.')
    identity = file_identity(info)
    with _cache_lock:
        cached = _digest_cache.get(identity)
        if cached is not None:
            _digest_cache.move_to_end(identity)
    if cached is not None:
        check_verification_budget(verification_budget)
        return identity, cached
    if verification_budget is None:
        digest = file_digest(stream, 'sha256').hexdigest()
    else:
        hasher = sha256()
        while True:
            check_verification_budget(verification_budget)
            chunk = stream.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
        digest = hasher.hexdigest()
    if file_identity(os.fstat(stream.fileno())) != identity:
        raise ValueError('The executable changed while being fingerprinted.')
    check_verification_budget(verification_budget)
    with _cache_lock:
        _digest_cache[identity] = digest
        if len(_digest_cache) > 256:
            _digest_cache.popitem(last=False)
    return identity, digest


def open_executable(path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC), 'rb')


def executable_digest(path):
    with open_executable(path) as stream:
        return digest_open_executable(stream)[1]


def running_executable_digest(path, pid, uid, *, proc=Path('/proc'), expected_identity=None,
                              verification_budget=None):
    if pid <= 0 or uid != os.getuid() or not path.startswith('/') or path.endswith(' (deleted)'):
        return None
    folder = proc / str(pid)
    target = folder / 'exe'
    try:
        check_verification_budget(verification_budget)
        process_inode = folder.stat()
        if process_inode.st_uid != uid or os.readlink(target) != path:
            return None
        with open_executable(target) as stream:
            if expected_identity is not None and file_identity(os.fstat(stream.fileno())) != expected_identity:
                return None
            identity, digest = digest_open_executable(stream, verification_budget=verification_budget)
            latest = folder.stat()
            if (os.path.samestat(latest, process_inode) and latest.st_uid == uid
                    and (expected_identity is None or identity == expected_identity)
                    and os.readlink(target) == path and file_identity(target.stat()) == identity):
                return digest
    except (OSError, ValueError):
        pass
    return None


def matches_running_executable(path, expected_digest, pid, uid, *, proc=Path('/proc'), verification_budget=None):
    return bool(expected_digest and running_executable_digest(
        path, pid, uid, proc=proc, verification_budget=verification_budget,
    ) == expected_digest)
