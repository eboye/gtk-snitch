from pathlib import Path

from .app_identity_admin import APP_CATALOGUE, catalogue_apps
from .executable_identity import executable_digest, running_executable_digest
from .managed_controls import read_protected_json


def read_app_identities(path=None, *, owner=0):
    try:
        data = read_protected_json(APP_CATALOGUE if path is None else path, owner=owner)
        return {identifier: frozenset(digests) for identifier, digests in catalogue_apps(data).items()}
    except (OSError, ValueError, RecursionError):
        return {}


def approved_reference_app(identifier, executable):
    approved = read_app_identities().get(identifier)
    return bool(approved and executable_digest(executable) in approved)


def running_app_ids(executable, pid, uid, *, eligible, proc=Path('/proc'), verification_budget=None):
    apps = read_app_identities()
    registered = apps.keys() & eligible
    if registered and (digest := running_executable_digest(executable, pid, uid, proc=proc,
                                                          verification_budget=verification_budget)):
        return {identifier for identifier in registered if digest in apps[identifier]}
    return set()


def approved_running_app(identifier, executable, pid, uid, *, proc=Path('/proc'), verification_budget=None):
    return identifier in running_app_ids(executable, pid, uid, eligible={identifier}, proc=proc,
                                        verification_budget=verification_budget)
