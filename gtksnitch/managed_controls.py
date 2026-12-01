import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .connection_modes import CONNECTION_MODES

MANAGED_POLICY = Path('/etc/gtksnitch/managed-accounts.json')
MAX_POLICY_BYTES = 64 * 1024
POLICY_ERROR = 'The administrator policy is invalid or unreadable. Contact your administrator.'


@dataclass(frozen=True)
class ManagedControls:
    rules_locked: bool = False
    settings_locked: bool = False
    connection_mode: str = 'default'
    error: str = ''

    @property
    def mode_locked(self):
        return self.rules_locked or self.settings_locked

    @property
    def notice(self):
        if self.error:
            return self.error
        if self.rules_locked and self.settings_locked:
            return 'Your administrator manages firewall rules and network settings.'
        if self.rules_locked:
            return 'Your administrator manages firewall rules.'
        if self.settings_locked:
            return 'Your administrator manages network settings.'
        return ''


def read_protected_json(path, *, owner=0):
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(parent)
        if metadata.st_uid != owner or metadata.st_mode & 0o022:
            raise ValueError('Untrusted policy directory')
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, 'rb') as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != owner or metadata.st_mode & 0o022:
                raise ValueError('Untrusted policy file')
            payload = stream.read(MAX_POLICY_BYTES + 1)
    finally:
        os.close(parent)
    if len(payload) > MAX_POLICY_BYTES:
        raise ValueError('Policy exceeds size limit')
    return json.loads(payload)


def read_managed_controls(path=None, *, uid=None, owner=0):
    path = MANAGED_POLICY if path is None else path
    uid = os.getuid() if uid is None else uid
    try:
        data = read_protected_json(path, owner=owner)
        if not isinstance(data, dict) or data.keys() != {'accounts'} or not isinstance(data['accounts'], dict):
            raise ValueError('Invalid managed accounts')
        for identifier, account in data['accounts'].items():
            if (not identifier.isascii() or not identifier.isdecimal() or len(identifier) > 10
                    or str(int(identifier)) != identifier or int(identifier) > 4294967294
                    or not isinstance(account, dict)
                    or account.keys() - {'lock_rules', 'lock_settings', 'connection_mode'}
                    or type(account.get('lock_rules', False)) is not bool
                    or type(account.get('lock_settings', False)) is not bool
                    or not isinstance(account.get('connection_mode', 'default'), str)
                    or account.get('connection_mode', 'default') not in CONNECTION_MODES):
                raise ValueError('Invalid account controls')
        account = data['accounts'].get(str(uid), {})
        return ManagedControls(account.get('lock_rules', False), account.get('lock_settings', False),
                               account.get('connection_mode', 'default'))
    except FileNotFoundError:
        return ManagedControls()
    except (OSError, ValueError, RecursionError):
        return ManagedControls(True, True, error=POLICY_ERROR)


def require_editing(*areas):
    if not areas:
        return
    controls = read_managed_controls()
    if ('rules' in areas and controls.rules_locked or 'settings' in areas and controls.settings_locked):
        raise PermissionError(controls.notice)
