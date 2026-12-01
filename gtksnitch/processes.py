from collections import defaultdict
from dataclasses import replace
import os
from pathlib import Path
import re
from time import monotonic

from .connections import ProcessOwner


APP_NAMES = {'firefox-bin': 'Firefox', 'firefox': 'Firefox', 'steam': 'Steam', 'code': 'Code'}
OWNER = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=([0-9]+)(?:,fd=([0-9]+))?\)')
SESSION_UNIT = re.compile(r'(?:init\.scope|session-[^.]+\.scope|user@[0-9]+\.service)')
APP_SCOPE = re.compile(r'app-(?:(?:flatpak|gnome)-)?(.+?)(?:-[0-9]+)?\.scope')
INODE_RETRY_SECONDS = 8


def process_owners(info):
    by_pid = {}
    for name, pid, fd in OWNER.findall(info):
        if int(pid):
            by_pid.setdefault(pid, ProcessOwner(pid, APP_NAMES.get(name, name) or f'PID {pid}', fd))
    return tuple(sorted(by_pid.values(), key=lambda owner: int(owner.pid)))


def socket_unit(cgroup):
    if not cgroup.startswith('/'):
        return ''
    for part in reversed(cgroup.split('/')):
        if part.endswith(('.service', '.scope')) and not SESSION_UNIT.fullmatch(part):
            scope = APP_SCOPE.fullmatch(part)
            return scope[1] if scope else part
    return ''


def read_link(path):
    try:
        return os.readlink(path)
    except OSError:
        return ''


class ProcessResolver:
    def __init__(self, proc=Path('/proc')):
        self.proc = proc
        self.previous = {}
        self.misses = {}

    def find_socket_owners(self, inodes):
        matches = defaultdict(dict)
        targets = {f'socket:[{inode}]': inode for inode in inodes}
        if not targets:
            return matches
        try:
            with os.scandir(self.proc) as processes:
                for process in processes:
                    if not process.name.isdecimal():
                        continue
                    try:
                        with os.scandir(Path(process.path) / 'fd') as descriptions:
                            for descriptor in descriptions:
                                inode = targets.get(read_link(descriptor.path))
                                if inode is not None:
                                    owner = ProcessOwner(process.name, f'PID {process.name}', descriptor.name)
                                    matches[inode].setdefault(owner.pid, owner)
                    except OSError:
                        continue
        except OSError:
            pass
        return matches

    def describe(self, owner, inode, details):
        if not inode or not owner.fd:
            return owner
        process = self.proc / owner.pid
        descriptor = process / 'fd' / owner.fd
        target = f'socket:[{inode}]'
        if read_link(descriptor) != target:
            return owner
        if owner.pid not in details:
            executable = read_link(process / 'exe')
            try:
                name = (process / 'comm').read_text(encoding='utf-8', errors='replace').strip()
            except OSError:
                name = ''
            details[owner.pid] = name, executable
        name, executable = details[owner.pid]
        if read_link(descriptor) != target:
            return owner
        binary = Path(executable.removesuffix(' (deleted)')).name
        if name and len(name.encode()) >= 15 and binary.startswith(name):
            name = binary
        name = name or binary or owner.name
        return replace(owner, name=APP_NAMES.get(name, name), executable=executable)

    def resolve(self, rows):
        now = monotonic()
        missing = {(row.key, row.inode) for row in rows if not row.owners and row.inode}
        self.misses = {target: deadline for target, deadline in self.misses.items()
                       if target in missing and deadline > now}
        pending = missing - self.misses.keys()
        matches = self.find_socket_owners({inode for _, inode in pending})
        self.misses.update((target, now + INODE_RETRY_SECONDS) for target in pending if target[1] not in matches)

        resolved, history, details = [], {}, {}
        for row in rows:
            owners = row.owners
            source = row.owner_source
            if not owners and row.inode in matches:
                owners = tuple(sorted(matches[row.inode].values(), key=lambda owner: int(owner.pid)))
                source = 'proc'
            if owners:
                owners = tuple(self.describe(owner, row.inode, details) for owner in owners)
                row = replace(row, app=owners[0].name, pid=owners[0].pid, owners=owners, owner_source=source)
                if row.cookie:
                    history[row.key] = row
            elif row.cookie and (previous := self.previous.get(row.key)) is not None:
                if (previous.cookie == row.cookie and (not row.inode or row.inode == previous.inode)
                        and (row.uid is None or previous.uid is None or row.uid == previous.uid)):
                    row = replace(row, app=previous.app, pid=previous.pid, owners=previous.owners, owner_source='previous')
                    history[row.key] = previous
            resolved.append(row)
        self.previous = history
        return resolved
