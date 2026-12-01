from collections import OrderedDict
from hashlib import blake2b
from ipaddress import ip_address
import os
from os.path import basename
from threading import Lock
from time import time

from .connection_modes import SILENT_RULE_MODES
from .connections import Connection, ProcessOwner, UNKNOWN_PROCESS
from .dns_cache import normalized_hostname
from .live import is_global
from .processes import APP_NAMES


BLOCKING_ACTIONS = ('deny', 'reject')
BLOCKED_ATTEMPT_LIFETIME = 300
MAX_BLOCKED_ROUTES = 256


def blocked_connection(event, now):
    if event.rule.action in BLOCKING_ACTIONS:
        return event_connection(event, now)


def silently_allowed_connection(event, now):
    if event.rule.action == 'allow' and silent_mode(event):
        return event_connection(event, now)


def silent_mode(event):
    if event.connection.user_id == os.getuid():
        return SILENT_RULE_MODES.get((event.rule.name, event.rule.action), '')
    return ''


def event_connection(event, now):
    action = event.rule.action
    timestamp = event.unixnano / 1_000_000_000
    if not now - BLOCKED_ATTEMPT_LIFETIME <= timestamp <= now + 5:
        return None
    connection = event.connection
    try:
        remote = ip_address(connection.dst_ip)
    except ValueError:
        return None
    remote = getattr(remote, 'ipv4_mapped', None) or remote
    protocol = connection.protocol.upper().removesuffix('6')
    if (remote.is_unspecified or not 0 <= connection.dst_port <= 65535
            or protocol not in ('TCP', 'UDP', 'UDPLITE', 'SCTP', 'DCCP', 'ICMP')):
        return None
    host = normalized_hostname(connection.dst_host)
    path = connection.process_path
    executable = (path if path.startswith('/') and path.isprintable() and len(path) <= 4096
                  and not path.endswith(' (deleted)') else '')
    app = basename(executable) or UNKNOWN_PROCESS
    mode = silent_mode(event)
    operator = getattr(event.rule, 'operator', None)
    blocklist = action in BLOCKING_ACTIONS and getattr(operator, 'type', '') == 'lists'
    if mode:
        app = APP_NAMES.get(app, app)
    pid = str(connection.process_id) if connection.process_id else ''
    identity = (executable or pid, connection.user_id, str(remote), connection.dst_port, protocol, host)
    if mode:
        identity += (mode,)
    key = blake2b(repr(identity).encode(), digest_size=16).hexdigest()
    try:
        source = ip_address(connection.src_ip)
    except ValueError:
        local_endpoint = ''
    else:
        local_endpoint = f'[{source}]:{connection.src_port}' if source.version == 6 else f'{source}:{connection.src_port}'
    return Connection(
        key=f'opensnitch-{"allowed" if action == "allow" else "blocked"}/{key}', app=app, host='', ip=str(remote),
        port=connection.dst_port, protocol=protocol, place=None, action='', time='',
        pid=pid, local_endpoint=local_endpoint, local=not is_global(remote), uid=connection.user_id,
        owners=(ProcessOwner(pid, app, executable=executable),) if executable else (),
        owner_source='opensnitch', last_seen=timestamp, observed_host=host,
        observed_verdict=action, observed_rule=event.rule.name[:256], observed_blocklist=blocklist, review_mode=mode,
    )


class RecentConnectionEvents:
    def __init__(self, convert):
        self.convert = convert
        self.lock = Lock()
        self.rows = OrderedDict()

    def record(self, events):
        now = time()
        with self.lock:
            for event in events:
                row = self.convert(event, now)
                if row is None:
                    continue
                previous = self.rows.get(row.key)
                if previous is None or previous.last_seen < row.last_seen:
                    self.rows[row.key] = row
                    self.rows.move_to_end(row.key)
            while len(self.rows) > MAX_BLOCKED_ROUTES:
                self.rows.popitem(last=False)

    def snapshot(self):
        cutoff = time() - BLOCKED_ATTEMPT_LIFETIME
        with self.lock:
            for key, row in tuple(self.rows.items()):
                if row.last_seen < cutoff:
                    del self.rows[key]
            return list(reversed(self.rows.values()))


class BlockedAttempts(RecentConnectionEvents):
    def __init__(self):
        super().__init__(blocked_connection)
