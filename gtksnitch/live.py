import os
import re
import subprocess
from dataclasses import dataclass, replace
from functools import lru_cache
from ipaddress import collapse_addresses, ip_address
from pathlib import Path

from .connection_privacy import EndpointSharing, local_account, visible_connections
from .connections import UNKNOWN_PROCESS, Connection, Place
from .processes import OWNER, ProcessResolver, process_owners, read_link, socket_unit

SOCKET_STATES = {
    'ESTAB': 'Connected', 'SYN-SENT': 'Connecting', 'SYN-RECV': 'Connecting',
    'CLOSE-WAIT': 'Closing', 'FIN-WAIT-1': 'Closing', 'FIN-WAIT-2': 'Closing',
    'LAST-ACK': 'Closing', 'CLOSING': 'Closing',
}
HANDSHAKE_DIRECTIONS = {'SYN-SENT': 'outgoing', 'SYN-RECV': 'incoming'}
SOCKET_COOKIE = re.compile(r'\bsk:([0-9a-fA-F]+)\b')
COUNTERS = re.compile(r'\b(ino|bytes_sent|bytes_received):(\d+)\b')
SOCKET_USERS = re.compile(rf'users:\({OWNER.pattern}(?:,{OWNER.pattern})*\)\s+')
SOCKET_DETAILS = re.compile(r'(?:timer:\([^)]*\)\s+)?(?:uid:(\d+)\s+)?ino:(\d+)\s+sk:[0-9a-fA-F]+(?:\s|$)')
CGROUP = re.compile(r'(?:^|\s)cgroup:(\S+)')


HIDDEN_CONNECTION = Connection('hidden-connections', 'Hidden Connections', 'Hidden Connections', '0.0.0.0', 0,
                               '', None, '', '', local=True)


def database_path():
    option = os.environ.get('GTK_SNITCH_GEOIP_DATABASE')
    if option:
        return Path(option).expanduser()
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    return data / 'gtksnitch' / 'dbip-city-lite.mmdb'


def asn_database_path():
    option = os.environ.get('GTK_SNITCH_ASN_DATABASE')
    if option:
        return Path(option).expanduser()
    data = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local/share')
    return data / 'gtksnitch' / 'dbip-asn-lite.mmdb'


def is_global(address):
    return address.is_global and not (
        address.is_multicast or address.is_reserved or getattr(address, 'is_site_local', False)
    )


def networks_for_asn(asn):
    networks = {4: [], 6: []}
    try:
        import maxminddb

        with maxminddb.open_database(asn_database_path()) as database:
            for network, record in database:
                if (record and record.get('autonomous_system_number') == asn
                        and network.prefixlen and is_global(network.network_address)
                        and is_global(network.broadcast_address)):
                    networks[network.version].append(network)
    except (ImportError, OSError, ValueError, RuntimeError) as error:
        raise ValueError('Install a readable offline ASN database to block company networks.') from error
    return tuple(str(network) for family in networks.values() for network in collapse_addresses(family))


def parse_endpoint(value):
    address, _, port = value.rpartition(':')
    address = ip_address(address.strip('[]').split('%', 1)[0])
    return getattr(address, 'ipv4_mapped', None) or address, int(port)


def format_endpoint(address, port):
    return f'[{address}]:{port}' if address.version == 6 else f'{address}:{port}'


def parse_sockets(output, *, include_unconnected=False, protocol=None):
    results = []
    for line in output.splitlines():
        # ss omits the Netid column when only one transport is selected.
        if protocol is not None:
            line = f'{protocol} {line}'
        parts = line.split(maxsplit=6)
        if len(parts) < 6:
            continue
        transport, state, _, _, source, remote = parts[:6]
        transport = transport.removesuffix('6').upper()
        peerless = include_unconnected and transport == 'UDP' and state == 'UNCONN'
        if transport not in ('TCP', 'UDP') or (not peerless and state not in SOCKET_STATES):
            continue
        address, port = None, 0
        if not peerless:
            try:
                address, port = parse_endpoint(remote)
            except ValueError:
                continue
            if address.is_unspecified:
                continue

        info = parts[6] if len(parts) == 7 else ''
        # In extended ss output the kernel UID is printed before inode and
        # cookie. Ignore text inside the process or cgroup fields.
        details = info
        if info.startswith('users:('):
            users = SOCKET_USERS.match(info)
            details = info[users.end():] if users else ''
        owner_fields = SOCKET_DETAILS.match(details)
        uid = (int(owner_fields[1]) if owner_fields[1] else 0) if owner_fields and int(owner_fields[2]) else None
        fields = dict(COUNTERS.findall(info))
        cookie_match = SOCKET_COOKIE.search(info)
        cookie = cookie_match[1] if cookie_match and int(cookie_match[1], 16) else ''
        kernel_id = cookie or fields.get('ino', '')
        group = CGROUP.search(info)
        cgroup = group[1] if group else ''
        unit = socket_unit(cgroup)
        owners = process_owners(info)
        app, pid = (owners[0].name, owners[0].pid) if owners else (unit or UNKNOWN_PROCESS, '')
        sent, received = fields.get('bytes_sent'), fields.get('bytes_received')
        results.append(Connection(
            key=f'{transport}/{source}/{remote}/{kernel_id}', app=app, host='', ip=str(address) if address else '',
            port=port, protocol=transport, place=None, action='', time='',
            state=SOCKET_STATES.get(state, ''), pid=pid, local_endpoint=source,
            sent=int(sent) if sent is not None else None,
            received=int(received) if received is not None else None,
            local=address is None or not is_global(address), inode=int(fields.get('ino', 0)), cookie=cookie,
            uid=uid, cgroup=cgroup, owners=owners,
            owner_source='ss' if owners else 'cgroup' if unit else '',
            direction=HANDSHAKE_DIRECTIONS.get(state, 'unknown') if transport == 'TCP' else 'unknown',
        ))
    return results


def counter_delta(before, after):
    return None if before is None or after is None else max(0, after - before)


def traffic_deltas(previous, current, *, measure_snapshots=True):
    by_key = {row.key: row for row in previous}
    deltas = {}
    for row in current:
        if row.interval_sent is not None or row.interval_received is not None:
            deltas[row.key] = row.interval_sent or 0, row.interval_received or 0
            continue
        prior = by_key.get(row.key)
        if (not measure_snapshots or not prior or prior.last_seen or row.last_seen
                or prior.counter_identity != row.counter_identity
                or row.protocol not in ('TCP', 'UDP')):
            continue
        send_change = counter_delta(prior.sent, row.sent)
        receive_change = counter_delta(prior.received, row.received)
        if send_change is not None or receive_change is not None:
            deltas[row.key] = send_change or 0, receive_change or 0
    return deltas


def sum_traffic(deltas):
    sent = received = 0
    measured = False
    for upload, download in deltas:
        sent += upload
        received += download
        measured = True
    return (sent, received) if measured else None


def traffic_delta(previous, current):
    return sum_traffic(traffic_deltas(previous, current).values())


@dataclass(frozen=True)
class TrafficBucket:
    rows: tuple[Connection, ...]
    deltas: dict[str, tuple[int, int]]
    activity: dict[str, tuple[int, int]]
    sampled_at: int
    started_at: float = 0
    ended_at: float = 0
    events: tuple[Connection, ...] = ()
    archived: bool = False
    resolution_seconds: int = 0

    @classmethod
    def capture(cls, previous, current, activity, sampled_at, *, started_at=0, ended_at=0, measure=True):
        deltas = traffic_deltas(previous, current, measure_snapshots=measure)
        rows = tuple(row for row in current if row.key in deltas)
        activity = dict(activity)
        for row in rows:
            if row.captured_at:
                up, down = deltas[row.key]
                activity[row.key] = (sampled_at + int(up > 0), sampled_at + int(down > 0))
        prior = {row.key: row for row in previous}
        events = []
        for row in current:
            earlier = prior.get(row.key)
            if row.observed_verdict or row.captured_at:
                if earlier is None or row.last_seen > earlier.last_seen or row.captured_at > earlier.captured_at:
                    events.append(row)
            elif not row.last_seen and (earlier is None or earlier.state == 'Connecting' and row.state == 'Connected'):
                events.append(row)
        return cls(rows, deltas, activity, sampled_at, started_at, ended_at, tuple(events))

    def totals(self, filters, from_now=None, *, traced_keys=(), review_keys=()):
        rows = self.rows if from_now is None else from_now.apply(self.rows)
        matches = filters.apply(rows, self.activity, self.sampled_at, traced_keys=traced_keys, review_keys=review_keys)
        return sum_traffic(self.deltas[row.key] for row in matches)

    def with_hidden(self, keys):
        if not keys:
            return self
        deltas = {key: counts for key, counts in self.deltas.items() if key not in keys}
        activity = {key: times for key, times in self.activity.items() if key not in keys}
        rows = tuple(row for row in self.rows if row.key not in keys)
        if counts := sum_traffic(value for key, value in self.deltas.items() if key in keys):
            rows += (replace(HIDDEN_CONNECTION, first_seen_at=self.sampled_at),)
            deltas[HIDDEN_CONNECTION.key] = counts
            activity[HIDDEN_CONNECTION.key] = tuple(self.sampled_at + int(count > 0) for count in counts)
        return replace(self, rows=rows, deltas=deltas, activity=activity,
                       events=tuple(row for row in self.events if row.key not in keys))

    def for_local_accounts(self, uid):
        rows = tuple(row for row in self.rows if row.key == HIDDEN_CONNECTION.key or local_account(row, uid))
        events = tuple(row for row in self.events if local_account(row, uid))
        recent = {row.key for row in rows + events}
        return replace(self, rows=rows, events=events,
                       deltas={key: count for key, count in self.deltas.items() if key in recent},
                       activity={key: times for key, times in self.activity.items() if key in recent})


def read_record(reader, address):
    """Return an address's record, or None if that part of the database is damaged."""
    try:
        record = reader.get(address)
    except Exception:  # noqa: BLE001 - damaged data makes the reader raise many unrelated error types.
        return None
    return {} if record is None else record if isinstance(record, dict) else None


def record_place(record):
    """Return a record's place, or None without coordinates. Raise ValueError if its fields have the wrong types."""
    location, city, country = (record.get(key) or {} for key in ('location', 'city', 'country'))
    if not all(isinstance(value, dict) for value in (location, city, country)):
        raise ValueError('The GeoIP record is damaged.')
    names = city.get('names') or {}
    lat, lon = location.get('latitude'), location.get('longitude')
    name, code = names.get('en', '') if isinstance(names, dict) else None, country.get('iso_code', '')
    if (not isinstance(name, str) or not isinstance(code, str)
            or not all(value is None or type(value) in (int, float) for value in (lat, lon))):
        raise ValueError('The GeoIP record is damaged.')
    if lat is None or lon is None or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return Place(name, code, lat, lon)


class GeoLookup:
    def __init__(self, path):
        self.reader = None
        self.damaged = False
        self.notice = ''
        if not path.is_file():
            self.notice = 'Install the offline GeoIP database to map public destinations.'
            return
        try:
            import maxminddb
        except ImportError:
            self.notice = 'Install the MaxMind DB reader to map public destinations.'
            return
        try:
            self.reader = maxminddb.open_database(path)
        except (OSError, ValueError, maxminddb.InvalidDatabaseError):
            self.notice = 'The offline GeoIP database could not be opened.'

    @lru_cache(maxsize=8192)
    def locate(self, address):
        if self.reader is None:
            return None
        record = read_record(self.reader, address)
        if record is not None:
            try:
                return record_place(record)
            except ValueError:
                pass
        self.damaged = True
        self.notice = 'The offline GeoIP database is damaged. Some destinations are missing from the map.'
        return None

    def close(self):
        self.locate.cache_clear()
        if self.reader is not None:
            self.reader.close()
            self.reader = None


class AsnLookup:
    def __init__(self, path):
        self.reader = None
        self.damaged = False
        try:
            import maxminddb

            self.reader = maxminddb.open_database(path)
        except (ImportError, OSError, ValueError, RuntimeError):
            pass

    @lru_cache(maxsize=8192)
    def network(self, address):
        if self.reader is None:
            return None, ''
        record = read_record(self.reader, address)
        if record is None:
            self.damaged = True
            return None, ''
        number = record.get('autonomous_system_number')
        organization = record.get('autonomous_system_organization')
        return number if type(number) is int else None, organization if isinstance(organization, str) else ''

    def close(self):
        self.network.cache_clear()
        if self.reader is not None:
            self.reader.close()
            self.reader = None


def read_sockets(process_resolver, *, include_unconnected=False):
    result = subprocess.run(
        ['ss', '-HantupieO' if include_unconnected else '-HntupieO'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        timeout=4, env={**os.environ, 'LC_ALL': 'C'},
    )
    return process_resolver.resolve(parse_sockets(
        result.stdout.decode('utf-8', errors='replace'), include_unconnected=include_unconnected,
    ))


def inet_socket_identity(protocol, local, remote, pid, uid, *, proc=Path('/proc'), timeout=None):
    """Return a unique matching socket's inode and cookie, within a lookup limit of 0.5 seconds."""
    local_ip, local_port = local
    remote_ip, remote_port = remote
    if protocol not in ('tcp', 'udp') or not (
        0 < pid < 2**31 and 0 < local_port <= 65535 and 0 < remote_port <= 65535
    ):
        return None
    timeout = 0.5 if timeout is None else min(0.5, timeout)
    if timeout <= 0:
        return None
    udp = protocol == 'udp'
    transport = protocol.upper()
    try:
        source, peer = ip_address(local_ip), ip_address(remote_ip)
        if any(address.is_unspecified or getattr(address, 'scope_id', None) for address in (source, peer)):
            return None
        source = getattr(source, 'ipv4_mapped', None) or source
        peer = getattr(peer, 'ipv4_mapped', None) or peer
        # An unconnected UDP socket with the same local binding can send to any peer.
        scope = f'sport = :{local_port}' if udp else f'( sport = :{local_port} and dport = :{remote_port} )'
        result = subprocess.run(
            ['ss', '-HnaupeO' if udp else '-HntpeO', scope],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
            timeout=timeout, env={**os.environ, 'LC_ALL': 'C'},
        )
        rows = []
        listing = result.stdout.decode('utf-8', errors='replace')
        for row in parse_sockets(listing, include_unconnected=udp, protocol=transport):
            if not udp and (row.port != remote_port or row.ip != str(peer)):
                continue
            if udp and row.local_endpoint == f'*:{local_port}':
                return None
            address, port = parse_endpoint(row.local_endpoint)
            if port == local_port and (address == source or udp and address.is_unspecified):
                rows.append(row)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if len(rows) != 1:
        return None
    row, = rows
    if (row.ip != str(peer) or row.port != remote_port or row.uid != uid
            or not row.inode or not row.cookie or row.direction == 'incoming' or len(row.owners) != 1):
        return None
    owner, = row.owners
    if (owner.pid == str(pid) and owner.fd
            and read_link(proc / str(pid) / 'fd' / owner.fd) == f'socket:[{row.inode}]'):
        return row.inode, row.cookie
    return None


def read_connections(geo, process_resolver=None, host=None, networks=None, *, opensnitch=None, capture=None,
                     include_shared=False, include_vpn_routes=False, vpn_routes=None):
    if host:
        if include_vpn_routes:
            rows = host.snapshot(include_shared=include_shared, include_vpn_routes=True)
        else:
            rows = host.snapshot(include_shared=True) if include_shared else host.snapshot()
    else:
        read = capture.read if capture is not None else read_sockets
        rows = read(process_resolver or ProcessResolver())
    if host is None and opensnitch is not None:
        rows = opensnitch.destinations.enrich(rows)
        rows.extend(opensnitch.blocked_attempts.snapshot())
        rows.extend(opensnitch.allowed_reviews.snapshot())
    uid = os.getuid()
    if host is None:
        rows = visible_connections(rows, uid, shared_by=EndpointSharing().allows if include_shared else None)
        if vpn_routes is not None:
            rows = vpn_routes.enrich(rows)
    elif not include_shared:
        rows = visible_connections(rows, uid)
    resolved = []
    for row in rows:
        if row.vpn_exit_ip:
            row = replace(row, vpn_exit=geo.locate(row.vpn_exit_ip))
        if not row.local:
            asn, organization = networks.network(row.ip) if networks is not None else (None, '')
            row = replace(row, place=geo.locate(row.ip), asn=asn, organization=organization)
        resolved.append(row)
    return resolved
