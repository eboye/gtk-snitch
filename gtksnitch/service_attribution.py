from collections import Counter, OrderedDict
from dataclasses import replace
from ipaddress import ip_address
from threading import Lock
from time import monotonic, time

from gi.repository import Gio, GLib

from .dns_cache import normalized_hostname
from .hostnames import normalized_host
from .live import parse_endpoint

FLATHUB_HOST = 'dl.flathub.org'
FLATHUB_CLIENTS = {'gnome-software', 'flatpak', 'flatpak-system-helper'}
ADDRESS_LIFETIME = 600
RETRY_DELAY = 60
EVENT_LIFETIME = 30
MAX_EVENTS = 4096


class RecentHostnameReports:
    """Keep short-lived contradictions from the daemon for this account only."""

    lifetime = 60

    def __init__(self, uid):
        self.uid = uid
        self.lock = Lock()
        self.names = OrderedDict()

    def record(self, report, *, timestamp=None):
        if (report.user_id != self.uid or report.dst_port == 53
                or report.protocol.lower().removesuffix('6') not in ('tcp', 'udp')):
            return
        if not (host := normalized_host(report.dst_host)):
            return
        try:
            address = ip_address(report.dst_ip)
        except ValueError:
            return
        address = str(getattr(address, 'ipv4_mapped', None) or address)
        now = time()
        observed = now if timestamp is None else timestamp
        if not now - self.lifetime <= observed <= now + 5:
            return
        deadline = min(now, observed) + self.lifetime
        with self.lock:
            reports = self.names.setdefault(address, OrderedDict())
            reports[host] = max(deadline, reports.get(host, 0))
            reports.move_to_end(host)
            if len(reports) > 8:
                reports.popitem(last=False)
            self.names.move_to_end(address)
            if len(self.names) > MAX_EVENTS:
                self.names.popitem(last=False)

    def assess(self, prompt):
        if prompt.port == 53:
            return prompt
        address = ip_address(prompt.address)
        now = time()
        with self.lock:
            reports = self.names.get(str(getattr(address, 'ipv4_mapped', None) or address), {})
            names = {host for host, deadline in reports.items() if deadline > now}
        names.update(prompt.hostname_candidates)
        if host := normalized_host(prompt.hostname):
            names.add(host)
        if len(names) < 2:
            return prompt
        return replace(prompt, hostname_candidates=tuple(sorted(names)[:8]))


class ObservedDestinations:
    def __init__(self):
        self.lock = Lock()
        self.events = OrderedDict()
        self.live = {}

    def record(self, events):
        now = time()
        with self.lock:
            for event in events:
                connection = event.connection
                timestamp = event.unixnano / 1_000_000_000 if event.unixnano else now
                host = normalized_hostname(connection.dst_host) if connection.dst_host else ''
                protocol = connection.protocol.upper().removesuffix('6')
                # Port-53 reports can name the DNS question rather than the resolver.
                if (not host or connection.dst_port == 53 or not now - EVENT_LIFETIME <= timestamp <= now + 5
                        or protocol not in ('TCP', 'UDP') or not connection.process_id
                        or not connection.dst_port or not connection.src_port):
                    continue
                try:
                    source = ip_address(connection.src_ip)
                    peer = ip_address(connection.dst_ip)
                except ValueError:
                    continue
                local = getattr(source, 'ipv4_mapped', None) or source
                remote = getattr(peer, 'ipv4_mapped', None) or peer
                key = (protocol, str(local), connection.src_port, str(remote), connection.dst_port,
                       str(connection.process_id), connection.user_id)
                reports = self.events.setdefault(key, {})
                reports[host] = max(timestamp, reports.get(host, 0))
                if len(reports) > 2:
                    del reports[min(reports, key=reports.get)]
                self.events.move_to_end(key)
                while len(self.events) > MAX_EVENTS:
                    self.events.popitem(last=False)

    def enrich(self, rows):
        now = time()
        live = {}
        result = []
        with self.lock:
            matches = [(row, self.report_keys(row) if self.events else ()) for row in rows]
            counts = Counter(key for _, keys in matches for key in keys)
            # The daemon reports the tuple and PID, but no kernel socket identity.
            for key, count in counts.items():
                if count > 1:
                    del self.events[key]
            for row, keys in matches:
                if row.local or row.uid is None:
                    result.append(row)
                    continue
                identity = row.uid, row.key
                names = self.reported_names(keys, now, consume=bool(row.cookie or row.inode))
                names.update(self.live.get(identity, ()))
                if names and (row.cookie or row.inode):
                    # Two distinct names are enough to retain a conflict until the socket closes.
                    live[identity] = tuple(names)[:2]
                host = next(iter(names)) if len(names) == 1 else ''
                result.append(replace(row, observed_host=host) if host else row)
            self.live = live
            for key, reports in tuple(self.events.items()):
                if max(reports.values()) < now - EVENT_LIFETIME:
                    del self.events[key]
        return result

    def report_keys(self, row):
        if row.local or row.uid is None or not row.local_endpoint:
            return ()
        try:
            address, port = parse_endpoint(row.local_endpoint)
        except ValueError:
            return ()
        prefix = (row.protocol, str(address), port, row.ip, row.port)
        pids = {owner.pid for owner in row.owners if owner.pid}
        if row.pid:
            pids.add(row.pid)
        return tuple(key for pid in pids if (key := (*prefix, pid, row.uid)) in self.events)

    def reported_names(self, keys, now, *, consume):
        names = set()
        for key in keys:
            if reports := self.events.get(key):
                names.update(name for name, timestamp in reports.items() if timestamp >= now - EVENT_LIFETIME)
                if consume:
                    del self.events[key]
        return names


class DestinationAttribution:
    def __init__(self):
        self.resolver = Gio.Resolver.get_default()
        self.cancellable = Gio.Cancellable.new()
        self.addresses = frozenset()
        self.expires_at = 0
        self.pending = False

    def enrich(self, connection):
        if connection.observed_host:
            host = connection.observed_host
            service = 'Flathub' if host == 'flathub.org' or host.endswith('.flathub.org') else host
            return replace(connection, service=service, service_host=host)
        if (connection.observed_verdict or connection.local or connection.protocol != 'TCP' or connection.port != 443
                or connection.process_names.isdisjoint(FLATHUB_CLIENTS)):
            return connection
        host = connection.host.casefold().rstrip('.')
        if host and host != 'flathub.org' and not host.endswith(('.flathub.org', '.fastly.net', '.fastly.com')):
            return connection
        if monotonic() < self.expires_at:
            if connection.ip in self.addresses:
                return replace(connection, service='Flathub', service_host=FLATHUB_HOST)
        elif not self.pending and not self.cancellable.is_cancelled():
            self.pending = True
            self.resolver.lookup_by_name_async(FLATHUB_HOST, self.cancellable, self.finished)
        return connection

    def finished(self, resolver, result):
        self.pending = False
        try:
            self.addresses = frozenset(address.to_string() for address in resolver.lookup_by_name_finish(result))
        except GLib.Error:
            self.addresses = frozenset()
        self.expires_at = monotonic() + (ADDRESS_LIFETIME if self.addresses else RETRY_DELAY)

    def close(self):
        self.cancellable.cancel()
