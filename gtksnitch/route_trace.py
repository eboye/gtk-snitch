from dataclasses import dataclass
from ipaddress import ip_address
import os
import re
import subprocess

from .connections import Place
from .live import GeoLookup, database_path, is_global


HOP_LINE = re.compile(r'^\s*(\d+)\s+(\S+)(.*)$')
ROUND_TRIP = re.compile(r'(\d+(?:\.\d+)?)\s+ms\b')
MAX_HOPS = 24


@dataclass(frozen=True)
class Hop:
    number: int
    address: str | None
    milliseconds: float | None
    place: Place | None


@dataclass(frozen=True)
class Trace:
    hops: tuple[Hop, ...]
    reached: bool

    @property
    def responding(self):
        return sum(hop.address is not None for hop in self.hops)

    @property
    def summary(self):
        responding = self.responding
        if not responding:
            return 'No hops replied.'
        replies = '1 hop replied.' if responding == 1 else f'{responding} hops replied.'
        ending = 'Destination replied.' if self.reached else 'Destination did not reply.'
        return f'{replies} {ending}'

    def waypoints(self, destination):
        """Return (place, hop number, gap) for each drawable leg's endpoint."""
        previous_number = 0
        previous_place = None
        for hop in self.hops:
            if hop.address == destination.ip:
                if destination.place or hop.place:
                    yield destination.place or hop.place, None, hop.number > previous_number + 1
                return
            if hop.place is None:
                continue
            gap = hop.number > previous_number + 1
            if previous_place and previous_place.lat == hop.place.lat and previous_place.lon == hop.place.lon:
                if not gap:
                    previous_number = hop.number
                continue
            yield hop.place, hop.number, gap
            previous_number, previous_place = hop.number, hop.place
        if destination.place:
            yield destination.place, None, True


def parse_trace(output, destination, locate):
    hops = {}
    for line in output.splitlines():
        match = HOP_LINE.match(line)
        if not match:
            continue
        ttl, address, details = match.groups()
        number = int(ttl)
        if not 1 <= number <= MAX_HOPS:
            continue
        if address == '*':
            hops.setdefault(number, Hop(number, None, None, None))
            continue
        try:
            address = ip_address(address)
        except ValueError:
            continue
        address = getattr(address, 'ipv4_mapped', None) or address
        latency = ROUND_TRIP.search(details)
        place = locate(str(address)) if is_global(address) else None
        hops[number] = Hop(number, str(address), float(latency[1]) if latency else None, place)
    destination = ip_address(destination)
    destination = getattr(destination, 'ipv4_mapped', None) or destination
    ordered = []
    for number in range(1, max(hops, default=0) + 1):
        hop = hops.get(number, Hop(number, None, None, None))
        ordered.append(hop)
        if hop.address == str(destination):
            return Trace(tuple(ordered), True)
    return Trace(tuple(ordered), False)


def read_trace(destination):
    address = str(ip_address(destination))
    command = ['traceroute', '-n', '-q', '1', '-N', '4', '-w', '1', '-m', str(MAX_HOPS), address]
    try:
        result = subprocess.run(command, capture_output=True, timeout=14,
                                env={**os.environ, 'LC_ALL': 'C'})
    except subprocess.TimeoutExpired as error:
        output = error.stdout or b''
    else:
        if result.returncode:
            raise OSError('traceroute could not send the probes')
        output = result.stdout
    return output.decode('utf-8', errors='replace')


def trace_route(destination, host=None):
    address = str(ip_address(destination))
    geo = GeoLookup(database_path())
    try:
        output = host.trace(address) if host else read_trace(address)
        return parse_trace(output, address, geo.locate)
    finally:
        geo.close()
