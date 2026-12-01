from dataclasses import asdict, dataclass, replace
from ipaddress import ip_address
import json
from math import isfinite

from .connections import Connection, Place
from .preferences import write_settings
from .route_trace import Hop, MAX_HOPS, Trace
from .traffic_store import current_boot_id, decode_row, encode_row, traffic_store_path


@dataclass(frozen=True)
class SavedTrace:
    connection: Connection
    trace: Trace
    on_map: bool


def trace_store_path():
    return traffic_store_path().with_name('traced-routes.json')


def decode_hops(hops):
    if not isinstance(hops, list) or len(hops) > MAX_HOPS:
        raise ValueError('Invalid saved hops')
    previous = 0
    for data in hops:
        number, address, milliseconds, location = (data[key] for key in ('number', 'address', 'milliseconds', 'place'))
        if type(number) is not int or not previous < number <= MAX_HOPS:
            raise ValueError('Invalid hop number')
        previous = number
        if address is not None:
            ip_address(address)
        if milliseconds is not None and (not isfinite(milliseconds) or milliseconds < 0):
            raise ValueError('Invalid hop latency')
        place = Place(**location) if location is not None else None
        if place is not None and not (-90 <= place.lat <= 90 and -180 <= place.lon <= 180):
            raise ValueError('Invalid hop location')
        yield Hop(number, address, milliseconds, place)


class TraceStore:
    def __init__(self, path=None, *, boot_id=None):
        self.path = trace_store_path() if path is None else path
        self.boot_prefix = f'boot/{current_boot_id() if boot_id is None else boot_id}/'

    def load(self):
        try:
            entries = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return {}
        saved = {}
        if isinstance(entries, list):
            for entry in entries:
                try:
                    connection = decode_row(entry['connection'], '')
                    key = connection.key.removeprefix(self.boot_prefix)
                    ip_address(connection.ip)
                    if not 0 < connection.last_seen or not isfinite(connection.last_seen):
                        continue
                    trace_data = entry['trace']
                    trace = Trace(tuple(decode_hops(trace_data['hops'])), trace_data['reached'] is True)
                except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
                    continue
                saved[key] = SavedTrace(replace(connection, key=key), trace,
                                        entry.get('on_map') is True and bool(trace.responding))
        return saved

    def save(self, saved):
        entries = []
        for report in saved.values():
            connection = encode_row(report.connection)
            # Kernel socket identifiers can be reused after reboot. Traffic history uses the same prefix.
            if not connection['key'].startswith('boot/'):
                connection['key'] = self.boot_prefix + connection['key']
            entries.append({'connection': connection, 'trace': asdict(report.trace), 'on_map': report.on_map})
        write_settings(self.path, entries)

    def clear(self):
        self.path.unlink(missing_ok=True)
