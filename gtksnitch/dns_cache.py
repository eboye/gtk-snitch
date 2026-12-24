from collections import OrderedDict
from dataclasses import replace
import json
import os
from pathlib import Path
import re
from time import time

from gi.repository import Gio, GLib

from .preferences import write_settings


MAX_ENTRIES = 8192
MAX_PENDING = 8
NAME_LIFETIME = 24 * 60 * 60
MISS_LIFETIME = 15 * 60
RETRY_DELAYS = 15, 30, 60, 120
HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def normalized_hostname(value):
    try:
        value = value.rstrip('.').encode('idna').decode('ascii').casefold()
    except UnicodeError:
        return ''
    labels = value.split('.')
    if (len(value) <= 253 and len(labels) >= 2 and not labels[-1].isdigit()
            and all(HOST_LABEL.fullmatch(label) for label in labels)):
        return value
    return ''


def cache_path():
    root = Path(os.environ.get('XDG_CACHE_HOME') or Path.home() / '.cache')
    return root / 'gtksnitch' / 'reverse-dns.json'


class ReverseDNS:
    def __init__(self, path=None):
        self.path = path if path is not None else cache_path()
        self.resolver = Gio.Resolver.get_default()
        self.cancellable = Gio.Cancellable.new()
        self.pending = set()
        self.records = self.load()
        self.retries = {}
        self.save_source = 0
        self.closed = False

    def load(self):
        try:
            values = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return OrderedDict()
        records = OrderedDict()
        now = time()
        if isinstance(values, dict):
            for address, record in list(values.items())[-MAX_ENTRIES:]:
                if isinstance(record, list) and len(record) == 2:
                    name, expiry = record
                    if (isinstance(name, str) and (not name or name.isprintable()) and len(name) <= 253
                            and type(expiry) in (int, float) and now < expiry <= now + NAME_LIFETIME):
                        records[address] = name, expiry
        return records

    def enrich(self, rows):
        result = []
        for row in rows:
            name = self.lookup(row.ip) if not row.observed_verdict and not row.local and not row.host else ''
            result.append(replace(row, host=name) if name else row)
        return result

    def lookup(self, address):
        record = self.records.get(address)
        if record is not None and record[1] > time():
            self.records.move_to_end(address)
            return record[0]
        if (not self.closed and address not in self.pending and len(self.pending) < MAX_PENDING
                and self.retries.get(address, (0, 0))[1] <= time()):
            inet = Gio.InetAddress.new_from_string(address)
            if inet is not None:
                self.pending.add(address)
                self.resolver.lookup_by_address_async(inet, self.cancellable, self.finished, address)
        return ''

    def finished(self, resolver, result, address):
        self.pending.discard(address)
        if self.closed:
            return
        try:
            name = (resolver.lookup_by_address_finish(result) or '').rstrip('.')
        except GLib.Error as error:
            if not error.matches(Gio.resolver_error_quark(), Gio.ResolverError.NOT_FOUND):
                # The resolver gave no answer, so this says nothing about whether the address has a name.
                self.retry_later(address)
                return
            name = ''
        self.retries.pop(address, None)
        if name == address or not name.isprintable() or len(name) > 253:
            name = ''
        self.records[address] = name, time() + (NAME_LIFETIME if name else MISS_LIFETIME)
        self.records.move_to_end(address)
        while len(self.records) > MAX_ENTRIES:
            self.records.popitem(last=False)
        if not self.save_source:
            self.save_source = GLib.timeout_add_seconds(1, self.save)

    def retry_later(self, address):
        failures, _ = self.retries.pop(address, (0, 0))
        self.retries[address] = failures + 1, time() + RETRY_DELAYS[min(failures, len(RETRY_DELAYS) - 1)]
        if len(self.retries) > MAX_ENTRIES:
            del self.retries[next(iter(self.retries))]

    def save(self):
        self.save_source = 0
        try:
            write_settings(self.path, self.records)
        except OSError:
            pass
        return GLib.SOURCE_REMOVE

    def close(self):
        self.closed = True
        self.cancellable.cancel()
        if self.save_source:
            GLib.source_remove(self.save_source)
            self.save()
