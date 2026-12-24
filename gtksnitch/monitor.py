import logging
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from subprocess import SubprocessError
from threading import Event, Thread

from gi.repository import GLib

from .capture import ConnectionCapture
from .connection_privacy import local_account, visible_connections
from .dns_cache import ReverseDNS
from .live import (
    AsnLookup,
    GeoLookup,
    asn_database_path,
    database_path,
    read_connections,
)
from .processes import ProcessResolver
from .reference_data import (
    classify_host,
    domain_list_directory,
    file_stamp,
    matching_blocklists,
    refresh_domain_lists,
    update_reference_data,
)
from .service_attribution import DestinationAttribution
from .vpn_routes import VPNRoutes

LOGGER = logging.getLogger(__name__)


class SocketMonitor:
    def __init__(self, callback, host=None, *, firewall=None, include_shared=False):
        self.callback = callback
        self.host = host
        self.firewall = firewall
        self.include_shared = include_shared
        city, asn = database_path(), asn_database_path()
        self.reference_stamps = {'geo': file_stamp(city), 'networks': file_stamp(asn)}
        self.geo = GeoLookup(city)
        self.networks = AsnLookup(asn)
        self.damaged_stamps = {}
        self.domain_cache = {}
        self.reference_stop = Event()
        self.reference_thread = None
        self.reference_timer = GLib.timeout_add_seconds(3600, self.refresh_reference_data)
        self.refresh_reference_data()
        self.names = ReverseDNS()
        self.services = DestinationAttribution()
        self.process_resolver = ProcessResolver()
        self.connection_capture = None if host else ConnectionCapture()
        self.vpn_routes = None if host else VPNRoutes()
        self.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix='socket-monitor')
        self.pending = False
        self.closed = False
        self.timer = GLib.timeout_add(2000, self.poll)
        self.poll()

    def poll(self):
        if not self.pending:
            self.pending = True
            future = self.worker.submit(self.capture)
            future.add_done_callback(self.on_worker_done)
        return GLib.SOURCE_CONTINUE

    def refresh_reference_data(self):
        if self.reference_thread is None or not self.reference_thread.is_alive():
            # Stop asking once the file changes, in case the replacement cannot be read either.
            damaged = {target() for name, target in (('geo', database_path), ('networks', asn_database_path))
                       if name in self.damaged_stamps and self.damaged_stamps[name] == self.reference_stamps[name]}
            self.reference_thread = Thread(target=update_reference_data,
                                           args=(self.reference_stop, self.firewall, damaged),
                                           name='reference-data', daemon=True)
            self.reference_thread.start()
        return GLib.SOURCE_CONTINUE

    def repair_reference_data(self):
        """Download a database again the first time a lookup finds it damaged."""
        found = {name: self.reference_stamps[name] for name in ('geo', 'networks')
                 if getattr(self, name).damaged and name not in self.damaged_stamps}
        if found and not self.reference_thread.is_alive():
            self.damaged_stamps.update(found)
            self.refresh_reference_data()

    def capture(self):
        self.reload_reader('geo', GeoLookup, database_path())
        self.reload_reader('networks', AsnLookup, asn_database_path())
        lists = refresh_domain_lists(domain_list_directory(), self.domain_cache)
        bridge = getattr(self.firewall, 'opensnitch', None)
        rows = read_connections(self.geo, self.process_resolver, self.host, self.networks,
                                opensnitch=bridge, capture=self.connection_capture, include_shared=self.include_shared,
                                include_vpn_routes=True, vpn_routes=self.vpn_routes)
        return rows, self.geo.notice, lists

    def reload_reader(self, name, reader_type, target):
        stamp = file_stamp(target)
        if name in self.reference_stamps and stamp == self.reference_stamps[name]:
            return
        self.reference_stamps[name] = stamp
        current = getattr(self, name)
        candidate = reader_type(target)
        if candidate.reader is not None or current.reader is None:
            current.close()
            setattr(self, name, candidate)

    def on_worker_done(self, future):
        GLib.idle_add(self.on_main_thread, future)

    def on_main_thread(self, future):
        self.pending = False
        if self.closed:
            return GLib.SOURCE_REMOVE
        try:
            rows, notice, lists = future.result()
        except FileNotFoundError:
            self.callback(None, 'Install iproute2 to read live connections.')
        except OSError as error:
            self.callback(None, str(error) if self.host else 'Socket capture failed. Retrying…')
        except (SubprocessError, ValueError):
            self.callback(None, 'Socket capture failed. Retrying…')
        except Exception:
            # Without a callback, the window would keep showing old connections as live.
            LOGGER.exception('Socket capture failed')
            self.callback(None, 'Socket capture failed. Retrying…')
        else:
            self.repair_reference_data()
            enriched = []
            uid = os.getuid()
            if not self.include_shared:
                rows = visible_connections(rows, uid)
            for row in rows:
                if local_account(row, uid):
                    row, = self.names.enrich((row,))
                row = self.services.enrich(row)
                hostname = row.observed_host if row.observed_verdict else row.host
                matches = classify_host(hostname, lists) if not row.local else ()
                blocks = matching_blocklists(hostname, lists) if not row.local else ()
                enriched.append(replace(row, domain_matches=matches, blocklist_keys=blocks)
                                if matches or blocks else row)
            self.callback(enriched, notice)
        return GLib.SOURCE_REMOVE

    def close(self):
        self.closed = True
        self.reference_stop.set()
        GLib.source_remove(self.reference_timer)
        self.names.close()
        self.services.close()
        GLib.source_remove(self.timer)
        self.worker.shutdown(wait=True, cancel_futures=True)
        if self.connection_capture is not None:
            self.connection_capture.close()
        if self.vpn_routes is not None:
            self.vpn_routes.close()
        self.geo.close()
        self.networks.close()
