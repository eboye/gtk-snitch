from ipaddress import ip_address
from threading import Thread
from urllib.request import urlopen

import gi
from gi.repository import Gio, GLib

from .connections import Place
from .live import GeoLookup, database_path, is_global
from .vpn_routes import PUBLIC_IP_ENDPOINT


def ip_origin(*, with_address=False):
    place, address = public_ip_location()
    return (place, address) if with_address else place


def public_ip_location():
    geo = GeoLookup(database_path())
    try:
        if geo.reader is None:
            return None, ''
        with urlopen(PUBLIC_IP_ENDPOINT, timeout=5) as response:
            public_ip = ip_address(response.read(64).decode('ascii').strip())
        if not is_global(public_ip):
            return None, ''
        return geo.locate(str(public_ip)), str(public_ip)
    except (OSError, ValueError, RuntimeError):
        return None, ''
    finally:
        geo.close()


class DeviceLocation:
    def __init__(self, callback):
        self.callback = callback
        self.cancellable = Gio.Cancellable.new()
        self.portal = None
        self.signal_id = 0
        self.timeout_id = 0
        self.closed = False
        self.using_ip = False
        self.fallback_address = ''

    def start(self, window):
        try:
            gi.require_version('Xdp', '1.0')
            from gi.repository import Xdp

            self.portal = Xdp.Portal.initable_new()
        except (AttributeError, ImportError, ValueError, GLib.Error):
            self.use_ip()
            return
        if self.portal is None:
            self.use_ip()
            return

        try:
            gi.require_version('XdpGtk4', '1.0')
            from gi.repository import XdpGtk4

            parent = XdpGtk4.parent_new_gtk(window)
        except (ImportError, ValueError):
            parent = None

        self.signal_id = self.portal.connect('location-updated', self.on_location)
        self.timeout_id = GLib.timeout_add_seconds(15, self.on_timeout)
        self.portal.location_monitor_start(
            parent, 0, 0, Xdp.LocationAccuracy.CITY, Xdp.LocationMonitorFlags.NONE,
            self.cancellable, self.on_started,
        )

    def on_started(self, portal, result):
        try:
            started = portal.location_monitor_start_finish(result)
        except GLib.Error:
            started = False
        if not started and not self.closed and not self.using_ip:
            self.use_ip()

    def on_location(self, _portal, lat, lon, *_details):
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            self.finish(Place('This device', '', lat, lon), 'desktop')

    def on_timeout(self):
        self.timeout_id = 0
        self.use_ip()
        return GLib.SOURCE_REMOVE

    def stop_portal(self):
        if self.timeout_id:
            GLib.source_remove(self.timeout_id)
            self.timeout_id = 0
        if self.portal is not None:
            self.portal.disconnect(self.signal_id)
            self.portal.location_monitor_stop()
            self.cancellable.cancel()
            self.portal = None

    def use_ip(self):
        if self.closed or self.using_ip:
            return
        self.using_ip = True
        self.stop_portal()
        Thread(target=self.lookup_ip, name='device-ip-location', daemon=True).start()

    def lookup_ip(self):
        place, self.fallback_address = ip_origin(with_address=True)
        origin = Place('This device', '', place.lat, place.lon) if place else None
        GLib.idle_add(self.finish, origin, 'ip')

    def finish(self, place, source):
        if not self.closed:
            self.close()
            self.callback(place, source)
        return GLib.SOURCE_REMOVE

    def close(self):
        self.closed = True
        self.stop_portal()
