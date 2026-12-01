from base64 import b64decode, b64encode
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from functools import lru_cache
from html.parser import HTMLParser
from http.client import HTTPSConnection, HTTPException
from ipaddress import ip_address
import json
import socket
import ssl
from threading import Event, Lock
from time import monotonic, time
from urllib.parse import urljoin, urlsplit

import gi
from gi.repository import Gio, GLib

from .dns_cache import cache_path, normalized_hostname
from .preferences import DEFAULT_FAVICON_CACHE_BYTES, FAVICON_CACHE_MAX_BYTES, write_settings

try:
    gi.require_version('Gly', '2')
    gi.require_version('GlyGtk4', '2')
    from gi.repository import Gly, GlyGtk4
except (ImportError, ValueError):
    Gly = GlyGtk4 = None


MAX_IMAGE_BYTES = 192 * 1024
MAX_HTML_BYTES = 64 * 1024
MAX_PNG_BYTES = 8 * 1024
MAX_PENDING = 16
MAX_EVICTION_RETRIES = 256
IMAGE_LIFETIME = 7 * 24 * 60 * 60
MISS_LIFETIME = 60 * 60
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'


class FaviconLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.icons = []

    def handle_starttag(self, tag, attributes):
        if tag != 'link':
            return
        fields = dict(attributes)
        rel = (fields.get('rel') or '').lower().split()
        href = fields.get('href')
        if href and ('icon' in rel or 'apple-touch-icon' in rel):
            self.icons.append(href)


class FaviconRequest:
    def __init__(self):
        self.cancelled = Event()
        self.lock = Lock()
        self.peer = None

    def attach(self, peer):
        with self.lock:
            if self.cancelled.is_set():
                raise OSError('Favicon request cancelled')
            self.peer = peer

    def wrap(self, peer, context, host):
        with self.lock:
            if self.cancelled.is_set():
                raise OSError('Favicon request cancelled')
            self.peer = context.wrap_socket(peer, server_hostname=host, do_handshake_on_connect=False)
            return self.peer

    def cancel(self):
        with self.lock:
            self.cancelled.set()
            if self.peer is not None:
                try:
                    self.peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.peer.close()
                self.peer = None


def icon_path(host, path, target):
    try:
        url = urlsplit(urljoin(f'https://{host}{path}', target))
        if (url.scheme != 'https' or url.hostname != host or url.port not in (None, 443)
                or url.username is not None or url.password is not None):
            return None
    except ValueError:
        return None
    resource = url.path or '/'
    return f'{resource}?{url.query}' if url.query else resource


@lru_cache(maxsize=1)
def tls_context():
    return ssl.create_default_context()


def get_https(host, address, path, limit, deadline, request, *, partial=False):
    # Use the public peer already present in the socket capture, with the hostname for TLS.
    for _ in range(3):
        timeout = min(3, deadline - monotonic())
        if timeout <= 0 or request.cancelled.is_set():
            break
        context = tls_context()
        try:
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            with (closing(HTTPSConnection(host, context=context, timeout=timeout)) as client,
                  socket.socket(family, socket.SOCK_STREAM) as peer):
                peer.settimeout(timeout)
                request.attach(peer)
                peer.connect((address, 443))
                client.sock = request.wrap(peer, context, host)
                client.sock.do_handshake()
                client.request('GET', path, headers={'Connection': 'close', 'User-Agent': 'GTKSnitch'})
                with closing(client.getresponse()) as response:
                    if response.status in (301, 302, 303, 307, 308):
                        target = response.getheader('Location')
                        redirect = icon_path(host, path, target) if target else None
                        if redirect is None or redirect == path:
                            break
                        path = redirect
                        continue
                    if response.status != 200:
                        break
                    body = bytearray()
                    while len(body) <= limit and monotonic() < deadline:
                        chunk = response.read1(min(8192, limit + 1 - len(body)))
                        if not chunk:
                            return bytes(body), path
                        body.extend(chunk)
                    if partial and len(body) > limit:
                        return bytes(body[:limit]), path
                    break
        except (OSError, HTTPException, ValueError):
            break
    return None, path


def decode_icon(data):
    if not data or Gly is None:
        return None
    try:
        image = Gly.Loader.new_for_bytes(GLib.Bytes.new(data)).load()
        if not (0 < image.get_width() <= 2048 and 0 < image.get_height() <= 2048):
            return None
        scale = Gly.FrameRequest.new()
        scale.set_scale(32, 32)
        texture = GlyGtk4.frame_get_texture(image.get_specific_frame(scale))
        if not (0 < texture.get_width() <= 32 and 0 < texture.get_height() <= 32):
            return None
        png = texture.save_to_png_bytes().get_data()
        return png if len(png) <= MAX_PNG_BYTES else None
    except GLib.Error:
        return None


def fetch_favicon(host, address, request=None):
    if request is None:
        request = FaviconRequest()
    host = normalized_hostname(host)
    try:
        ip = ip_address(address)
    except ValueError:
        return None
    ip = getattr(ip, 'ipv4_mapped', None) or ip
    if not host or not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, 'is_site_local', False):
        return None
    deadline = monotonic() + 8
    data, _ = get_https(host, str(ip), '/favicon.ico', MAX_IMAGE_BYTES, deadline, request)
    if icon := decode_icon(data):
        return icon
    html, path = get_https(host, str(ip), '/', MAX_HTML_BYTES, deadline, request, partial=True)
    if not html:
        return None
    links = FaviconLinks()
    links.feed(html.decode('utf-8', 'replace'))
    paths = {icon_path(host, path, link) for link in links.icons}
    paths.discard(None)
    paths.discard('/favicon.ico')
    for resource in sorted(paths)[:3]:
        data, _ = get_https(host, str(ip), resource, MAX_IMAGE_BYTES, deadline, request)
        if icon := decode_icon(data):
            return icon
    return None


def stored_entry_size(host, record):
    # Each JSON entry has two extra bytes for the separator, or for the enclosing
    # braces if it is the last entry. write_settings uses the same JSON encoding.
    return len(json.dumps({host: record}))


class FaviconCache:
    def __init__(self, changed, path=None, *, enabled=True):
        self.changed = changed
        self.path = path if path is not None else cache_path().with_name('favicons.json')
        self.records = self.load()
        self.stored_bytes = sum(stored_entry_size(host, record) for host, record in self.records.items())
        self.pending = {}
        self.enabled = enabled
        self.worker = ThreadPoolExecutor(max_workers=2, thread_name_prefix='favicon')
        self.icons = {}
        self.evicted_until = OrderedDict()
        self.max_bytes = DEFAULT_FAVICON_CACHE_BYTES
        self.save_source = 0
        self.closed = False

    def load(self):
        try:
            with self.path.open('rb') as stream:
                data = stream.read(FAVICON_CACHE_MAX_BYTES + 1)
            if len(data) > FAVICON_CACHE_MAX_BYTES:
                return OrderedDict()
            cached = json.loads(data)
        except (OSError, ValueError):
            return OrderedDict()
        now = time()
        records = OrderedDict()
        if isinstance(cached, dict):
            for host, value in cached.items():
                if not isinstance(value, list) or len(value) != 2:
                    continue
                encoded, expiry = value
                if (not isinstance(encoded, str) or len(encoded) > 2 * MAX_PNG_BYTES
                        or type(expiry) not in (int, float) or not now < expiry <= now + IMAGE_LIFETIME
                        or normalized_hostname(host) != host):
                    continue
                try:
                    png = b64decode(encoded, validate=True)
                except ValueError:
                    continue
                if not png or png.startswith(PNG_MAGIC) and len(png) <= MAX_PNG_BYTES:
                    records[host] = (encoded, expiry)
        return records

    def lookup(self, host, address, *, fetch=True):
        host = normalized_hostname(host)
        if not host:
            return None
        now = time()
        record = self.records.get(host)
        if record and record[1] > now:
            self.records.move_to_end(host)
            if record[0] and host not in self.icons:
                self.icons[host] = Gio.BytesIcon.new(GLib.Bytes.new(b64decode(record[0])))
            return self.icons.get(host)
        self.icons.pop(host, None)
        if (fetch and self.enabled and Gly is not None and not self.closed
                and host not in self.pending and len(self.pending) < MAX_PENDING
                and self.evicted_until.get(host, 0) <= now):
            request = FaviconRequest()
            future = self.worker.submit(fetch_favicon, host, address, request)
            self.pending[host] = (request, future)
            future.add_done_callback(lambda result: GLib.idle_add(self.complete, host, result))
        return None

    def usage(self):
        now = time()
        count = sum(bool(encoded) and expiry > now for encoded, expiry in self.records.values())
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            size = 0
        except OSError:
            size = None
        return count, size

    def complete(self, host, result):
        pending = self.pending.get(host)
        if pending is None or pending[1] is not result:
            return GLib.SOURCE_REMOVE
        del self.pending[host]
        try:
            png = result.result()
        except (OSError, ValueError, GLib.Error):
            png = None
        record = (b64encode(png).decode() if png else '', time() + (IMAGE_LIFETIME if png else MISS_LIFETIME))
        if not self.store(host, record):
            return GLib.SOURCE_REMOVE
        trimmed = self.trim()
        if not self.save_source:
            self.save_source = GLib.timeout_add_seconds(1, self.save)
        if png or trimmed:
            self.changed(True)
        return GLib.SOURCE_REMOVE

    def store(self, host, record):
        size = stored_entry_size(host, record)
        if size > self.max_bytes:
            self.defer_retry(host, record[1])
            return False
        previous = self.records.pop(host, None)
        if previous is not None:
            self.stored_bytes -= stored_entry_size(host, previous)
        self.records[host] = record
        self.stored_bytes += size
        return True

    def defer_retry(self, host, expiry):
        self.evicted_until[host] = min(expiry, time() + MISS_LIFETIME)
        self.evicted_until.move_to_end(host)
        if len(self.evicted_until) > MAX_EVICTION_RETRIES:
            self.evicted_until.popitem(last=False)

    def set_enabled(self, enabled):
        self.enabled = enabled
        if not enabled:
            self.cancel_pending()

    def cancel_pending(self):
        pending, self.pending = self.pending, {}
        for request, future in pending.values():
            request.cancel()
            future.cancel()

    def clear(self):
        self.path.unlink(missing_ok=True)
        self.cancel_pending()
        if self.save_source:
            GLib.source_remove(self.save_source)
            self.save_source = 0
        self.records.clear()
        self.stored_bytes = 0
        self.icons.clear()
        self.evicted_until.clear()

    def trim(self):
        changed = False
        while self.stored_bytes > self.max_bytes:
            host, record = self.records.popitem(last=False)
            self.stored_bytes -= stored_entry_size(host, record)
            self.icons.pop(host, None)
            self.defer_retry(host, record[1])
            changed = True
        return changed

    def set_max_bytes(self, limit):
        if limit > self.max_bytes:
            self.evicted_until.clear()
        self.max_bytes = limit
        trimmed = self.trim()
        _, size = self.usage()
        if trimmed or (size is not None and size > limit):
            if self.save_source:
                GLib.source_remove(self.save_source)
            self.save(trimmed)

    def save(self, icons_changed=False):
        self.save_source = 0
        icons_changed = self.trim() or icons_changed
        try:
            if self.records:
                write_settings(self.path, self.records)
            else:
                self.path.unlink(missing_ok=True)
        except OSError:
            pass
        self.changed(icons_changed)
        return GLib.SOURCE_REMOVE

    def close(self):
        self.closed = True
        self.set_enabled(False)
        self.worker.shutdown(wait=False, cancel_futures=True)
        if self.save_source:
            GLib.source_remove(self.save_source)
            self.save()
