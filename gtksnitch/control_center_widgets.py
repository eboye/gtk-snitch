from dataclasses import dataclass
from datetime import datetime
from time import time

from gi.repository import Adw, GLib, Gtk

from .encrypted_dns import PROVIDERS, TRANSPORTS
from .encrypted_dns_ui import EncryptedDNSDialog
from .firewall_ui import run_job
from .live import sum_traffic
from .traffic_chart import format_transfer
from .ui import wrap_label

DAY_SECONDS = 24 * 60 * 60
TRAFFIC_REFRESH_SECONDS = 10
DNS_REFRESH_SECONDS = 15
METRIC_SIZES = {'compact': ('title-3', 0), 'standard': ('title-2', 4), 'expanded': ('title-1', 12)}


@dataclass(frozen=True)
class TrafficVolume:
    transfers: tuple[int, int]
    started_at: float
    estimated: bool


def traffic_volume(samples, *, now):
    cutoff = now - DAY_SECONDS
    earliest = None
    upload = download = 0
    estimated = False
    for sample in samples:
        end = sample.ended_at
        if not cutoff < end <= now:
            continue
        begin = sample.started_at if 0 < sample.started_at <= end else end
        start = max(begin, cutoff)
        earliest = start if earliest is None else min(earliest, start)
        if totals := sum_traffic(sample.deltas.values()):
            up, down = totals
            if begin < cutoff and (up or down):
                fraction = (end - cutoff) / (end - begin)
                up, down = round(up * fraction), round(down * fraction)
                estimated = True
            upload += up
            download += down
    return TrafficVolume((upload, download), earliest, estimated) if earliest is not None else None


def style_metrics(box, labels, size):
    title, padding = METRIC_SIZES[size]
    box.set_margin_top(padding)
    box.set_margin_bottom(padding)
    for label in labels:
        for style, _ in METRIC_SIZES.values():
            label.remove_css_class(style)
        label.add_css_class(title)


class TrafficVolumeWidget(Adw.PreferencesGroup):
    def __init__(self, title):
        super().__init__(title=title)
        self.history = None
        self.next_refresh = 0
        self.values = Gtk.Box(spacing=14, homogeneous=True)
        self.labels = []
        for caption, color in (('Uploaded', 'upload'), ('Downloaded', 'download')):
            value = Gtk.Label(label='—', xalign=0, css_classes=[color])
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            column.append(wrap_label(caption, 'dim-label'))
            column.append(value)
            self.values.append(column)
            self.labels.append(value)
        self.add(self.values)
        self.total = wrap_label()
        self.total.set_visible(False)
        self.add(self.total)
        self.notice = wrap_label('Waiting for traffic history…', 'dim-label')
        self.add(self.notice)
        self.set_tooltip_text('Based on traffic GTKSnitch recorded. Periods when capture was unavailable may be missing.')

    def set_size(self, size):
        style_metrics(self.values, self.labels, size)
        self.refresh(force=True)

    def update_history(self, history, *, force=False):
        force |= history is not self.history
        self.history = history
        self.refresh(force=force)

    def refresh(self, *, force=False):
        tick = GLib.get_monotonic_time()
        if self.history is None or not self.get_visible() or (not force and tick < self.next_refresh):
            return
        self.next_refresh = tick + TRAFFIC_REFRESH_SECONDS * GLib.USEC_PER_SEC
        now = time()
        volume = traffic_volume(self.history.samples, now=now)
        notices = []
        if volume is None:
            for label in self.labels:
                label.set_label('—')
            self.total.set_visible(False)
            notices.append('No traffic history in the past 24 hours.')
        else:
            prefix = '≈ ' if volume.estimated else ''
            for label, value in zip(self.labels, volume.transfers):
                label.set_label(prefix + format_transfer(value))
            self.total.set_label(f'Total transferred · {prefix}{format_transfer(sum(volume.transfers))}')
            self.total.set_visible(True)
            if volume.started_at > now - DAY_SECONDS + 2:
                first = datetime.fromtimestamp(volume.started_at)
                notices.append(f'Available records start at {first:%x %X}.')
            if volume.estimated:
                notices.append('The interval at the 24-hour boundary is estimated.')
        if self.history.retention_seconds < DAY_SECONDS:
            notices.append('Traffic history is set to keep less than 24 hours.')
        self.notice.set_label(' '.join(notices))
        self.notice.set_visible(bool(notices))


class DenialWidget(Adw.PreferencesGroup):
    def __init__(self, title, scope, open_log):
        super().__init__(title=title)
        self.through = 0
        button = Gtk.Button(label='View in Log…', valign=Gtk.Align.CENTER, sensitive=False)
        button.connect('clicked', lambda *_: open_log(scope, self.through))
        self.button = button
        self.set_header_suffix(button)
        self.value = Gtk.Label(label='—', xalign=0, css_classes=['blocked'])
        self.notice = wrap_label('Waiting for connection history…', 'dim-label')
        self.values = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        self.values.append(self.value)
        self.values.append(self.notice)
        self.add(self.values)

    def set_size(self, size):
        style_metrics(self.values, (self.value,), size)

    def update(self, count, through, *, partial):
        self.through = through
        self.value.set_label(f'{count:,}' if count is not None else '—')
        self.button.set_sensitive(bool(count))
        self.notice.set_label('No retained connection history.' if count is None else
                              'Recorded OpenSnitch events · Partial history' if partial else
                              'Recorded OpenSnitch events')


@dataclass(frozen=True)
class DNSWidgetStatus:
    title: str
    subtitle: str = ''
    notice: str = ''
    details: str = ''
    lookups: str = ''


def dns_widget_status(status, *, error=''):
    if error:
        return DNSWidgetStatus('Status unavailable', notice=error)
    if status is None:
        return DNSWidgetStatus('Checking…')
    reason = status.get('reason', '')
    lookups = ''
    if 'encrypted_lookups_24h' in status:
        count = status['encrypted_lookups_24h']
        lookups = (f'Confirmed encrypted lookups in the last 24 hours · {count:,}' if type(count) is int
                   else 'Confirmed encrypted lookup count unavailable')
    if issue := status.get('direct_dns_issue'):
        return DNSWidgetStatus('Direct DNS needs attention', notice=issue, lookups=lookups)
    if not status.get('available'):
        return DNSWidgetStatus('Status unavailable', notice=reason, lookups=lookups)
    settings = status.get('settings') or {}
    if not status.get('active'):
        title = 'Inactive' if status.get('managed') or settings else 'System DNS'
        return DNSWidgetStatus(title, notice=reason, lookups=lookups)

    transport = TRANSPORTS.get(settings.get('transport', 'dot'), 'Encrypted DNS active')
    primary = PROVIDERS.get(settings.get('primary'), ('',))[0]
    subtitle = ' · '.join(filter(None, (primary, settings.get('interface', ''))))
    details = []
    if server := status.get('current_server'):
        details.append(f'Current resolver · {server}')
    if fallback := PROVIDERS.get(settings.get('fallback'), ('',))[0]:
        fallback_transport = TRANSPORTS.get(settings.get('fallback_transport'), '')
        details.append(' · '.join(filter(None, ('Fallback resolver', fallback, fallback_transport))))
    if count := len(settings.get('exceptions') or ()):
        details.append(f'{count} local DNS route' + ('s' if count != 1 else ''))
    if settings.get('allow_plaintext'):
        reason = ' '.join(filter(None, ('Unencrypted fallback is permitted.', reason)))
    return DNSWidgetStatus(transport, subtitle, reason, '\n'.join(details), lookups)


class EncryptedDNSWidget(Adw.PreferencesGroup):
    def __init__(self, title, window, dns):
        super().__init__(title=title)
        self.window = window
        self.dns = dns
        self.dialog = None
        self.reading = self.read_again = False
        self.refresh_source = 0
        self.size = 'standard'
        self.summary = wrap_label('Checking…')
        self.provider = wrap_label(css='dim-label')
        self.notice = wrap_label(css='dim-label')
        self.details = wrap_label(css='dim-label')
        self.lookups = wrap_label()
        self.lookups.set_tooltip_text('Encrypted replies confirmed by GTKSnitch’s local DNS proxy.')
        self.values = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        for widget in (self.summary, self.provider, self.lookups, self.notice, self.details):
            self.values.append(widget)
        self.add(self.values)
        settings = Gtk.Button(label='Settings…', tooltip_text='Open encrypted DNS settings', valign=Gtk.Align.CENTER)
        settings.connect('clicked', self.open_settings)
        self.set_header_suffix(settings)
        self.connect('map', self.on_map)
        self.connect('unmap', self.on_unmap)
        self.set_size('standard')
        self.render(dns_widget_status(None))

    def set_size(self, size):
        self.size = size
        style_metrics(self.values, (self.summary,), size)
        self.details.set_visible(size == 'expanded' and bool(self.details.get_label()))

    def render(self, state):
        self.summary.set_label(state.title)
        for label, value in ((self.provider, state.subtitle), (self.lookups, state.lookups),
                             (self.notice, state.notice), (self.details, state.details)):
            label.set_label(value)
            label.set_visible(bool(value) and (label is not self.details or self.size == 'expanded'))

    def on_map(self, _widget):
        self.refresh()
        self.refresh_source = GLib.timeout_add_seconds(DNS_REFRESH_SECONDS, self.refresh)

    def on_unmap(self, _widget):
        if self.refresh_source:
            GLib.source_remove(self.refresh_source)
            self.refresh_source = 0

    def refresh(self, *, queue=False):
        if self.reading:
            self.read_again |= queue
        elif self.get_mapped() and self.dialog is None:
            self.reading = True
            run_job(self.window, self.dns.read_dns_settings, self.loaded)
        return GLib.SOURCE_CONTINUE

    def loaded(self, status, error):
        self.reading = False
        if self.get_mapped():
            self.render(dns_widget_status(status, error=error))
        if self.read_again:
            self.read_again = False
            self.refresh()

    def open_settings(self, _button):
        if self.dialog is None:
            self.dialog = EncryptedDNSDialog(self.window, self.dns)
            self.dialog.connect('closed', self.settings_closed)
            self.dialog.present(self.window)

    def settings_closed(self, _dialog):
        self.dialog = None
        self.refresh(queue=True)
