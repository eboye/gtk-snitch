from datetime import UTC, datetime

from gi.repository import Adw, GLib, Gtk

from .dns_monitor import MAX_RECENT_QUERIES
from .encrypted_dns import PROVIDER_JURISDICTIONS, PROVIDERS, TRANSPORTS
from .firewall_ui import run_application_job
from .ui import icon_button, wrap_label

TRANSACTION_METRICS = (
    ('currentTransactions', 'Active transactions'),
    ('totalTransactions', 'Total transactions'),
    ('totalTimeouts', 'Timeouts'),
    ('totalTimeoutsServedStale', 'Timeouts served stale'),
    ('totalFailedResponses', 'Failed responses'),
    ('totalFailedResponsesServedStale', 'Failed responses served stale'),
)
CACHE_METRICS = (
    ('size', 'Cache entries'), ('hits', 'Cache hits'), ('misses', 'Cache misses'), ('hitRate', 'Cache hit rate'),
)
DNSSEC_METRICS = (
    ('secure', 'Secure'), ('insecure', 'Insecure'), ('bogus', 'Bogus'), ('indeterminate', 'Indeterminate'),
)
RESPONSE_CODES = {
    1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED',
    6: 'YXDOMAIN', 7: 'YXRRSET', 8: 'NXRRSET', 9: 'NOTAUTH', 10: 'NOTZONE',
}


def clear_list(box):
    while row := box.get_first_child():
        box.remove(row)


def local_time(value):
    return datetime.fromisoformat(value).astimezone().strftime('%H:%M:%S')


class ResolverPerformance:
    def __init__(self, app, dns, content):
        self.app = app
        self.dns = dns
        self.closed = False
        self.busy = False
        self.timer = 0

        summary = Adw.PreferencesGroup(
            title='Resolver performance',
            description='System-wide totals since systemd-resolved started or its statistics were reset.')
        buttons = Gtk.Box(spacing=6)
        self.details_button = Gtk.Button(label='Load details', visible=False, valign=Gtk.Align.CENTER)
        self.details_button.set_tooltip_text('Authorize extended resolver counters and DNS server state')
        self.details_button.connect('clicked', lambda _button: self.refresh(authenticated=True))
        buttons.append(self.details_button)
        self.refresh_button = icon_button('view-refresh-symbolic', 'Refresh resolver statistics')
        self.refresh_button.add_css_class('flat')
        self.refresh_button.connect('clicked', lambda _button: self.refresh())
        buttons.append(self.refresh_button)
        summary.set_header_suffix(buttons)
        content.append(summary)

        self.feedback = wrap_label('Loading resolver statistics…', 'muted')
        self.feedback.set_selectable(True)
        content.append(self.feedback)
        lookups = Adw.PreferencesGroup(title='Encrypted upstream replies')
        self.lookup_count = Gtk.Label(label='—', xalign=1, css_classes=['numeric'])
        row = Adw.ActionRow(title='Confirmed lookups in the last 24 hours',
                            subtitle='Replies from GTKSnitch’s DNS over HTTPS or QUIC proxy.')
        row.add_suffix(self.lookup_count)
        lookups.add(row)
        content.append(lookups)
        self.proxy_group = Adw.PreferencesGroup(title='Managed resolver outcomes · Last 24 hours', visible=False)
        self.proxy_feedback = wrap_label(css='dim-label')
        self.proxy_group.add(self.proxy_feedback)
        self.proxy_rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=['boxed-list'])
        self.proxy_group.add(self.proxy_rows)
        content.append(self.proxy_group)
        self.metric_groups = (
            ('transactions', Adw.PreferencesGroup(title='Transactions'), TRANSACTION_METRICS),
            ('cache', Adw.PreferencesGroup(title='Cache'), CACHE_METRICS),
            ('dnssec', Adw.PreferencesGroup(title='DNSSEC verdicts'), DNSSEC_METRICS),
        )
        self.metric_values = {}
        for _, group, definitions in self.metric_groups:
            group.set_visible(False)
            for key, title in definitions:
                row = Adw.ActionRow(title=title, use_markup=False, visible=False)
                value = Gtk.Label(xalign=1, css_classes=['numeric'])
                row.add_suffix(value)
                group.add(row)
                self.metric_values[key] = (row, value)
            content.append(group)

        self.servers = Adw.PreferencesGroup(title='DNS server state', visible=False)
        self.server_rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=['boxed-list'])
        self.servers.add(self.server_rows)
        content.append(self.servers)

    def set_visible(self, visible):
        if visible and not self.timer:
            self.refresh()
            self.timer = GLib.timeout_add_seconds(5, self.tick)
        elif not visible and self.timer:
            GLib.source_remove(self.timer)
            self.timer = 0

    def tick(self):
        self.refresh()
        return GLib.SOURCE_CONTINUE

    def close(self):
        self.closed = True
        self.set_visible(False)

    def refresh(self, *, authenticated=False):
        if self.closed or self.busy:
            return
        self.busy = True
        self.details_button.set_sensitive(False)
        self.refresh_button.set_sensitive(False)
        if authenticated:
            self.show_feedback('Waiting for administrator authorization…')

        def complete(statistics, error):
            if self.closed:
                return
            self.busy = False
            self.details_button.set_sensitive(True)
            self.refresh_button.set_sensitive(True)
            if error:
                self.show_feedback(error, error=True)
                return
            self.render(statistics)

        run_application_job(self.app, lambda: self.dns.read_dns_statistics(authenticated), complete)

    def show_feedback(self, detail, *, error=False):
        self.feedback.set_text(detail)
        if error:
            self.feedback.add_css_class('error')
        else:
            self.feedback.remove_css_class('error')

    def render(self, statistics):
        count = statistics.get('encrypted_lookups_24h')
        self.lookup_count.set_label(f'{count:,}' if type(count) is int else 'Unavailable')
        self.render_proxy(statistics.get('proxy_performance'))
        cache = statistics['cache']
        hits, misses = cache.get('hits'), cache.get('misses')
        if hits is not None and misses is not None and hits + misses > 0:
            statistics['cache'] = {**cache, 'hitRate': f'{100 * hits / (hits + misses):.1f}%'}
        for name, group, definitions in self.metric_groups:
            metrics = statistics[name]
            group.set_visible(bool(metrics))
            for key, _ in definitions:
                row, label = self.metric_values[key]
                if key in metrics:
                    value = metrics[key]
                    label.set_text(f'{value:,}' if isinstance(value, int) else value)
                row.set_visible(key in metrics)

        self.render_servers(statistics['servers'])
        self.details_button.set_visible(statistics['authorization_required'])
        self.render_status(statistics)

    def render_proxy(self, performance):
        self.proxy_group.set_visible(performance is not None)
        clear_list(self.proxy_rows)
        if performance is None:
            return
        available = performance['available']
        has_fallback = any(item['role'] == 'fallback' for item in performance['resolvers'])
        caption = (f"Fallback activations · {performance['fallback_started']:,}" if has_fallback else '')
        self.proxy_feedback.set_label(caption if available else 'No outcomes recorded for this proxy yet.')
        self.proxy_feedback.set_visible(not available or has_fallback)
        for item in performance['resolvers']:
            identifier = item['provider']
            provider = PROVIDERS[identifier][0]
            jurisdiction = PROVIDER_JURISDICTIONS.get(identifier, 'Unknown jurisdiction')
            transport = TRANSPORTS.get(item.get('transport'), '')
            answered, failed = item['succeeded'], item['failed']
            metrics = 'No recorded outcomes'
            if total := answered + failed:
                metrics = (f'{answered:,} answered ({answered / total:.1%}) · '
                           f'{failed:,} failed ({failed / total:.1%})')
            row = Adw.ActionRow(title=f"{item['role'].title()} · {provider}",
                                subtitle=' · '.join(filter(None, (transport, jurisdiction, metrics))), use_markup=False)
            self.proxy_rows.append(row)

    def render_servers(self, servers):
        clear_list(self.server_rows)
        for server in servers:
            location = server.get('Interface') or str(server.get('Type', ''))
            feature = server.get('VerifiedFeatureLevel')
            details = [location, f'Verified {feature}' if feature and feature != 'n/a' else '']
            for key, protocol in (('FailedUDPAttempts', 'UDP'), ('FailedTCPAttempts', 'TCP')):
                if key in server:
                    details.append(f'Failed {protocol} attempts {server[key]}')
            row = Adw.ActionRow(title=server['Server'], subtitle=' · '.join(filter(None, details)), use_markup=False)
            self.server_rows.append(row)
        self.servers.set_visible(bool(servers))

    def render_status(self, statistics):
        stats_error, server_error = statistics['statistics_error'], statistics['servers_error']
        has_counters = any(statistics[group] for group, _, _ in self.metric_groups)
        messages = []
        if has_counters or statistics['servers']:
            messages.append(f'Updated {datetime.now():%H:%M:%S}.')
        if stats_error:
            subject = 'Extended counters' if has_counters else 'Counters'
            if stats_error == server_error:
                subject += ' and server state'
            messages.append(f'{subject} unavailable. {stats_error}')
        if server_error and server_error != stats_error:
            messages.append(f'Server state unavailable. {server_error}')
        self.show_feedback(' '.join(messages))


class RecentDNSQueries:
    def __init__(self, app, dns, content):
        self.app = app
        self.dns = dns
        self.closed = False
        self.session = None
        self.timer = 0
        self.polling = False
        self.count = 0
        self.cleared_at = datetime.min.replace(tzinfo=UTC)

        group = Adw.PreferencesGroup(
            title='Recent resolver queries',
            description='Includes hostnames from apps that use systemd-resolved. '
                        f'Up to {MAX_RECENT_QUERIES} queries stay in memory until this dialog closes.')
        buttons = Gtk.Box(spacing=6)
        self.button = Gtk.Button(label='Start monitoring', valign=Gtk.Align.CENTER)
        self.button.connect('clicked', self.toggle)
        buttons.append(self.button)
        self.clear_button = Gtk.Button(label='Clear', sensitive=False, valign=Gtk.Align.CENTER)
        self.clear_button.connect('clicked', self.clear)
        buttons.append(self.clear_button)
        group.set_header_suffix(buttons)
        content.append(group)
        self.feedback = wrap_label('Monitoring is off.', 'muted')
        content.append(self.feedback)
        content.append(wrap_label('systemd-resolved reports when results arrive. Per-query latency is unavailable.', 'muted'))
        self.log = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, visible=False, css_classes=['boxed-list'])
        content.append(self.log)

    def toggle(self, _button):
        if self.session:
            self.stop()
            self.show_feedback('Monitoring is off.')
            return
        self.button.set_sensitive(False)
        self.show_feedback('Starting query monitoring…')

        def started(session, error):
            if self.closed:
                if session:
                    self.end_session(session)
                return
            self.button.set_sensitive(True)
            if error:
                self.show_feedback(error, error=True)
                return
            self.session = session
            self.button.set_label('Stop monitoring')
            self.timer = GLib.timeout_add(750, self.poll)
            self.poll()

        run_application_job(self.app, self.dns.start_dns_monitor, started)

    def poll(self):
        if self.polling or not self.session:
            return GLib.SOURCE_CONTINUE
        self.polling = True
        session = self.session

        def complete(update, error):
            if self.session != session:
                return
            self.polling = False
            if update:
                self.append_events(update['events'])
            if error or not update['active']:
                self.stop()
                self.show_feedback(error or update['error'] or 'Query monitoring stopped.', error=True)
            elif update['ready']:
                self.show_feedback('Monitoring local resolver queries.')
            else:
                self.show_feedback('Waiting for the resolver. Administrator authorization may be required.')

        run_application_job(self.app, lambda: self.dns.poll_dns_monitor(session), complete)
        return GLib.SOURCE_CONTINUE

    def show_feedback(self, detail, *, error=False):
        self.feedback.set_text(detail)
        if error:
            self.feedback.add_css_class('error')
        else:
            self.feedback.remove_css_class('error')

    def end_session(self, session):
        run_application_job(self.app, lambda: self.dns.stop_dns_monitor(session), lambda *_result: None)

    def stop(self):
        session, self.session = self.session, None
        if self.timer:
            GLib.source_remove(self.timer)
            self.timer = 0
        self.polling = False
        self.button.set_label('Start monitoring')
        if session:
            self.end_session(session)

    def close(self):
        self.closed = True
        self.stop()
        self.clear()

    def clear(self, *_event):
        self.cleared_at = datetime.now(UTC)
        clear_list(self.log)
        self.count = 0
        self.log.set_visible(False)
        self.clear_button.set_sensitive(False)

    def append_events(self, events):
        for event in events:
            if datetime.fromisoformat(event['time']) <= self.cleared_at:
                continue
            state = event['state'].replace('-', ' ').replace('_', ' ').capitalize()
            response = event['rcode']
            details = [', '.join(event['types']), state]
            if response:
                details.append(RESPONSE_CODES.get(response, f'RCODE {response}'))
            if count := event['answer_count']:
                details.append(f'{count} answers' if count != 1 else '1 answer')
            row = Adw.ActionRow(title=event['name'] or 'Name unavailable',
                                subtitle=' · '.join(filter(None, details)), use_markup=False)
            row.add_suffix(Gtk.Label(label=local_time(event['time']), css_classes=['dim-label', 'numeric']))
            self.log.prepend(row)
            self.count += 1
        while self.count > MAX_RECENT_QUERIES:
            self.log.remove(self.log.get_last_child())
            self.count -= 1
        self.log.set_visible(bool(self.count))
        self.clear_button.set_sensitive(bool(self.count))
