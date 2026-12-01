from gi.repository import Adw, Gtk

from .dns_dashboard_ui import RecentDNSQueries, ResolverPerformance, local_time
from .encrypted_dns import PROVIDER_JURISDICTIONS, PROVIDERS, TRANSPORT_PROVIDERS, TRANSPORTS, uses_proxy
from .firewall import SHARED_PROFILE_LABEL
from .firewall_ui import run_job
from .ui import content_box, icon_button, set_feedback, vertical_scroll, wrap_label


def provider_option(identifier):
    return ' · '.join(filter(None, (PROVIDERS[identifier][0], PROVIDER_JURISDICTIONS.get(identifier))))


class CustomResolverFields(Adw.ExpanderRow):
    def __init__(self, title):
        super().__init__(title=title, subtitle='Connect to these IPs and verify the TLS hostname.', use_markup=False)
        self.host = Adw.EntryRow(title='TLS hostname')
        self.addresses = Adw.EntryRow(title='IP addresses, separated by commas')
        self.port = Adw.EntryRow(title='Port (optional)', input_purpose=Gtk.InputPurpose.DIGITS)
        self.path = Adw.PasswordEntryRow(title='HTTPS path or profile path')
        for row in (self.host, self.addresses, self.port, self.path):
            self.add_row(row)

    def show_resolver(self, selected, transport):
        self.path.set_visible(transport == 'doh')
        if selected and not self.get_visible() and not self.host.get_text():
            self.set_expanded(True)
        self.set_visible(selected)

    def populate(self, resolver, transport):
        self.host.set_text(resolver.get('host', ''))
        self.addresses.set_text(', '.join(resolver.get('addresses', [])))
        port = resolver.get('port', 443 if transport == 'doh' else 853)
        self.port.set_text(str(port) if port != (443 if transport == 'doh' else 853) else '')
        self.path.set_text(resolver.get('path', ''))

    def read(self, transport):
        record = {'host': self.host.get_text().strip(),
                  'addresses': [address.strip() for address in self.addresses.get_text().split(',') if address.strip()]}
        if port := self.port.get_text().strip():
            if not port.isascii() or not port.isdecimal() or len(port) > 5:
                raise ValueError('Enter a resolver port from 1 to 65535.')
            record['port'] = int(port)
        if transport == 'doh':
            record['path'] = self.path.get_text().strip() or '/dns-query'
        return record


class EncryptedDNSDialog(Adw.Dialog):
    def __init__(self, window, dns):
        super().__init__(title='Encrypted DNS', content_width=570, content_height=670)
        self.window = window
        self.dns = dns
        self.status = {}
        self.busy = True
        self.interface_names = []
        self.routing_issues = {}
        self.profile_ids = []
        self.mode_ids = []
        self.profile_data = None
        self.loading_profile = False
        self.transport_ids = list(TRANSPORTS)
        self.fallback_transport_ids = ['', *self.transport_ids]
        self.provider_ids = TRANSPORT_PROVIDERS['dot']
        self.fallback_ids = []

        self.feedback = wrap_label('Checking system DNS…', 'muted')
        self.feedback.set_selectable(True)
        self.status_label = wrap_label()
        self.status_label.set_visible(False)

        self.profiles = Adw.PreferencesGroup(title='DNS configuration', visible=False)
        self.profile_scope = Adw.ComboRow(title='Settings for')
        self.profile_mode = Adw.ComboRow(title='DNS mode')
        self.profile_status = Adw.ActionRow(title='Active firewall profile', use_markup=False)
        self.profile_retry = Gtk.Button(label='Apply active profile', valign=Gtk.Align.CENTER, visible=False)
        self.profile_retry.connect('clicked', lambda _button: self.run(
            self.dns.sync_profile_dns, 'Applying the active profile’s DNS settings…', populate=True,
        ))
        self.profile_status.add_suffix(self.profile_retry)
        for row in (self.profile_scope, self.profile_mode, self.profile_status):
            self.profiles.add(row)

        self.settings = Adw.PreferencesGroup(
            title='Encrypted resolver', description='Route public system DNS through an encrypted upstream resolver.')
        self.transport = Adw.ComboRow(title='Primary transport', model=Gtk.StringList.new(list(TRANSPORTS.values())))
        self.interface = Adw.ComboRow(title='Routing interface', use_markup=False)
        self.primary = Adw.ComboRow(title='Resolver')
        self.primary.set_tooltip_text('Built-in providers show the operator’s jurisdiction.')
        self.custom_primary = CustomResolverFields('Custom primary resolver')
        self.proxy_help = wrap_label(css='muted')
        self.fallback_transport = Adw.ComboRow(title='Fallback transport',
                                               model=Gtk.StringList.new(['Same as primary', *TRANSPORTS.values()]))
        self.fallback = Adw.ComboRow(title='Fallback resolver', subtitle='Alternative provider when the current server fails')
        self.fallback.set_tooltip_text('Built-in providers show the operator’s jurisdiction.')
        self.custom_fallback = CustomResolverFields('Custom fallback resolver')
        self.allow_plaintext = Adw.SwitchRow(title='Allow unencrypted fallback',
                                             subtitle='Permit plaintext DNS and TLS without certificate verification')
        self.exceptions = Adw.EntryRow(title='Local domain routes')
        exception_help = Adw.ActionRow(title='Use domain=interface, separated by commas', use_markup=False,
                                       subtitle='Example: home.arpa=tun0. Each route needs a separate active DNS interface.')
        for row in (self.interface, self.transport, self.primary, self.custom_primary, self.fallback_transport,
                    self.fallback,
                    self.custom_fallback, self.allow_plaintext,
                    self.exceptions, exception_help):
            self.settings.add(row)
        self.primary_changed = self.primary.connect('notify::selected', self.update_fallback)
        self.fallback_transport.connect('notify::selected', self.update_fallback)
        self.fallback.connect('notify::selected', self.update_custom)

        self.apply_button = Gtk.Button(label='Apply encrypted DNS')
        self.apply_button.add_css_class('suggested-action')
        self.apply_button.connect('clicked', self.apply)
        self.restore_button = Gtk.Button(label='Restore system DNS')
        self.restore_button.connect('clicked', self.restore)
        self.refresh_button = icon_button('view-refresh-symbolic', 'Refresh DNS status')
        self.refresh_button.add_css_class('flat')
        self.refresh_button.connect('clicked', self.refresh)
        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        controls.append(self.restore_button)
        controls.append(self.refresh_button)

        self.direct_dns = Adw.PreferencesGroup(
            title='Direct DNS', description='Keep apps in this account on the system resolver.')
        self.direct_dns_status = Adw.ActionRow(title='Block direct DNS on port 53', use_markup=False)
        self.direct_dns_warning = Gtk.Image(icon_name='dialog-warning-symbolic', visible=False)
        self.direct_dns_status.add_prefix(self.direct_dns_warning)
        self.verify_direct_dns = Gtk.Button(label='Verify', valign=Gtk.Align.CENTER, visible=False,
                                            tooltip_text='Check the current Direct DNS rules with administrator authorization')
        self.verify_direct_dns.connect('clicked', self.check_direct_dns)
        self.enable_direct_dns = Gtk.Button(label='Enable…', valign=Gtk.Align.CENTER)
        self.enable_direct_dns.connect('clicked', self.confirm_direct_dns)
        self.disable_direct_dns = Gtk.Button(label='Disable', valign=Gtk.Align.CENTER, visible=False)
        self.disable_direct_dns.connect('clicked', lambda _button: self.change_direct_dns(False))
        self.direct_dns_status.add_suffix(self.verify_direct_dns)
        self.direct_dns_status.add_suffix(self.enable_direct_dns)
        self.direct_dns_status.add_suffix(self.disable_direct_dns)
        self.direct_dns.add(self.direct_dns_status)

        self.resolver_links = Adw.PreferencesGroup(title='DNS routes', visible=False)
        self.resolver_interfaces = Adw.ExpanderRow(title='DNS by interface', subtitle='Reported by systemd-resolved')
        self.resolver_links.add(self.resolver_interfaces)
        self.resolver_rows = []

        self.diagnostics = Adw.PreferencesGroup(
            title='DNS diagnostics',
            description='Settings changes and manual lookups. Lookup timings show elapsed time observed by GTKSnitch.')
        self.hostname = Adw.EntryRow(title='Hostname to look up')
        self.hostname.set_text('example.com')
        self.hostname.connect('entry-activated', self.test)
        self.test_button = Gtk.Button(label='Test lookup', valign=Gtk.Align.CENTER)
        self.test_button.connect('clicked', self.test)
        self.hostname.add_suffix(self.test_button)
        self.diagnostics.add(self.hostname)
        self.clear_button = Gtk.Button(label='Clear', valign=Gtk.Align.CENTER)
        self.clear_button.connect('clicked', self.clear)
        self.diagnostics.set_header_suffix(self.clear_button)
        self.log = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.log.add_css_class('boxed-list')

        configuration = content_box()
        for widget in (self.status_label, self.profiles, self.settings, self.proxy_help, controls, self.direct_dns,
                       self.resolver_links, self.diagnostics, self.log):
            configuration.append(widget)
        performance = content_box()
        recent = content_box()
        app = window.get_application()
        self.performance = ResolverPerformance(app, dns, performance)
        self.recent_queries = RecentDNSQueries(app, dns, recent)

        self.views = Adw.ViewStack()
        for content, name, title, icon in (
            (configuration, 'settings', 'Settings', 'preferences-system-symbolic'),
            (performance, 'performance', 'Performance', 'utilities-system-monitor-symbolic'),
            (recent, 'queries', 'Recent Queries', 'view-list-symbolic'),
        ):
            scroll = vertical_scroll(content)
            self.views.add_titled_with_icon(scroll, name, title, icon)
        self.views.connect('notify::visible-child-name', self.view_changed)

        header = Adw.HeaderBar()
        header.pack_end(self.apply_button)
        switcher = Adw.ViewSwitcher(stack=self.views, policy=Adw.ViewSwitcherPolicy.WIDE,
                                    halign=Gtk.Align.CENTER, margin_top=6, margin_bottom=6)
        view = Adw.ToolbarView(content=self.views)
        view.add_top_bar(header)
        view.add_top_bar(switcher)
        self.feedback.set_margin_start(16)
        self.feedback.set_margin_end(16)
        view.add_top_bar(self.feedback)
        self.set_child(view)
        self.connect('closed', self.close_dashboard)
        self.transport.connect('notify::selected', self.update_transport)
        self.interface.connect('notify::selected', self.update_apply)
        self.profile_scope.connect('notify::selected', self.load_profile_form)
        self.profile_mode.connect('notify::selected', self.update_apply)
        self.update_transport()
        self.run(dns.read_dns_settings, 'Checking system DNS…', populate=True)

    def view_changed(self, *_event):
        active = self.views.get_visible_child_name()
        self.apply_button.set_visible(active == 'settings')
        self.performance.set_visible(active == 'performance')

    def close_dashboard(self, _dialog):
        self.performance.close()
        self.recent_queries.close()

    def run(self, work, message, *, populate=False):
        self.set_busy(True)
        self.show_feedback(message)

        def complete(result, error):
            if result is not None:
                self.status = result
                self.render(populate=populate)
            problem = error or self.status.get('profile_error', '') or self.status.get('log_error', '')
            self.show_feedback(problem or self.status.get('management_notice', ''), error=bool(problem))
            if error and self.status:
                # A failed transaction can leave an interrupted change to restore.
                def reload_status(reloaded, reload_error):
                    if not reload_error and reloaded is not None:
                        self.status = reloaded
                        self.render(populate=False)
                    self.set_busy(False)

                run_job(self.window, self.dns.read_dns_settings, reload_status)
            else:
                self.set_busy(False)

        run_job(self.window, work, complete)

    def set_busy(self, busy):
        self.busy = busy
        self.set_can_close(not busy)
        editable = not busy and not self.status.get('management_notice')
        self.profiles.set_sensitive(editable)
        self.settings.set_sensitive(editable and (self.profile_data is not None or
                                                   bool(self.status.get('available') and self.interface_names)))
        self.update_apply()
        self.restore_button.set_sensitive(editable and bool(self.status.get('managed')))
        self.verify_direct_dns.set_sensitive(not busy and bool(self.status.get('direct_dns_check_available')))
        self.enable_direct_dns.set_sensitive(editable and bool(self.status.get('direct_dns_available')))
        self.disable_direct_dns.set_sensitive(editable and self.disable_direct_dns.get_visible())
        self.refresh_button.set_sensitive(not busy)
        self.hostname.set_sensitive(not busy and bool(self.status.get('available')))
        self.clear_button.set_sensitive(not busy and bool(self.status.get('diagnostics')))

    def show_feedback(self, message, *, error=False):
        set_feedback(self.feedback, message, error=error)

    @staticmethod
    def chosen(row, ids):
        index = row.get_selected()
        return ids[index] if index < len(ids) else ''

    def selected_transport(self):
        return self.chosen(self.transport, self.transport_ids) or 'dot'

    def selected_fallback_transport(self):
        return self.chosen(self.fallback_transport, self.fallback_transport_ids) or self.selected_transport()

    def has_proxy_transport(self):
        return uses_proxy({'transport': self.selected_transport(),
                           'fallback': self.chosen(self.fallback, self.fallback_ids),
                           'fallback_transport': self.selected_fallback_transport()})

    def update_apply(self, *_event):
        mode = self.chosen(self.profile_mode, self.mode_ids) if self.profile_data is not None else 'custom'
        custom = mode == 'custom'
        self.settings.set_visible(custom)
        self.update_proxy_help()
        interface = self.chosen(self.interface, self.interface_names)
        issue = self.routing_issues.get(interface, '')
        immediate = self.edits_active_dns()
        self.interface.set_subtitle(issue)
        can_configure = bool(mode and (not custom or (interface and (
            not immediate or self.status.get('available') and not issue
        ))))
        proxy_available = not self.has_proxy_transport() or self.status.get('proxy_available')
        self.apply_button.set_label('Save DNS settings' if self.profile_data is not None else 'Apply encrypted DNS')
        self.apply_button.set_sensitive(bool(not self.busy and can_configure
                                             and (not custom or not immediate or proxy_available)
                                             and not self.status.get('management_notice')))

    def edits_active_dns(self):
        if self.profile_data is None:
            return True
        scope = self.chosen(self.profile_scope, self.profile_ids)
        active = self.profile_data['active']
        return scope == active or not scope and active not in self.profile_data['overrides']

    def update_transport(self, *_event):
        transport = self.selected_transport()
        primary = self.chosen(self.primary, self.provider_ids)
        self.provider_ids = TRANSPORT_PROVIDERS[transport]
        self.primary.handler_block(self.primary_changed)
        self.primary.set_model(Gtk.StringList.new([provider_option(item) for item in self.provider_ids]))
        self.primary.set_selected(self.provider_ids.index(primary) if primary in self.provider_ids else 0)
        self.primary.handler_unblock(self.primary_changed)
        self.update_fallback()

    def update_proxy_help(self):
        self.proxy_help.set_visible(self.settings.get_visible() and self.has_proxy_transport())
        if self.status.get('proxy_available'):
            self.proxy_help.set_label('A local dnsproxy service encrypts upstream queries. Its connections follow system routes.')
        else:
            self.proxy_help.set_label(self.status.get('proxy_reason') or
                                      'Update the GTKSnitch host helper to use this transport.')

    def update_fallback(self, *_event):
        previous = self.chosen(self.fallback, self.fallback_ids)
        primary = self.chosen(self.primary, self.provider_ids)
        transport = self.selected_fallback_transport()
        self.fallback_ids = ['', *(identifier for identifier in TRANSPORT_PROVIDERS[transport]
                                   if transport != self.selected_transport()
                                   or identifier != primary or identifier == 'custom')]
        self.fallback.set_model(Gtk.StringList.new(['None', *(provider_option(item) for item in self.fallback_ids[1:])]))
        self.fallback.set_selected(self.fallback_ids.index(previous) if previous in self.fallback_ids else 0)
        self.update_custom()

    def update_custom(self, *_event):
        transport = self.selected_transport()
        primary = self.chosen(self.primary, self.provider_ids) == 'custom'
        fallback = self.chosen(self.fallback, self.fallback_ids) == 'custom'
        self.custom_primary.show_resolver(primary, transport)
        self.custom_fallback.show_resolver(fallback, self.selected_fallback_transport())
        self.allow_plaintext.set_visible(not self.has_proxy_transport() and not (primary or fallback))
        self.update_proxy_help()
        self.update_apply()

    def set_interfaces(self, selected):
        self.interface_names = [link['name'] for link in self.status['links']]
        self.routing_issues = {link['name']: link.get('routing_issue', '') for link in self.status['links']}
        labels = [f'{link["name"]} ({", ".join(domain for domain in link["domains"])})' if link['domains'] else link['name']
                  for link in self.status['links']]
        if selected and selected not in self.interface_names and self.profile_data is not None:
            self.interface_names.append(selected)
            labels.append(f'{selected} (unavailable)')
            self.routing_issues[selected] = 'This interface is unavailable on the current network.'
        self.interface.set_model(Gtk.StringList.new(labels))
        if selected not in self.interface_names:
            selected = next((name for name in self.interface_names if not self.routing_issues[name]), '')
        if selected in self.interface_names:
            self.interface.set_selected(self.interface_names.index(selected))
        self.update_apply()

    def populate_form(self, settings):
        settings = settings or {}
        self.set_interfaces(settings.get('interface', ''))
        transport = settings.get('transport', 'dot')
        self.transport.set_selected(self.transport_ids.index(transport) if transport in self.transport_ids else 0)
        primary = settings.get('primary', self.provider_ids[0])
        self.primary.set_selected(self.provider_ids.index(primary) if primary in self.provider_ids else 0)
        transport = settings.get('fallback_transport', '')
        self.fallback_transport.set_selected(
            self.fallback_transport_ids.index(transport) if transport in self.fallback_transport_ids else 0,
        )
        fallback = settings.get('fallback', '')
        self.fallback.set_selected(self.fallback_ids.index(fallback) if fallback in self.fallback_ids else 0)
        self.custom_primary.populate(settings.get('custom_primary', {}), self.selected_transport())
        self.custom_fallback.populate(settings.get('custom_fallback', {}), self.selected_fallback_transport())
        self.allow_plaintext.set_active(settings.get('allow_plaintext', False))
        self.exceptions.set_text(', '.join(f'{domain}={link}' for domain, link in settings.get('exceptions', {}).items()))

    def load_profile_form(self, *_event):
        if self.loading_profile or self.profile_data is None:
            return
        scope = self.chosen(self.profile_scope, self.profile_ids)
        overrides = self.profile_data['overrides']
        desired = overrides.get(scope, self.profile_data['default'])
        modes = [('system', 'Use system DNS'), ('custom', 'Custom encrypted DNS')]
        if scope:
            modes.insert(0, ('inherit', 'Inherit default'))
        mode = 'inherit' if scope and scope not in overrides else 'custom' if desired is not None else 'system'
        self.mode_ids = [item[0] for item in modes]
        self.profile_mode.set_model(Gtk.StringList.new([item[1] for item in modes]))
        self.profile_mode.set_selected(self.mode_ids.index(mode))
        self.populate_form(desired)
        self.update_apply()

    def render(self, *, populate):
        settings = self.status.get('settings') or {}
        previous_interface = self.chosen(self.interface, self.interface_names)
        old_profile_data = self.profile_data
        self.profile_data = self.status.get('profile_dns')
        self.profiles.set_visible(self.profile_data is not None)
        self.restore_button.set_label('Restore system DNS now' if self.profile_data is not None else 'Restore system DNS')
        if self.profile_data is not None:
            names = self.profile_data['profiles']
            active = self.profile_data['active']
            selected = self.chosen(self.profile_scope, self.profile_ids) if old_profile_data is not None else active
            ids = ['', *names]
            changed = ids != self.profile_ids or old_profile_data and names != old_profile_data['profiles']
            if changed:
                self.profile_ids = ids
                self.loading_profile = True
                self.profile_scope.set_model(Gtk.StringList.new(['Default DNS settings', *names.values()]))
                self.profile_scope.set_selected(ids.index(selected) if selected in ids else 0)
                self.loading_profile = False
            if populate or changed:
                self.load_profile_form()
            else:
                self.set_interfaces(previous_interface)
            pending = self.profile_data['needs_apply']
            self.profile_status.set_title(f'Active firewall profile · {names.get(active, SHARED_PROFILE_LABEL)}')
            self.profile_status.set_subtitle(self.profile_data['error'] or 'DNS settings still need applying.'
                                             if pending else '')
            self.profile_retry.set_visible(pending)
        elif populate:
            self.populate_form(settings)
        else:
            self.set_interfaces(previous_interface)
        self.update_proxy_help()
        direct_dns = self.status.get('direct_dns')
        check = self.status.get('direct_dns_check')
        leftover = not direct_dns and check in ('matched', 'changed')
        issue = self.status.get('direct_dns_issue')
        can_verify = bool(self.status.get('direct_dns_check_available'))
        self.verify_direct_dns.set_visible(can_verify)
        self.direct_dns_warning.set_visible(bool(issue))
        if direct_dns and check == 'matched':
            direct_dns_message = 'The current rules matched at the time of the check.'
            if issue:
                direct_dns_message += f' {issue}'
        elif issue:
            direct_dns_message = issue
        elif direct_dns == 'enabled':
            direct_dns_message = 'Configured for this boot.'
            if can_verify:
                direct_dns_message += ' Choose Verify to check the current firewall rules.'
        elif direct_dns == 'pending':
            direct_dns_message = 'The last change was interrupted. Reapply or disable the filter.'
        elif 'direct_dns' not in self.status:
            direct_dns_message = 'Update the host helper to configure direct DNS filtering.'
        elif check == 'missing':
            direct_dns_message = 'Off. No Direct DNS table was found at the time of the check.'
        elif unavailable_reason := self.status.get('direct_dns_unavailable_reason'):
            direct_dns_message = unavailable_reason
        elif self.status.get('direct_dns_available'):
            direct_dns_message = 'Off. The system resolver continues to handle VPN and local domain routes.'
        else:
            direct_dns_message = ('Requires nftables, administrator authorization, and the systemd-resolved stub '
                                  'with TCP and UDP enabled.')
        self.direct_dns_status.set_subtitle(direct_dns_message)
        self.enable_direct_dns.set_label('Reapply' if direct_dns else 'Enable…')
        self.disable_direct_dns.set_label('Remove Filter' if leftover else 'Disable')
        self.disable_direct_dns.set_visible(bool(direct_dns) or leftover)
        reason = self.status['reason']
        if self.status['active']:
            transport = settings.get('transport', 'dot')
            mode = TRANSPORTS[transport]
            if uses_proxy(settings):
                mode += ' via local proxy'
            else:
                mode += ' when available' if settings['allow_plaintext'] else ' required'
            message = f'{mode} on {settings["interface"]}.'
            if settings.get('fallback_transport'):
                message += f' Fallback uses {TRANSPORTS[settings["fallback_transport"]]}.'
            if upstream := self.status['current_server']:
                message += f' Current resolver {upstream}.'
        elif settings:
            message = 'Encrypted DNS settings are no longer active.'
        else:
            message = 'Using system DNS.'
        self.status_label.set_label(' '.join(part for part in (message, reason) if part))
        self.status_label.set_visible(True)
        self.render_resolver_links()

        while row := self.log.get_first_child():
            self.log.remove(row)
        for item in self.status['diagnostics']:
            timestamp = local_time(item['time'])
            event = item['name'] or item['action']
            duration = f' · {item["milliseconds"]} ms elapsed' if item['milliseconds'] is not None else ''
            row = Adw.ActionRow(title=f'{timestamp} · {event}{duration}', subtitle=item['detail'], use_markup=False)
            row.add_prefix(Gtk.Image.new_from_icon_name('object-select-symbolic' if item['ok'] else 'dialog-warning-symbolic'))
            self.log.append(row)
        self.log.set_visible(bool(self.status['diagnostics']))

    def render_resolver_links(self):
        expanded = self.resolver_interfaces.get_expanded()
        for row in self.resolver_rows:
            self.resolver_interfaces.remove(row)
        self.resolver_rows.clear()
        for link in self.status.get('resolver_links', []):
            servers, domains = ', '.join(link['servers']), ', '.join(link['domains'])
            detail = [f'DNS servers · {servers}' if servers else 'No DNS servers',
                      f'DNS domains · {domains}' if domains else 'No DNS domains']
            if servers and not link['dns_active']:
                detail.append('DNS inactive on this interface')
            elif servers and link['default_route'] is not None:
                detail.append('Default DNS route' if link['default_route'] else 'No default DNS route')
            row = Adw.ActionRow(title=link['name'], subtitle='\n'.join(detail), use_markup=False)
            self.resolver_interfaces.add_row(row)
            self.resolver_rows.append(row)
        self.resolver_links.set_visible(bool(self.resolver_rows))
        if self.resolver_rows:
            self.resolver_interfaces.set_expanded(expanded)

    def apply(self, _button):
        if self.profile_data is not None:
            scope = self.chosen(self.profile_scope, self.profile_ids)
            mode = self.chosen(self.profile_mode, self.mode_ids)
            if mode in ('system', 'inherit'):
                self.run(lambda: self.dns.configure_profile_dns(scope, mode, None), 'Saving DNS settings…',
                         populate=True)
                return
        exceptions = {}
        for exception in filter(None, map(str.strip, self.exceptions.get_text().split(','))):
            domain, separator, interface = exception.partition('=')
            if not separator or domain.strip() in exceptions:
                self.show_feedback('Enter one interface per local domain using domain=interface.', error=True)
                return
            exceptions[domain.strip()] = interface.strip()
        transport = self.selected_transport()
        fallback_transport = self.selected_fallback_transport()
        config = {'transport': transport, 'interface': self.chosen(self.interface, self.interface_names),
                  'primary': self.chosen(self.primary, self.provider_ids),
                  'fallback': self.chosen(self.fallback, self.fallback_ids),
                  'allow_plaintext': self.allow_plaintext.get_visible() and self.allow_plaintext.get_active(),
                  'exceptions': exceptions}
        if config['fallback'] and fallback_transport != transport:
            config['fallback_transport'] = fallback_transport
        try:
            for role, fields, mode in (('primary', self.custom_primary, transport),
                                       ('fallback', self.custom_fallback, fallback_transport)):
                if config[role] == 'custom':
                    config[f'custom_{role}'] = fields.read(mode)
        except ValueError as error:
            self.show_feedback(str(error), error=True)
            return
        if self.profile_data is None:
            self.run(lambda: self.dns.configure_dns(config), 'Applying encrypted DNS…', populate=True)
        else:
            self.run(lambda: self.dns.configure_profile_dns(scope, 'custom', config), 'Saving DNS settings…',
                     populate=True)

    def restore(self, _button):
        self.run(lambda: self.dns.configure_dns(None), 'Restoring system DNS…', populate=True)

    def confirm_direct_dns(self, _button):
        if self.status.get('direct_dns'):
            self.change_direct_dns(True)
            return
        dialog = Adw.AlertDialog(
            heading='Block direct DNS for this account?',
            body='Apps can still query the systemd-resolved stub. VPN or local DNS routed by systemd-resolved '
                 'continues to work. Apps and VPN clients that query a different resolver directly on port 53 '
                 'may stop resolving names. The filter clears on reboot.',
        )
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('enable', 'Enable')
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('enable', Adw.ResponseAppearance.SUGGESTED)
        dialog.connect('response::enable', lambda *_args: self.change_direct_dns(True))
        dialog.present(self.window)

    def change_direct_dns(self, enabled):
        message = 'Applying direct DNS filter…' if enabled else 'Removing direct DNS filter…'
        self.run(lambda: self.dns.configure_direct_dns(enabled), message)

    def check_direct_dns(self, _button):
        self.run(self.dns.verify_direct_dns, 'Checking Direct DNS firewall rules…')

    def refresh(self, _button):
        self.run(self.dns.read_dns_settings, 'Checking system DNS…', populate=not self.status)

    def test(self, _widget):
        hostname = self.hostname.get_text()
        self.run(lambda: self.dns.test_dns(hostname), 'Looking up hostname…')

    def clear(self, _button):
        self.run(self.dns.clear_dns_diagnostics, 'Clearing DNS diagnostics…')
