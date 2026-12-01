import os
from dataclasses import replace
from datetime import datetime
from http.client import HTTPException
from uuid import uuid4

from gi.repository import Adw, Gtk

from .blocklist_entries import ENTRY_FILTERS, PAGE_SIZE
from .connections import DESTINATION_CATEGORIES
from .firewall import Rule
from .firewall_activity import verified_programs
from .firewall_ui import run_job
from .reference_data import (
    FILTER_SOURCES,
    MAX_CUSTOM_LISTS,
    FilterSource,
    blocking_domains,
    domain_list_directory,
    download_filter,
    file_stamp,
    load_filter_sources,
    refresh_domain_lists,
    save_filter_sources,
)
from .ui import content_box, dialog_layout, icon_button, set_feedback, wrap_label


class BlocklistDialog(Adw.Dialog):
    def __init__(self, window):
        super().__init__(title='Blocklists', content_width=560, content_height=520)
        self.window = window
        self.firewall = window.get_application().firewall
        self.sources = load_filter_sources()
        self.builtins = {source.key for source in FILTER_SOURCES}
        self.blocked = {}
        self.firewall_enabled = True
        self.state_known = False

        content = content_box()
        content.append(wrap_label('Label connections with a list, or block its exact hostnames through OpenSnitch.', 'muted'))
        self.feedback = wrap_label(css='dim-label')
        self.feedback.set_visible(False)
        content.append(self.feedback)
        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.list.add_css_class('boxed-list')
        content.append(self.list)
        self.add_button = Gtk.Button(label='Add list…')
        self.add_button.connect('clicked', self.show_add)
        self.entries_button = Gtk.Button(label='All entries', sensitive=False,
                                         tooltip_text='Browse entries across all installed blocklists')
        self.entries_button.connect('clicked', lambda *_: BlocklistEntriesDialog(window, parent_dialog=self).present(window))
        actions = Gtk.Box(spacing=6)
        actions.append(self.entries_button)
        actions.append(self.add_button)
        dialog_layout(self, content, actions)
        self.render()
        self.run(lambda: self.firewall.read_state(), self.apply_state)

    @staticmethod
    def download(source):
        try:
            download_filter(domain_list_directory(), source)
        except HTTPException as error:
            raise OSError(f'Could not download {source.name}. {error}') from error

    def run(self, work, complete):
        self.set_can_close(False)
        self.list.set_sensitive(False)
        self.add_button.set_sensitive(False)
        self.entries_button.set_sensitive(False)
        set_feedback(self.feedback, 'Updating blocklists…')

        def done(result, error):
            self.set_can_close(True)
            if not error:
                complete(result)
            self.set_feedback(error)
            self.render()
            self.list.set_sensitive(True)
            self.add_button.set_sensitive(True)

        run_job(self.window, work, done)

    def set_feedback(self, error):
        set_feedback(self.feedback, error, error=bool(error))

    def apply_state(self, state):
        self.firewall_enabled, rules = state
        self.blocked = {rule.blocklist: rule for rule in rules if rule.blocklist}
        self.state_known = True

    def render(self):
        self.entries_button.set_sensitive(bool(self.blocked))
        while row := self.list.get_first_child():
            self.list.remove(row)
        root = domain_list_directory()
        rules_locked = self.window.firewall_panel.policy.management.rules_locked
        for source in self.sources:
            stamp = file_stamp(root / f'{source.key}.txt')
            detail = [DESTINATION_CATEGORIES[source.category]]
            if stamp is not None:
                detail.append(f'Updated {datetime.fromtimestamp(stamp[2] / 1_000_000_000):%b %d}')
            if source.key in self.blocked:
                detail.append('Blocking' if self.firewall_enabled else 'Blocking paused')
            row = Adw.ActionRow(title=source.name, subtitle=' · '.join(detail), use_markup=False)
            row.set_tooltip_text(source.url)
            row.set_title_lines(1)
            row.set_subtitle_lines(1)
            label_switch = Gtk.CheckButton(label='Label', active=source.enabled, valign=Gtk.Align.CENTER)
            label_switch.set_tooltip_text(f'Label connections matched by {source.name}')
            label_switch.connect('toggled', self.on_label_toggled, source)
            row.add_suffix(label_switch)

            blocking = source.key in self.blocked
            block = Gtk.Button(label='Stop blocking' if blocking else 'Block', valign=Gtk.Align.CENTER)
            block.set_sensitive(self.state_known and not rules_locked and (self.firewall_enabled or blocking))
            block.set_tooltip_text('Apply exact hostname blocking with OpenSnitch')
            block.connect('clicked', self.on_block_clicked, source, blocking)
            row.add_suffix(block)
            if blocking:
                entries = icon_button('view-list-bullet-symbolic', 'Inspect blocklist entries')
                entries.connect('clicked', lambda _button, rule=self.blocked[source.key]:
                                BlocklistEntriesDialog(self.window, rule, parent_dialog=self).present(self.window))
                row.add_suffix(entries)
            if source.key not in self.builtins:
                remove = icon_button('list-remove-symbolic', f'Remove {source.name}')
                remove.add_css_class('flat')
                remove.set_sensitive(self.state_known and not (rules_locked and blocking))
                remove.connect('clicked', self.remove_source, source)
                row.add_suffix(remove)
            self.list.append(row)

    def on_label_toggled(self, check, source):
        enabled = check.get_active()
        sources = tuple(replace(item, enabled=enabled) if item.key == source.key else item for item in self.sources)
        try:
            save_filter_sources(sources)
        except OSError as error:
            self.set_feedback(str(error))
            self.render()
            return
        self.sources = sources
        self.set_feedback('')
        if enabled:
            monitor = self.window.get_application().monitor
            if monitor is not None:
                monitor.refresh_reference_data()

    def on_block_clicked(self, _button, source, blocking):
        def change():
            domains = []
            if not blocking:
                root = domain_list_directory()
                lists = refresh_domain_lists(root, {}, (source,))
                if not lists:
                    self.download(source)
                    lists = refresh_domain_lists(root, {}, (source,))
                if lists:
                    domains = sorted(blocking_domains(lists[0][1]))
            self.firewall.change_blocklist(source.key, source.name, domains, 'disable' if blocking else 'enable')
            return self.firewall.read_state()

        self.run(change, self.apply_state)

    def remove_source(self, _button, source):
        sources = tuple(item for item in self.sources if item.key != source.key)

        def remove():
            self.firewall.change_blocklist(source.key, source.name, [], 'disable')
            save_filter_sources(sources)
            return self.firewall.read_state()

        def removed(state):
            self.apply_state(state)
            self.sources = sources

        self.run(remove, removed)

    def show_add(self, _button):
        if len(self.sources) - len(self.builtins) >= MAX_CUSTOM_LISTS:
            self.set_feedback(f'You can add up to {MAX_CUSTOM_LISTS} custom lists.')
            return
        dialog = Adw.AlertDialog.new('Add blocklist', 'Enter a subscription URL and choose what it identifies.')
        fields = Adw.PreferencesGroup()
        name = Adw.EntryRow(title='Name')
        url = Adw.EntryRow(title='HTTPS URL')
        category = Adw.ComboRow(title='Category', model=Gtk.StringList.new(['Ads', 'Trackers']))
        syntax = Adw.ComboRow(title='Format', model=Gtk.StringList.new(['Adblock rules', 'Hosts file or domains']))
        for row in (name, url, category, syntax):
            fields.add(row)
        dialog.set_extra_child(fields)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('add', 'Add list')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('add', Adw.ResponseAppearance.SUGGESTED)

        def submit(_dialog, response):
            if response != 'add':
                return
            try:
                source = FilterSource(
                    f'custom-{uuid4().hex}', name.get_text().strip(), ('ads', 'tracker')[category.get_selected()],
                    url.get_text().strip(), ('adblock', 'hosts')[syntax.get_selected()],
                )
            except ValueError as error:
                self.set_feedback(str(error))
                return
            sources = (*self.sources, source)

            def add():
                self.download(source)
                save_filter_sources(sources)

            def added(_result):
                self.sources = sources

            self.run(add, added)

        dialog.connect('response', submit)
        dialog.present(self.window)


class BlocklistEntriesDialog(Adw.Dialog):
    def __init__(self, window, rule=None, connection=None, *, parent_dialog=None):
        super().__init__(title=rule.blocklist_name if rule else 'All Blocklist Entries',
                         content_width=560, content_height=550)
        self.window = window
        self.rule = rule
        self.parent_dialog = parent_dialog
        self.firewall = window.get_application().firewall
        self.hostname = (connection.observed_host if connection is not None and connection.observed_blocked
                         else '')
        owners = (verified_programs(connection, include_reported=True)
                  if self.hostname and connection.uid in (None, os.getuid()) else ())
        self.executable = owners[0] if len(owners) == 1 else ''
        self.app_name = connection.app if self.executable else ''
        self.offset = 0
        self.generation = 0
        self.search = Gtk.SearchEntry(placeholder_text='Search blocklist entries')
        self.search.set_text(self.hostname)
        self.search.update_property([Gtk.AccessibleProperty.LABEL], ['Search blocklist entries'])
        self.search.connect('search-changed', lambda *_: self.load(0))
        self.entry_filter = Gtk.DropDown(model=Gtk.StringList.new(list(ENTRY_FILTERS.values())))
        self.entry_filter.update_property([Gtk.AccessibleProperty.LABEL], ['Filter blocklist entries'])
        self.entry_filter.connect('notify::selected', lambda *_: self.load(0))
        search_controls = Gtk.Box(spacing=6)
        self.search.set_hexpand(True)
        search_controls.append(self.search)
        search_controls.append(self.entry_filter)
        self.entries = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.entries.add_css_class('boxed-list')
        self.feedback = wrap_label(css='muted')
        self.previous = Gtk.Button(label='Previous')
        self.next = Gtk.Button(label='Next')
        self.previous.connect('clicked', lambda *_: self.load(max(0, self.offset - PAGE_SIZE)))
        self.next.connect('clicked', lambda *_: self.load(self.offset + PAGE_SIZE))
        pages = Gtk.Box(spacing=6)
        pages.append(self.previous)
        pages.append(self.next)
        content = content_box()
        for child in (search_controls, self.feedback, self.entries, pages):
            content.append(child)
        dialog_layout(self, content)
        self.load(0)

    def load(self, offset, *, notice='', change_error=''):
        query = self.search.get_text()[:253]
        entry_filter = tuple(ENTRY_FILTERS)[self.entry_filter.get_selected()]
        self.generation += 1
        generation = self.generation
        self.previous.set_sensitive(False)
        self.next.set_sensitive(False)
        self.entries.set_sensitive(False)

        def loaded(page, error):
            if generation != self.generation:
                return
            while row := self.entries.get_first_child():
                self.entries.remove(row)
            self.entries.set_sensitive(True)
            if error:
                set_feedback(self.feedback, error, error=True)
                return
            if offset and not page['entries'] and notice and not change_error:
                self.load(max(0, offset - PAGE_SIZE), notice=notice)
                return
            self.offset = page['offset']
            self.previous.set_sensitive(self.offset > 0)
            self.next.set_sensitive(page['more'])
            default = 'Recorded OpenSnitch matches' if page['entries'] else 'No installed entries match.'
            if entry_filter == 'unreviewed' and page['entries']:
                default = 'Approval clears the review flag. To stop blocking a hostname, choose Disable entry.'
            set_feedback(self.feedback, change_error or notice or default, error=bool(change_error))
            for entry in page['entries']:
                self.add_entry(entry)

        def read():
            if self.rule is None:
                return self.firewall.read_combined_blocklist_entries(query, offset, entry_filter=entry_filter)
            return self.firewall.read_blocklist_entries(self.rule.id, query, offset, entry_filter=entry_filter)

        run_job(self.window, read, loaded)

    def add_entry(self, entry):
        host = entry['hostname']
        last = entry['last_used']
        summary = f"{entry['hits']} recorded hits"
        if last:
            summary += f' · Last used {datetime.fromtimestamp(last):%b %d, %H:%M}'
        disabled = entry.get('disabled', False)
        if disabled:
            summary = f'Disabled in all lists · {summary}'
        if entry.get('unreviewed'):
            summary = f'Needs review · {summary}'
        sources = entry.get('sources')
        if sources:
            summary = f"{', '.join(sources)}\n{summary}"
        row = Adw.ActionRow(title=host, subtitle=summary, use_markup=False, title_lines=2, subtitle_lines=3)
        if sources:
            row.set_tooltip_text(summary)
        editable = not self.window.firewall_panel.policy.management.rules_locked
        menu = Gtk.MenuButton(icon_name='view-more-symbolic', valign=Gtk.Align.CENTER,
                              tooltip_text=f'Actions for {host}')
        popover = Gtk.Popover()
        actions = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3,
                          margin_top=6, margin_bottom=6, margin_start=6, margin_end=6)
        popover.set_child(actions)
        menu.set_popover(popover)

        def add_action(label, callback, *, modifies=True):
            button = Gtk.Button(label=label, has_frame=False, sensitive=editable or not modifies)
            button.get_child().set_xalign(0)

            def activate(_button):
                popover.popdown()
                callback()

            button.connect('clicked', activate)
            actions.append(button)

        if entry.get('unreviewed'):
            add_action('Approve entry', lambda: self.update_entry(
                lambda: self.firewall.approve_blocklist_hostname(host), f'{host} approved across blocklists.',
            ))
        add_action('Show matching traffic', lambda: self.show_traffic(host), modifies=False)
        if 'disabled' in entry:
            add_action('Enable entry' if disabled else 'Disable entry', lambda: self.change_entry(host, not disabled))
        add_action('Allow hostname…', lambda: self.confirm_allow(host))
        if host == self.hostname and self.executable:
            add_action('Allow for this app…', lambda: self.confirm_allow(host, self.executable))
        row.add_suffix(menu)
        self.entries.append(row)

    def show_traffic(self, host):
        self.window.connection_log.scope_connection(None)
        self.window.apply_connection_filter(None, None, 'hostname', host)
        self.close()
        if self.parent_dialog is not None:
            self.parent_dialog.close()

    def change_entry(self, hostname, disabled):
        status = 'disabled' if disabled else 'enabled'
        self.update_entry(lambda: self.firewall.set_blocklist_hostname_disabled(hostname, disabled),
                          f'{hostname} {status} across blocklists.')

    def update_entry(self, work, notice):
        self.generation += 1
        self.set_can_close(False)
        for widget in (self.search, self.entry_filter, self.entries, self.previous, self.next):
            widget.set_sensitive(False)
        set_feedback(self.feedback, 'Updating blocklist entry…')

        def changed(_result, error):
            self.set_can_close(True)
            self.search.set_sensitive(True)
            self.entry_filter.set_sensitive(True)
            if not error:
                self.window.refresh_firewall()
            self.load(self.offset, notice=notice, change_error=error)

        run_job(self.window, work, changed)

    def confirm_allow(self, host, executable=''):
        scope = f'{self.app_name} → {host}' if executable else f'All apps → {host}'
        dialog = Adw.AlertDialog(heading='Allow this hostname?', body_use_markup=False,
                                 body=f'{scope}\n\nA High priority OpenSnitch allow can override matching Normal rules for this exact hostname.')
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('allow', 'Allow')
        dialog.set_close_response('cancel')

        def save(_dialog, _response):
            exception = Rule('opensnitch', 'allow', 'always', hostname=host, executable=executable, priority=1)

            def done(rule, error):
                if not error:
                    self.window.refresh_firewall()
                    self.feedback.set_label('Hostname exception saved in Firewall.')
                else:
                    self.feedback.set_label(error)

            run_job(self.window, lambda: self.firewall.change(exception), done)

        dialog.connect('response::allow', save)
        dialog.present(self.window)
