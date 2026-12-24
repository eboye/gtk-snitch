from datetime import datetime

from gi.repository import Adw, Gdk, GLib, GObject, Gtk, Pango

from .connection_badges import state_badge
from .connection_groups import connection_hostname
from .connection_log import LogScrollPosition
from .idle_work import IdleWork
from .traffic_chart import format_sample_interval, format_transfer
from .ui import EmptyState, icon_button, vertical_scroll

SEARCH_PROGRESS_DELAY_MS = 150


def caption(text, *styles):
    widget = Gtk.Label(label=text, xalign=0, ellipsize=Pango.EllipsizeMode.END)
    for style in styles:
        widget.add_css_class(style)
    return widget


def navigation_button(icon, label, callback):
    widget = icon_button(icon, label)
    widget.connect('clicked', callback)
    return widget


def event_caption(entry):
    if entry.archived:
        return ('Archived transfer' if entry.kind == 'transfer' else 'Archived observation'), 'muted'
    if entry.connection.observed_blocked and entry.connection.observed_blocklist:
        return 'Blocked by list', 'blocked'
    return {
        'observed': ('Connection observed', 'muted'),
        'closed': ('Socket closed', 'muted'),
        'transfer': ('Transfer', 'mono'),
        'allow': ('Allowed by OpenSnitch', 'muted'),
        'deny': ('Denied by OpenSnitch', 'blocked'),
        'reject': ('Rejected by OpenSnitch', 'blocked'),
    }[entry.kind]


def event_interval(entry):
    end = datetime.fromtimestamp(entry.timestamp).astimezone()
    if entry.kind == 'transfer' or entry.archived:
        start = datetime.fromtimestamp(entry.started_at).astimezone()
        return format_sample_interval(start, end)
    return end.strftime('%x %X %Z')


def log_entry_text(entry):
    row = entry.connection
    event, _style = event_caption(entry)
    direction = row.direction_label if row.direction != 'unknown' else ''
    hostname = connection_hostname(row)
    lines = [f'{row.app} · {event}', event_interval(entry),
             ' · '.join(filter(None, (direction, row.protocol, hostname, row.endpoint)))]
    if entry.kind == 'transfer':
        lines.append(f'Uploaded {format_transfer(entry.upload)} · Downloaded {format_transfer(entry.download)}')
    if row.observed_rule:
        lines.append(f'OpenSnitch rule · {row.observed_rule}')
    return '\n'.join(lines)


class ConnectionLog(Gtk.Box):
    __gsignals__ = {'scope-changed': (GObject.SignalFlags.RUN_LAST, None, ())}

    def __init__(self, read_page, inspect, clear_shared_filters, save_position, *, context_menu, delete_selected,
                 search_query='', position=None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.add_css_class('ledger')
        self.read_page = read_page
        self.context_menu = context_menu
        self.clear_shared_filters = clear_shared_filters
        self.shared_filters_active = False
        self.search_query = search_query.strip()
        self.save_position = save_position
        self.pending_position = position
        self.history_ready = False
        self.restore_scheduled = False
        self.cursors = []
        self.context = None
        self.connection_key = None
        self.denials = None
        self.entries = []
        self.rows = {}
        self.reading = None
        self.progress_timer = 0
        self.older = navigation_button('go-previous-symbolic', 'Earlier log entries', self.go_older)
        self.newer = navigation_button('go-next-symbolic', 'Later log entries', self.go_newer)
        self.follow = Gtk.ToggleButton(label='Follow', active=position is None)
        self.follow.set_tooltip_text('Jump to the latest entries and follow new activity')
        self.follow.connect('toggled', self.toggle_follow)
        self.selection_mode = Gtk.ToggleButton(icon_name='selection-mode-symbolic', tooltip_text='Select log entries')
        self.selection_mode.update_property([Gtk.AccessibleProperty.LABEL], ['Select log entries'])
        self.selection_mode.connect('toggled', self.toggle_selection_mode)
        title = caption('Connection Log', 'ledger-title')
        title.set_hexpand(True)
        self.spinner = Adw.Spinner(visible=False, tooltip_text='Searching recorded connections')
        self.spinner.update_property([Gtk.AccessibleProperty.LABEL], ['Searching recorded connections'])
        toolbar = Gtk.Box(spacing=5)
        toolbar.add_css_class('ledger-toolbar')
        for child in (title, self.spinner, self.older, self.newer, self.follow, self.selection_mode):
            toolbar.append(child)
        self.append(toolbar)
        self.search = Gtk.SearchEntry(placeholder_text='Search recorded connections', width_chars=12,
                                      margin_start=16, margin_end=16, margin_bottom=4)
        self.search.update_property([Gtk.AccessibleProperty.LABEL], ['Search recorded connections'])
        self.search.set_tooltip_text('Search recorded processes, destinations, IP addresses, or ports (Ctrl+F)')
        self.search.set_text(search_query)
        self.search.connect('search-changed', self.search_changed)
        self.append(self.search)
        self.scope_caption = caption('', 'muted')
        self.scope_caption.set_hexpand(True)
        self.clear_scope = navigation_button('edit-clear-symbolic', 'Clear connection filter',
                                             lambda _button: self.scope_connection(None))
        self.scope_bar = Gtk.Box(spacing=6, visible=False, margin_start=16, margin_end=16)
        self.scope_bar.append(self.scope_caption)
        self.scope_bar.append(self.clear_scope)
        self.append(self.scope_bar)
        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE, activate_on_single_click=True)
        self.list.add_css_class('connection-list')
        self.list.set_sort_func(lambda left, right: (left.entry.order > right.entry.order)
                                - (left.entry.order < right.entry.order))
        self.list.connect('row-activated', lambda _list, row: inspect(row.entry)
                          if not self.selection_mode.get_active() else None)
        self.delete_selection = Gtk.Button(label='Delete selected history…', halign=Gtk.Align.START,
                                            margin_start=16, visible=False, sensitive=False)
        self.delete_selection.add_css_class('destructive-action')
        self.delete_selection.connect('clicked', lambda *_: delete_selected(
            tuple(row.entry.connection for row in self.list.get_selected_rows()),
        ))
        self.list.connect('selected-rows-changed', self.update_delete_selection)
        self.append(self.delete_selection)
        context_click = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
        context_click.connect('pressed', self.open_row_menu)
        self.list.add_controller(context_click)
        keys = Gtk.EventControllerKey()
        keys.connect('key-pressed', self.open_keyboard_menu)
        self.list.add_controller(keys)
        self.empty = EmptyState('document-open-recent-symbolic', clear=self.clear_log_filters)
        self.list.set_placeholder(self.empty)
        self.scroll = vertical_scroll(self.list, vexpand=True)
        adjustment = self.scroll.get_vadjustment()
        adjustment.connect('changed', self.scroll_to_latest)
        adjustment.connect('value-changed', self.scroll_changed)
        self.append(self.scroll)
        self.update_empty_state()

    def toggle_selection_mode(self, button):
        active = button.get_active()
        if active:
            self.follow.set_active(False)
        self.follow.set_sensitive(not active)
        self.list.unselect_all()
        self.list.set_selection_mode(Gtk.SelectionMode.MULTIPLE if active else Gtk.SelectionMode.SINGLE)
        self.list.set_activate_on_single_click(not active)
        self.delete_selection.set_visible(active)
        self.update_delete_selection()

    def update_delete_selection(self, *_):
        self.delete_selection.set_sensitive(self.selection_mode.get_active() and bool(self.list.get_selected_rows()))

    def open_row_menu(self, gesture, _count, x, y):
        if row := self.list.get_row_at_y(int(y)):
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)
            self.context_menu(self.list, row.entry, x, y)

    def open_keyboard_menu(self, _controller, key, _keycode, modifiers):
        if key != Gdk.KEY_Menu and not (key == Gdk.KEY_F10 and modifiers & Gdk.ModifierType.SHIFT_MASK):
            return False
        row = self.list.get_focus_child() or self.list.get_selected_row()
        if not isinstance(row, Gtk.ListBoxRow):
            return False
        valid, bounds = row.compute_bounds(self.list)
        if valid:
            self.context_menu(self.list, row.entry, bounds.get_x() + 12, bounds.get_y() + bounds.get_height() / 2)
        return valid

    def scope_connection(self, connection):
        key = connection.key if connection is not None else None
        if self.connection_key == key and self.denials is None:
            return
        self.denials = None
        self.connection_key = key
        if connection is not None:
            text = f'{connection.app} · {connection.destination}'
            self.scope_caption.set_label(text)
            self.scope_caption.set_tooltip_text(f'{text} · {connection.endpoint}')
        self.scope_bar.set_visible(connection is not None)
        self.reload_filtered_page()
        self.emit('scope-changed')

    def scope_denials(self, scope, through):
        self.connection_key = None
        self.denials = scope, through
        caption = ('Blocklist events in the last 24 hours' if scope == 'blocked' else
                   'Denied events in the last 24 hours')
        self.scope_caption.set_label(caption)
        self.scope_caption.set_tooltip_text(caption)
        self.scope_bar.set_visible(True)
        self.reload_filtered_page()
        self.follow.set_active(True)
        self.scroll_to_latest(self.scroll.get_vadjustment())
        self.emit('scope-changed')

    def search_changed(self, entry):
        query = entry.get_text().strip()
        if self.search_query != query:
            self.search_query = query
            self.reload_filtered_page()

    def reload_filtered_page(self):
        self.pending_position = None
        self.cursors.clear()
        self.update_empty_state()
        self.reload(self.forget_empty_position)

    def forget_empty_position(self):
        if not self.entries:
            self.save_position(None)

    def clear_log_filters(self, _button):
        had_query = bool(self.search_query)
        self.search.set_text('')
        self.search_query = ''
        if self.connection_key is not None or self.denials is not None:
            self.scope_connection(None)
        elif had_query:
            self.reload_filtered_page()
        self.clear_shared_filters()

    def update_empty_state(self):
        has_filters = bool(self.shared_filters_active or self.search_query)
        if self.connection_key is not None:
            message = ('No recorded events for this connection match your filters.' if has_filters else
                       'No recorded events for this connection.')
        elif self.denials is not None:
            message = 'No recorded denials match this view.'
        else:
            message = 'No recorded events match your filters.' if has_filters else 'No recorded connection events yet.'
        self.empty.update(message, can_clear=self.connection_key is not None or self.denials is not None or has_filters)

    def refresh(self, context, *, filters_active):
        if self.shared_filters_active != filters_active:
            self.shared_filters_active = filters_active
            self.update_empty_state()
        context_changed = self.context != context
        self.context = context
        if self.pending_position is not None:
            if self.history_ready and not self.restore_scheduled and self.reading is None:
                self.restore_page()
            return
        if context_changed:
            self.cursors.clear()
        if context_changed:
            self.reload()
        elif self.follow.get_active() and self.reading is None:
            self.reload(quiet=True)

    def toggle_follow(self, _button):
        self.pending_position = None
        if self.follow.get_active():
            self.cursors.clear()
            self.reload()
            self.scroll_to_latest(self.scroll.get_vadjustment())
            self.save_position(None)
        else:
            self.remember_position()

    def go_older(self, _button):
        if not self.entries or not self.older.get_sensitive():
            return
        self.follow.set_active(False)
        self.cursors.append(self.entries[0].order)
        self.reload()

    def go_newer(self, _button):
        if self.cursors:
            self.cursors.pop()
            self.reload()

    def scroll_to_latest(self, adjustment):
        if self.follow.get_active():
            adjustment.set_value(adjustment.get_upper() - adjustment.get_page_size())

    def scroll_changed(self, adjustment):
        if self.pending_position is not None or not self.scroll.get_mapped() or not self.entries:
            return
        if self.follow.get_active():
            end = adjustment.get_upper() - adjustment.get_page_size()
            if adjustment.get_value() < end - 2:
                self.follow.set_active(False)
        else:
            self.remember_position()

    def remember_position(self):
        if (self.pending_position is None and self.entries and self.scroll.get_mapped()
                and not self.follow.get_active()):
            value = self.scroll.get_vadjustment().get_value()
            row = self.list.get_row_at_y(int(value))
            anchor = None
            if row is not None:
                found, bounds = row.compute_bounds(self.list)
                if found:
                    anchor = row.entry.scroll_anchor
                    value = max(0, value - bounds.get_y())
            self.save_position(LogScrollPosition(self.entries[-1].timestamp, value, anchor))
        return GLib.SOURCE_REMOVE

    def restore_page(self):
        position = self.pending_position
        self.cursors[:] = [position.before]
        self.reload(self.restore_page_position)

    def restore_page_position(self):
        if self.pending_position is None:
            return
        if not self.entries:
            self.follow.set_active(True)
            return
        self.restore_scheduled = True
        self.scroll.add_tick_callback(self.after_scroll_layout, self.restore_position)

    def after_scroll_layout(self, _widget, _clock, callback):
        # GTK updates the adjustment after this frame's tick.
        GLib.idle_add(callback)
        return GLib.SOURCE_REMOVE

    def restore_position(self):
        self.restore_scheduled = False
        if not self.scroll.get_mapped() or (position := self.pending_position) is None:
            return GLib.SOURCE_REMOVE
        value = position.offset
        if anchor := position.anchor:
            entry = next((entry for entry in self.entries if entry.scroll_anchor == anchor), None)
            if entry is None:
                entry = min(self.entries, key=lambda entry: abs(entry.timestamp - anchor[0]), default=None)
            if entry is not None:
                found, bounds = self.rows[entry.order].compute_bounds(self.list)
                if found:
                    value = bounds.get_y() + min(value, bounds.get_height())
        self.scroll.get_vadjustment().set_value(value)
        self.pending_position = None
        return self.remember_position()

    def reload(self, finished=None, *, quiet=False):
        self.cancel_reading()
        before = self.cursors[-1] if self.cursors else None

        def done(page):
            self.stop_progress()
            self.show_page(*page)
            if finished is not None:
                finished()

        reading = IdleWork(self.read_page(before, self.search_query), done, immediate=True)
        if reading.running:
            self.reading = reading
            if quiet:
                return
            # The entries on screen belong to the previous page.
            self.older.set_sensitive(False)
            self.newer.set_sensitive(False)
            self.progress_timer = GLib.timeout_add(SEARCH_PROGRESS_DELAY_MS, self.show_progress)

    def cancel_reading(self):
        if self.reading is not None:
            self.reading.cancel()
        self.stop_progress()

    def show_progress(self):
        self.progress_timer = 0
        self.spinner.set_visible(True)
        self.list.set_opacity(.5)
        return GLib.SOURCE_REMOVE

    def stop_progress(self):
        self.reading = None
        if self.progress_timer:
            GLib.source_remove(self.progress_timer)
            self.progress_timer = 0
        self.spinner.set_visible(False)
        self.list.set_opacity(1)

    def show_page(self, entries, older):
        self.older.set_sensitive(older)
        self.newer.set_sensitive(bool(self.cursors))
        if self.entries == entries:
            return
        self.entries = entries
        keys = {entry.order for entry in entries}
        for key in self.rows.keys() - keys:
            self.list.remove(self.rows.pop(key))
        for entry in entries:
            key = entry.order
            old = self.rows.get(key)
            if old is not None:
                if old.entry == entry:
                    continue
                self.list.remove(old)
            row = self.event_row(entry)
            self.rows[key] = row
            self.list.append(row)
        if not self.follow.get_active() and self.pending_position is None:
            self.scroll.add_tick_callback(self.after_scroll_layout, self.remember_position)

    @staticmethod
    def event_row(entry):
        row = entry.connection
        end = datetime.fromtimestamp(entry.timestamp).astimezone()
        stamp = end.strftime('%H:%M:%S' if end.date() == datetime.now().date() else '%b %d %H:%M')
        event, style = event_caption(entry)
        detail = row.endpoint if row.destination == row.endpoint else f'{row.destination} · {row.endpoint}'
        if row.direction in ('incoming', 'outgoing'):
            detail = f'{row.direction_label} · {detail}'
        outcome = ''
        if entry.kind == 'transfer':
            outcome = '   '.join(f'{arrow} {format_transfer(value)}'
                                 for arrow, value in (('↑', entry.upload), ('↓', entry.download)) if value)
        elif row.observed_rule:
            outcome = row.observed_rule
        elif entry.kind == 'observed':
            outcome = row.status
        top = Gtk.Box(spacing=8)
        name = caption(row.app, 'app-name')
        name.set_hexpand(True)
        chevron = Gtk.Image(icon_name='go-next-symbolic', pixel_size=12)
        chevron.add_css_class('muted')
        event_label = state_badge(row.status, event) if row.observed_verdict else caption(event, style)
        for child in (caption(stamp, 'mono', 'muted'), name, event_label, chevron):
            top.append(child)
        bottom = Gtk.Box(spacing=8)
        destination = caption(detail, 'muted')
        destination.set_hexpand(True)
        bottom.append(destination)
        if outcome:
            value = state_badge(outcome) if entry.kind == 'observed' else caption(outcome, 'mono')
            if entry.kind != 'observed':
                value.set_max_width_chars(28)
            bottom.append(value)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        content.add_css_class('log-entry')
        content.append(top)
        content.append(bottom)
        content.set_tooltip_text('\n'.join(filter(None, (event, event_interval(entry), row.app, detail, outcome))))
        widget = Gtk.ListBoxRow(child=content)
        widget.entry = entry
        return widget
