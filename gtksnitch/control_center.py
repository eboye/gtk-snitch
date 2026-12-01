import json
import os
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from math import ceil
from time import monotonic, time

from gi.repository import Adw, GLib, Gtk

from .connection_explanation_ui import show_connection_explanation
from .connection_log import DENIAL_WINDOW_SECONDS, denial_totals
from .connection_modes import CONNECTION_MODES
from .control_center_history import CHART_HEIGHT, HistoryScrubber
from .control_center_widgets import (
    DenialWidget,
    EncryptedDNSWidget,
    TrafficVolumeWidget,
    style_metrics,
)
from .firewall import DURATIONS, SHARED_PROFILE_LABEL, SHARED_RULE_LABEL, Rule
from .firewall_activity import verified_programs
from .firewall_ui import options, profile_choices, run_application_job
from .live import HIDDEN_CONNECTION
from .preferences import settings_path, write_settings
from .route_animation import is_open
from .traffic_chart import format_transfer
from .traffic_range import TrafficRange
from .ui import content_box, dialog_layout, icon_button, vertical_scroll, wrap_label

QUICK_DURATION = 'five-minutes'
QUICK_DURATION_LABEL = '5 min'
WIDGET_SIZES = {'compact': 'Compact', 'standard': 'Standard', 'expanded': 'Expanded'}
VISIBLE_ROWS = {'compact': 2, 'standard': 4, 'expanded': 8}
WIDGET_NAMES = {
    'live-traffic': 'Live traffic',
    'recent-blocks': 'Recent blocks',
    'top-processes': 'Top processes',
    'traffic-24h': 'Traffic in the last 24 hours',
    'encrypted-dns': 'Encrypted DNS',
    'denied-24h': 'Denied in the last 24 hours',
    'blocked-24h': 'Blocked by lists in the last 24 hours',
}
DEFAULT_WIDGET_LAYOUT = tuple(WIDGET_NAMES)


@dataclass(frozen=True)
class WidgetLayout:
    order: tuple[str, ...] = DEFAULT_WIDGET_LAYOUT
    sizes: dict[str, str] = field(default_factory=dict)

    def size(self, key):
        return self.sizes.get(key, 'standard')


def control_center_layout_path():
    return settings_path().with_name('control-center.json')


def load_control_center_layout():
    try:
        stored = json.loads(control_center_layout_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return WidgetLayout()
    order = stored.get('order') if isinstance(stored, dict) else stored
    if not isinstance(order, list):
        return WidgetLayout()
    known_widgets = tuple(dict.fromkeys(key for key in order if isinstance(key, str) and key in WIDGET_NAMES))
    sizes = stored.get('sizes') if isinstance(stored, dict) else None
    sizes = {key: size for key, size in sizes.items()
             if key in WIDGET_NAMES and isinstance(size, str) and size in WIDGET_SIZES} if isinstance(sizes, dict) else {}
    return WidgetLayout(known_widgets if known_widgets or not order else DEFAULT_WIDGET_LAYOUT, sizes)


def save_control_center_layout(layout):
    write_settings(control_center_layout_path(), {'order': layout.order, 'sizes': layout.sizes})


def clear_control_center_layout():
    control_center_layout_path().unlink(missing_ok=True)


class WidgetLayoutDialog(Adw.Dialog):
    def __init__(self, window, layout):
        super().__init__(title='Customize widgets', content_width=420, content_height=330)
        self.window = window
        self.rows = {}
        content = content_box()
        content.append(wrap_label('Choose which widgets to show and how much space each one uses.', 'dim-label'))
        self.widget_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=['boxed-list'])
        for key, name in WIDGET_NAMES.items():
            row = Adw.ActionRow(title=name, use_markup=False)
            row.check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            row.add_prefix(row.check)
            row.set_activatable_widget(row.check)
            row.check.update_property([Gtk.AccessibleProperty.LABEL], [f'Show {name}'])
            row.size = Gtk.DropDown.new_from_strings(list(WIDGET_SIZES.values()))
            row.size.set_valign(Gtk.Align.CENTER)
            row.size.update_property([Gtk.AccessibleProperty.LABEL], [f'Size of {name}'])
            row.add_suffix(row.size)
            row.up = icon_button('go-up-symbolic', f'Move {name} up')
            row.down = icon_button('go-down-symbolic', f'Move {name} down')
            for button, offset in ((row.up, -1), (row.down, 1)):
                button.add_css_class('flat')
                row.add_suffix(button)
                button.connect('clicked', self.move, row, offset)
            row.key = key
            self.rows[key] = row
        self.load_rows(layout)
        content.append(self.widget_list)
        reset = Gtk.Button(label='Restore Default Layout', halign=Gtk.Align.START)
        reset.connect('clicked', lambda _button: self.load_rows(WidgetLayout()))
        content.append(reset)
        self.feedback = wrap_label('', 'error')
        self.feedback.set_visible(False)
        content.append(self.feedback)
        save = Gtk.Button(label='Save', css_classes=['suggested-action'])
        save.connect('clicked', self.save)
        dialog_layout(self, content, save)

    def load_rows(self, layout):
        self.widget_list.remove_all()
        for key in dict.fromkeys((*layout.order, *WIDGET_NAMES)):
            row = self.rows[key]
            row.check.set_active(key in layout.order)
            row.size.set_selected(tuple(WIDGET_SIZES).index(layout.size(key)))
            self.widget_list.append(row)
        self.update_arrows()

    def update_arrows(self):
        for row in self.rows.values():
            row.up.set_sensitive(row.get_index() > 0)
            row.down.set_sensitive(row.get_index() < len(self.rows) - 1)

    def move(self, button, row, offset):
        index = row.get_index() + offset
        self.widget_list.remove(row)
        self.widget_list.insert(row, index)
        self.update_arrows()
        (button if button.get_sensitive() else row.check).grab_focus()

    def save(self, _button):
        rows = tuple(sorted(self.rows.values(), key=lambda row: row.get_index()))
        selected = {row.key: tuple(WIDGET_SIZES)[row.size.get_selected()] for row in rows}
        sizes = {key: size for key, size in selected.items() if size != 'standard'}
        layout = WidgetLayout(tuple(row.key for row in rows if row.check.get_active()), sizes)
        try:
            save_control_center_layout(layout)
        except OSError:
            self.feedback.set_label('Could not save the widget layout.')
            self.feedback.set_visible(True)
            return
        self.window.apply_widget_layout(layout)
        self.close()


def temporary_endpoint_rule(connection, action, profile):
    if (connection.uid not in (None, os.getuid()) or connection.direction == 'incoming'
            or connection.protocol not in ('TCP', 'UDP') or not 1 <= connection.port <= 65535):
        return None
    programs = verified_programs(connection, include_reported=True)
    if len(programs) != 1:
        return None
    try:
        return Rule('opensnitch', action, QUICK_DURATION, executable=programs[0], address=connection.ip,
                    protocol=connection.protocol.lower(), port=connection.port, profile=profile, priority=1)
    except ValueError:
        return None


def rank_processes(rows, measure):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row.app].append(row)
    processes = [(name, measure(connections), connections) for name, connections in grouped.items()]
    return sorted(processes, key=lambda item: (-(sum(item[1]) if item[1] is not None else -1),
                                               -len(item[2]), item[0].casefold()))


def active_processes(rows, current_rates):
    return rank_processes((row for row in rows if is_open(row) and not row.blocked), current_rates)


def historical_processes(samples, *, hide=None):
    if not samples:
        return []
    selection = TrafficRange.capture(samples, 0, len(samples) - 1, reports=())
    measured = (row for row, _seen in selection.connections.values()
                if row.key in selection.transferred and row.key != HIDDEN_CONNECTION.key and not (hide and hide(row)))
    return rank_processes(measured, selection.totals)


def live_traffic_rates(rows, current_rates, *, hidden=False):
    if rows is None:
        return None
    measured = [row for row in rows if is_open(row) and not row.blocked]
    if hidden:
        measured.append(HIDDEN_CONNECTION)
    return current_rates(measured)


class ControlCenterWindow(Adw.ApplicationWindow):
    def __init__(self, application, *, change_mode, show_dashboard, show_denial_log):
        super().__init__(application=application, title='GTKSnitch Control Center',
                         default_width=480, default_height=610)
        self.add_css_class('snitch-window')
        self.firewall = application.firewall
        self.change_mode = change_mode
        self.mode_value = 'default'
        self.policy = None
        self.opensnitch_available = False
        self.refresh_source = 0
        self.reading = False
        self.busy = False
        self.policy_version = 0
        self.updating_controls = False
        self.profile_ids = ('',)
        self.blocked_rows = {}
        self.process_rows = {}
        self.widget_editor = None
        self.latest_capture = None
        self.history_hide = None
        self.next_denial_refresh = 0

        header = Adw.HeaderBar()
        dashboard = icon_button('view-grid-symbolic', 'Open dashboard')
        dashboard.connect('clicked', lambda _button: show_dashboard())
        header.pack_end(dashboard)
        shortcut = icon_button('input-keyboard-symbolic', 'Configure Control Center shortcut')
        shortcut.set_action_name('app.control-center-shortcut')
        header.pack_end(shortcut)
        customize = icon_button('preferences-system-symbolic', 'Customize widgets')
        customize.connect('clicked', self.customize_widgets)
        header.pack_start(customize)

        self.profile = Adw.ComboRow(title='Firewall profile')
        options(self.profile, [SHARED_PROFILE_LABEL])
        self.profile.connect('notify::selected', self.select_profile)
        self.mode = Adw.ComboRow(title='OpenSnitch mode')
        options(self.mode, list(CONNECTION_MODES.values()))
        self.mode.connect('notify::selected', self.select_mode)
        controls = Adw.PreferencesGroup()
        controls.add(self.profile)
        controls.add(self.mode)
        self.pause = Gtk.Button(label='Pause Rules for 5 Minutes', halign=Gtk.Align.START)
        self.pause.connect('clicked', self.toggle_pause)
        self.policy_status = wrap_label('Checking firewall status…', 'dim-label')

        self.upload = Gtk.Label(label='—', xalign=0)
        self.download = Gtk.Label(label='—', xalign=0)
        self.upload_caption = wrap_label('Upload', 'dim-label')
        self.download_caption = wrap_label('Download', 'dim-label')
        self.traffic_values = Gtk.Box(spacing=14, homogeneous=True)
        for label, caption, style in ((self.upload, self.upload_caption, 'upload'),
                                      (self.download, self.download_caption, 'download')):
            label.add_css_class(style)
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            column.append(caption)
            column.append(label)
            self.traffic_values.append(column)
        traffic = Adw.PreferencesGroup(title=WIDGET_NAMES['live-traffic'])
        traffic.add(self.traffic_values)
        self.history_chart = HistoryScrubber(self.render_capture)
        history_overlay = Gtk.Overlay(child=self.history_chart)
        history_overlay.add_overlay(self.history_chart.theme)
        traffic.add(history_overlay)
        self.history_caption = wrap_label('Past 5 minutes', 'dim-label')
        self.history_caption.set_hexpand(True)
        self.return_live = Gtk.Button(label='Live', tooltip_text='Return to live traffic', sensitive=False)
        self.return_live.connect('clicked', lambda _button: self.history_chart.clear())
        timeline = Gtk.Box(spacing=6)
        timeline.append(self.history_caption)
        timeline.append(self.return_live)
        traffic.add(timeline)
        self.traffic_status = wrap_label('Waiting for socket data…', 'dim-label')
        traffic.add(self.traffic_status)

        self.blocks = Adw.PreferencesGroup(title=WIDGET_NAMES['recent-blocks'])
        self.empty_blocks = wrap_label('Waiting for socket data…', 'dim-label')
        self.blocks.add(self.empty_blocks)
        self.block_list = self.build_list(self.blocks)
        processes = Adw.PreferencesGroup(title=WIDGET_NAMES['top-processes'])
        self.empty_processes = wrap_label('Waiting for socket data…', 'dim-label')
        processes.add(self.empty_processes)
        self.process_list = self.build_list(processes)

        self.traffic_volume = TrafficVolumeWidget(WIDGET_NAMES['traffic-24h'])
        self.dns_status = EncryptedDNSWidget(WIDGET_NAMES['encrypted-dns'], self, application.encrypted_dns)
        self.denial_widgets = {
            scope: DenialWidget(WIDGET_NAMES[f'{scope}-24h'], scope, show_denial_log)
            for scope in ('denied', 'blocked')
        }
        content = content_box()
        self.widgets = {
            'live-traffic': traffic, 'recent-blocks': self.blocks, 'top-processes': processes,
            'traffic-24h': self.traffic_volume, 'encrypted-dns': self.dns_status,
            **{f'{scope}-24h': widget for scope, widget in self.denial_widgets.items()},
        }
        self.widget_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        for widget in self.widgets.values():
            self.widget_box.append(widget)
        self.empty_widgets = wrap_label('No widgets shown. Use Customize widgets to add one.', 'dim-label')
        for widget in (controls, self.pause, self.policy_status, self.widget_box, self.empty_widgets):
            content.append(widget)
        self.apply_widget_layout(load_control_center_layout())
        self.toasts = Adw.ToastOverlay(child=vertical_scroll(content))
        layout = Adw.ToolbarView(content=self.toasts)
        layout.add_top_bar(header)
        self.set_content(layout)
        self.update_controls()
        self.connect('map', self.on_map)
        self.connect('unmap', self.on_unmap)

    def apply_widget_layout(self, layout):
        self.widget_layout = layout
        self.empty_widgets.set_visible(not layout.order)
        for key, widget in self.widgets.items():
            widget.set_visible(key in layout.order)
        previous = None
        for key in layout.order:
            widget = self.widgets[key]
            self.widget_box.reorder_child_after(widget, previous)
            previous = widget
        traffic_size = layout.size('live-traffic')
        style_metrics(self.traffic_values, (self.upload, self.download), traffic_size)
        self.history_chart.set_content_height(CHART_HEIGHT[traffic_size])
        self.traffic_volume.set_size(layout.size('traffic-24h'))
        self.dns_status.set_size(layout.size('encrypted-dns'))
        for scope, widget in self.denial_widgets.items():
            widget.set_size(layout.size(f'{scope}-24h'))
        self.next_denial_refresh = 0
        if 'live-traffic' not in layout.order and self.history_chart.selection is not None:
            self.history_chart.clear()
        else:
            self.render_capture()

    def customize_widgets(self, _button):
        self.widget_editor = WidgetLayoutDialog(self, self.widget_layout)
        self.widget_editor.connect('closed', self.on_widget_editor_closed)
        self.widget_editor.present(self)

    def on_widget_editor_closed(self, dialog):
        if self.widget_editor is dialog:
            self.widget_editor = None

    def reset_widget_layout(self):
        if self.widget_editor is not None:
            self.widget_editor.force_close()
        self.history_chart.clear()
        self.apply_widget_layout(WidgetLayout())

    @staticmethod
    def build_list(group):
        rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        rows.add_css_class('boxed-list')
        rows.set_sort_func(lambda left, right: left.rank - right.rank)
        group.add(rows)
        return rows

    def on_map(self, _window):
        self.reload_policy()
        self.refresh_source = GLib.timeout_add_seconds(6, self.reload_policy)

    def on_unmap(self, _window):
        if self.refresh_source:
            GLib.source_remove(self.refresh_source)
            self.refresh_source = 0

    def reload_policy(self):
        if self.reading or self.busy:
            return GLib.SOURCE_CONTINUE
        self.reading = True
        version = self.policy_version

        def read():
            policy, _usage = self.firewall.read_policy_with_usage()
            backends = self.firewall.available_backends()
            return policy, any(backend == 'opensnitch' for backend, _scope in backends)

        def loaded(result, error):
            self.reading = False
            if self.get_application() is None or self.busy:
                return
            if version != self.policy_version:
                self.reload_policy()
                return
            if error:
                self.policy, self.opensnitch_available = None, False
            else:
                self.policy, self.opensnitch_available = result
            status = error or ('Rules are paused' if not self.policy.enabled else
                               '' if self.opensnitch_available else 'OpenSnitch is disconnected')
            if self.policy is not None and self.policy.pause_until:
                seconds = max(0, ceil(self.policy.pause_until - time()))
                minutes, seconds = divmod(seconds, 60)
                status = f'Rules resume in {minutes}:{seconds:02d}' if minutes or seconds else 'Resuming rules…'
            if self.policy is not None and self.policy.management.notice:
                status = ' '.join(filter(None, (status, self.policy.management.notice)))
            self.policy_status.set_label(status)
            self.policy_status.set_visible(bool(status))
            self.update_controls()

        run_application_job(self.get_application(), read, loaded)
        return GLib.SOURCE_CONTINUE

    def update_controls(self):
        self.updating_controls = True
        policy = self.policy
        controls = policy.management if policy is not None else None
        rules_locked = bool(controls and controls.rules_locked)
        identifiers, names = profile_choices(policy.profiles if policy is not None else {})
        model = self.profile.get_model()
        if [model.get_string(index) for index in range(model.get_n_items())] != names or identifiers != self.profile_ids:
            options(self.profile, names)
        self.profile_ids = identifiers
        self.profile.set_selected(identifiers.index(policy.active_profile if policy is not None else ''))
        self.profile.set_sensitive(policy is not None and len(identifiers) > 1 and not self.busy and not rules_locked)
        self.mode.set_selected(tuple(CONNECTION_MODES).index(self.mode_value))
        self.mode.set_sensitive(not self.busy and not (controls and controls.mode_locked))
        self.pause.set_label('Resume Rules Now' if policy and policy.pause_until else 'Pause Rules for 5 Minutes')
        self.pause.set_sensitive(not self.busy and not rules_locked
                                 and policy is not None and (policy.enabled or bool(policy.pause_until)))
        self.updating_controls = False
        for row in self.blocked_rows.values():
            self.update_endpoint_action(row)
        for process in self.process_rows.values():
            for row in process.endpoints.values():
                self.update_endpoint_action(row)

    def update_mode(self, mode):
        if mode in CONNECTION_MODES:
            self.mode_value = mode
            self.update_controls()

    def toggle_pause(self, _button):
        if self.policy is None or self.busy:
            return
        if self.policy.pause_until:
            self.submit(lambda: self.firewall.set_enabled(True), 'Firewall rules resumed.')
        elif self.policy.enabled:
            self.submit(self.firewall.pause_rules_for_five_minutes, 'Firewall rules paused for five minutes.')

    def select_mode(self, row, _property):
        if not self.updating_controls and row.get_selected() < len(CONNECTION_MODES):
            self.change_mode(tuple(CONNECTION_MODES)[row.get_selected()])

    def select_profile(self, row, _property):
        if self.updating_controls or self.policy is None or self.busy or row.get_selected() >= len(self.profile_ids):
            return
        identifier = self.profile_ids[row.get_selected()]
        if identifier != self.policy.active_profile:
            self.submit(lambda: self.firewall.set_active_profile(identifier), 'Firewall profile switched')

    def update_capture(self, rows, current_rates, *, notice='', hidden=False, history=None, hide=None):
        self.latest_capture = rows, current_rates, notice, hidden
        if history is not None:
            self.update_history(history, hide=hide, force_volume=False)
        else:
            self.render_capture()

    def update_history(self, history, *, hide=None, force_volume=True):
        self.history_hide = hide
        self.history_chart.set_samples(history.recent, now=time())
        self.traffic_volume.update_history(history, force=force_volume)
        if any(widget.get_visible() for widget in self.denial_widgets.values()):
            tick = monotonic()
            if force_volume or tick >= self.next_denial_refresh:
                self.next_denial_refresh = tick + 10
                through = time()
                samples = history.samples
                recent = bool(samples and samples[-1].ended_at > through - DENIAL_WINDOW_SECONDS)
                partial = (history.retention_seconds < DENIAL_WINDOW_SECONDS or not recent
                           or samples[0].started_at > through - DENIAL_WINDOW_SECONDS + 2)
                counts = denial_totals(samples, through=through, hide=hide) if recent else (None, None)
                for widget, count in zip(self.denial_widgets.values(), counts):
                    widget.update(count, through, partial=partial)
        self.render_capture()

    def render_capture(self):
        interval = self.history_chart.selection
        self.return_live.set_sensitive(interval is not None)
        self.upload_caption.set_label('Uploaded' if interval is not None else 'Upload')
        self.download_caption.set_label('Downloaded' if interval is not None else 'Download')
        if interval is not None:
            start = datetime.fromtimestamp(interval.start)
            end = datetime.fromtimestamp(min(interval.end, max(interval.start, time())))
            self.history_caption.set_label(f'{start:%X} – {end:%X}')
            self.set_traffic_values(interval.totals)
            status = 'No measured transfer in this interval.' if interval.totals is None else ''
            self.traffic_status.set_label(status)
            self.traffic_status.set_visible(bool(status))
            self.empty_blocks.set_label('No OpenSnitch blocks in this interval.')
            self.empty_processes.set_label('No measured process traffic in this interval.')
            blocks = [row for row in interval.blocks if not (self.history_hide and self.history_hide(row))]
            processes = historical_processes(interval.samples, hide=self.history_hide)
            self.show_activity(blocks, processes, historical=True)
            return
        self.history_caption.set_label('Past 5 minutes')
        if self.latest_capture is None:
            self.set_traffic_values(None)
            for status in (self.traffic_status, self.empty_blocks, self.empty_processes):
                status.set_label('Waiting for socket data…')
            self.traffic_status.set_visible(True)
            self.show_activity((), ())
            return
        rows, current_rates, notice, hidden = self.latest_capture
        available = rows is not None
        rates = live_traffic_rates(rows, current_rates, hidden=hidden)
        rows = rows or ()
        self.set_traffic_values(rates, rates=True)
        status = notice or ('Capture unavailable' if not available else
                            'Traffic counters unavailable' if rates is None else '')
        self.traffic_status.set_label(status)
        self.traffic_status.set_visible(bool(status))
        self.empty_blocks.set_label('No recent OpenSnitch blocks.' if available else 'Capture unavailable.')
        self.empty_processes.set_label('No active connections.' if available else 'Capture unavailable.')
        blocks = sorted((row for row in rows if row.observed_blocked), key=lambda row: -row.last_seen)
        self.show_activity(blocks, active_processes(rows, current_rates))

    def set_traffic_values(self, pair, *, rates=False):
        for label, value in zip((self.upload, self.download), pair or (None, None)):
            label.set_label(format_transfer(value, rate=rates) if value is not None else '—')

    def show_activity(self, blocks, processes, *, historical=False):
        block_limit = VISIBLE_ROWS[self.widget_layout.size('recent-blocks')]
        process_limit = VISIBLE_ROWS[self.widget_layout.size('top-processes')]
        self.update_blocks(blocks[:block_limit])
        self.update_processes(processes[:process_limit], historical=historical)

    def update_blocks(self, connections):
        self.empty_blocks.set_visible(not connections)
        for key in self.blocked_rows.keys() - {connection.key for connection in connections}:
            self.block_list.remove(self.blocked_rows.pop(key))
        for rank, connection in enumerate(connections):
            if (row := self.blocked_rows.get(connection.key)) is None:
                row = self.blocked_rows[connection.key] = self.endpoint_row('allow')
                row.rank = rank
                self.block_list.append(row)
            row.rank = rank
            self.update_endpoint_row(row, connection, blocked=True)
        self.block_list.invalidate_sort()

    def update_processes(self, processes, *, historical=False):
        self.empty_processes.set_visible(not processes)
        for name in self.process_rows.keys() - {name for name, _rates, _connections in processes}:
            self.process_list.remove(self.process_rows.pop(name))
        for rank, (name, rates, connections) in enumerate(processes):
            if (row := self.process_rows.get(name)) is None:
                row = self.process_rows[name] = Adw.ExpanderRow(title=name, use_markup=False, title_lines=1)
                row.endpoints = {}
                row.rank = rank
                self.process_list.append(row)
            row.rank = rank
            count = len(connections)
            description = f'{count} connection' + ('s' if count != 1 else '')
            if rates is not None:
                sent, received = (format_transfer(value, rate=not historical) for value in rates)
                description = f'{description} · ↑ {sent} · ↓ {received}'
            row.set_subtitle(description)
            endpoints = {}
            for connection in connections:
                endpoints.setdefault((connection.protocol, connection.endpoint), connection)
                if len(endpoints) >= VISIBLE_ROWS[self.widget_layout.size('top-processes')]:
                    break
            for key in row.endpoints.keys() - endpoints.keys():
                row.remove(row.endpoints.pop(key))
            for key, connection in endpoints.items():
                if (endpoint := row.endpoints.get(key)) is None:
                    endpoint = row.endpoints[key] = self.endpoint_row('deny')
                    row.add_row(endpoint)
                self.update_endpoint_row(endpoint, connection)
        self.process_list.invalidate_sort()

    def endpoint_row(self, action):
        verb = 'Allow' if action == 'allow' else 'Block'
        row = Adw.ActionRow(use_markup=False, title_lines=1, subtitle_lines=1)
        row.action = action
        explain = icon_button('dialog-information-symbolic', 'Explain connection')
        explain.add_css_class('flat')
        explain.connect('clicked', lambda _button: show_connection_explanation(self, row.connection))
        row.add_suffix(explain)
        row.button = Gtk.Button(label=f'{verb} {QUICK_DURATION_LABEL}…', valign=Gtk.Align.CENTER)
        row.button.connect('clicked', lambda _button: self.confirm_rule(row.connection, action))
        row.add_suffix(row.button)
        return row

    def update_endpoint_row(self, row, connection, *, blocked=False):
        row.connection = connection
        destination = connection.observed_host or connection.host or connection.endpoint
        row.set_title(destination)
        description = f'{connection.protocol} {connection.endpoint}' if destination != connection.endpoint else connection.protocol
        row.set_subtitle(f'{connection.app} · {description}' if blocked else description)
        row.set_tooltip_text(row.get_title() + '\n' + row.get_subtitle())
        self.update_endpoint_action(row)

    def update_endpoint_action(self, row):
        policy = self.policy
        rule = temporary_endpoint_rule(row.connection, row.action, policy.active_profile) if policy is not None else None
        row.button.set_visible(self.opensnitch_available and rule is not None)
        row.button.set_sensitive(bool(policy and policy.enabled and not policy.management.rules_locked and not self.busy))

    def confirm_rule(self, connection, action):
        policy = self.policy
        if policy is None or not policy.enabled or not self.opensnitch_available or self.busy:
            return
        rule = temporary_endpoint_rule(connection, action, policy.active_profile)
        if rule is None:
            return
        verb = 'Allow' if action == 'allow' else 'Block'
        profile = policy.profiles.get(rule.profile, SHARED_RULE_LABEL)
        detail = f'{rule.executable}\n{connection.protocol} {connection.endpoint}\n{profile}'
        dialog = Adw.AlertDialog(heading=f'{verb} this connection for {DURATIONS[QUICK_DURATION]}?',
                                 body=detail, body_use_markup=False)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('apply', verb)
        dialog.set_close_response('cancel')
        if action == 'deny':
            dialog.set_response_appearance('apply', Adw.ResponseAppearance.DESTRUCTIVE)

        def respond(_dialog, response):
            if response == 'apply' and not self.busy:
                if self.policy is None or self.policy.active_profile != rule.profile:
                    self.toast('The active firewall profile changed. Reopen the connection action.')
                else:
                    self.submit(lambda: self.firewall.change(rule), f'{verb} rule saved for {DURATIONS[QUICK_DURATION]}')

        dialog.connect('response', respond)
        dialog.present(self)

    def submit(self, work, success):
        self.busy = True
        self.policy_version += 1
        self.update_controls()
        application = self.get_application()

        def finished(_result, error):
            self.busy = False
            if dashboard := application.dashboard_window():
                dashboard.refresh_firewall()
            if self.get_application() is not None:
                self.update_controls()
                self.toast(error or success)
                self.reload_policy()

        run_application_job(application, work, finished)

    def toast(self, message):
        toast = Adw.Toast.new(message)
        toast.set_use_markup(False)
        self.toasts.add_toast(toast)
