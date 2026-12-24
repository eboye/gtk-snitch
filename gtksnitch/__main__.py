import json
import os
import sys
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime
from io import StringIO
from itertools import count
from pathlib import Path
from shlex import join as join_arguments
from shlex import quote
from threading import Thread
from time import time
from weakref import ref

import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
gi.require_version('Graphene', '1.0')
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Graphene, Gtk, Pango

from .app_identity_admin import valid_app_identity
from .application_icons import ApplicationIcons, installed_app_icons
from .atlas import COMPACT_MAP_WIDTH, Atlas
from .blocklist_ui import BlocklistDialog, BlocklistEntriesDialog
from .connection_badges import state_badge, update_state_badge
from .connection_explanation_ui import (
    connection_explanation_button,
    show_connection_explanation,
)
from .connection_groups import connection_hostname, destination_group, group_path
from .connection_history import ConnectionHistory, mark_first_seen
from .connection_log import LogEntry, LogReader
from .connection_log_ui import (
    ConnectionLog,
    event_caption,
    event_interval,
    log_entry_text,
)
from .connection_modes import CONNECTION_MODES, MONITOR_RULE_ACTIONS, PromptDefaults
from .connection_privacy import EndpointSharing, local_account
from .connection_prompt_ui import ConnectionPromptController, PromptDefaultsDialog
from .connection_review import ConnectionReview, review_key
from .connection_review_ui import ReviewDialog
from .connections import (
    APPS,
    CONNECTION_GROUPINGS,
    CONNECTION_SORTS,
    ORIGIN,
    SAMPLE_CONNECTIONS,
    UDP_PEER_STATE,
    UNKNOWN_PROCESS,
    Connection,
    Place,
    ProcessOwner,
    with_country_flag,
)
from .control_center import (
    ControlCenterWindow,
    clear_control_center_layout,
    live_traffic_rates,
)
from .control_center_shortcut import (
    ControlCenterShortcut,
    ControlCenterShortcutDialog,
)
from .device_location import DeviceLocation
from .encrypted_dns import EncryptedDNS
from .encrypted_dns_ui import EncryptedDNSDialog
from .favicons import FaviconCache
from .filters import ConnectionFilters, FromNow, exclude_domain
from .firewall import SHARED_PROFILE_LABEL, FirewallError, FirewallRules, FirewallState
from .firewall_activity import (
    FirewallActivity,
    RuleMatcher,
    connection_status,
    process_firewall_statuses,
    rules_by_executable,
    verified_programs,
)
from .firewall_ui import (
    AppHashReviewDialog,
    ApplicableRulesView,
    BlockReasonDialog,
    RuleEditor,
    RuleManager,
    RulePriorityDialog,
    approve_reviewed_hash,
    profile_choices,
    run_application_job,
    run_job,
)
from .flatpak_icons import ICON_BATCH_SIZE
from .host_client import HostClient
from .icon_ui import set_process_image, with_logo
from .idle_work import IdleWork
from .live import HIDDEN_CONNECTION, sum_traffic
from .map_glass import map_glass
from .monitor import SocketMonitor
from .opensnitch import OpenSnitch
from .organization_logos import connection_destination_logo, organization_logo
from .packet_capture_ui import can_capture_packets, show_packet_capture
from .panels import PanelSlide, panel_slide_spring, resizable_sidebar
from .preferences import (
    DEFAULT_FAVICON_CACHE_BYTES,
    DEFAULT_TRAFFIC_HISTORY_SECONDS,
    FAVICON_CACHE_MAX_BYTES,
    FAVICON_CACHE_MIN_BYTES,
    FAVICON_CACHE_SIZES,
    FAVICON_CACHE_UNITS,
    TRAFFIC_HISTORY_RETENTION,
    WorkspacePreferences,
    clear_app_hash_replacement_choices,
    clear_origin,
    clear_workspace,
    format_favicon_cache_limit,
    load_origin,
    load_workspace,
    parse_favicon_cache_limit,
    parse_traffic_history_retention,
    save_origin,
    save_workspace,
    valid_favicon_cache_limit,
    valid_traffic_history_retention,
)
from .processes import socket_unit
from .reference_data import clear_filter_sources
from .route_animation import is_open, motion_enabled
from .route_trace import trace_route
from .rule_evidence import explain_block, process_rule_matches
from .setup import install_setup_tool, open_setup_terminal, read_setup_status
from .setup_ui import SetupWizard
from .theme import ThemeColors
from .trace_store import SavedTrace, TraceStore
from .traffic_chart import (
    TRAFFIC_SCALES,
    TrafficChart,
    format_sample_interval,
    format_transfer,
)
from .traffic_history import HistoryDeletion
from .traffic_store import TrafficRecorder
from .traffic_tray import TrafficTray
from .ui import CLEAR_FILTERS, EmptyState, vertical_scroll, wrap_label
from .wifi_profiles import WifiProfileMonitor

DETAILS_DRAWER_WIDTH = 840
CONTENT_TRANSITION_MS = 140
CONNECTION_TOTALS_TOOLTIP = 'Cumulative bytes sent and received for this TCP socket, as of the last capture.'
CONNECTION_SPEED_TOOLTIP = 'TCP upload and download averaged over the latest sample.'
RANGE_TOTALS_TOOLTIP = 'Measured TCP bytes sent and received in the selected chart range.'
APPEARANCE_SCHEMES = {
    'system': Adw.ColorScheme.DEFAULT,
    'light': Adw.ColorScheme.FORCE_LIGHT,
    'dark': Adw.ColorScheme.FORCE_DARK,
}


def label(text, *styles, xalign=0):
    widget = Gtk.Label(label=text, xalign=xalign)
    for style in styles:
        widget.add_css_class(style)
    return widget


def format_hop_count(count):
    return f'{count} {"hop" if count == 1 else "hops"}'


def process_tree_caption(process):
    return f'{process.name} (PID {process.pid})' if process.name else f'PID {process.pid}'


def format_process_tree(lineage, complete):
    lines = [] if complete else ['Earlier ancestors unavailable']
    for depth, process in enumerate(lineage):
        indent = '  ' * depth
        branch = '└─ ' if depth else ''
        lines.append(f'{indent}{branch}{process_tree_caption(process)}')
        details = indent + ' ' * max(2, len(branch))
        if process.executable:
            lines.append(f'{details}Executable  {process.executable}')
        if process.arguments:
            lines.append(f'{details}Command line  {join_arguments(process.arguments)}')
        if process.arguments_truncated:
            lines.append(f'{details}Command line truncated at capture')
    return '\n'.join(lines)


def format_process_tree_json(lineage, complete):
    record = {
        'ancestry_complete': complete,
        'lineage': [
            {
                'pid': int(process.pid) if process.pid.isdecimal() else None,
                'name': process.name,
                'executable': process.executable or None,
                'arguments': process.arguments,
                'arguments_truncated': process.arguments_truncated,
            }
            for process in lineage
        ],
    }
    return json.dumps(record, ensure_ascii=False, indent=2) + '\n'


def box(orientation, spacing, *widgets):
    widget = Gtk.Box(orientation=orientation, spacing=spacing)
    for child in widgets:
        widget.append(child)
    return widget


def vertical(spacing, *widgets):
    return box(Gtk.Orientation.VERTICAL, spacing, *widgets)


def horizontal(spacing, *widgets):
    return box(Gtk.Orientation.HORIZONTAL, spacing, *widgets)


def inset(widget, margin):
    widget.set_margin_top(margin)
    widget.set_margin_bottom(margin)
    widget.set_margin_start(margin)
    widget.set_margin_end(margin)
    return widget


def icon(name, style=None):
    widget = Gtk.Image.new_from_icon_name(name)
    if style:
        widget.add_css_class(style)
    return widget


def button(name, tooltip, callback):
    widget = Gtk.Button(icon_name=name, tooltip_text=tooltip)
    widget.update_property([Gtk.AccessibleProperty.LABEL], [tooltip])
    widget.connect('clicked', lambda _button: callback())
    return widget


def rule_menu_label(caption):
    text = label(caption)
    text.set_ellipsize(Pango.EllipsizeMode.END)
    text.set_max_width_chars(32)
    text.set_tooltip_text(caption)
    return text


def rule_menu_content(caption, icon_name):
    text = rule_menu_label(caption)
    text.set_hexpand(True)
    return horizontal(9, icon(icon_name), text)


def rule_menu_button(caption, icon_name, action, target=None):
    widget = Gtk.Button(child=rule_menu_content(caption, icon_name), action_name=action,
                        action_target=target)
    widget.add_css_class('flat')
    return widget


def rule_popover(buttons, title=None):
    if title is not None:
        heading = inset(rule_menu_label(title), 6)
        heading.add_css_class('muted')
        buttons = [heading, *buttons]
    items = Gio.Menu()
    for index in range(len(buttons)):
        entry = Gio.MenuItem.new(None, None)
        entry.set_attribute_value('custom', GLib.Variant('s', f'item-{index}'))
        items.append_item(entry)
    model = Gio.Menu()
    model.append_section(None, items)
    menu = Gtk.PopoverMenu.new_from_model(model)
    for index, widget in enumerate(buttons):
        menu.add_child(widget, f'item-{index}')
    return menu


def toolbar_view(content, header):
    view = Adw.ToolbarView(content=content)
    view.add_top_bar(header)
    return view


def pane_header(title):
    caption = label(title, 'window-title', xalign=0.5)
    caption.set_ellipsize(Pango.EllipsizeMode.END)
    return Adw.HeaderBar(title_widget=caption)


def add_breakpoint(host, condition, *settings):
    breakpoint = Adw.Breakpoint.new(Adw.BreakpointCondition.parse(condition))
    for widget, property_name, value in settings:
        setting = GObject.Value(widget.find_property(property_name).value_type, value)
        breakpoint.add_setter(widget, property_name, setting)
    host.add_breakpoint(breakpoint)
    return breakpoint


def content_fade(widget):
    target = Adw.PropertyAnimationTarget.new(widget, 'opacity')
    animation = Adw.TimedAnimation.new(widget, .76, 1, CONTENT_TRANSITION_MS, target)
    animation.set_easing(Adw.Easing.EASE_OUT_CUBIC)
    return animation


def play_content_fade(animation):
    widget = animation.get_widget()
    animation.reset()
    if not widget.get_mapped() or not motion_enabled(widget.get_settings()):
        animation.skip()
        return
    animation.play()


class ProcessContext(Gtk.Box):
    def __init__(self):
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=12, visible=False)
        self.process_filter = label('', 'process-context-label', 'process-context-filter')
        self.selected_process = label('', 'process-context-label')
        self.process_filter_icon = Gtk.Image(pixel_size=14)
        self.selected_process_icon = Gtk.Image(pixel_size=14)
        for caption, image in ((self.process_filter, self.process_filter_icon),
                               (self.selected_process, self.selected_process_icon)):
            caption.set_ellipsize(Pango.EllipsizeMode.END)
            caption.set_max_width_chars(24)
            caption.set_visible(False)
            self.append(horizontal(5, image, caption))
        self.fade = content_fade(self)

    def update(self, process, connection, filter_icon=None, selected_icon=None):
        filter_text = f'Process filter · {process}' if process else ''
        selected_text = selected_tooltip = ''
        if connection is not None:
            selected_text = f'Selected · {connection.app}'
            names = dict.fromkeys((connection.app, *(owner.name for owner in connection.owners)))
            selected_tooltip = f'Selected connection · {", ".join(names)}'
        changed = False
        for caption, image, text, tooltip, spec in (
            (self.process_filter, self.process_filter_icon, filter_text, filter_text, filter_icon),
            (self.selected_process, self.selected_process_icon, selected_text, selected_tooltip, selected_icon),
        ):
            if caption.get_label() != text:
                caption.set_label(text)
                changed = True
            if caption.get_tooltip_text() != (tooltip or None):
                caption.set_tooltip_text(tooltip or None)
            set_process_image(image, spec)
            image.set_visible(spec is not None)
            caption.get_parent().set_visible(bool(text))
            caption.set_visible(bool(text))
        self.set_visible(bool(filter_text or selected_text))
        if changed:
            play_content_fade(self.fade)


class TrafficReadout(Gtk.Box):
    def __init__(self, tooltip, *, caption=None, totals=False, show_details=False):
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, tooltip_text=tooltip)
        self.totals = totals
        self.heading = None
        if caption is not None:
            self.heading = label(caption, 'muted')
            self.heading.set_width_chars(8)
            self.append(self.heading)
        self.upload = label('', 'rate-value', 'mono', 'upload')
        self.download = label('', 'rate-value', 'mono', 'download')
        cells = (self.upload, self.download)
        if show_details:
            self.details = tuple(label('', 'muted', 'mono', 'caption') for _ in cells)
            for detail in self.details:
                detail.set_ellipsize(Pango.EllipsizeMode.END)
                detail.set_visible(False)
            cells = tuple(vertical(2, rate, detail) for rate, detail in zip(cells, self.details))
        values = horizontal(12, *cells)
        values.set_homogeneous(True)
        values.set_hexpand(True)
        self.append(values)
        self.set_values(None)

    def set_values(self, values):
        upload, download = values if values is not None else (None, None)
        for widget, direction, arrow, value in (
            (self.upload, 'Total uploaded' if self.totals else 'Upload rate', '↑', upload),
            (self.download, 'Total downloaded' if self.totals else 'Download rate', '↓', download),
        ):
            if value is None:
                text = '—'
            else:
                text = format_transfer(value, rate=not self.totals)
            caption = f'{arrow} {text}'
            if widget.get_label() != caption:
                widget.set_label(caption)
                accessible = f'{direction} unavailable' if value is None else f'{direction} {text}'
                widget.update_property([Gtk.AccessibleProperty.LABEL], [accessible])
                if widget.get_ellipsize() != Pango.EllipsizeMode.NONE:
                    widget.set_tooltip_text(accessible)


class RangeTrafficReadout(TrafficReadout):
    def __init__(self):
        super().__init__(RANGE_TOTALS_TOOLTIP, totals=True)
        self.set_orientation(Gtk.Orientation.VERTICAL)
        self.set_spacing(4)
        self.summary = label('', 'mono')
        self.summary.set_ellipsize(Pango.EllipsizeMode.END)
        self.append(self.summary)
        self.average = TrafficReadout(
            'Measured TCP upload and download for connections matching your filters, averaged over the full selection.',
            caption='Average',
        )
        self.peak = TrafficReadout(
            'Highest upload and download rates for connections matching your filters across retained samples. '
            'Recent times mark the end of a sample. Archived times show the interval used for the average.',
            caption='Peak', show_details=True,
        )
        for readout in (self.average, self.peak):
            for value in (readout.upload, readout.download):
                value.set_ellipsize(Pango.EllipsizeMode.END)
            self.append(readout)

    def set_range(self, selection, values, peaks):
        self.set_values(values)
        self.set_peaks(peaks)
        total = '—' if values is None else GLib.format_size(sum(values))
        elapsed = max(0, selection.end - selection.start)
        rates = tuple(value / elapsed for value in values) if elapsed and values is not None else None
        self.average.set_values(rates)
        days, remainder = divmod(round(elapsed), 86_400)
        hours, remainder = divmod(remainder, 3600)
        minutes, seconds = divmod(remainder, 60)
        parts = ((days, 'd'), (hours, 'h'), (minutes, 'm'), (seconds, 's'))
        duration = '<1s' if 0 < elapsed < 1 else ' '.join(f'{value}{unit}' for value, unit in parts if value)
        duration = duration or '0s'
        caption = f'Total {total} · {duration}'
        if self.summary.get_label() != caption:
            self.summary.set_label(caption)
            detail = f'Total transferred {total} · Selected duration {duration}'
            self.summary.set_tooltip_text(detail)
            self.summary.update_property([Gtk.AccessibleProperty.LABEL], [detail])

    def set_peaks(self, peaks):
        self.peak.set_values(None if peaks is None else tuple(peak.rate for peak in peaks))
        today = datetime.now().date()
        for detail, direction, peak in zip(self.peak.details, ('upload', 'download'), peaks or (None, None)):
            detail.set_visible(peak is not None and peak.rate > 0)
            if not detail.get_visible():
                continue
            start = datetime.fromtimestamp(peak.started_at).astimezone()
            end = datetime.fromtimestamp(peak.ended_at).astimezone()
            if peak.archived:
                when = f'{start:%H:%M}–{end:%H:%M}'
                day = start
            else:
                when = f'{end:%H:%M:%S}'
                day = end
            if day.date() != today:
                when += f' · {day:%b %d}'
            interval = f'Peak {direction} sample · {format_sample_interval(start, end)}'
            if detail.get_label() != when:
                detail.set_label(when)
            if detail.get_tooltip_text() != interval:
                detail.set_tooltip_text(interval)
                detail.update_property([Gtk.AccessibleProperty.LABEL], [interval])


class AtlasWindow(Adw.ApplicationWindow):
    columns = (('Application', 104), ('Destination', 125), ('Location', 105),
               ('Transport', 73), ('State', 120))

    def __init__(self, application):
        workspace = WorkspacePreferences() if application.demo else load_workspace()
        width, height = workspace.window_size or (1336, 852)
        super().__init__(application=application, title='GTKSnitch', default_width=width, default_height=height,
                         hide_on_close=workspace.connection_mode != 'default')
        self.host = application.host
        self.add_css_class('snitch-window')
        self.set_size_request(420, 430)
        self.demo = application.demo
        self.workspace = workspace
        self.workspace_persistence = not self.demo
        self.workspace_save_source = 0
        self.connection_panel_allocation = 0
        self.connection_panel_ready = False
        self.origin = ORIGIN if self.demo else None
        self.origin_address = ''
        self.origin_from_vpn_exit = False
        self.origin_source = 'manual' if self.origin else 'detecting'
        self.manual_origin_saved = not self.demo and load_origin() is not None
        self.map_only = False
        self.keep_awake = False
        self.idle_inhibitor = 0
        self.selected = None
        self.log_map_connection = None
        self.rows = ()
        self.policy_rows = ()
        self.hidden_rows = ()
        self.hide_rules = ()
        self.hide_matcher = RuleMatcher(())
        self.map_rows = ()
        self.map_marker_rows = ()
        self.connection_history = ConnectionHistory()
        self.history_delete_pending = False
        self.inspected_log_entry = None
        self.connection_review = ConnectionReview()
        self.review_items = ()
        self.dismissed_reviews = set(workspace.dismissed_reviews)
        self.review_rules = ()
        self.review_matcher = RuleMatcher(())
        self.review_error = ''
        self.active_rules = ()
        self.blocklist_exclusions = frozenset()
        self.capture_time = 0
        self.firewall_activity = FirewallActivity()
        self.visible_rows = ()
        self.row_widgets = {}
        self.group_rows = {}
        self.expanded_groups = set()
        self.connection_order = count()
        self.process_counts = None
        self.process_statuses = {}
        self.process_range_totals = None
        self.process_widgets = {}
        self.seen_processes = {}
        self.process_desktop_ids = {}
        self.process_icons = {}
        self.syncing_process_buttons = False
        self.filters = ConnectionFilters()
        self.from_now = None
        self.resetting_filters = False
        self.capture_notice = ''
        self.reconciling = False
        self.received_snapshot = False
        self.geo_notice = ''
        self.tracing_key = None
        self.trace_store = None if self.demo else TraceStore()
        self.saved_traces = self.trace_store.load() if self.trace_store is not None else {}
        self.trace_errors = {}
        self.expanded_trace_hops = set()
        self.compact_table = False
        self.connection_menu = None
        self.theme_colors = ThemeColors(self.redraw_theme_colors)
        self.favicons = application.favicons
        self.atlas = Atlas(lambda connection: self.select_connection(connection, focus=True),
                           self.choose_origin, self.theme_colors, self.remember_map_view,
                           connection_menu=None if self.demo else self.show_connection_menu,
                           filter_location=self.toggle_map_locations,
                           map_hint_dismissed=workspace.map_hint_dismissed, favicons=self.favicons)
        uid = os.getuid()
        self.atlas.traces.update((key, report.trace) for key, report in self.saved_traces.items()
                                 if report.on_map and local_account(report.connection, uid))
        self.atlas.set_globe(self.workspace.use_globe, self.saved_map_view())

        header = Adw.HeaderBar()
        self.map_header = header
        self.toolbar_title = label('GTKSnitch', 'window-title', xalign=0.5)
        self.toolbar_title.set_ellipsize(Pango.EllipsizeMode.END)
        self.toolbar_title.set_max_width_chars(17)
        self.badge = label('Sample traffic' if self.demo else 'Reading sockets…', 'capture-status', xalign=0.5)
        self.badge.set_tooltip_text('Fictional connections' if self.demo else 'Updated every two seconds')
        self.badge.set_ellipsize(Pango.EllipsizeMode.END)
        self.toolbar_title_area = vertical(0, self.toolbar_title, self.badge)
        header.set_title_widget(self.toolbar_title_area)
        appearance = Gio.Menu()
        for caption, name in (('System', 'system'), ('Light', 'light'), ('Dark', 'dark')):
            item = Gio.MenuItem.new(caption)
            item.set_action_and_target_value('app.appearance', GLib.Variant('s', name))
            appearance.append_item(item)
        settings = Gio.Menu()
        settings.append_section('Appearance', appearance)
        if not self.demo:
            modes = Gio.SimpleAction.new_stateful(
                'connection-mode', GLib.VariantType.new('s'), GLib.Variant('s', workspace.connection_mode),
            )
            modes.connect('change-state', self.change_connection_mode)
            self.add_action(modes)
            open_snitch_modes = Gio.Menu()
            for mode, caption in CONNECTION_MODES.items():
                item = Gio.MenuItem.new(caption)
                item.set_action_and_target_value('win.connection-mode', GLib.Variant('s', mode))
                open_snitch_modes.append_item(item)
            settings.append_submenu('OpenSnitch Mode', open_snitch_modes)
            network = Gio.Menu()
            network.append('Fetch website favicons', 'app.fetch-favicons')
            usage = Gio.MenuItem.new(None, None)
            usage.set_attribute_value('custom', GLib.Variant('s', 'favicon-cache-usage'))
            network.append_item(usage)
            network.append('Clear favicon cache', 'app.clear-favicon-cache')
            limits = Gio.Menu()
            for limit in FAVICON_CACHE_SIZES:
                item = Gio.MenuItem.new(GLib.format_size(limit), None)
                item.set_action_and_target_value('app.favicon-cache-limit', GLib.Variant('u', limit))
                limits.append_item(item)
            self.favicon_cache_custom_menu = Gio.Menu()
            self.update_favicon_cache_custom_menu()
            limits.append_section(None, self.favicon_cache_custom_menu)
            network.append_submenu('Maximum favicon cache size', limits)
            settings.append_section(None, network)
            retention = Gio.Menu()
            for seconds, caption in TRAFFIC_HISTORY_RETENTION.items():
                item = Gio.MenuItem.new(caption, None)
                item.set_action_and_target_value('app.traffic-history-retention', GLib.Variant('u', seconds))
                retention.append_item(item)
            self.traffic_retention_custom_menu = Gio.Menu()
            self.update_traffic_retention_custom_menu()
            retention.append_section(None, self.traffic_retention_custom_menu)
            settings.append_submenu('Keep traffic history for', retention)
            privacy = Gio.Menu()
            privacy.append('Show shared connections from other users', 'app.include-shared-connections')
            privacy.append('Share my live connection endpoints', 'app.share-endpoints')
            settings.append_submenu('Connection privacy', privacy)
            commands = Gio.Menu()
            commands.append('Encrypted DNS…', 'app.encrypted-dns')
            commands.append('Connection prompt defaults…', 'app.connection-prompt-defaults')
            commands.append('Control Center', 'app.control-center')
            commands.append('Control Center shortcut…', 'app.control-center-shortcut')
            commands.append('Show traffic in system tray', 'app.tray-traffic')
            commands.append('Setup Wizard…', 'app.setup')
            commands.append('Quit GTKSnitch', 'app.quit')
            settings.append_section(None, commands)
        settings_button = Gtk.MenuButton(icon_name='preferences-system-symbolic', menu_model=settings,
                                        tooltip_text='Settings')
        if self.favicons is not None:
            self.favicon_cache_usage = label('', 'muted')
            self.favicon_cache_usage.set_margin_start(8)
            self.favicon_cache_usage.set_margin_end(8)
            self.favicon_cache_usage.set_margin_top(4)
            self.favicon_cache_usage.set_margin_bottom(4)
            popover = settings_button.get_popover()
            popover.add_child(self.favicon_cache_usage, 'favicon-cache-usage')
            popover.connect('show', lambda _popover: self.update_favicon_cache_usage())
            self.update_favicon_cache_usage()
        settings_button.update_property([Gtk.AccessibleProperty.LABEL], ['Settings'])
        header.pack_end(settings_button)
        if not self.demo:
            header.pack_end(self.build_firewall_profile_menu())
            header.pack_end(button('view-list-bullet-symbolic', 'Blocklists',
                                   lambda: BlocklistDialog(self).present(self)))

        self.inspector = vertical(12)
        self.inspector_fade = content_fade(self.inspector)
        self.inspector_status = None
        self.inspector_rates = None
        self.inspector_totals = None
        self.inspector_rule_view = None
        self.log_rule_view = None
        self.inspector_rule_records = ()
        self.inspector_rule_matcher = RuleMatcher(())
        self.inspector_log_button = None
        self.inspector_trace_toggle = None
        self.inspector_hops = None
        self.trace_scroll_target = None
        self.inspector.add_css_class('inspector-content')
        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.list.add_css_class('connection-list')
        self.list.connect('row-selected', self.on_row_selected)
        self.list.connect('row-activated', self.on_row_activated)
        self.selected_row_press = None
        row_click = Gtk.GestureClick(button=1, propagation_phase=Gtk.PropagationPhase.CAPTURE)
        row_click.connect('pressed', self.on_connection_row_pressed)
        row_click.connect('released', self.on_connection_row_released)
        self.list.add_controller(row_click)
        if not self.demo:
            row_context_click = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
            row_context_click.connect('pressed', self.on_connection_row_context_click)
            self.list.add_controller(row_context_click)
        map_keys = Gtk.EventControllerKey(propagation_phase=Gtk.PropagationPhase.BUBBLE)
        map_keys.connect('key-pressed', self.on_map_key_pressed)
        self.add_controller(map_keys)

        self.display_view = Gtk.Stack(hhomogeneous=False, vhomogeneous=False)
        self.display_view.add_named(self.build_panels(header), 'workspace')
        self.fullscreen_map = vertical(0)
        self.display_view.add_named(self.fullscreen_map, 'map')
        self.workspace_overlay = Gtk.Overlay(child=self.display_view)
        self.workspace_overlay.add_overlay(self.theme_colors)
        self.toasts = Adw.ToastOverlay(child=self.workspace_overlay)
        self.set_content(self.toasts)
        fullscreen_action = Gio.SimpleAction.new('map-fullscreen', None)
        fullscreen_action.connect('activate', lambda *_: self.set_map_fullscreen(not self.map_only))
        self.add_action(fullscreen_action)
        self.leave_fullscreen_action = Gio.SimpleAction.new('leave-map-fullscreen', None)
        self.leave_fullscreen_action.set_enabled(False)
        self.leave_fullscreen_action.connect('activate', lambda *_: self.set_map_fullscreen(False))
        self.add_action(self.leave_fullscreen_action)
        self.connect('notify::fullscreened', self.on_fullscreen_changed)
        self.connect('map', self.sync_idle_inhibitor)
        self.connect('unmap', self.release_idle_inhibitor)
        self.connect('unmap', self.dismiss_connection_menu)
        add_breakpoint(self, 'max-width: 780px', (self.left_split, 'collapsed', True),
                       (self.sidebar_summary, 'visible', False), (self.sidebar, 'spacing', 12))
        if self.demo:
            self.show_connections(SAMPLE_CONNECTIONS)
            self.atlas.focus_origin(fit_routes=True)
        else:
            self.show_inspector(None)
            self.restore_filters(self.workspace.filters, remember=False)
            if self.saved_traces and self.filters == ConnectionFilters():
                self.refresh_connections()
            self.update_map_subtitle()
            self.connect('close-request', self.save_workspace_on_close)
            for property_name in ('default-width', 'default-height', 'maximized'):
                self.connect(f'notify::{property_name}', self.remember_window_geometry)

    def update_favicon_cache_usage(self):
        count, size = self.favicons.usage()
        unit = 'favicon' if count == 1 else 'favicons'
        disk = f'{GLib.format_size(size)} on disk' if size is not None else 'Disk size unavailable'
        self.favicon_cache_usage.set_label(f'{count} cached {unit} · {disk}')

    def update_favicon_cache_custom_menu(self):
        limit = self.workspace.favicon_cache_bytes
        caption = 'Custom…'
        if limit not in FAVICON_CACHE_SIZES:
            unit = self.workspace.favicon_cache_display_unit
            caption = f'Custom… ({format_favicon_cache_limit(limit, unit)} {unit})'
        self.favicon_cache_custom_menu.remove_all()
        self.favicon_cache_custom_menu.append(caption, 'app.custom-favicon-cache-limit')

    def show_custom_favicon_cache_limit(self, action):
        minimum = FAVICON_CACHE_MIN_BYTES // 1_000
        maximum = FAVICON_CACHE_MAX_BYTES // 1_000
        minimum_mb = format_favicon_cache_limit(FAVICON_CACHE_MIN_BYTES, 'MB')
        maximum_mb = format_favicon_cache_limit(FAVICON_CACHE_MAX_BYTES, 'MB')
        dialog = Adw.AlertDialog(
            heading='Custom favicon cache size',
            body=f'Enter {minimum:,} to {maximum:,} kB or {minimum_mb} to {maximum_mb} MB.',
        )
        fields = Adw.PreferencesGroup()
        size = self.workspace.favicon_cache_bytes
        units = FAVICON_CACHE_UNITS
        unit = self.workspace.favicon_cache_display_unit
        entry = Adw.EntryRow(title='Size', activates_default=True)
        entry.set_text(format_favicon_cache_limit(size, unit))
        selector = Adw.ComboRow(title='Unit', model=Gtk.StringList.new(units), selected=units.index(unit))
        fields.add(entry)
        fields.add(selector)
        dialog.set_extra_child(fields)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('apply', 'Apply')
        dialog.set_close_response('cancel')
        dialog.set_default_response('apply')
        dialog.set_response_appearance('apply', Adw.ResponseAppearance.SUGGESTED)

        def entered_limit():
            return parse_favicon_cache_limit(entry.get_text(), unit)

        def update_input():
            entry.set_input_purpose(Gtk.InputPurpose.DIGITS if unit == 'kB' else Gtk.InputPurpose.NUMBER)
            dialog.set_response_enabled('apply', entered_limit() is not None)

        def change_unit(_selector, _property):
            nonlocal unit
            limit = entered_limit()
            unit = units[selector.get_selected()]
            if limit is not None:
                entry.set_text(format_favicon_cache_limit(limit, unit))
            update_input()

        def apply_limit(_dialog, _response):
            limit = entered_limit()
            if limit is None:
                return
            unit_changed = unit != self.workspace.favicon_cache_unit
            self.workspace.favicon_cache_unit = unit
            if limit != self.workspace.favicon_cache_bytes:
                action.change_state(GLib.Variant('u', limit))
            elif unit_changed:
                self.update_favicon_cache_custom_menu()
                self.queue_workspace_save()

        entry.connect('changed', lambda _entry: dialog.set_response_enabled('apply', entered_limit() is not None))
        selector.connect('notify::selected', change_unit)
        dialog.connect('response::apply', apply_limit)
        update_input()
        dialog.present(self)
        entry.grab_focus()
        entry.select_region(0, -1)

    def update_traffic_retention_custom_menu(self):
        seconds = self.workspace.traffic_history_seconds
        caption = 'Custom…'
        if seconds not in TRAFFIC_HISTORY_RETENTION:
            days, rest = divmod(seconds, 86_400)
            hours, minutes = divmod(rest // 60, 60)
            duration = ' '.join(f'{value} {unit}' for value, unit in
                                ((days, 'd'), (hours, 'h'), (minutes, 'min')) if value)
            caption = f'Custom… ({duration})'
        self.traffic_retention_custom_menu.remove_all()
        self.traffic_retention_custom_menu.append(caption, 'app.custom-traffic-history-retention')

    def show_custom_traffic_retention(self, action):
        dialog = Adw.AlertDialog(
            heading='Custom traffic history retention',
            body='Choose a duration from 1 minute to 365 days. Shortening retention removes older history.',
        )
        fields = Adw.PreferencesGroup()
        days = Adw.EntryRow(title='Days', input_purpose=Gtk.InputPurpose.DIGITS, activates_default=True)
        hours = Adw.EntryRow(title='Hours', input_purpose=Gtk.InputPurpose.DIGITS, activates_default=True)
        minutes = Adw.EntryRow(title='Minutes', input_purpose=Gtk.InputPurpose.DIGITS, activates_default=True)
        saved_days, rest = divmod(self.workspace.traffic_history_seconds, 86_400)
        saved_hours, saved_minutes = divmod(rest // 60, 60)
        days.set_text(str(saved_days))
        hours.set_text(str(saved_hours))
        minutes.set_text(str(saved_minutes))
        fields.add(days)
        fields.add(hours)
        fields.add(minutes)
        dialog.set_extra_child(fields)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('apply', 'Apply')
        dialog.set_close_response('cancel')
        dialog.set_default_response('apply')
        dialog.set_response_appearance('apply', Adw.ResponseAppearance.SUGGESTED)

        def entered_retention():
            return parse_traffic_history_retention(hours.get_text(), minutes.get_text(), days=days.get_text())

        def update_apply(_entry):
            dialog.set_response_enabled('apply', entered_retention() is not None)

        def apply_retention(_dialog, _response):
            if (seconds := entered_retention()) is not None:
                action.change_state(GLib.Variant('u', seconds))

        days.connect('changed', update_apply)
        hours.connect('changed', update_apply)
        minutes.connect('changed', update_apply)
        dialog.connect('response::apply', apply_retention)
        update_apply(hours)
        dialog.present(self)
        hours.grab_focus()
        hours.select_region(0, -1)

    def build_panels(self, header):
        self.map_frame = self.build_map()
        self.map_content = Gtk.Stack(hhomogeneous=False, vhomogeneous=False,
                                     transition_type=Gtk.StackTransitionType.CROSSFADE,
                                     transition_duration=CONTENT_TRANSITION_MS)
        self.map_content.add_named(self.map_frame, 'map')
        if not self.demo:
            self.log_reader = LogReader()
            self.connection_log = ConnectionLog(
                self.read_connection_log, self.show_log_entry, self.clear_filters, self.save_connection_log_position,
                context_menu=self.show_log_entry_menu, delete_selected=self.confirm_history_deletion,
                search_query=self.workspace.connection_log_search, position=self.workspace.connection_log_position,
            )
            self.connection_log.search.connect('changed', self.on_connection_log_search_changed)
            self.connection_log.connect('scope-changed', self.sync_inspector_log_button)
            self.map_content.add_named(self.connection_log, 'log')
            self.map_content.set_visible_child_name('log' if self.workspace.show_connection_log else 'map')
        self.bottom_panel = self.build_connections()
        opened = self.workspace.panel_visibility.get('connections', True)
        self.bottom_panel.set_visible(opened)
        self.connection_panel_action = Gio.SimpleAction.new_stateful('connections-panel', None, GLib.Variant('b', opened))
        self.connection_panel_action.connect(
            'change-state', lambda _action, value: self.set_connection_panel_open(value.get_boolean()),
        )
        panel_viewport = Gtk.Viewport(child=self.bottom_panel, scroll_to_focus=False)
        self.bottom_panel.bind_property('visible', panel_viewport, 'visible', GObject.BindingFlags.SYNC_CREATE)
        self.bottom_split = Gtk.Paned(
            orientation=Gtk.Orientation.VERTICAL,
            start_child=self.map_content, end_child=panel_viewport,
            resize_start_child=True, resize_end_child=False,
            shrink_start_child=False, shrink_end_child=False, wide_handle=True,
        )
        self.connection_panel_slide_bounds = (0, 0)
        slide_target = Adw.CallbackAnimationTarget.new(self.animate_connection_panel_position)
        self.connection_panel_slide = Adw.SpringAnimation.new(self.bottom_split, 0, 0, panel_slide_spring(), slide_target)
        self.connection_panel_slide.connect('done', self.finish_connection_panel_slide)
        self.bottom_split.add_css_class('map-stack')
        self.bottom_panel.connect('map', self.restore_connection_panel_size)
        self.bottom_panel.connect('unmap', self.connection_panel_unmapped)
        self.bottom_panel.connect('notify::visible', self.remember_connection_panel_visibility)
        self.bottom_split.connect('notify::position', self.remember_connection_panel_size)
        center = Adw.BreakpointBin(child=toolbar_view(self.bottom_split, header))
        center.set_size_request(360, 326)
        compact = add_breakpoint(
            center, f'max-width: {COMPACT_MAP_WIDTH}px',
            (self.ledger_title, 'visible', False), (self.search, 'hexpand', True),
            (self.map_subtitle, 'max-width-chars', 21), (self.map_legend, 'margin-bottom', 32),
            (self.map_credit, 'max-width-chars', 43), (self.map_credit, 'ellipsize', Pango.EllipsizeMode.END),
        )
        compact.connect('apply', lambda *_: self.set_compact_table(True))
        compact.connect('unapply', lambda *_: self.set_compact_table(False))

        inspector_viewport = Gtk.Viewport(child=self.inspector, scroll_to_focus=True)
        inspector_scroll = vertical_scroll(inspector_viewport)
        details_header = pane_header('Details')
        details_header.set_centering_policy(Adw.CenteringPolicy.LOOSE)
        self.details_title = details_header.get_title_widget()
        self.details_stack = Gtk.Stack(hhomogeneous=False, vhomogeneous=False,
                                       transition_type=Gtk.StackTransitionType.CROSSFADE,
                                       transition_duration=CONTENT_TRANSITION_MS)
        self.details_stack.add_named(inspector_scroll, 'details')
        if not self.demo:
            self.log_inspector = vertical(12)
            self.log_inspector.add_css_class('inspector-content')
            self.log_inspector_scroll = vertical_scroll(self.log_inspector)
            self.details_stack.add_named(self.log_inspector_scroll, 'log-details')
            self.firewall_panel = RuleManager(self, self.get_application().firewall)
            self.firewall_panel.connect('notify::sensitive', lambda *_: self.update_firewall_profile_action())
            self.details_stack.add_named(self.firewall_panel, 'firewall')
            self.back_to_details = button('go-previous-symbolic', 'Back to connection details', self.show_details)
            self.back_to_details.set_visible(False)
            details_header.pack_start(self.back_to_details)
        details_view = toolbar_view(self.details_stack, details_header)
        details_view.add_css_class('details-pane')
        self.right_split = resizable_sidebar(center, details_view, Gtk.PackType.END, 250, 220, 'details panel',
                                             **self.sidebar_sizes('details'))
        workspace = Adw.BreakpointBin(child=self.right_split)
        workspace.set_size_request(360, 326)
        add_breakpoint(workspace, f'max-width: {DETAILS_DRAWER_WIDTH}px', (self.right_split, 'collapsed', True))
        processes = vertical_scroll(self.build_sidebar())
        process_header = pane_header('Processes')
        process_view = toolbar_view(processes, process_header)
        process_view.add_css_class('process-pane')

        def left_content_width():
            if self.right_split.get_show_sidebar() and not self.right_split.get_collapsed():
                return DETAILS_DRAWER_WIDTH + 1
            return workspace.measure(Gtk.Orientation.HORIZONTAL, -1).minimum

        self.left_split = resizable_sidebar(workspace, process_view, Gtk.PackType.START, 226, 200, 'process panel',
                                            reserve_width=left_content_width, **self.sidebar_sizes('processes'))
        self.left_split.connect('notify::show-sidebar', self.close_other_drawer, self.right_split)
        self.right_split.connect('notify::show-sidebar', self.close_other_drawer, self.left_split)
        self.left_split.connect('notify::collapsed', self.close_other_drawer, self.right_split)
        self.right_split.connect('notify::collapsed', self.close_other_drawer, self.left_split)

        self.panel_controls = horizontal(
            4, self.panel_toggle(Gio.PropertyAction.new('processes-panel', self.left_split, 'show-sidebar'),
                                 'sidebar-show-symbolic', 'Process panel', 1),
            self.panel_toggle(self.connection_panel_action, 'view-list-symbolic', 'Connection panel', 2),
            self.panel_toggle(Gio.PropertyAction.new('details-panel', self.right_split, 'show-sidebar'),
                              'sidebar-show-right-symbolic', 'Details panel', 3),
        )
        if not self.demo:
            self.panel_controls.append(self.panel_toggle(
                Gio.SimpleAction.new_stateful('connection-log', None, GLib.Variant('b', self.workspace.show_connection_log)),
                'document-open-recent-symbolic', 'Connection log', 'G',
            ))
            self.lookup_action('connection-log').connect('change-state', self.toggle_connection_log)
        header.pack_start(self.panel_controls)

        hide_processes = button('sidebar-show-symbolic', 'Close process drawer',
                                lambda: self.left_split.set_show_sidebar(False))
        hide_details = button('sidebar-show-right-symbolic', 'Close details drawer',
                              lambda: self.right_split.set_show_sidebar(False))
        process_header.pack_end(hide_processes)
        details_header.pack_start(hide_details)
        self.left_split.bind_property('collapsed', hide_processes, 'visible', GObject.BindingFlags.SYNC_CREATE)
        self.right_split.bind_property('collapsed', hide_details, 'visible', GObject.BindingFlags.SYNC_CREATE)
        docked = GObject.BindingFlags.SYNC_CREATE | GObject.BindingFlags.INVERT_BOOLEAN
        self.left_split.bind_property('collapsed', process_header, 'show-start-title-buttons', docked)
        self.right_split.bind_property('collapsed', details_header, 'show-end-title-buttons', docked)

        header_heights = Gtk.SizeGroup(mode=Gtk.SizeGroupMode.VERTICAL)
        for bar in (header, process_header, details_header):
            header_heights.add_widget(bar)
        return self.left_split

    def restore_connection_panel_size(self, _panel):
        self.bottom_split.add_tick_callback(self.size_initial_connection_panel)

    def set_connection_panel_open(self, opened):
        if self.connection_panel_action.get_state().get_boolean() == opened:
            return
        self.connection_panel_action.set_state(GLib.Variant('b', opened))
        self.remember_panel_visibility('connections', opened)
        paned = self.bottom_split
        height = paned.get_height()
        can_slide = paned.get_mapped() and height > 0 and motion_enabled(paned.get_settings())
        if opened and not self.bottom_panel.get_visible():
            if can_slide:
                paned.set_shrink_end_child(True)
                paned.set_position(height)
            self.bottom_panel.set_visible(True)
            if not can_slide:
                return
        if not can_slide or not self.bottom_panel.get_mapped():
            if paned.get_shrink_end_child():
                self.connection_panel_slide.reset()
            self.finish_connection_panel_slide()
            return
        # Clip the pane as its allocation shrinks without compressing the controls inside it.
        paned.set_shrink_end_child(True)
        start = paned.get_position()
        open_position = self.open_connection_panel_position()
        slide = self.connection_panel_slide
        slide.reset()
        self.connection_panel_slide_bounds = open_position, height
        slide.set_clamp(not opened)
        slide.set_value_from((height - start) / max(1, height - open_position))
        slide.set_value_to(float(opened))
        slide.play()

    def animate_connection_panel_position(self, progress, *_args):
        open_position, closed_position = self.connection_panel_slide_bounds
        self.bottom_split.set_position(round(closed_position - progress * (closed_position - open_position)))

    def finish_connection_panel_slide(self, *_args):
        if self.connection_panel_action.get_state().get_boolean():
            self.bottom_split.set_position(self.open_connection_panel_position())
            GLib.idle_add(self.scroll_to_selected_connection)
        else:
            self.bottom_panel.set_visible(False)
        self.bottom_split.set_shrink_end_child(False)

    def connection_panel_unmapped(self, _panel):
        self.connection_panel_ready = False

    def size_initial_connection_panel(self, paned, _clock):
        if self.connection_panel_ready or not self.bottom_panel.get_mapped():
            return GLib.SOURCE_REMOVE
        height = paned.get_height()
        if not height:
            return GLib.SOURCE_CONTINUE
        if paned.get_shrink_end_child():
            return GLib.SOURCE_CONTINUE
        paned.set_position(self.open_connection_panel_position())
        self.connection_panel_allocation = height
        self.connection_panel_ready = True
        GLib.idle_add(self.scroll_to_selected_connection)
        return GLib.SOURCE_REMOVE

    def open_connection_panel_position(self):
        paned = self.bottom_split
        height = paned.get_height()
        saved = self.workspace.panel_sizes.get('connections', min(260, height // 3))
        return max(paned.props.min_position, min(paned.props.max_position, height - saved))

    def remember_connection_panel_size(self, paned, _property):
        height = paned.get_height()
        if (not self.connection_panel_ready or not height or self.map_only
                or paned.get_shrink_end_child() or not self.bottom_panel.get_mapped()):
            return
        if height == self.connection_panel_allocation:
            size = height - paned.get_position()
            if size > 0:
                self.remember_panel_size('connections', size)
        self.connection_panel_allocation = height

    def sidebar_sizes(self, panel):
        def resized(collapsed, size):
            self.remember_panel_size(f'{panel}-{"drawer" if collapsed else "docked"}', size)

        def visibility_changed(collapsed, visible):
            self.remember_panel_visibility(f'{panel}-{"drawer" if collapsed else "docked"}', visible)

        return dict(docked_width=self.workspace.panel_sizes.get(f'{panel}-docked'),
                    drawer_width=self.workspace.panel_sizes.get(f'{panel}-drawer'), on_resize=resized,
                    docked_open=self.workspace.panel_visibility.get(f'{panel}-docked', True),
                    drawer_open=self.workspace.panel_visibility.get(f'{panel}-drawer', False),
                    on_visibility=visibility_changed)

    def remember_connection_panel_visibility(self, panel, _property):
        visible = panel.get_visible()
        self.connection_panel_action.set_state(GLib.Variant('b', visible))
        self.remember_panel_visibility('connections', visible)

    def remember_panel_visibility(self, panel, visible):
        if self.workspace.panel_visibility.get(panel) != visible:
            self.workspace.panel_visibility[panel] = visible
            self.queue_workspace_save()

    def remember_panel_size(self, panel, size):
        if self.workspace.panel_sizes.get(panel) != size:
            self.workspace.panel_sizes[panel] = size
            self.queue_workspace_save()

    def saved_map_view(self):
        return self.workspace.globe_view if self.workspace.use_globe else self.workspace.map_view

    def remember_map_view(self, view, hint_dismissed):
        if not self.map_only and (view, hint_dismissed) != (self.saved_map_view(), self.workspace.map_hint_dismissed):
            if self.workspace.use_globe:
                self.workspace.globe_view = view
            else:
                self.workspace.map_view = view
            self.workspace.map_hint_dismissed = hint_dismissed
            self.queue_workspace_save()

    def change_connection_mode(self, action, value):
        mode = value.get_string()
        if (self.firewall_panel.policy.management.mode_locked or mode not in CONNECTION_MODES
                or mode == self.workspace.connection_mode):
            return
        action.set_state(value)
        self.workspace.connection_mode = mode
        self.queue_workspace_save()
        self.update_profile_connection_mode(self.firewall_panel.policy, report=True)

    def update_profile_connection_mode(self, policy, *, report=False):
        app = self.get_application()
        controller = app.prompt_controller
        if controller is not None:
            mode = policy.effective_mode(self.workspace.connection_mode)
            action = self.lookup_action('connection-mode')
            action.set_enabled(not policy.management.mode_locked)
            action.set_state(GLib.Variant('s', mode if policy.management.mode_locked else self.workspace.connection_mode))
            self.set_hide_on_close(app.keep_dashboard(policy, mode))
            if mode != controller.mode:
                controller.set_mode(mode, report_availability=report and mode != 'default')
            center = getattr(self.get_application(), 'control_center', None)
            if center is not None:
                center.update_mode(mode)

    def queue_workspace_save(self):
        if self.workspace_persistence and not self.workspace_save_source:
            self.workspace_save_source = GLib.timeout_add(250, self.persist_workspace)

    def persist_workspace(self):
        self.workspace_save_source = 0
        try:
            save_workspace(self.workspace)
        except OSError as error:
            print(f'Could not save GTKSnitch workspace: {error}', file=sys.stderr)
        return GLib.SOURCE_REMOVE

    def cancel_workspace_save(self):
        if self.workspace_save_source:
            GLib.source_remove(self.workspace_save_source)
            self.workspace_save_source = 0

    def remember_window_geometry(self, *_args):
        if not self.workspace_persistence or not self.get_mapped() or self.map_only or self.is_fullscreen():
            return
        size = tuple(self.get_default_size())
        maximized = self.is_maximized()
        if min(size) > 0 and (size, maximized) != (self.workspace.window_size, self.workspace.maximized):
            self.workspace.window_size = size
            self.workspace.maximized = maximized
            self.queue_workspace_save()

    def save_workspace_on_close(self, _window):
        self.remember_window_geometry()
        query = self.search.get_text().strip()
        if self.workspace_persistence and (self.workspace_save_source or query != self.workspace.filters.query):
            self.workspace.filters = replace(self.workspace.filters, query=query)
            self.cancel_workspace_save()
            self.persist_workspace()
        return False

    @staticmethod
    def close_other_drawer(panel, _property, other):
        if panel.get_collapsed() and panel.get_show_sidebar() and other.get_collapsed():
            other.set_show_sidebar(False)

    def panel_toggle(self, action, icon_name, caption, shortcut):
        action_name = action.get_name()
        self.add_action(action)
        toggle = Gtk.ToggleButton(icon_name=icon_name, action_name=f'win.{action_name}',
                                  tooltip_text=f'{caption} (Ctrl+{shortcut})')
        toggle.update_property([Gtk.AccessibleProperty.LABEL], [caption])
        self.get_application().set_accels_for_action(f'win.{action_name}', [f'<Control>{shortcut}'])
        return toggle

    def set_dark(self, dark):
        self.atlas.set_dark(dark)

    def redraw_theme_colors(self):
        self.atlas.queue_draw()
        self.chart.queue_draw()

    def set_map_fullscreen(self, enabled, *, keep_awake=False):
        if enabled and not self.map_only and (dialog := self.get_visible_dialog()) is not None:
            if not dialog.close():
                return
        self.keep_awake = enabled and keep_awake
        if enabled != self.map_only:
            self.dismiss_connection_menu()
            rotating = self.atlas.globe_rotating
            self.atlas.set_globe_rotation(False)
            self.map_only = enabled
            self.leave_fullscreen_action.set_enabled(enabled)
            self.atlas.set_map_only(enabled)
            for overlay in self.map_chrome:
                overlay.set_visible(not enabled)
            if enabled:
                if self.atlas.placing_origin:
                    self.toggle_origin(None)
                self.map_content.remove(self.map_frame)
                self.fullscreen_map.append(self.map_frame)
                self.display_view.set_visible_child_name('map')
                self.update_atlas()
                if self.origin is None:
                    self.atlas.restore_view((0, 0, 1))
                else:
                    self.atlas.focus_origin(fit_routes=True)
                self.fullscreen()
            else:
                self.release_idle_inhibitor()
                self.fullscreen_map.remove(self.map_frame)
                self.map_content.add_named(self.map_frame, 'map')
                self.map_content.set_visible_child_name(
                    'log' if not self.demo and self.workspace.show_connection_log else 'map',
                )
                self.display_view.set_visible_child_name('workspace')
                self.update_atlas()
                self.refresh_connection_log()
                if self.saved_map_view() is not None:
                    self.atlas.restore_view(self.saved_map_view())
                else:
                    self.atlas.focus_origin(fit_routes=True)
                self.unfullscreen()
            if rotating:
                self.atlas.set_globe_rotation(True)
        self.map_frame.set_cursor_from_name('none' if self.keep_awake else None)
        self.sync_idle_inhibitor()

    def on_fullscreen_changed(self, *_args):
        if self.map_only and not self.is_fullscreen():
            self.set_map_fullscreen(False)
        else:
            self.sync_idle_inhibitor()

    def sync_idle_inhibitor(self, *_args):
        if self.keep_awake and self.get_mapped() and self.is_fullscreen():
            if not self.idle_inhibitor:
                self.idle_inhibitor = self.get_application().inhibit(
                    self, Gtk.ApplicationInhibitFlags.IDLE, 'Displaying the live network map',
                )
        else:
            self.release_idle_inhibitor()

    def release_idle_inhibitor(self, *_args):
        if self.idle_inhibitor:
            self.get_application().uninhibit(self.idle_inhibitor)
            self.idle_inhibitor = 0

    def build_sidebar(self):
        self.sidebar_summary = vertical(
            5, label('Overview', 'section-kicker'),
            label('Connection\nactivity', 'sidebar-title'),
        )
        self.total = label('0', 'metric')
        self.secondary = label('0', 'metric', 'denied' if self.demo else 'allowed')
        self.sidebar_total_title = label('Events' if self.demo else 'Sockets', 'muted')
        metrics = horizontal(
            18, vertical(2, self.total, self.sidebar_total_title),
            vertical(2, self.secondary, label('Denied' if self.demo else 'Mapped', 'muted')),
        )
        self.apps = vertical(3)
        self.inactive_processes = label('Inactive', 'section-title', 'history-heading')
        self.inactive_processes.set_visible(False)
        self.apps.append(self.inactive_processes)
        self.process_search = Gtk.SearchEntry(placeholder_text='Search processes', width_chars=8, max_width_chars=15)
        self.process_search.update_property([Gtk.AccessibleProperty.LABEL], ['Search top processes'])
        self.process_search.set_text(self.workspace.process_search)
        self.process_search.connect('changed', self.on_process_search_changed)
        self.process_search.connect('stop-search', self.clear_connection_selection)
        self.process_empty = EmptyState('system-search-symbolic', compact=True)
        self.process_empty.update('No processes match your search.')
        self.process_empty.set_visible(False)
        process_scroll = vertical_scroll(vertical(4, self.apps, self.process_empty), vexpand=True)
        app_list = vertical(3, label('Applications' if self.demo else 'Top processes', 'section-title'),
                            self.process_search, process_scroll)

        legend = horizontal(10, label('↑ Upload', 'upload', 'mono'), label('↓ Download', 'download', 'mono'))
        self.chart = TrafficChart(
            self.demo, self.theme_colors, self.refresh_filter_view, self.on_traffic_page_changed,
            self.show_peak_contributors,
            retention_seconds=self.workspace.traffic_history_seconds,
        )
        activity = vertical(8, label('Sample traffic history' if self.demo else 'Traffic history',
                                     'section-title'), self.chart, legend)
        if not self.demo:
            self.history_status = label('Saved traffic history unavailable', 'muted')
            self.history_status.set_wrap(True)
            self.history_status.set_max_width_chars(30)
            self.history_status.set_visible(False)
            activity.append(self.history_status)
            self.older_traffic = button('go-previous-symbolic', 'Show older traffic', lambda: self.chart.move_page(-1))
            self.newer_traffic = button('go-next-symbolic', 'Show newer traffic', lambda: self.chart.move_page(1))
            self.live_traffic = Gtk.Button(label='Live', tooltip_text='Return to live traffic')
            self.live_traffic.connect('clicked', lambda _button: self.chart.show_page(None))
            scale = Gtk.DropDown.new_from_strings([caption for _, caption in TRAFFIC_SCALES])
            scale.set_tooltip_text('Choose how much time the chart shows')
            scale.update_property([Gtk.AccessibleProperty.LABEL], ['Traffic chart time span'])
            scale.connect('notify::selected', lambda widget, _: self.chart.change_scale(
                TRAFFIC_SCALES[widget.get_selected()][0],
            ))
            for control in (self.older_traffic, self.newer_traffic, self.live_traffic):
                control.set_sensitive(False)
                control.add_css_class('flat')
            activity.append(horizontal(3, self.older_traffic, self.newer_traffic, self.live_traffic, scale))
            self.range_caption = label('', 'muted', 'mono')
            self.range_caption.set_hexpand(True)
            self.range_caption.set_ellipsize(Pango.EllipsizeMode.END)
            self.clear_traffic_range = button('edit-clear-symbolic', 'Clear chart time range', self.chart.clear_range)
            self.export_traffic_range = button('document-save-symbolic', 'Export selected traffic as CSV',
                                               self.save_traffic_range)
            self.export_traffic_range.set_sensitive(False)
            self.range_controls = horizontal(4, self.range_caption, self.export_traffic_range,
                                             self.clear_traffic_range)
            self.range_controls.set_visible(False)
            activity.append(self.range_controls)
            self.chart_range_totals = RangeTrafficReadout()
            for value in (self.chart_range_totals.upload, self.chart_range_totals.download):
                value.set_ellipsize(Pango.EllipsizeMode.END)
            self.chart_range_totals.set_visible(False)
            activity.append(self.chart_range_totals)
        activity.add_css_class('traffic')
        self.sidebar = vertical(19, self.sidebar_summary, metrics, Gtk.Separator(), app_list, activity)
        self.sidebar.add_css_class('sidebar')
        self.sidebar.set_hexpand(False)
        self.sidebar_summary.set_margin_top(3)
        return self.sidebar

    def build_map(self):
        container = Gtk.Overlay(child=self.atlas)
        container.add_css_class('map-frame')
        container.add_overlay(self.atlas.animation)
        container.set_clip_overlay(self.atlas.animation, True)
        source = Gtk.WidgetPaintable.new(self.atlas)
        self.map_subtitle = label('From Belgrade to sample destinations' if self.demo else 'Live socket destinations',
                                  'map-subtitle')
        self.map_subtitle.set_max_width_chars(32)
        self.map_subtitle.set_wrap(True)
        self.map_summary = label('Waiting for connections…', 'map-summary', 'mono')
        self.map_process_context = ProcessContext()
        heading_title = label('Connection map', 'atlas-title')
        heading_title.set_hexpand(True)
        self.map_summary_arrow = Gtk.Image()
        self.map_summary_button = Gtk.Button(child=horizontal(6, heading_title, self.map_summary_arrow),
                                             focus_on_click=False)
        self.map_summary_button.add_css_class('flat')
        self.map_summary_button.add_css_class('map-summary-toggle')
        summary = vertical(5, self.map_subtitle, self.map_summary, self.map_process_context)
        summary.set_margin_top(5)
        self.map_summary_slide = PanelSlide(summary, expanded=self.workspace.panel_visibility.get('map-summary', True))
        self.map_summary_button.connect('clicked', self.toggle_map_summary)
        self.sync_map_summary_button()
        title = vertical(0, self.map_summary_button, self.map_summary_slide)
        title.add_css_class('map-heading')
        self.map_location_caption = label('', 'map-subtitle')
        self.map_location_caption.set_max_width_chars(23)
        self.map_location_caption.set_ellipsize(Pango.EllipsizeMode.END)
        clear_location = button('edit-clear-symbolic', 'Clear map location filter', self.clear_map_locations)
        clear_location.add_css_class('flat')
        self.map_location_status = horizontal(4, self.map_location_caption, clear_location)
        self.map_location_status.set_visible(False)
        title.append(self.map_location_status)
        if not self.demo:
            self.map_rates = TrafficReadout(
                'TCP rates for open connections matching your filters, averaged over the latest sample.',
            )
            self.map_range_totals = RangeTrafficReadout()
            self.map_range_totals.set_visible(False)
            self.map_selected_rates = TrafficReadout(
                'TCP upload and download for the selected connection, averaged over the latest sample.',
                caption='Selected',
            )
            self.map_selected_totals = TrafficReadout(CONNECTION_TOTALS_TOOLTIP, caption='Total', totals=True)
            self.map_selected_metrics = Gtk.Revealer(
                child=vertical(5, self.map_selected_rates, self.map_selected_totals),
                transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN,
                transition_duration=CONTENT_TRANSITION_MS,
            )
            summary.append(self.map_rates)
            summary.append(self.map_range_totals)
            summary.append(self.map_selected_metrics)
            self.origin_button = Gtk.Button(label='Change origin' if self.origin else 'Set origin',
                                            focus_on_click=False)
            self.origin_button.add_css_class('flat')
            self.origin_button.connect('clicked', self.toggle_origin)
            self.reset_origin_button = Gtk.Button(label='Reset origin', visible=False, focus_on_click=False,
                                                  tooltip_text='Use automatic location again')
            self.reset_origin_button.add_css_class('flat')
            self.reset_origin_button.connect('clicked', self.reset_origin)
            origin_controls = horizontal(4, self.origin_button, self.reset_origin_button)
            origin_controls.set_halign(Gtk.Align.START)
            origin_controls.set_margin_top(5)
            self.origin_slide = PanelSlide(origin_controls, expanded=False)
            summary.append(self.origin_slide)
            self.collapsed_origin_cancel = Gtk.Button(label='Cancel', visible=False, focus_on_click=False,
                                                      halign=Gtk.Align.START, margin_top=5)
            self.collapsed_origin_cancel.add_css_class('flat')
            self.collapsed_origin_cancel.connect('clicked', self.toggle_origin)
            title.append(self.collapsed_origin_cancel)
            self.map_summary_slide.animation.connect('done', self.sync_origin_visibility)
        heading = map_glass(title, source, 15)
        heading.set_halign(Gtk.Align.START)
        heading.set_valign(Gtk.Align.START)
        if not self.demo:
            self.map_heading_motion = Gtk.EventControllerMotion()
            self.map_heading_focus = Gtk.EventControllerFocus()
            self.map_heading_motion.connect('notify::contains-pointer', self.sync_origin_visibility)
            self.map_heading_focus.connect('notify::contains-focus', self.sync_origin_visibility)
            self.connect('notify::focus-visible', self.sync_origin_visibility)
            heading.add_controller(self.map_heading_motion)
            heading.add_controller(self.map_heading_focus)
            self.sync_origin_visibility()
        container.add_overlay(inset(heading, 20))
        self.atlas.heading_overlay = ref(heading)

        self.focus_button = button('mark-location-symbolic', 'Focus on origin',
                                   lambda: self.atlas.focus_origin(remember=True))
        self.focus_button.set_sensitive(self.origin is not None)
        self.fit_button = button('zoom-fit-best-symbolic', 'Fit open connections', self.atlas.fit_connections)
        self.fit_button.set_sensitive(False)
        self.globe_button = Gtk.ToggleButton(label='3D', active=self.workspace.use_globe, tooltip_text='Show 3D globe')
        self.globe_button.update_property([Gtk.AccessibleProperty.LABEL], ['Show 3D globe'])
        self.globe_button.connect('toggled', self.toggle_globe)
        self.globe_rotation_button = button('media-playback-start-symbolic', 'Play globe rotation',
                                            self.toggle_globe_rotation)
        self.globe_rotation_button.set_visible(self.atlas.globe)
        self.atlas.connect('notify::globe-rotating', self.sync_globe_rotation)
        controls = horizontal(
            3, button('list-remove-symbolic', 'Zoom out', lambda: self.atlas.resize_map(1 / 1.4)),
            button('list-add-symbolic', 'Zoom in', lambda: self.atlas.resize_map(1.4)),
            self.focus_button,
            self.fit_button,
            self.globe_button,
            self.globe_rotation_button,
            button('zoom-original-symbolic', 'Reset to world view', self.atlas.reset),
            button('view-fullscreen-symbolic', 'Fullscreen map (F11)', lambda: self.set_map_fullscreen(True)),
        )
        controls.add_css_class('map-controls')
        control_panel = map_glass(controls, source, 11)
        control_panel.set_halign(Gtk.Align.END)
        credit_text = 'Wikimedia Commons · Natural Earth · GeoNames'
        if not self.demo:
            credit_text += ' · IP geolocation by DB-IP'
        self.map_credit = label(credit_text, 'map-credit', xalign=1)
        self.map_credit.set_tooltip_text(credit_text)
        footer = vertical(5, control_panel, self.map_credit)
        footer.set_halign(Gtk.Align.END)
        footer.set_valign(Gtk.Align.END)
        container.add_overlay(inset(footer, 14))

        route_key = label('━  Allowed' if self.demo else '━  Open route', 'map-key')
        if not self.demo:
            route_key.set_tooltip_text('A brighter flowing stripe indicates recently measured TCP traffic.')
        legend = horizontal(12, label('●  Origin', 'map-key'), route_key)
        if self.demo:
            legend.append(label('┄  Denied', 'map-denied'))
        else:
            self.blocked_legend = label('┄  Blocked', 'blocked')
            self.blocked_legend.set_visible(False)
            legend.append(self.blocked_legend)
            self.vpn_legend = label('┄  VPN', 'gtksnitch-color-accent')
            self.vpn_legend.set_visible(False)
            legend.append(self.vpn_legend)
        legend.add_css_class('map-pill')
        self.map_legend = map_glass(legend, source, 11)
        self.map_legend.set_halign(Gtk.Align.START)
        self.map_legend.set_valign(Gtk.Align.END)
        self.map_legend.set_can_target(False)
        container.add_overlay(inset(self.map_legend, 15))
        self.map_chrome = heading, control_panel, self.map_legend
        return container

    def set_compact_table(self, compact):
        self.compact_table = compact
        self.panel_controls.set_spacing(0 if compact else 4)
        if not self.demo:
            profile_button = self.firewall_profile_button
            profile_button.popdown()
            profile_button.get_parent().remove(profile_button)
            self.firewall_profile_icon.set_visible(not compact)
            self.toolbar_title.set_visible(not compact)
            self.firewall_profile_slot.set_visible(not compact)
            if compact:
                self.toolbar_title_area.prepend(profile_button)
            else:
                self.firewall_profile_slot.append(profile_button)
            counts_parent = self.ledger_compact_counts if compact else self.ledger_toolbar
            current_parent = self.ledger_counts.get_parent()
            if current_parent != counts_parent:
                current_parent.remove(self.ledger_counts)
                counts_parent.append(self.ledger_counts)
            self.ledger_compact_counts.set_visible(compact)
        if compact:
            self.map_header.add_css_class('compact-header')
            self.map_frame.add_css_class('compact-map')
        else:
            self.map_header.remove_css_class('compact-header')
            self.map_frame.remove_css_class('compact-map')
        self.update_column_visibility(self.headings)
        for item in self.row_widgets.values():
            self.update_column_visibility(item.fields)
            if not self.demo:
                item.speed.heading.set_visible(not compact)
                item.totals.heading.set_visible(not compact)

    def update_column_visibility(self, fields):
        for index, field in enumerate(fields.observe_children()):
            field.set_visible(index < 2 or index == 4 or not self.compact_table)
            if index == 4:
                field.set_size_request(88 if self.compact_table else self.columns[index][1], -1)

    def build_connection_row(self, connection, values):
        fields = self.connection_fields(values, connection_key=connection.key)
        item = Gtk.ListBoxRow(child=vertical(0, fields))
        item.connection = connection
        item.fields = fields
        item.values = values
        item.order = next(self.connection_order)
        item.group_path = item.group_sort = ()
        item.sort_key = (bool(connection.last_seen), True, 0, -connection.last_seen, item.order)
        item.rates = None
        item.transferred = None
        if not self.demo:
            item.speed = TrafficReadout(CONNECTION_SPEED_TOOLTIP, caption='Speed')
            item.totals = TrafficReadout(CONNECTION_TOTALS_TOOLTIP, caption='Total', totals=True)
            for readout in (item.speed, item.totals):
                readout.heading.set_visible(not self.compact_table)
                readout.upload.set_ellipsize(Pango.EllipsizeMode.END)
                readout.download.set_ellipsize(Pango.EllipsizeMode.END)
            traffic = horizontal(12, item.speed, item.totals)
            traffic.set_homogeneous(True)
            traffic.add_css_class('connection-traffic')
            item.get_child().append(traffic)
        return item

    def connection_fields(self, values, header=False, *, connection_key=None):
        fields = horizontal(10)
        for index, (value, (_title, width)) in enumerate(zip(values, self.columns)):
            if index == 0 and not header:
                name, spec = value
                image = Gtk.Image(pixel_size=16, width_request=16)
                set_process_image(image, spec)
                caption = label(name, 'cell')
                caption.set_ellipsize(Pango.EllipsizeMode.END)
                field = horizontal(6, image, caption)
            elif index == 1 and not header:
                field = self.destination_field(*value, connection_key=connection_key)
            elif index == 4 and not header:
                fields.state_badge = state_badge(value)
                field = horizontal(0, fields.state_badge)
                if value in ('Blocked', 'Allowlisted', 'Snoozed'):
                    fields.state_badge.set_tooltip_text(f'{value} · Matches a GTKSnitch firewall rule')
            else:
                field = label(value, 'table-heading' if header else 'cell')
                field.set_ellipsize(Pango.EllipsizeMode.END)
            field.set_size_request(width, -1)
            if index == 1:
                field.set_hexpand(True)
            fields.append(field)
        fields.add_css_class('table-fields')
        self.update_column_visibility(fields)
        return fields

    def destination_field(self, name, organization, endpoint, classification, sources,
                          service_host='', observed=False, logo=None, hop_count=None, *, connection_key=None):
        title = label(name, 'cell')
        title.set_ellipsize(Pango.EllipsizeMode.END)
        plain_endpoint = name == endpoint and not classification
        organization_in_subtitle = bool(organization and organization != name)
        if plain_endpoint:
            title.set_tooltip_text(endpoint)
        else:
            if logo is None and organization and not organization_in_subtitle:
                logo = organization_logo(organization)
            title = with_logo(title, logo)
            if service_host and not observed:
                title = horizontal(6, title, label('Likely', 'destination-category'))
        if hop_count is not None:
            hops = Gtk.Button(label=format_hop_count(hop_count), tooltip_text='Show saved traceroute hops')
            hops.add_css_class('flat')
            hops.add_css_class('destination-category')
            hops.add_css_class('trace-hop-badge')
            hops.set_valign(Gtk.Align.CENTER)
            hops.update_property([Gtk.AccessibleProperty.LABEL], [f'Show saved traceroute · {hops.get_label()}'])
            hops.connect('clicked', lambda _button: self.show_saved_trace(connection_key))
            title = horizontal(6, title, hops)
        if plain_endpoint:
            return title

        details = [organization, endpoint] if organization_in_subtitle else [endpoint]
        subtitle = label(' · '.join(details), 'muted')
        subtitle.set_ellipsize(Pango.EllipsizeMode.END)
        if organization_in_subtitle:
            subtitle = with_logo(subtitle, organization_logo(organization))
        if classification:
            badge = label(classification, 'destination-category')
            summary = horizontal(6, badge, subtitle)
        else:
            summary = subtitle
        field = vertical(1, title, summary)
        note = [f'{classification} · {sources}'] if classification else []
        if service_host:
            source = 'Hostname reported by OpenSnitch' if observed else 'Likely service hostname'
            note.append(f'{source} · {service_host}')
        field.set_tooltip_text('\n'.join([name, *details, *note]))
        return field

    def build_connections(self):
        self.connection_viewport = Gtk.Viewport(child=self.list)
        scroll = vertical_scroll(self.connection_viewport, vexpand=True, min_content_height=96)
        self.headings = self.connection_fields([title for title, _width in self.columns], header=True)
        self.empty = EmptyState('view-list-symbolic', clear=self.clear_filters)
        self.empty.update('Waiting for socket data…')
        self.list.set_placeholder(self.empty)
        self.ledger_title = label('Sample connections' if self.demo else 'Connections', 'ledger-title')
        self.count = label('', 'muted', 'mono')
        self.ledger_title.set_hexpand(True)
        self.search = Gtk.SearchEntry(placeholder_text='Search connections', width_chars=12, max_width_chars=20)
        self.search.update_property([Gtk.AccessibleProperty.LABEL], ['Search connections'])
        self.search.set_tooltip_text('Search processes, endpoints, ports, cities, or PIDs (Ctrl+F)')
        self.search.connect('search-changed', self.on_filters_changed)
        self.search.connect('stop-search', self.clear_connection_selection)
        search_action = Gio.SimpleAction.new('search-connections', None)
        search_action.connect('activate', self.focus_search)
        self.add_action(search_action)
        toolbar = horizontal(8, self.ledger_title, self.search, self.build_filters())
        self.ledger_toolbar = toolbar
        self.ledger_compact_counts = horizontal(0)
        self.ledger_compact_counts.add_css_class('ledger-process-context')
        self.ledger_compact_counts.set_halign(Gtk.Align.END)
        self.ledger_compact_counts.set_visible(False)
        if not self.demo:
            toolbar.append(self.build_connection_grouping())
            toolbar.append(self.build_connection_sort())
            self.review_count = label('0', 'mono')
            self.review_button = Gtk.Button(child=horizontal(4, icon('task-due-symbolic'), self.review_count),
                                            tooltip_text='Needs Review')
            self.review_button.update_property([Gtk.AccessibleProperty.LABEL], ['Needs Review'])
            self.review_button.connect('clicked', lambda _button: ReviewDialog(self).present(self))
            self.ledger_counts = horizontal(6, self.review_button, self.count)
            toolbar.append(self.ledger_counts)
        else:
            toolbar.append(self.count)
        toolbar.add_css_class('ledger-toolbar')
        self.ledger_process_context = ProcessContext()
        self.ledger_process_context.add_css_class('ledger-process-context')
        ledger = vertical(0, toolbar, self.ledger_compact_counts, self.ledger_process_context, self.headings, scroll)
        ledger.add_css_class('ledger')
        return ledger

    def build_connection_grouping(self):
        action = Gio.SimpleAction.new_stateful('connection-grouping', GLib.VariantType.new('s'),
                                               GLib.Variant('s', self.workspace.connection_grouping))
        action.connect('change-state', self.change_connection_grouping)
        self.add_action(action)
        menu = Gio.Menu()
        for mode, caption in CONNECTION_GROUPINGS.items():
            entry = Gio.MenuItem.new(caption, None)
            entry.set_action_and_target_value('win.connection-grouping', GLib.Variant('s', mode))
            menu.append_item(entry)
        self.connection_group_button = Gtk.MenuButton(icon_name='view-list-symbolic', menu_model=menu)
        self.update_connection_group_button()
        return self.connection_group_button

    def update_connection_group_button(self):
        tooltip = f'Group connections · {CONNECTION_GROUPINGS[self.workspace.connection_grouping]}'
        self.connection_group_button.set_tooltip_text(tooltip)
        self.connection_group_button.update_property([Gtk.AccessibleProperty.LABEL], [tooltip])

    def change_connection_grouping(self, action, value):
        mode = value.get_string()
        if mode not in CONNECTION_GROUPINGS or mode == self.workspace.connection_grouping:
            return
        self.workspace.connection_grouping = mode
        action.set_state(value)
        self.expanded_groups.clear()
        self.update_connection_group_button()
        self.refresh_connections()
        self.list.invalidate_headers()
        self.queue_workspace_save()

    @staticmethod
    def group_sort_key(path):
        return tuple((part.casefold(), part) for part in path)

    def build_group_row(self, path):
        chevron = icon('pan-end-symbolic')
        caption = path[-1]
        if len(path) == 1 and self.workspace.connection_grouping == 'country':
            caption = with_country_flag(caption, caption)
        name = label(caption, 'group-name')
        name.set_ellipsize(Pango.EllipsizeMode.END)
        name.set_hexpand(True)
        active_badge = state_badge('Connected', '')
        blocked_badge = state_badge('Blocked', '')
        for badge in (active_badge, blocked_badge):
            badge.set_ellipsize(Pango.EllipsizeMode.NONE)
        count_label = label('', 'muted', 'mono')
        expand = Gtk.Button(child=horizontal(7, chevron, name, active_badge, blocked_badge, count_label))
        expand.add_css_class('flat')
        expand.connect('clicked', self.toggle_connection_group, path)
        row = Gtk.ListBoxRow(child=expand, selectable=False, activatable=False)
        row.add_css_class('connection-group')
        row.set_margin_start((len(path) - 1) * 14)
        row.group_sort = self.group_sort_key(path)
        row.sort_key = ()
        row.expanded = None
        row.chevron, row.count_label = chevron, count_label
        row.active_badge, row.blocked_badge = active_badge, blocked_badge
        return row

    def sync_connection_groups(self, selected_key):
        grouping = self.workspace.connection_grouping
        if grouping == 'flat' and not self.group_rows:
            return
        counts = Counter()
        active_counts = Counter()
        blocked_counts = Counter()
        changed = False
        for item in self.row_widgets.values():
            connection = item.connection
            path = group_path(connection, grouping)
            prefixes = tuple(path[:depth] for depth in range(1, len(path) + 1))
            counts.update(prefixes)
            if connection.blocked:
                blocked_counts.update(prefixes)
            elif is_open(connection):
                active_counts.update(prefixes)
            if item.group_path != path:
                item.group_path, item.group_sort = path, self.group_sort_key(path)
                item.set_margin_start(len(path) * 14)
                changed = True
        for path in self.group_rows.keys() - counts.keys():
            self.list.remove(self.group_rows.pop(path))
        for path, size in counts.items():
            if path not in self.group_rows:
                self.group_rows[path] = self.build_group_row(path)
                self.list.append(self.group_rows[path])
            row = self.group_rows[path]
            count_label = row.count_label
            caption = str(size)
            if count_label.get_label() != caption:
                count_label.set_label(caption)
                count_label.set_tooltip_text(f'{size} matching connection{"s" if size != 1 else ""}')
            for badge, count, state, suffix in (
                (row.active_badge, active_counts[path], 'Connected', 'active'),
                (row.blocked_badge, blocked_counts[path], 'Blocked', 'blocked'),
            ):
                caption = f'{count} {suffix}' if count else ''
                if badge.get_label() != caption:
                    update_state_badge(badge, state, caption)
        if changed:
            self.list.invalidate_sort()
        if selected_key in self.row_widgets:
            self.expand_connection_path(self.row_widgets[selected_key].group_path)
        self.update_group_visibility()

    def expand_connection_path(self, path):
        self.expanded_groups.update(path[:depth] for depth in range(1, len(path) + 1))

    def toggle_connection_group(self, _button, path):
        if path in self.expanded_groups:
            self.expanded_groups.remove(path)
            selected = self.list.get_selected_row()
            if selected is not None and selected.group_path[:len(path)] == path:
                self.clear_connection_selection()
        else:
            self.expanded_groups.add(path)
        self.update_group_visibility()

    def update_group_visibility(self):
        def ancestors_expanded(path):
            return all(path[:depth] in self.expanded_groups for depth in range(1, len(path) + 1))

        for path, row in self.group_rows.items():
            row.set_visible(ancestors_expanded(path[:-1]))
            expanded = path in self.expanded_groups
            if row.expanded != expanded:
                row.expanded = expanded
                row.chevron.set_from_icon_name('pan-down-symbolic' if expanded else 'pan-end-symbolic')
                row.get_child().update_state([Gtk.AccessibleState.EXPANDED], [int(expanded)])
        for item in self.row_widgets.values():
            item.set_visible(ancestors_expanded(item.group_path))

    def build_connection_sort(self):
        action = Gio.SimpleAction.new_stateful('connection-sort', GLib.VariantType.new('s'),
                                               GLib.Variant('s', self.workspace.connection_sort))
        action.connect('change-state', self.change_connection_sort)
        self.add_action(action)
        direction = Gio.SimpleAction.new_stateful('connection-sort-ascending', None,
                                                  GLib.Variant('b', self.workspace.connection_sort_ascending))
        direction.connect('change-state', self.change_connection_sort_direction)
        self.add_action(direction)

        metrics = Gio.Menu()
        for key, caption in CONNECTION_SORTS.items():
            entry = Gio.MenuItem.new(caption, None)
            entry.set_action_and_target_value('win.connection-sort', GLib.Variant('s', key))
            metrics.append_item(entry)
        directions = Gio.Menu()
        directions.append('Ascending', 'win.connection-sort-ascending')
        menu = Gio.Menu()
        menu.append_section(None, metrics)
        menu.append_section(None, directions)
        self.connection_sort_button = Gtk.MenuButton(menu_model=menu)
        self.update_connection_sort_button()
        self.list.set_sort_func(self.compare_connection_rows)
        self.list.set_header_func(self.update_connection_header)
        return self.connection_sort_button

    def update_connection_sort_button(self):
        direction = 'ascending' if self.workspace.connection_sort_ascending else 'descending'
        caption = CONNECTION_SORTS[self.workspace.connection_sort]
        tooltip = f'Sort connections · {caption}'
        self.connection_sort_button.set_icon_name(f'view-sort-{direction}-symbolic')
        self.connection_sort_button.set_tooltip_text(tooltip)
        self.connection_sort_button.update_property([Gtk.AccessibleProperty.LABEL], [tooltip])

    def change_connection_sort(self, action, value):
        mode = value.get_string()
        if mode not in CONNECTION_SORTS:
            return
        self.workspace.connection_sort = mode
        action.set_state(value)
        self.update_connection_sort_button()
        self.refresh_connection_sort()
        self.queue_workspace_save()

    def change_connection_sort_direction(self, action, value):
        self.workspace.connection_sort_ascending = value.get_boolean()
        action.set_state(value)
        self.update_connection_sort_button()
        self.refresh_connection_sort()
        self.queue_workspace_save()

    @staticmethod
    def compare_connection_rows(left, right):
        a, b = (left.group_sort, left.sort_key), (right.group_sort, right.sort_key)
        return (a > b) - (a < b)

    def update_connection_header(self, row, previous):
        first_archived = (self.workspace.connection_grouping == 'flat' and self.chart.selection is None
                          and row.get_selectable() and row.connection.last_seen
                          and (previous is None or not previous.get_selectable() or not previous.connection.last_seen))
        if first_archived and row.get_header() is None:
            row.set_header(label('History', 'section-title', 'history-heading'))
        elif not first_archived and row.get_header() is not None:
            row.set_header(None)

    def refresh_connection_sort(self):
        mode = self.workspace.connection_sort
        by_range_volume = self.chart.selection is not None and mode in ('total', 'total-uploaded', 'total-downloaded')
        order = 1 if self.workspace.connection_sort_ascending else -1
        changed = False
        for item in self.row_widgets.values():
            upload, download = item.rates if item.rates is not None else (None, None)
            sent, received = item.transferred if item.transferred is not None else (None, None)
            values = {
                'upload-speed': upload,
                'download-speed': download,
                'total': sent + received if sent is not None and received is not None else None,
                'total-uploaded': sent,
                'total-downloaded': received,
            }
            value = values.get(mode)
            last_seen = item.connection.last_seen
            key = (bool(last_seen) and not by_range_volume, value is None,
                   order * value if value is not None else 0, -last_seen, item.order)
            if item.sort_key != key:
                item.sort_key = key
                changed = True
        if changed:
            self.list.invalidate_sort()

    def focus_search(self, *_args):
        for panel in (self.left_split, self.right_split):
            if panel.get_collapsed():
                panel.set_show_sidebar(False)
        if not self.demo and self.workspace.show_connection_log and not self.map_only:
            self.connection_log.search.grab_focus()
        else:
            self.set_connection_panel_open(True)
            self.search.grab_focus()

    def build_filters(self):
        identity = [('', 'Any process'), ('known', 'Known only'), ('unknown', 'Unknown only')]
        if not self.demo:
            identity.extend((('confirmed', 'Confirmed PID'), ('service', 'Service or scope')))
        facets = [
            ('scope', 'Network', ('', 'Any network'), ('public', 'Public only'),
             ('local', 'Local / non-public only'), ('loopback', 'Loopback only')),
            ('owner', 'Process identity', *identity),
            ('protocol', 'Transport', ('', 'Any protocol'), ('TCP', 'TCP'), ('UDP', 'UDP')),
            ('family', 'Address family', ('', 'Any IP version'), ('IPv4', 'IPv4'), ('IPv6', 'IPv6')),
            ('location', 'Location', ('', 'Any location'), ('mapped', 'Mapped only'), ('unmapped', 'Unmapped only')),
        ]
        if self.demo:
            facets[2] = (*facets[2], ('QUIC', 'QUIC'))
        states = (('Allowed', 'Denied') if self.demo
                  else ('Connected', UDP_PEER_STATE, 'Connecting', 'Closing', 'Closed', 'Denied', 'Rejected'))
        facets.append(('state', 'State', ('', 'Any state'), *((state, state) for state in states)))
        if not self.demo:
            facets.append(('review', 'Review', ('', 'Any connection'), ('pending', 'Needs Review')))
            facets.append(('direction', 'Direction', ('', 'Any direction'), ('incoming', 'Incoming'),
                           ('outgoing', 'Outgoing'), ('unknown', 'Unknown')))
            facets.append(('trace', 'Traceroute', ('', 'Any connection'), ('traced', 'Traced routes only')))
            facets.append(('category', 'Classification', ('', 'Any destination'), ('classified', 'Ads or trackers'),
                           ('ads', 'Ads'), ('tracker', 'Trackers'), ('unclassified', 'Unclassified')))
            facets.append(('firewall', 'Firewall', ('', 'Any match'), ('deny', 'Blocked'),
                           ('observed-deny', 'Confirmed by OpenSnitch'),
                           ('allow', 'Allowlisted'), ('unmatched', 'No matching rule')))
            facets.append(('traffic', 'Recent traffic', ('', 'Any activity'), ('active', 'Sent or received'),
                           ('sending', 'Sending'), ('receiving', 'Receiving')))

        grid = Gtk.Grid(column_spacing=16, row_spacing=6)
        self.facets = {}
        for index, (name, caption, *choices) in enumerate(facets):
            dropdown = Gtk.DropDown.new_from_strings([text for _, text in choices])
            dropdown.update_property([Gtk.AccessibleProperty.LABEL], [caption])
            dropdown.set_hexpand(True)
            dropdown.connect('notify::selected', self.on_filters_changed)
            self.facets[name] = dropdown, tuple(value for value, _ in choices)
            grid.attach(label(caption), 0, index, 1, 1)
            grid.attach(dropdown, 1, index, 1, 1)

        heading = label('Connection filters', 'ledger-title')
        heading.set_hexpand(True)
        self.filter_reset = Gtk.Button(label=CLEAR_FILTERS, sensitive=False)
        self.filter_reset.add_css_class('flat')
        self.filter_reset.connect('clicked', self.clear_filters)
        self.process_filter_summary = label('', 'muted')
        self.process_filter_summary.set_ellipsize(Pango.EllipsizeMode.END)
        self.process_filter_summary.set_hexpand(True)
        self.clear_process_button = button('edit-clear-symbolic', 'Clear process filter', self.clear_process_filter)
        self.clear_process_button.add_css_class('flat')
        self.clear_process_button.set_visible(False)
        examples = label('Search examples: port:443, country:US, -process:Firefox', 'muted')
        examples.set_wrap(True)
        examples.set_max_width_chars(44)
        self.process_filter_status = horizontal(8, self.process_filter_summary, self.clear_process_button)
        self.process_filter_status.set_visible(False)
        panel = vertical(10, horizontal(8, heading, self.filter_reset))
        if not self.demo:
            action = Gio.SimpleAction.new_stateful('from-now', None, GLib.Variant('b', False))
            action.connect('change-state', self.change_from_now)
            self.add_action(action)
            panel.append(Gtk.CheckButton(label='From Now', action_name='win.from-now',
                                         tooltip_text='Show connections first seen from this point on (Ctrl+K)'))
        for widget in (grid, self.process_filter_status, examples):
            panel.append(widget)
        panel = inset(panel, 10)
        popover = Gtk.Popover(child=panel, position=Gtk.PositionType.TOP)
        self.filter_button = Gtk.MenuButton(label='Filters', popover=popover)
        return self.filter_button

    def on_filters_changed(self, *_args):
        if not self.resetting_filters:
            facets = {name: values[widget.get_selected()] for name, (widget, values) in self.facets.items()}
            self.set_filters(replace(self.filters, query=self.search.get_text().strip(), **facets))

    def clear_filters(self, *_args):
        self.dismiss_connection_menu()
        if self.from_now is not None:
            self.lookup_action('from-now').change_state(GLib.Variant('b', False))
        elif self.chart.selection is not None:
            self.chart.clear_range()
        self.restore_filters(ConnectionFilters())

    def restore_filters(self, filters, *, remember=True):
        self.resetting_filters = True
        self.search.set_text(filters.query)
        facets = {}
        for name, (widget, choices) in self.facets.items():
            value = getattr(filters, name)
            facets[name] = value if value in choices else ''
            widget.set_selected(choices.index(facets[name]))
        self.resetting_filters = False
        self.set_filters(replace(filters, **facets), remember=remember)

    def clear_process_filter(self):
        self.set_filters(replace(self.filters, process=''))

    def toggle_map_locations(self, locations):
        self.log_map_connection = None
        self.set_filters(self.filters.toggle_map_locations(locations))

    def clear_map_locations(self):
        self.set_filters(replace(self.filters, map_locations=frozenset()))

    def change_from_now(self, action, value):
        enabled = value.get_boolean()
        if enabled == (self.from_now is not None):
            return
        self.from_now = FromNow(GLib.get_monotonic_time(), time()) if enabled else None
        action.set_state(value)
        if not self.chart.clear_range():
            self.refresh_filter_view()

    def on_traffic_page_changed(self, page):
        selection = self.chart.selection
        self.older_traffic.set_sensitive(page.older is not None)
        self.newer_traffic.set_sensitive(page.can_go_newer)
        self.live_traffic.set_sensitive(self.chart.page_end is not None or selection is not None)
        self.clear_traffic_range.set_visible(selection is not None)
        self.export_traffic_range.set_visible(selection is not None)
        if selection is not None:
            first, last = selection.start, selection.end
        elif self.chart.page_end is not None and self.chart.displayed:
            first, last = self.chart.displayed[0].started_at, self.chart.displayed[-1].ended_at
        else:
            self.range_controls.set_visible(False)
            return
        start, end = datetime.fromtimestamp(first), datetime.fromtimestamp(last)
        if start.date() == end.date() == datetime.now().date():
            caption = f'{start:%H:%M:%S} – {end:%H:%M:%S}'
        else:
            caption = f'{start:%b %d %H:%M} – {end:%b %d %H:%M}'
        self.range_caption.set_label(caption)
        self.range_caption.set_tooltip_text(f'{start:%x %X} – {end:%x %X}')
        self.range_controls.set_visible(True)

    def show_peak_contributors(self, direction, peak):
        selection = self.chart.selection
        if selection is None:
            return
        contributors = selection.peak_contributors(peak, direction, self.visible_rows)
        title = 'Upload peak' if direction == 0 else 'Download peak'
        rate = label(format_transfer(peak.rate, rate=True), 'metric', 'upload' if direction == 0 else 'download')
        start = datetime.fromtimestamp(peak.started_at).astimezone()
        end = datetime.fromtimestamp(peak.ended_at).astimezone()
        elapsed = peak.ended_at - peak.started_at
        interval = format_sample_interval(start, end)
        when = label(f'Archived interval · {interval}' if peak.archived else interval, 'muted')
        when.set_wrap(True)
        apps = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        apps.add_css_class('boxed-list')
        total = sum(count for _, count, _ in contributors)
        for app, count, domains in contributors:
            row = Adw.ExpanderRow(title=app, subtitle=f'{format_transfer(count)} · {count / total:.1%}',
                                  use_markup=False)
            row.add_suffix(label(format_transfer(count / elapsed, rate=True), 'mono'))
            if spec := self.process_icons.get(app):
                image = Gtk.Image(pixel_size=18)
                set_process_image(image, spec)
                row.add_prefix(image)
            for domain, transferred in domains:
                item = Adw.ActionRow(title=domain, use_markup=False)
                item.add_suffix(label(format_transfer(transferred), 'mono', 'muted'))
                row.add_row(item)
            apps.append(row)
        if not contributors:
            apps.append(Adw.ActionRow(title='No matching applications'))
        content = inset(vertical(10, rate, when, label('Contributing apps', 'section-title'), apps), 18)
        scroll = Gtk.ScrolledWindow(child=content, hscrollbar_policy=Gtk.PolicyType.NEVER, vexpand=True)
        dialog = Adw.Dialog(title=title, content_width=490, content_height=450)
        dialog.set_child(toolbar_view(scroll, Adw.HeaderBar()))
        dialog.present(self)

    def set_filters(self, filters, *, remember=True):
        if self.filters == filters:
            return
        self.filters = filters
        if remember:
            self.workspace.filters = filters
            self.queue_workspace_save()
        self.refresh_filter_view()

    @property
    def traced_keys(self):
        return frozenset(self.saved_traces) if self.filters.trace else frozenset()

    @property
    def review_keys(self):
        return frozenset(item.key for item in self.review_items) if self.filters.review else frozenset()

    def update_review_inbox(self):
        if self.demo:
            return
        cutoff = time() - self.workspace.traffic_history_seconds
        self.review_items = () if self.review_error else self.connection_review.pending(
            cutoff, self.review_matcher.match, self.dismissed_reviews,
        )
        count = str(len(self.review_items))
        if count != self.review_count.get_label():
            self.review_count.set_label(count)
            self.review_button.update_property([Gtk.AccessibleProperty.LABEL], [f'Needs Review · {count} endpoints'])

    def dismiss_review_item(self, key):
        self.dismissed_reviews.add(key)
        self.connection_review.items.pop(key, None)
        self.workspace.dismissed_reviews = tuple(sorted(self.dismissed_reviews))
        self.queue_workspace_save()
        self.refresh_connections()

    def refresh_filter_view(self):
        filters = self.filters
        self.chart.set_filters(filters, self.from_now, traced_keys=self.traced_keys, review_keys=self.review_keys)
        active = sum(bool(getattr(filters, name)) for name in self.facets)
        active += bool(filters.query) + bool(filters.process) + bool(filters.hidden) + bool(filters.map_locations)
        active += self.from_now is not None
        active += self.chart.selection is not None
        self.filter_button.set_label(f'Filters · {active}' if active else 'Filters')
        self.filter_reset.set_sensitive(bool(active))
        summary = []
        if filters.process:
            summary.append(f'Only {filters.process}')
        if filters.hidden:
            summary.append(f'{len(filters.hidden)} hidden')
        self.process_filter_summary.set_label(' · '.join(summary))
        self.process_filter_status.set_visible(bool(summary))
        self.clear_process_button.set_visible(bool(filters.process))
        locations = sorted(', '.join(filter(None, location)) for location in filters.map_locations)
        self.map_location_caption.set_label(locations[0] if len(locations) == 1 else f'{len(locations)} locations')
        self.map_location_caption.set_tooltip_text('\n'.join(locations) or None)
        self.map_location_status.set_visible(bool(locations))
        self.update_process_buttons()
        self.refresh_connections()
        if not self.demo:
            self.list.invalidate_headers()

    def toggle_connection_log(self, action, value):
        self.workspace.show_connection_log = value.get_boolean()
        action.set_state(value)
        self.map_content.set_visible_child_name('log' if self.workspace.show_connection_log else 'map')
        self.sync_inspector_log_button()
        self.refresh_connection_log()
        self.queue_workspace_save()

    def on_connection_log_search_changed(self, entry):
        self.workspace.connection_log_search = entry.get_text()
        self.queue_workspace_save()

    def save_connection_log_position(self, position):
        if self.connection_log.denials is not None:
            return
        if position != self.workspace.connection_log_position:
            self.workspace.connection_log_position = position
            self.queue_workspace_save()

    def read_connection_log(self, before, query):
        hide = self.hides if self.hide_rules else None
        if denials := self.connection_log.denials:
            return self.log_reader.steps(self.chart.history.samples, ConnectionFilters(), before=before, query=query,
                                         hide=hide, hide_rules=self.hide_rules, denials=denials)
        return self.log_reader.steps(self.chart.history.samples, self.filters, selection=self.chart.selection,
                                     from_now=self.from_now, traced_keys=self.traced_keys, review_keys=self.review_keys,
                                     connection_key=self.connection_log.connection_key, before=before,
                                     hide=hide, hide_rules=self.hide_rules, query=query)

    def refresh_connection_log(self):
        if not self.demo and self.workspace.show_connection_log and not self.map_only:
            self.connection_log.refresh(
                (self.filters, self.from_now, self.chart.selection,
                 self.workspace.traffic_history_seconds, self.traced_keys, self.review_keys),
                filters_active=self.filter_reset.get_sensitive(),
            )

    def on_snapshot(self, rows, notice):
        app = self.get_application()
        center, tray = app.control_center, app.traffic_tray
        if rows is None:
            self.badge.set_label('Capture unavailable')
            self.badge.set_tooltip_text(notice)
            self.capture_notice = notice
            self.atlas.pause_capture()
            self.chart.pause_capture()
            self.refresh_firewall()
            if center is not None:
                center.update_capture(None, None, notice=notice, history=self.chart.history, hide=self.hides)
            if tray is not None and tray.enabled:
                tray.update(None)
            return
        self.badge.set_label('Live connections')
        monitor = self.get_application().monitor
        native_capture = getattr(monitor, 'connection_capture', None)
        self.badge.set_tooltip_text(native_capture.description if native_capture is not None
                                    else 'Socket snapshots and available Linux connection events')
        geo_recovered = self.geo_notice and not notice
        self.geo_notice = notice
        self.capture_notice = ''
        self.show_connections(rows)
        if center is not None:
            center.update_capture(self.policy_rows, self.chart.current_rates, hidden=bool(self.hidden_rows),
                                  history=self.chart.history, hide=self.hides)
        if tray is not None and tray.enabled:
            tray.update(live_traffic_rates(self.policy_rows, self.chart.current_rates, hidden=bool(self.hidden_rows)))
        self.update_map_subtitle()
        if geo_recovered and self.origin_source == 'unavailable':
            self.get_application().locate_device(self)

    def refresh_control_center_history(self):
        if center := self.get_application().control_center:
            center.update_history(self.chart.history, hide=self.hides)

    def show_connections(self, rows):
        sampled_at = GLib.get_monotonic_time()
        previous = self.rows
        previous_capture = self.capture_time
        if not self.demo:
            rows = mark_first_seen(previous, rows, sampled_at if self.received_snapshot else 0)
        self.atlas.record_capture(previous, rows)
        self.rows = rows
        self.capture_time = time()
        if not self.demo:
            uid = os.getuid()
            if (self.selected and not local_account(self.selected, uid)
                    and all(row.key != self.selected.key for row in rows)):
                self.clear_connection_selection()
            self.refresh_firewall(reconcile=False)
            previous_local = tuple(row for row in previous if local_account(row, uid))
            visible = tuple(row for row in rows if local_account(row, uid) and not self.hides(row))
            self.connection_history.capture(tuple(row for row in previous_local if not self.hides(row)),
                                            visible, previous_capture)
            self.connection_review.observe(visible, self.capture_time, dismissed=self.dismissed_reviews)
            recorded = tuple(row for row in (*self.policy_rows, *self.hidden_rows) if local_account(row, uid))
            activity = {row.key: self.atlas.activity[row.key] for row in recorded if row.key in self.atlas.activity}
            hidden_keys = {row.key for row in self.hidden_rows if local_account(row, uid)}
            hidden_keys.update(row.key for row in previous_local if self.hides(row))
            sample = self.chart.add_capture(previous_local, recorded, activity,
                                            sampled_at, self.capture_time, hidden_keys=hidden_keys)
            if sample is not None and (recorder := self.get_application().traffic_recorder) is not None:
                recorder.record(sample)
            if any(rule.action == 'notify' for rule in self.active_rules):
                self.get_application().poll_rule_notifications()
        for row in rows if self.demo else self.policy_rows:
            if not self.demo and not local_account(row, uid):
                continue
            for name in row.process_names:
                self.seen_processes.setdefault(name, set()).update(verified_programs(row, owner_name=name))
            if desktop_id := socket_unit(row.cgroup):
                self.process_desktop_ids.setdefault(row.app, set()).add(desktop_id)
        initial_snapshot = not self.received_snapshot
        self.received_snapshot = True
        self.refresh_connections(select_first=initial_snapshot)

    def refresh_firewall(self, *, reconcile=True):
        if self.demo:
            return
        error = ''
        try:
            policy, last_used = self.get_application().firewall.read_policy_with_usage()
        except FirewallError as failure:
            policy, last_used, error = FirewallState(enabled=False), {}, str(failure)
        exclusions = policy.blocklist_exclusions
        exclusions_changed = exclusions != self.blocklist_exclusions
        self.blocklist_exclusions = exclusions
        self.firewall_panel.set_rules(policy, error, last_used)
        if not error:
            self.update_profile_connection_mode(policy)
        self.update_firewall_profile_button(policy, error)
        self.review_error = error
        now = time()
        review_rules = tuple(rule for rule in policy.profile_rules if rule.expires_at is None or rule.expires_at > now)
        if review_rules != self.review_rules or exclusions_changed:
            self.review_rules = review_rules
            self.review_matcher = RuleMatcher(review_rules, blocklist_exclusions=exclusions)
        active = (policy.profile_rules if policy.enabled else
                  tuple(rule for rule in policy.profile_rules if rule.action in MONITOR_RULE_ACTIONS)
                  if policy.pause_until else ())
        if active != self.active_rules or exclusions_changed:
            self.active_rules = active
            self.firewall_activity.matcher = RuleMatcher(active, blocklist_exclusions=exclusions)
            self.hide_rules = tuple(rule for rule in active if rule.action == 'hide')
            self.hide_matcher = RuleMatcher(self.hide_rules)
        if policy.rules != self.inspector_rule_records or exclusions_changed:
            self.inspector_rule_records = policy.rules
            self.inspector_rule_matcher = RuleMatcher(policy.rules, blocklist_exclusions=exclusions)
        for view in (self.inspector_rule_view, self.log_rule_view):
            if view is not None:
                view.refresh(policy, self.inspector_rule_matcher, error)
        self.policy_rows, self.hidden_rows = [], []
        current = self.firewall_activity.update(self.rows, self.capture_time) if active and policy.enabled else self.rows
        for row in current:
            (self.hidden_rows if self.hides(row) else self.policy_rows).append(row)
        if self.log_map_connection is not None and self.hides(self.log_map_connection):
            self.log_map_connection = None
        if not policy.enabled or not active:
            self.firewall_activity.recent.clear()
        if reconcile:
            self.refresh_connections()

    def hides(self, row):
        if not self.hide_rules:
            return False
        if row.owner_source in ('udp-socket-create', 'previous'):
            row = replace(row, owner_source='proc')
        return any(self.hide_matcher.matches(row, include_reported=True, include_incoming=True))

    def build_firewall_profile_menu(self):
        action = Gio.SimpleAction.new_stateful('firewall-profile', GLib.VariantType.new('s'), GLib.Variant('s', ''))
        action.set_enabled(False)
        action.connect('change-state', lambda _action, choice: self.firewall_panel.switch_profile(
            choice.get_string(), report_error=True))
        self.firewall_profile_action = action
        self.add_action(action)
        manage = Gio.SimpleAction.new('firewall-settings', None)
        manage.connect('activate', lambda *_: self.show_firewall_rules())
        self.add_action(manage)

        self.firewall_menu_profiles = Gio.Menu()
        self.firewall_menu_choices = None
        settings = Gio.Menu()
        settings.append('Firewall Settings', 'win.firewall-settings')
        menu = Gio.Menu()
        menu.append_section(None, self.firewall_menu_profiles)
        menu.append_section(None, settings)

        self.firewall_profile_icon = icon('security-high-symbolic')
        self.firewall_profile_label = Gtk.Label(label='Firewall', ellipsize=Pango.EllipsizeMode.END, max_width_chars=17)
        self.firewall_profile_button = Gtk.MenuButton(
            child=horizontal(6, self.firewall_profile_icon, self.firewall_profile_label),
            menu_model=menu, always_show_arrow=True, halign=Gtk.Align.CENTER, tooltip_text='Switch firewall profile',
        )
        self.firewall_profile_button.update_property([Gtk.AccessibleProperty.LABEL], ['Switch firewall profile'])
        self.firewall_profile_slot = horizontal(0, self.firewall_profile_button)
        return self.firewall_profile_slot

    def update_firewall_profile_action(self):
        panel = self.firewall_panel
        self.firewall_profile_action.set_enabled(not panel.load_error and panel.get_sensitive()
                                                 and not panel.policy.management.rules_locked
                                                 and getattr(panel.firewall, 'profiles_available', True))

    def update_firewall_profile_button(self, policy, error):
        if policy.profiles != self.firewall_menu_choices:
            self.firewall_menu_choices = policy.profiles
            self.firewall_menu_profiles.remove_all()
            identifiers, names = profile_choices(policy.profiles)
            for identifier, name in zip(identifiers, names):
                item = Gio.MenuItem.new(name)
                item.set_action_and_target_value('win.firewall-profile', GLib.Variant('s', identifier))
                self.firewall_menu_profiles.append_item(item)
        state = self.firewall_profile_action.get_state()
        if state.get_string() != policy.active_profile:
            self.firewall_profile_action.set_state(GLib.Variant('s', policy.active_profile))
        self.update_firewall_profile_action()
        name = 'Firewall' if error else policy.profiles.get(policy.active_profile, SHARED_PROFILE_LABEL)
        paused = not error and not policy.enabled
        tooltip = 'Firewall profile unavailable' if error else f'Firewall profile · {name}'
        if paused:
            tooltip = f'{tooltip}\nRules are paused'
        if self.firewall_profile_button.get_tooltip_text() == tooltip:
            return
        self.firewall_profile_label.set_text(name)
        icon_name = 'media-playback-pause-symbolic' if paused else 'security-high-symbolic'
        self.firewall_profile_icon.set_from_icon_name(icon_name)
        self.firewall_profile_button.set_tooltip_text(tooltip)
        self.firewall_profile_button.update_property([Gtk.AccessibleProperty.LABEL], [tooltip])

    def refresh_connections(self, *, select_first=False):
        self.update_review_inbox()
        review_keys = self.review_keys
        if review_keys != self.chart.review_keys:
            self.chart.set_filters(self.filters, self.from_now, traced_keys=self.traced_keys, review_keys=review_keys)
        entries = self.rows
        if not self.demo:
            uid = os.getuid()
            retained = [report.connection for report in self.saved_traces.values() if local_account(report.connection, uid)]
            if self.filters.review:
                retained.extend(replace(item.connection, last_seen=item.last_seen, state='Closed', firewall_rule=None)
                                for item in self.review_items)
            entries = self.connection_history.with_current(
                self.policy_rows, self.firewall_activity.matcher.match if self.active_rules else None,
                retained=retained,
            )
        selection = self.chart.selection
        if selection is not None:
            entries = selection.entries(entries)
        if not self.demo:
            if self.details_stack.get_visible_child_name() == 'firewall':
                self.firewall_panel.refresh_process_matches()
            entries = [row for row in entries if not self.hides(row)]
        if not self.demo and not self.filters.review:
            entries = [row for row in entries if row.observed_verdict != 'allow']
        if self.from_now is not None:
            entries = self.from_now.apply(entries)
        activity, now = ((selection.activity, 0) if selection is not None
                         else (self.atlas.activity, GLib.get_monotonic_time()))
        traced_keys = self.traced_keys
        rows = self.filters.apply(entries, activity, now, traced_keys=traced_keys, review_keys=review_keys)
        sockets = [row for row in rows if not row.last_seen]
        counted = sockets if selection is None else rows
        self.total.set_label(str(len(counted)))
        self.sidebar_total_title.set_label('Events' if self.demo else 'Sockets' if selection is None else 'Connections')
        secondary = sum(row.action == 'deny' if self.demo else row.place is not None for row in counted)
        self.secondary.set_label(str(secondary))
        # Keep process shortcuts available for switching or unhiding a process.
        sidebar_filters = replace(self.filters, process='', hidden=frozenset())
        process_rows = rows if sidebar_filters == self.filters else sidebar_filters.apply(
            entries, activity, now, traced_keys=traced_keys, review_keys=review_keys,
        )
        self.update_process_icons()
        self.update_processes(
            process_rows, include_closed=selection is not None,
            include_inactive=(selection is None and self.from_now is None and sidebar_filters == ConnectionFilters()),
        )
        self.visible_rows = rows
        map_keys = {row.key for row in self.policy_rows} if not self.demo else None
        if selection is not None or self.filters.review or map_keys is None:
            self.map_rows = rows
        else:
            self.map_rows = [row for row in rows if row.key in map_keys]
        self.map_marker_rows = ()
        if self.filters.map_locations:
            unscoped = replace(self.filters, map_locations=frozenset())
            candidates = (entries if selection is not None or self.filters.review or map_keys is None
                          else [row for row in entries if row.key in map_keys])
            self.map_marker_rows = unscoped.apply(candidates, activity, now,
                                                  traced_keys=traced_keys, review_keys=review_keys)
        selected_key = self.selected.key if self.selected and self.log_map_connection is None else None
        seen = {row.key for row in rows}
        self.reconciling = True
        for key in self.row_widgets.keys() - seen:
            self.list.remove(self.row_widgets.pop(key))
        wall_time = time()
        for connection in rows:
            location = (connection.place.short_label if connection.place else '') or connection.location_label
            sources = ', '.join(name for _, name in connection.domain_matches)
            report = self.saved_traces.get(connection.key)
            hop_count = len(report.trace.hops) if report is not None else None
            destination = (connection.destination, connection.organization, connection.endpoint,
                           connection.classification, sources, connection.service_host, bool(connection.observed_host),
                           connection_destination_logo(connection, self.favicons), hop_count)
            status, caption = connection_status(connection, now=wall_time)
            application = (connection.app, self.process_icons.get(connection.app))
            values = (application, destination, location, connection.protocol, status)
            item = self.row_widgets.get(connection.key)
            if item is None:
                item = self.build_connection_row(connection, values)
                self.row_widgets[connection.key] = item
                self.list.append(item)
            elif item.values != values:
                content = item.get_child()
                content.remove(item.fields)
                item.fields = self.connection_fields(values, connection_key=connection.key)
                content.prepend(item.fields)
                item.values = values
            if status == 'Snoozed':
                cell = item.fields.state_badge
                if cell.get_label() != caption:
                    cell.set_label(caption)
                    cell.set_tooltip_text(caption)
            elif connection.observed_verdict:
                item.fields.state_badge.set_tooltip_text(f'{status} by OpenSnitch')
            if not self.demo:
                if connection.last_seen:
                    item.add_css_class('connection-archived')
                else:
                    item.remove_css_class('connection-archived')
                item.rates = self.connection_rates(connection)
                item.speed.set_visible(selection is None)
                item.speed.set_values(item.rates)
                item.transferred = self.connection_total_values(connection)
                self.set_connection_totals(item.totals, item.transferred)
            item.connection = connection
        if not self.demo:
            self.sync_connection_groups(selected_key)
            self.refresh_connection_sort()
        if selected_key in self.row_widgets:
            self.list.select_row(self.row_widgets[selected_key])
        elif (select_first and sockets and self.log_map_connection is None
              and self.workspace.connection_grouping == 'flat'):
            first = next((row for row in sockets if row.place), sockets[0])
            self.list.select_row(self.row_widgets[first.key])
        self.reconciling = False

        rates = None
        if selection is not None:
            self.map_summary.set_label(f'Chart range · {len(rows)} connections')
            self.map_summary.set_tooltip_text('Connections with activity in the selected chart range.')
        elif self.capture_notice:
            self.map_summary.set_label('Connection stats unavailable')
            self.map_summary.set_tooltip_text(self.capture_notice)
        elif self.received_snapshot:
            open_rows = [row for row in sockets if is_open(row) and not row.blocked]
            places = {(round(row.place.lat, 2), round(row.place.lon, 2)) for row in open_rows if row.place}
            location = 'location' if len(places) == 1 else 'locations'
            denied = sum(row.observed_blocked for row in rows)
            summary = f'{len(open_rows)} open · {len(places)} mapped {location}'
            if self.hidden_rows:
                summary += f' · {len(self.hidden_rows)} hidden'
            if self.from_now is not None:
                summary = f'From Now · {summary}'
            self.map_summary.set_label(f'{summary} · {denied} blocked' if denied else summary)
            self.map_summary.set_tooltip_text(
                'Open connections, mapped locations, and recent blocks reported by OpenSnitch that match your filters.',
            )
            if not self.demo:
                if self.hidden_rows:
                    open_rows.extend(self.filters.apply((HIDDEN_CONNECTION,), activity, now))
                rates = self.chart.current_rates(open_rows)
        if not self.demo:
            self.map_rates.set_visible(selection is None)
            self.map_rates.set_values(rates)
            self.export_traffic_range.set_sensitive(selection is not None and bool(rows))
            peaks = selection.peak_rates(rows) if selection is not None else None
            self.chart.set_peaks(peaks)
            if selection is not None:
                totals = selection.totals(rows)
                self.chart_range_totals.set_range(selection, totals, peaks)
                self.map_range_totals.set_range(selection, totals, peaks)
            self.chart_range_totals.set_visible(selection is not None)
            self.map_range_totals.set_visible(selection is not None)
        count = str(len(rows)) if len(rows) == len(entries) else f'{len(rows)}/{len(entries)}'
        unit = ('events' if self.demo else 'entries'
                if len(entries) > len(self.rows) or any(row.observed_verdict for row in entries) else 'sockets')
        self.count.set_label(f'{count} {unit}')
        if not self.demo:
            denied = sum(row.observed_blocked for row in rows)
            closed = len(rows) - len(sockets) - denied
            self.count.set_tooltip_text(f'{len(sockets)} current · {closed} closed · {denied} blocked attempts')
        message = 'No connections match your filters.' if entries else 'No active TCP or UDP connections.'
        if selection is not None:
            message = 'No connections match the selected time range.'
        elif not entries and self.from_now is not None:
            message = 'Waiting for new connections…'
        elif not entries and not self.received_snapshot and not self.capture_notice:
            message = 'Waiting for socket data…'
        capture_error = self.capture_notice if selection is None else ''
        can_clear = (not rows and not capture_error and self.filter_reset.get_sensitive()
                     and (selection is not None or bool(entries) or self.received_snapshot))
        self.empty.update(capture_error or message, can_clear=can_clear)
        self.on_row_selected(self.list, self.list.get_selected_row(), focus_map=False)
        self.fit_button.set_sensitive(self.atlas.has_mapped_routes())
        self.refresh_connection_log()

    def update_process_icons(self):
        application = self.get_application()
        icons = {}
        missing = set()
        for app in dict.fromkeys((*self.seen_processes, self.filters.process)):
            resolved = application.resolve_process_icon(
                app, self.seen_processes.get(app, ()), self.process_desktop_ids.get(app, ()), missing,
            )
            if resolved:
                icons[app] = resolved
        if icons != self.process_icons:
            self.process_icons = icons
            for app, (item, *_widgets) in self.process_widgets.items():
                symbol = APPS.get(app, ('application-x-executable-symbolic', 'stone'))[0]
                set_process_image(item.process_icon, icons.get(app, ('theme', symbol)))
        if missing:
            application.load_exported_icons(missing)

    def update_processes(self, rows, *, include_inactive, include_closed=False):
        counts = Counter(name for row in rows if include_closed or not row.last_seen for name in row.process_names)
        for row in rows:
            if row.last_seen:
                for name in row.process_names:
                    counts.setdefault(name, 0)
        if include_inactive:
            hidden_programs = {rule.executable for rule in self.hide_rules
                               if rule.executable and not (rule.address or rule.domain or rule.hostname)}
            for app in self.seen_processes:
                programs = self.seen_processes[app]
                if not programs or not programs <= hidden_programs:
                    counts.setdefault(app, 0)
        selection = self.chart.selection
        process_totals = None
        if selection is not None:
            groups = defaultdict(list)
            for row in rows:
                if row.key in selection.transferred:
                    groups[row.app].append(selection.transferred[row.key])
            process_totals = {app: sum_traffic(deltas) for app, deltas in groups.items()}

        ranking_totals = process_totals or {}

        def rank(item):
            app, count = item
            totals = ranking_totals.get(app, (0, 0))
            return -sum(totals), -count, app.casefold(), app

        ranked = tuple(sorted(counts.items(), key=rank))
        statuses = process_firewall_statuses(rows, self.active_rules, self.seen_processes)
        if (ranked == self.process_counts and statuses == self.process_statuses
                and process_totals == self.process_range_totals):
            return
        self.process_counts = ranked
        self.process_statuses = statuses
        self.process_range_totals = process_totals
        previous = None
        heading_placed = False
        for app, count in ranked:
            if not count and not heading_placed:
                if self.inactive_processes.get_prev_sibling() != previous:
                    self.apps.reorder_child_after(self.inactive_processes, previous)
                previous = self.inactive_processes
                heading_placed = True
            if app not in self.process_widgets:
                self.process_widgets[app] = self.build_process_row(app)
                self.apps.append(self.process_widgets[app][0])
            item, _pick, tally, _hide = self.process_widgets[app]
            if item.get_prev_sibling() != previous:
                self.apps.reorder_child_after(item, previous)
            tally.set_label(str(count))
            item.range_readout.set_visible(process_totals is not None)
            if process_totals is not None:
                item.range_readout.set_values(process_totals.get(app))
            if count:
                item.remove_css_class('process-inactive')
            else:
                item.add_css_class('process-inactive')
            previous = item
        self.update_process_buttons()
        self.update_process_visibility()

    def on_process_search_changed(self, entry):
        self.workspace.process_search = entry.get_text()
        self.queue_workspace_save()
        self.update_process_visibility()

    def update_process_visibility(self):
        query = self.process_search.get_text().strip().casefold()
        matches = {app: count for app, count in self.process_counts or () if query in app.casefold()}
        for app, (item, *_widgets) in self.process_widgets.items():
            item.set_visible(app in matches)
        self.process_empty.set_visible(bool(query) and not matches)
        self.inactive_processes.set_visible(0 in matches.values())

    def build_process_row(self, app):
        symbol, color = APPS.get(app, ('application-x-executable-symbolic', 'stone'))
        name = label(app, 'app-name')
        name.set_hexpand(True)
        name.set_ellipsize(Pango.EllipsizeMode.END)
        image = Gtk.Image(pixel_size=16)
        set_process_image(image, self.process_icons.get(app, ('theme', symbol)))
        image.add_css_class('app-icon')
        image.add_css_class(color)
        tally = label('', 'app-count')
        badge = label('', 'policy-chip', 'process-policy')
        badge.set_visible(False)
        range_readout = TrafficReadout(RANGE_TOTALS_TOOLTIP, totals=True)
        for value in (range_readout.upload, range_readout.download):
            value.set_ellipsize(Pango.EllipsizeMode.END)
        range_readout.set_visible(False)
        pick = Gtk.ToggleButton(child=vertical(3, horizontal(8, image, name, badge, tally), range_readout),
                                hexpand=True)
        pick.add_css_class('flat')
        pick.add_css_class('process-pick')
        pick.set_cursor_from_name('pointer')
        pick.update_property([Gtk.AccessibleProperty.LABEL], [f'Filter connections by {app}'])
        pick.connect('toggled', self.toggle_process, app)
        hide = Gtk.Button()
        hide.add_css_class('flat')
        hide.add_css_class('process-visibility')
        hide.connect('clicked', self.toggle_hidden_process, app)
        item = horizontal(2, pick, hide)
        item.add_css_class('app-item')
        item.rule_status = badge
        item.process_icon = image
        item.range_readout = range_readout
        if not self.demo:
            context_click = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY, propagation_phase=Gtk.PropagationPhase.CAPTURE)
            context_click.connect('pressed', self.on_process_context_click, item, app)
            item.add_controller(context_click)
        return item, pick, tally, hide

    def update_process_buttons(self):
        self.syncing_process_buttons = True
        for app, (item, pick, _tally, hide) in self.process_widgets.items():
            focused = self.filters.process == app
            hidden = app in self.filters.hidden
            pick.set_active(focused)
            filter_hint = 'Clear process filter' if focused else f'Show only {app}'
            status = self.process_statuses.get(app)
            item.rule_status.set_visible(status is not None)
            if status is not None:
                caption, style, detail = status
                item.rule_status.set_label(caption)
                item.rule_status.set_css_classes(['policy-chip', 'process-policy', style])
                filter_hint = f'{filter_hint}\n{detail}'
            pick.set_tooltip_text(filter_hint)
            accessible = f'Filter connections by {app}'
            pick.update_property([Gtk.AccessibleProperty.LABEL], [f'{accessible}. {status[2]}' if status else accessible])
            action = f'Show {app}' if hidden else f'Hide {app}'
            hide.set_icon_name('view-conceal-symbolic' if hidden else 'view-reveal-symbolic')
            hide.set_tooltip_text(action)
            hide.update_property([Gtk.AccessibleProperty.LABEL], [action])
            if hidden:
                item.add_css_class('process-hidden')
            else:
                item.remove_css_class('process-hidden')
        self.syncing_process_buttons = False

    def toggle_process(self, button, app):
        if not self.syncing_process_buttons:
            self.set_filters(replace(self.filters, process=app if button.get_active() else '',
                                     hidden=self.filters.hidden - {app}))
            if self.left_split.get_collapsed():
                self.left_split.set_show_sidebar(False)

    def toggle_hidden_process(self, _button, app):
        self.set_process_hidden(app, app not in self.filters.hidden)

    def set_process_hidden(self, app, hidden):
        names = self.filters.hidden | {app} if hidden else self.filters.hidden - {app}
        self.set_filters(replace(self.filters, hidden=names,
                                 process='' if self.filters.process == app else self.filters.process))

    def update_map_subtitle(self):
        if self.atlas.placing_origin:
            text = 'Click the map to place your origin.'
        elif self.origin_source == 'detecting':
            text = 'Detecting device location…'
        elif self.origin_source == 'ip' and self.map_origin() is None:
            text = 'VPN exit detected · Set device origin'
        else:
            text = self.geo_notice or {
                'manual': 'Origin · Placed manually',
                'desktop': 'Origin · Desktop location',
                'ip': 'Origin · Approximate IP location',
                'unavailable': 'Location unavailable',
            }[self.origin_source]
        self.map_subtitle.set_label(text)
        if not self.demo:
            self.reset_origin_button.set_visible(not self.atlas.placing_origin and (
                self.manual_origin_saved or self.origin_source == 'manual'
            ))
        self.sync_origin_visibility()

    def sync_map_summary_button(self):
        expanded = self.map_summary_slide.get_expanded()
        caption = 'Collapse map summary' if expanded else 'Expand map summary'
        self.map_summary_arrow.set_from_icon_name('pan-up-symbolic' if expanded else 'pan-down-symbolic')
        self.map_summary_button.set_tooltip_text(caption)
        self.map_summary_button.update_property([Gtk.AccessibleProperty.LABEL], [caption])
        self.map_summary_button.update_state([Gtk.AccessibleState.EXPANDED], [int(expanded)])

    def toggle_map_summary(self, _button):
        expanded = not self.map_summary_slide.get_expanded()
        if expanded and not self.demo:
            # Settle the button before the summary starts moving so they enter together.
            self.origin_slide.set_expanded(self.should_show_origin_button(), animate=False)
        self.map_summary_slide.set_expanded(expanded)
        self.sync_map_summary_button()
        if not self.demo:
            self.remember_panel_visibility('map-summary', expanded)
            self.sync_origin_visibility()

    def sync_origin_visibility(self, *_args):
        if self.demo:
            return
        placing = self.atlas.placing_origin
        summary = self.map_summary_slide
        self.collapsed_origin_cancel.set_visible(placing and not summary.get_child().get_visible())
        slide = self.origin_slide.animation
        if not summary.get_expanded():
            # Hold the hover slide in place while the containing summary closes.
            if slide.get_state() == Adw.AnimationState.PLAYING:
                slide.pause()
            return
        if summary.animation.get_state() != Adw.AnimationState.PLAYING:
            self.origin_slide.set_expanded(self.should_show_origin_button())

    def should_show_origin_button(self):
        keyboard_focus = self.get_focus_visible() and self.map_heading_focus.contains_focus()
        active = self.map_heading_motion.contains_pointer() or keyboard_focus
        return self.atlas.placing_origin or self.origin is None or active

    def toggle_origin(self, _button):
        placing = not self.atlas.placing_origin
        self.atlas.place_origin(placing)
        self.origin_button.set_label('Cancel' if placing else 'Change origin' if self.origin else 'Set origin')
        self.update_map_subtitle()

    def toggle_globe(self, toggle):
        self.dismiss_connection_menu()
        self.atlas.set_globe_rotation(False)
        self.workspace.use_globe = toggle.get_active()
        self.atlas.set_globe(self.workspace.use_globe, self.saved_map_view())
        self.globe_rotation_button.set_visible(self.atlas.globe)
        self.queue_workspace_save()

    def toggle_globe_rotation(self):
        self.atlas.set_globe_rotation(not self.atlas.globe_rotating)

    def sync_globe_rotation(self, _atlas, _property):
        rotating = self.atlas.globe_rotating
        caption = 'Pause globe rotation' if rotating else 'Play globe rotation'
        control = self.globe_rotation_button
        control.set_icon_name('media-playback-pause-symbolic' if rotating else 'media-playback-start-symbolic')
        control.set_tooltip_text(caption)
        control.update_property([Gtk.AccessibleProperty.LABEL], [caption])

    def choose_origin(self, lat, lon):
        request = self.get_application().device_location
        if request is not None:
            request.close()
        origin = Place('Your location', '', round(lat, 4), round(lon, 4))
        try:
            save_origin(origin)
        except OSError:
            self.origin_button.set_tooltip_text('Your origin is available for this session only.')
        else:
            self.manual_origin_saved = True
            self.origin_button.set_tooltip_text(None)
        self.atlas.place_origin(False)
        self.apply_origin(origin, 'manual', remember_view=True)

    def reset_origin(self, _button):
        try:
            clear_origin()
        except OSError:
            self.toasts.add_toast(Adw.Toast.new('Could not clear the saved origin.'))
            return
        self.manual_origin_saved = False
        self.origin = None
        self.origin_address = ''
        self.origin_from_vpn_exit = False
        self.origin_source = 'detecting'
        self.atlas.place_origin(False)
        self.origin_button.set_label('Set origin')
        self.origin_button.set_tooltip_text(None)
        self.focus_button.set_sensitive(False)
        self.update_map_subtitle()
        self.update_atlas()
        self.get_application().locate_device(self, recenter=True)

    def apply_origin(self, origin, source, *, remember_view=False, ip_address=''):
        if origin is None:
            origin = load_origin()
            source = 'manual' if origin is not None else 'unavailable'
        if origin is None:
            self.origin_source = source
            self.update_map_subtitle()
            return
        self.origin = origin
        self.origin_source = source
        self.origin_address = ip_address if source == 'ip' else ''
        self.origin_from_vpn_exit = False
        self.focus_button.set_sensitive(self.map_origin() is not None)
        if not self.atlas.placing_origin:
            self.origin_button.set_label('Change origin')
        self.update_atlas()
        self.update_map_subtitle()
        auto_focus = self.saved_map_view() is None and self.atlas.fit_mode not in ('selection', 'trace', 'return')
        if not self.atlas.placing_origin and (self.map_only or auto_focus or remember_view):
            self.atlas.focus_origin(fit_routes=True, remember=remember_view)

    def update_atlas(self):
        selected = self.selected.key if self.selected is not None and not self.map_only else None
        rows = self.map_rows
        if self.atlas.traces:
            present = {row.key for row in rows}
            rows = [*rows, *(row for row in self.visible_rows if row.key in self.atlas.traces and row.key not in present)]
        if selected and self.log_map_connection is not None:
            rows = [*(row for row in rows if row.key != selected), self.log_map_connection]
        elif selected and self.selected.last_seen and all(row.key != selected for row in rows):
            rows = [*rows, self.selected]
        if not self.demo:
            self.blocked_legend.set_visible(any(row.blocked and row.place for row in rows))
            confirmed = any(row.observed_blocked and row.place for row in rows)
            self.blocked_legend.set_label('┄  Firewall blocks' if confirmed else '┄  Blocked')
            mapped_vpn = [row for row in rows if row.vpn_interface]
            self.vpn_legend.set_visible(bool(mapped_vpn))
            self.vpn_legend.set_label('┄  VPN · Exit unknown' if any(not row.vpn_exit for row in mapped_vpn)
                                      else '┄  VPN')
        if self.origin_address and any(row.vpn_exit_ip == self.origin_address for row in self.rows):
            self.origin_from_vpn_exit = True
        origin = self.map_origin()
        if self.origin_from_vpn_exit and not self.atlas.placing_origin:
            self.origin_button.set_label('Set origin')
        self.focus_button.set_sensitive(origin is not None)
        self.atlas.update(rows, origin, selected,
                          show_archived=self.chart.selection is not None or bool(self.filters.review),
                          marker_rows=self.map_marker_rows, map_locations=self.filters.map_locations)

    def map_origin(self):
        return None if self.origin_from_vpn_exit else self.origin

    def select_connection(self, connection, focus=False):
        item = self.row_widgets.get(connection.key) if connection is not None else None
        open_pane = (item is not None and focus and not self.map_only
                     and not self.connection_panel_action.get_state().get_boolean())
        if connection is None or (not open_pane and self.selected is not None and connection.key == self.selected.key):
            self.clear_connection_selection()
            return
        if item is None:
            return
        if open_pane:
            self.set_connection_panel_open(True)
        if item.group_path:
            self.expand_connection_path(item.group_path)
            self.update_group_visibility()
        self.list.select_row(item)
        if focus:
            if item.get_mapped():
                item.grab_focus()
            GLib.idle_add(self.scroll_to_selected_connection)

    def scroll_to_selected_connection(self):
        item = self.list.get_selected_row()
        if item is not None and item.get_mapped():
            scroll = Gtk.ScrollInfo.new()
            scroll.set_enable_horizontal(False)
            self.connection_viewport.scroll_to(item, scroll)
        return GLib.SOURCE_REMOVE

    def clear_connection_selection(self, *_args):
        if self.list.get_selected_row() is not None:
            self.list.unselect_all()
        elif self.selected is not None:
            self.on_row_selected(self.list, None)

    def on_connection_row_pressed(self, _gesture, _count, x, y):
        item = self.list.get_row_at_y(int(y))
        self.selected_row_press = (item, int(x), int(y)) if item is not None and item.is_selected() else None
        if self.selected_row_press is not None:
            target = self.list.pick(x, y, Gtk.PickFlags.DEFAULT)
            if target is not None and (isinstance(target, Gtk.Button) or target.get_ancestor(Gtk.Button)):
                self.selected_row_press = None

    def on_connection_row_released(self, gesture, _count, x, y):
        pressed, self.selected_row_press = self.selected_row_press, None
        if pressed is None:
            return
        item, start_x, start_y = pressed
        if (item.is_selected() and item == self.list.get_row_at_y(int(y))
                and not self.list.drag_check_threshold(start_x, start_y, int(x), int(y))):
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)
            self.clear_connection_selection()

    def on_connection_row_context_click(self, gesture, _count, x, y):
        item = self.list.get_row_at_y(int(y))
        if item is not None and item.get_selectable():
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)
            self.show_connection_menu(self.list, item.connection, x, y)

    def on_map_key_pressed(self, _controller, keyval, _keycode, _state):
        if keyval == Gdk.KEY_space and self.map_only and self.atlas.globe:
            self.toggle_globe_rotation()
            return True
        if (keyval == Gdk.KEY_Escape and self.selected is not None and not self.map_only
                and self.get_visible_dialog() is None and self.connection_menu is None):
            self.clear_connection_selection()
            return True
        return False

    def on_row_activated(self, _list, _item):
        self.atlas.fit_selection()
        self.show_details()

    def on_row_selected(self, _list, item, *, focus_map=True):
        if self.reconciling:
            return
        logged = self.log_map_connection
        if focus_map or (logged is not None and (
            (self.filters.trace and logged.key not in self.saved_traces)
            or (self.filters.review and review_key(logged) not in self.review_keys)
        )):
            self.log_map_connection = None
        connection = self.log_map_connection or (item.connection if item is not None else None)
        prior = self.selected
        if prior is not None and connection is not None:
            prior = replace(prior, sent=connection.sent, received=connection.received)
        changed = prior != connection
        self.selected = connection
        filter_icon = self.process_icons.get(self.filters.process)
        selection_icon = self.process_icons.get(connection.app) if connection is not None else None
        for context in (self.map_process_context, self.ledger_process_context):
            context.update(self.filters.process, connection, filter_icon, selection_icon)
        self.update_atlas()
        if focus_map and connection is not None:
            self.atlas.fit_selection()
            if not self.demo and self.details_stack.get_visible_child_name() == 'log-details':
                self.show_details()
        if changed:
            self.show_inspector(connection)
            if focus_map and (prior is None or connection is None or prior.key != connection.key):
                play_content_fade(self.inspector_fade)
        elif connection is not None and self.inspector_status is not None:
            self.refresh_inspector_status(connection)
            if self.inspector_rates is not None:
                self.refresh_inspector_traffic(connection)
        if not self.demo:
            if connection is not None:
                self.map_selected_rates.set_visible(self.chart.selection is None)
                self.map_selected_rates.set_values(self.connection_rates(connection))
                self.set_connection_totals(self.map_selected_totals, self.connection_total_values(connection))
            self.map_selected_metrics.set_reveal_child(connection is not None)

    def connection_rates(self, connection):
        if self.chart.selection is None and connection is not None and not connection.blocked and is_open(connection):
            return self.chart.current_rates((connection,))
        return None

    def connection_total_values(self, connection):
        selection = self.chart.selection
        if selection is not None:
            return selection.transferred.get(connection.key)
        return connection.sent, connection.received

    def set_connection_totals(self, readout, totals):
        in_range = self.chart.selection is not None
        readout.set_tooltip_text(RANGE_TOTALS_TOOLTIP if in_range else CONNECTION_TOTALS_TOOLTIP)
        if readout.heading is not None:
            readout.heading.set_label('In range' if in_range else 'Total')
        readout.set_values(totals)

    def refresh_inspector_status(self, connection):
        destination = connection_destination_logo(connection, self.favicons)
        set_process_image(self.inspector_destination_icon, ('gicon', destination) if destination else None)
        self.inspector_destination_icon.set_visible(destination is not None)
        spec = self.process_icons.get(connection.app)
        set_process_image(self.inspector_process_icon, spec)
        self.inspector_process_icon.set_visible(spec is not None)
        status, caption = connection_status(connection)
        if connection.observed_verdict:
            caption = f'{caption} by OpenSnitch'
        update_state_badge(self.inspector_status, status, caption)

    def refresh_inspector_traffic(self, connection):
        selection = self.chart.selection
        self.inspector_speed_section.set_visible(selection is None)
        self.inspector_rates.set_values(self.connection_rates(connection))
        self.inspector_totals_title.set_label('Connection in range' if selection is not None else 'Total transferred')
        self.set_connection_totals(self.inspector_totals, self.connection_total_values(connection))
        self.inspector_destination_section.set_visible(selection is not None)
        if selection is not None:
            self.inspector_destination_totals.set_values(selection.destination_totals(connection, self.visible_rows))

    def show_inspector(self, connection):
        while child := self.inspector.get_first_child():
            self.inspector.remove(child)
        self.inspector_status = None
        self.inspector_rates = None
        self.inspector_totals = None
        self.inspector_rule_view = None
        self.inspector_log_button = None
        self.inspector_trace_toggle = None
        self.inspector_hops = None
        self.trace_scroll_target = None
        if connection is None:
            empty = EmptyState('dialog-information-symbolic', compact=True)
            empty.update('Select a connection to see its details.')
            self.inspector.append(empty)
            return
        if connection.key == HIDDEN_CONNECTION.key:
            totals = TrafficReadout('Aggregate bytes from traffic hidden by monitor rules.', totals=True)
            totals.set_values(self.connection_total_values(connection))
            self.inspector.append(vertical(6, label(connection.app, 'inspector-host'), totals))
            return

        host = label(connection.destination, 'inspector-host')
        host.set_ellipsize(Pango.EllipsizeMode.END)
        host.set_tooltip_text(connection.destination)
        self.inspector_destination_icon = Gtk.Image(pixel_size=16)
        self.inspector_status = state_badge('')
        self.inspector_process_icon = Gtk.Image(pixel_size=16)
        app = label(connection.app, 'muted')
        app.set_ellipsize(Pango.EllipsizeMode.END)
        self.refresh_inspector_status(connection)
        self.inspector.append(vertical(5, horizontal(5, self.inspector_destination_icon, host),
                                       horizontal(6, self.inspector_process_icon, app, self.inspector_status)))
        if connection.key.startswith('shared/'):
            self.inspector.append(label('Shared by another local user', 'muted'))
        if not self.demo:
            if connection.app != UNKNOWN_PROCESS:
                self.inspector.append(self.process_rules_button(connection))
            if connection.blocked:
                self.inspector.append(self.block_reason_button(connection))
            self.inspector_rates = TrafficReadout(CONNECTION_SPEED_TOOLTIP)
            self.inspector_totals = TrafficReadout(CONNECTION_TOTALS_TOOLTIP, totals=True)
            self.inspector_speed_section = vertical(4, label('Connection speed', 'muted'), self.inspector_rates)
            self.inspector_totals_title = label('Total transferred', 'muted')
            self.inspector_destination_totals = TrafficReadout(RANGE_TOTALS_TOOLTIP, totals=True)
            self.inspector_destination_section = vertical(
                4, label('Destination in range', 'muted'), self.inspector_destination_totals,
            )
            self.refresh_inspector_traffic(connection)
            self.inspector.append(self.inspector_speed_section)
            self.inspector.append(vertical(4, self.inspector_totals_title, self.inspector_totals))
            self.inspector.append(self.inspector_destination_section)
        self.append_connection_fields(self.inspector, self.connection_detail_fields(connection))
        if process_tree := self.build_process_tree(connection):
            self.inspector.append(process_tree)
        if not self.demo:
            self.inspector_rule_view = self.build_applicable_rules(
                connection, recorded=self.log_map_connection is not None
            )
            self.inspector.append(connection_explanation_button(self, connection))
            self.inspector.append(self.inspector_rule_view)
            if not connection.observed_verdict:
                self.inspector.append(self.trace_controls(connection))
            self.inspector_log_button = Gtk.Button()
            self.inspector_log_button.connection_key = connection.key
            self.inspector_log_button.connect('clicked', lambda _button: self.toggle_connection_in_log(connection))
            self.sync_inspector_log_button()
            self.inspector.append(self.inspector_log_button)
            firewall_button = Gtk.Button(label='Firewall rule…')
            firewall_button.connect('clicked', lambda _button: self.show_rule_editor(connection))
            self.inspector.append(firewall_button)

    def connection_detail_fields(self, connection, *, recorded=False):
        fields = [('Endpoint', connection.endpoint), ('Location', connection.location_label),
                  ('Protocol', connection.protocol)]
        if connection.host and not self.demo:
            fields.append(('Reverse DNS', connection.host))
        if connection.observed_host or connection.service_host:
            source = 'OpenSnitch hostname' if connection.observed_host else 'Likely service hostname'
            fields.append((source, connection.observed_host or connection.service_host))
        if connection.organization:
            fields.append(('Network provider', connection.organization))
        if connection.vpn_interface:
            fields.append(('VPN tunnel', connection.vpn_interface))
            fields.append(('VPN exit', connection.vpn_location))
        if connection.asn is not None:
            fields.append(('ASN', f'AS{connection.asn}'))
        if connection.classification:
            fields.append(('Classification', connection.classification))
            fields.append(('Matched lists', ', '.join(name for _, name in connection.domain_matches)))
        if self.demo:
            fields.append(('Time', connection.time))
        else:
            fields.extend(self.process_details(connection))
            if connection.direction != 'unknown':
                fields.append(('Direction', connection.direction.capitalize()))
            if connection.capture_source:
                capture_labels = {'socket-event': 'Linux socket event', 'udp-datagram': 'Linux UDP socket accounting'}
                fields.append(('Capture', capture_labels.get(connection.capture_source, 'Linux connection tracking')))
            if connection.observed_verdict:
                if connection.local_endpoint:
                    fields.append(('Source endpoint', connection.local_endpoint))
            elif connection.local_endpoint or not recorded:
                fields.append(('Local socket', connection.local_endpoint))
            if connection.status and (connection.firewall_rule is not None
                                      or (recorded and not connection.observed_verdict)):
                fields.append(('Socket state', connection.status))
            if connection.last_seen and not recorded:
                field = 'Attempt time' if connection.observed_verdict else 'Last seen'
                fields.append((field, f'{datetime.fromtimestamp(connection.last_seen):%b %d, %H:%M:%S}'))
        return fields

    @staticmethod
    def append_connection_fields(container, fields):
        for key, value in fields:
            field = label(key, 'muted')
            field.set_hexpand(True)
            if key == 'Socket state':
                detail = state_badge(value)
            else:
                detail = label(value, 'mono', xalign=1)
                detail.set_ellipsize(Pango.EllipsizeMode.END)
                detail.set_tooltip_text(value)
                detail.set_selectable(True)
            if key == 'Network provider':
                detail = with_logo(detail, organization_logo(value))
            container.append(horizontal(8, field, detail))

    def build_process_tree(self, connection):
        if not connection.owners or not connection.owners[0].ancestors:
            return None
        owner = connection.owners[0]
        tree = Gtk.Expander(label='Process tree')
        tree.set_tooltip_text('Process ancestry recorded when the socket opened.')
        content = vertical(5)
        if not owner.ancestry_complete:
            content.append(label('Earlier ancestors unavailable', 'muted'))
        lineage = (*reversed(owner.ancestors), owner)
        for index, process in enumerate(lineage):
            caption = process_tree_caption(process)
            node = label(caption, 'mono')
            node.set_selectable(True)
            node.set_ellipsize(Pango.EllipsizeMode.END)
            node.set_tooltip_text(caption)
            if index == len(lineage) - 1:
                node.add_css_class('heading')
            icon = Gtk.Image.new_from_icon_name('go-down-symbolic' if index else 'system-run-symbolic')
            icon.add_css_class('dim-label')
            details = vertical(2, node)
            if process.executable:
                path = label(process.executable, 'mono', 'muted')
                path.set_selectable(True)
                path.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
                path.set_tooltip_text(process.executable)
                details.append(path)
            if process.arguments or process.arguments_truncated:
                arguments = (
                    ''.join(char if char.isprintable() else f'\\u{ord(char):04x}' for char in argument)
                    for argument in process.arguments
                )
                command_line = join_arguments(arguments)
                if process.arguments_truncated:
                    command_line = f'{command_line} …'.lstrip()
                command = label(command_line, 'mono', 'muted')
                command.set_selectable(True)
                command.set_ellipsize(Pango.EllipsizeMode.END)
                command.set_tooltip_text(command_line)
                command.set_hexpand(True)
                command_row = horizontal(4, command)
                if process.arguments:
                    copy = Gtk.Button(icon_name='edit-copy-symbolic', valign=Gtk.Align.CENTER)
                    copy.add_css_class('flat')
                    copy_label = 'Copy captured command line' if process.arguments_truncated else 'Copy command line'
                    copy.set_tooltip_text(copy_label)
                    copy.update_property([Gtk.AccessibleProperty.LABEL], [copy_label])
                    copy.connect('clicked', lambda button, text=join_arguments(process.arguments):
                                 button.get_clipboard().set(GObject.Value(str, text)))
                    command_row.append(copy)
                details.append(command_row)
            content.append(horizontal(6, icon, details))
        copy_tree = Adw.SplitButton(label='Copy process tree', dropdown_tooltip='More copy formats')
        copy_tree.connect('clicked', lambda button: button.get_clipboard().set(
            GObject.Value(str, format_process_tree(lineage, owner.ancestry_complete)),
        ))
        copy_json = Gio.SimpleAction.new('copy-json', None)
        copy_json.connect('activate', lambda *_: self.get_clipboard().set(
            GObject.Value(str, format_process_tree_json(lineage, owner.ancestry_complete)),
        ))
        copy_formats = Gio.Menu()
        copy_formats.append('Copy as JSON', 'process-tree.copy-json')
        copy_tree.set_menu_model(copy_formats)

        save_tree = Adw.SplitButton(label='Save process tree…', dropdown_tooltip='More save formats')
        save_tree.connect('clicked', lambda _button: self.save_process_tree(lineage, owner.ancestry_complete))
        save_json = Gio.SimpleAction.new('save-json', None)
        save_json.connect('activate', lambda *_: self.save_process_tree(lineage, owner.ancestry_complete, as_json=True))
        save_formats = Gio.Menu()
        save_formats.append('Save as JSON…', 'process-tree.save-json')
        save_tree.set_menu_model(save_formats)

        export_actions = Gio.SimpleActionGroup()
        export_actions.add_action(copy_json)
        export_actions.add_action(save_json)
        actions = Gtk.FlowBox(
            selection_mode=Gtk.SelectionMode.NONE, column_spacing=6, row_spacing=6, max_children_per_line=2,
        )
        actions.insert_action_group('process-tree', export_actions)
        actions.append(copy_tree)
        actions.append(save_tree)
        scroll = Gtk.ScrolledWindow(
            child=content, hscrollbar_policy=Gtk.PolicyType.NEVER, max_content_height=220,
            propagate_natural_height=True, overlay_scrolling=True,
        )
        body = vertical(6, actions, scroll)
        body.set_margin_top(6)
        tree.set_child(body)
        return tree

    def save_process_tree(self, lineage, complete, *, as_json=False):
        formatter = format_process_tree_json if as_json else format_process_tree
        self.save_private_text(
            title='Save process tree as JSON' if as_json else 'Save process tree',
            name='gtksnitch-process-tree.json' if as_json else 'gtksnitch-process-tree.txt',
            description='Process tree', format_text=lambda: formatter(lineage, complete),
        )

    def save_traffic_range(self):
        selection = self.chart.selection
        rows = tuple(self.visible_rows)
        if selection is None or not rows:
            return

        def format_text():
            output = StringIO(newline='')
            selection.write_csv(rows, output)
            return output.getvalue()

        date = datetime.fromtimestamp(selection.start).strftime('%Y-%m-%d')
        self.save_private_text(title='Export selected traffic as CSV', name=f'gtksnitch-traffic-{date}.csv',
                               description='Traffic export', format_text=format_text)

    def save_private_text(self, *, title, name, description, format_text):
        dialog = Gtk.FileDialog(title=title, initial_name=name)

        def failed(message):
            message = GLib.markup_escape_text(message)
            self.toasts.add_toast(Adw.Toast.new(f'{description} failed to save. {message}'))

        def saved(file, result, *_):
            try:
                file.replace_contents_finish(result)
            except GLib.Error as error:
                failed(error.message)
            else:
                self.toasts.add_toast(Adw.Toast.new(f'{description} saved.'))

        def chosen(chooser, result, *_):
            try:
                file = chooser.save_finish(result)
            except GLib.Error as error:
                if not any(error.matches(Gtk.DialogError.quark(), code)
                           for code in (Gtk.DialogError.DISMISSED, Gtk.DialogError.CANCELLED)):
                    failed(error.message)
                return

            def formatted(contents, error):
                if error:
                    failed(error)
                    return
                file.replace_contents_bytes_async(
                    contents, None, False,
                    Gio.FileCreateFlags.PRIVATE | Gio.FileCreateFlags.REPLACE_DESTINATION, None, saved,
                )

            run_job(self, lambda: GLib.Bytes.new(format_text().encode('utf-8')), formatted)

        dialog.save(self, None, chosen)

    def show_log_entry(self, entry):
        self.inspected_log_entry = entry
        while child := self.log_inspector.get_first_child():
            self.log_inspector.remove(child)
        connection = entry.connection
        event, style = event_caption(entry)
        host = label(connection.destination, 'inspector-host')
        host.set_ellipsize(Pango.EllipsizeMode.END)
        host.set_tooltip_text(connection.destination)
        verdict = state_badge(connection.status, event) if connection.observed_verdict else label(event, style)
        self.log_inspector.append(vertical(4, host, verdict))
        if connection.blocked:
            self.log_inspector.append(self.block_reason_button(connection))
        jump = Gtk.Button(label='Show on map', halign=Gtk.Align.START)
        jump.set_sensitive(self.log_destination_place(connection) is not None)
        if not jump.get_sensitive():
            jump.set_tooltip_text('No mapped location is available for this destination.')
        jump.connect('clicked', lambda _button: self.show_log_entry_on_map(entry))
        self.log_inspector.append(jump)
        if connection.app != UNKNOWN_PROCESS:
            self.log_inspector.append(self.process_rules_button(connection))
        self.log_inspector.append(connection_explanation_button(self, connection))
        timing = 'Recorded interval' if entry.kind == 'transfer' or entry.archived else 'Recorded at'
        when = label(event_interval(entry), 'mono')
        when.set_wrap(True)
        when.set_selectable(True)
        self.log_inspector.append(vertical(4, label(timing, 'muted'), when))
        if entry.kind == 'transfer':
            readout = TrafficReadout('Measured TCP bytes for this recorded interval.', totals=True)
            readout.set_values((entry.upload, entry.download))
            self.log_inspector.append(vertical(4, label('Transfer in this interval', 'muted'), readout))
        fields = [('Process', connection.app), *self.connection_detail_fields(connection, recorded=True)]
        self.append_connection_fields(self.log_inspector, fields)
        if process_tree := self.build_process_tree(connection):
            self.log_inspector.append(process_tree)
        self.log_rule_view = self.build_applicable_rules(connection, recorded=True)
        self.log_inspector.append(self.log_rule_view)
        self.log_inspector_scroll.get_vadjustment().set_value(0)
        self.details_stack.set_visible_child_name('log-details')
        self.details_title.set_label('Recorded details')
        self.back_to_details.set_visible(True)
        self.right_split.set_show_sidebar(True)

    def show_log_entry_menu(self, source, entry, x, y):
        connection = entry.connection
        if connection.key == HIDDEN_CONNECTION.key:
            return
        actions = Gio.SimpleActionGroup()
        buttons = []

        def add(name, caption, symbol, callback, *args):
            action = Gio.SimpleAction.new(name, None)
            action.connect('activate', callback, *args)
            actions.add_action(action)
            buttons.append(rule_menu_button(caption, symbol, f'route.{name}'))

        def edit_rule(action):
            self.show_rule_editor(connection, action=action, match_endpoint=True)

        add('block', 'Block connection…', 'action-unavailable-symbolic', self.activate_rule_menu_action, edit_rule, 'deny')
        add('allow', 'Allow connection…', 'object-select-symbolic', self.activate_rule_menu_action, edit_rule, 'allow')
        add('copy-entry', 'Copy log entry', 'edit-copy-symbolic', self.copy_log_value, log_entry_text(entry))
        if connection.app != UNKNOWN_PROCESS:
            add('copy-process', 'Copy process name', 'edit-copy-symbolic', self.copy_log_value, connection.app)
            add('filter-process', 'Filter connections by process', 'edit-find-symbolic',
                self.filter_connections_from_log, 'app', connection.app)
        if hostname := connection_hostname(connection):
            add('copy-hostname', 'Copy hostname', 'edit-copy-symbolic', self.copy_log_value, hostname)
            add('filter-hostname', 'Filter connections by hostname', 'edit-find-symbolic',
                self.filter_connections_from_log, 'hostname', hostname)
        add('delete-history', 'Delete matching history…', 'user-trash-symbolic',
            lambda *_: self.confirm_history_deletion((connection,)))
        self.popup_connection_menu(source, x, y, f'{connection.app} · {connection.destination}', buttons, actions)

    def confirm_history_deletion(self, connections):
        self.dismiss_connection_menu()
        recorder = self.get_application().traffic_recorder
        if self.history_delete_pending or recorder is None or not connections:
            return
        title = 'Delete matching traffic history?'
        description = (f'{connections[0].app} · {connections[0].destination}' if len(connections) == 1
                       else f'{len(connections)} selected entries')
        dialog = Adw.AlertDialog(
            heading=title, body_use_markup=False,
            body=f'{description}\n\nPermanently delete matching past traffic and events, including summaries for '
                 'the same app and destination. Active connections will keep recording new traffic.',
        )
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('delete', 'Delete History')
        dialog.set_close_response('cancel')
        dialog.set_default_response('cancel')
        dialog.set_response_appearance('delete', Adw.ResponseAppearance.DESTRUCTIVE)

        def delete(_dialog, _response):
            request = HistoryDeletion.capture(connections, through=time())
            self.history_delete_pending = True

            def finished(error):
                self.history_delete_pending = False
                if self.get_application() is None:
                    return
                if error:
                    self.toasts.add_toast(Adw.Toast.new(f'Could not delete traffic history. {error}'))
                    return
                # A restore in progress still holds the deleted rows.
                self.get_application().when_history_restored(lambda: self.apply_history_deletion(request))
                self.toasts.add_toast(Adw.Toast.new('Matching traffic history deleted.'))

            recorder.delete(request, finished)

        dialog.connect('response::delete', delete)
        dialog.present(self)

    def apply_history_deletion(self, request):
        self.chart.delete_history(request)
        self.refresh_control_center_history()
        for key, connection in tuple(self.connection_history.closed.items()):
            if connection.last_seen <= request.through and request.matches(connection):
                self.connection_history.closed.pop(key)
        for key, item in tuple(self.connection_review.items.items()):
            if item.last_seen <= request.through and request.matches(item.connection):
                self.connection_review.items.pop(key)
        if self.log_map_connection is not None and request.matches(self.log_map_connection):
            self.clear_connection_selection()
        entry = self.inspected_log_entry
        if entry is not None and entry.timestamp <= request.through and request.matches(entry.connection):
            self.inspected_log_entry = None
            self.log_rule_view = None
            while child := self.log_inspector.get_first_child():
                self.log_inspector.remove(child)
            if self.details_stack.get_visible_child_name() == 'log-details':
                self.show_details()
        self.refresh_filter_view()
        self.connection_log.reload()

    def copy_log_value(self, _action, _target, value):
        self.dismiss_connection_menu()
        self.get_clipboard().set(GObject.Value(str, value))

    def filter_connections_from_log(self, action, target, field, value):
        self.apply_connection_filter(action, target, field, value)
        self.set_connection_panel_open(True)
        self.lookup_action('connection-log').change_state(GLib.Variant('b', False))

    def log_destination_place(self, connection):
        item = self.row_widgets.get(connection.key)
        return connection.place or (item.connection.place if item is not None else None)

    def show_log_entry_on_map(self, entry):
        connection = entry.connection
        place = self.log_destination_place(connection)
        if place is None:
            return
        self.lookup_action('connection-log').change_state(GLib.Variant('b', False))
        item = self.row_widgets.get(connection.key)
        use_current_route = (
            item is not None and not entry.archived and not connection.observed_verdict
            and any(row.key == connection.key and row.place == place for row in self.map_rows)
        )
        self.log_map_connection = None if use_current_route else replace(
            connection, place=place, last_seen=entry.timestamp,
            state=connection.state if connection.observed_verdict else 'Closed',
        )
        self.reconciling = True
        if use_current_route:
            if item.group_path:
                self.expand_connection_path(item.group_path)
                self.update_group_visibility()
            self.list.select_row(item)
        else:
            self.list.unselect_all()
        self.reconciling = False
        self.on_row_selected(self.list, self.list.get_selected_row(), focus_map=False)
        self.atlas.fit_selection()
        if use_current_route:
            GLib.idle_add(self.scroll_to_selected_connection)

    def show_connection_menu(self, source, connection, x, y):
        if connection.key == HIDDEN_CONNECTION.key:
            return
        rule = connection.firewall_rule
        removals = ()
        if rule is not None:
            scope = rule.target if rule.executable else f'{rule.target} for all apps'
            if rule.snoozed:
                action, caption, symbol = 'unsnooze', 'Unsnooze connection…', 'media-playback-start-symbolic'
            elif rule.action == 'deny':
                action, caption, symbol = 'unblock', 'Unblock connection…', 'changes-allow-symbolic'
            else:
                action, caption, symbol = 'remove-allow', 'Remove allow rule…', 'list-remove-symbolic'
            removals = ((action, caption, symbol, {scope: (rule,)}),)
        self.show_rule_menu(source, x, y, f'{connection.app} · {connection.destination}', 'connection',
                            lambda action: self.show_rule_editor(connection, action=action, match_endpoint=True),
                            removals=removals, connection=connection)

    def showing_connection_log(self, key):
        return self.workspace.show_connection_log and self.connection_log.connection_key == key

    def connection_log_button_label(self, key):
        return 'Hide connection log' if self.showing_connection_log(key) else 'Show in connection log'

    def sync_inspector_log_button(self, *_args):
        control = self.inspector_log_button
        if control is not None:
            control.set_label(self.connection_log_button_label(control.connection_key))

    def toggle_connection_in_log(self, connection):
        self.dismiss_connection_menu()
        show = not self.showing_connection_log(connection.key)
        if show:
            self.connection_log.scope_connection(connection)
        self.lookup_action('connection-log').change_state(GLib.Variant('b', show))

    def connection_filter_menu(self, connection, actions):
        domain, _ = destination_group(connection)
        choices = [('app', 'Only this app', 'application-x-executable-symbolic', connection.app)]
        if domain != 'No hostname':
            choices.append(('domain', 'Only this domain', 'web-browser-symbolic', domain))
        choices.append(('ip', 'Only this IP', 'network-wired-symbolic', connection.ip))
        choices.append(('hide-app', 'Hide this app', 'view-conceal-symbolic', connection.app))
        if domain != 'No hostname':
            choices.append(('hide-domain', 'Hide this domain', 'view-conceal-symbolic', domain))
        buttons = []
        for field, caption, symbol, value in choices:
            name = f'filter-{field}'
            action = Gio.SimpleAction.new(name, None)
            action.connect('activate', self.apply_connection_filter, field, value)
            actions.add_action(action)
            buttons.append(rule_menu_button(caption, symbol, f'route.{name}'))
        clear = Gio.SimpleAction.new('clear-filters', None)
        clear.set_enabled(self.filter_reset.get_sensitive())
        clear.connect('activate', self.clear_filters)
        actions.add_action(clear)
        buttons.append(rule_menu_button(CLEAR_FILTERS, 'edit-clear-symbolic', 'route.clear-filters'))
        submenu = rule_popover(buttons)
        submenu.set_has_arrow(False)
        menu = Gtk.MenuButton(child=rule_menu_content('Filter connections', 'edit-find-symbolic'),
                              popover=submenu, direction=Gtk.ArrowType.RIGHT, always_show_arrow=True)
        menu.add_css_class('flat')
        return menu

    def apply_connection_filter(self, _action, _target, field, value):
        self.dismiss_connection_menu()
        if self.log_map_connection is not None:
            self.clear_connection_selection()
        if field == 'app':
            self.set_filters(replace(self.filters, process=value, hidden=self.filters.hidden - {value}))
        elif field == 'hide-app':
            self.set_process_hidden(value, True)
        elif field == 'hide-domain':
            query = exclude_domain(self.search.get_text().strip(), value)
            self.restore_filters(replace(self.filters, query=query))
        else:
            self.restore_filters(replace(self.filters, query=quote(f'{field}:{value}')))

    def on_process_context_click(self, gesture, _count, x, y, item, app):
        gesture.set_state(Gtk.EventSequenceState.CLAIMED)
        executables = tuple(sorted({path for row in self.rows for path in verified_programs(row, owner_name=app)}))
        known = self.seen_processes.get(app, ())
        rules = self.firewall_panel.policy.profile_rules
        snoozes = rules_by_executable(rules, known, action='deny', snoozed=True)
        blocks = rules_by_executable(rules, known, action='deny')
        allows = rules_by_executable(rules, known, action='allow')
        self.show_rule_menu(item, x, y, app, 'process',
                            lambda action: self.show_rule_editor(action=action, process_name=app,
                                                                 executables=executables),
                            process=app, removals=(('unsnooze', 'Unsnooze process', 'media-playback-start-symbolic', snoozes),
                                      ('unblock', 'Unblock process…', 'changes-allow-symbolic', blocks),
                                      ('remove-allow', 'Remove allow rule…', 'list-remove-symbolic', allows)))

    def show_rule_menu(self, source, x, y, title, subject, edit_rule, *, removals=(), connection=None, process=''):
        buttons = []
        actions = Gio.SimpleActionGroup()
        if process and process != UNKNOWN_PROCESS:
            action = Gio.SimpleAction.new('rules-for-process', None)
            action.connect('activate', lambda *_: self.show_firewall_rules(process=process))
            actions.add_action(action)
            buttons.append(rule_menu_button('Rules affecting this process', 'security-high-symbolic', 'route.rules-for-process'))
        if connection is not None:
            buttons.append(self.connection_filter_menu(connection, actions))
            explain = Gio.SimpleAction.new('explain-connection', None)
            explain.connect('activate', self.explain_connection, connection)
            actions.add_action(explain)
            buttons.append(rule_menu_button('Explain connection…', 'dialog-information-symbolic',
                                            'route.explain-connection'))
            if connection.blocked:
                action = Gio.SimpleAction.new('explain-block', None)
                action.connect('activate', lambda *_: self.show_block_reason(connection))
                actions.add_action(action)
                buttons.append(rule_menu_button('Why was this blocked?', 'dialog-question-symbolic',
                                                'route.explain-block'))
            action = Gio.SimpleAction.new('show-log', None)
            action.connect('activate', lambda *_: self.toggle_connection_in_log(connection))
            actions.add_action(action)
            buttons.append(rule_menu_button(self.connection_log_button_label(connection.key),
                                            'document-open-recent-symbolic', 'route.show-log'))
            if not connection.observed_verdict:
                action = Gio.SimpleAction.new('trace', None)
                action.set_enabled(self.can_trace(connection))
                action.connect('activate', lambda *_: self.begin_trace(connection, from_menu=True))
                actions.add_action(action)
                buttons.append(rule_menu_button(self.trace_action_label(connection.key),
                                                'network-transmit-receive-symbolic', 'route.trace'))
            if connection.key in self.row_widgets and can_capture_packets(connection):
                action = Gio.SimpleAction.new('capture-packets', None)
                action.connect('activate', lambda *_: show_packet_capture(self, connection))
                actions.add_action(action)
                buttons.append(rule_menu_button('Capture packets…', 'media-record-symbolic', 'route.capture-packets'))
            report = self.saved_traces.get(connection.key)
            if report is not None and report.trace.responding:
                show = not report.on_map
                caption = self.traced_route_label(report.on_map, len(report.trace.hops))
                symbol = 'view-reveal-symbolic' if show else 'view-conceal-symbolic'
                action = Gio.SimpleAction.new('trace-visibility', None)
                action.connect('activate', lambda *_: self.set_trace_visibility(connection, show))
                actions.add_action(action)
                buttons.append(rule_menu_button(caption, symbol, 'route.trace-visibility'))
        for name, caption, rule_action, icon_name in (
            ('block', 'Block', 'deny', 'action-unavailable-symbolic'),
            ('allow', 'Allow', 'allow', 'object-select-symbolic'),
            ('snooze', 'Snooze', 'snooze', 'alarm-symbolic'),
            ('notify', 'Notify on', 'notify', 'preferences-system-notifications-symbolic'),
            ('hide', 'Hide from monitor', 'hide', 'view-conceal-symbolic'),
        ):
            buttons.append(rule_menu_button(f'{caption} {subject}…', icon_name, f'route.{name}'))
            action = Gio.SimpleAction.new(name, None)
            action.connect('activate', self.activate_rule_menu_action, edit_rule, rule_action)
            actions.add_action(action)
        for name, caption, icon_name, choices in removals:
            if not choices:
                continue
            action = Gio.SimpleAction.new(name, GLib.VariantType.new('s'))
            confirm = subject == 'connection' or name != 'unsnooze'
            action.connect('activate', self.activate_rule_removal, choices, confirm)
            actions.add_action(action)
            if len(choices) == 1:
                target = GLib.Variant('s', next(iter(choices)))
                buttons.append(rule_menu_button(caption, icon_name, f'route.{name}', target))
            else:
                submenu = rule_popover([rule_menu_button(target, icon_name, f'route.{name}', GLib.Variant('s', target))
                                         for target in sorted(choices)])
                submenu.set_has_arrow(False)
                expand = Gtk.MenuButton(child=rule_menu_content(caption, icon_name), popover=submenu,
                                        direction=Gtk.ArrowType.RIGHT, always_show_arrow=True)
                expand.add_css_class('flat')
                buttons.append(expand)
        if connection is not None and connection.key in self.saved_traces:
            action = Gio.SimpleAction.new('delete-trace', None)
            action.set_enabled(self.tracing_key != connection.key)
            action.connect('activate', lambda *_: self.confirm_trace_deletion(connection))
            actions.add_action(action)
            buttons.append(rule_menu_button('Delete saved route…', 'user-trash-symbolic', 'route.delete-trace'))
        if connection is not None and connection.key != HIDDEN_CONNECTION.key:
            action = Gio.SimpleAction.new('delete-history', None)
            action.connect('activate', lambda *_: self.confirm_history_deletion((connection,)))
            actions.add_action(action)
            buttons.append(rule_menu_button('Delete matching history…', 'user-trash-symbolic', 'route.delete-history'))
        self.popup_connection_menu(source, x, y, title, buttons, actions)

    def popup_connection_menu(self, source, x, y, title, buttons, actions):
        valid, point = source.compute_point(self.workspace_overlay, Graphene.Point().init(x, y))
        if not valid:
            return
        self.dismiss_connection_menu()
        menu = rule_popover(buttons, title)
        menu.insert_action_group('route', actions)

        anchor = Gdk.Rectangle()
        anchor.x, anchor.y, anchor.width, anchor.height = round(point.x), round(point.y), 1, 1
        menu.set_pointing_to(anchor)
        menu.connect('closed', self.connection_menu_closed)
        self.connection_menu = menu
        self.workspace_overlay.add_overlay(menu)
        menu.popup()

    def activate_rule_menu_action(self, _action, _target, edit_rule, rule_action):
        self.dismiss_connection_menu()
        edit_rule(rule_action)

    def activate_rule_removal(self, _action, target, choices, confirm):
        self.dismiss_connection_menu()
        scope = target.get_string()
        rules = choices.get(scope)
        if not rules:
            return
        rule = rules[0]
        kind = 'snooze' if rule.snoozed else 'allow' if rule.action == 'allow' else 'block'
        if confirm:
            count = len(rules)
            qualifier = 'blocking' if kind == 'block' else kind
            noun = 'rule' if count == 1 else 'rules'
            description = f'Applies to {scope}.' if count == 1 else f'Removes {count} {qualifier} rules for {scope}.'
            dialog = Adw.AlertDialog(heading=f'Remove {qualifier} {noun}?', body=description)
            dialog.add_response('cancel', 'Cancel')
            dialog.add_response('remove', 'Remove rule' if count == 1 else 'Remove rules')
            dialog.set_close_response('cancel')
            dialog.set_default_response('cancel')
            dialog.connect('response::remove', lambda *_: self.remove_menu_rules(rules, kind))
            dialog.present(self)
        else:
            self.remove_menu_rules(rules, kind)

    def remove_menu_rules(self, rules, kind):
        firewall = self.get_application().firewall

        def remove():
            removed = 0
            for rule in rules:
                try:
                    firewall.change(rule, remove=True)
                except FirewallError as failure:
                    _, current = firewall.read_state()
                    if any(record.id == rule.id for record in current):
                        if removed:
                            raise FirewallError(f'Removed {removed} {kind} rules. {failure}') from failure
                        raise
                else:
                    removed += 1
            return removed

        def done(removed, error):
            if self.get_application() is None:
                return
            self.refresh_firewall()
            message = f'{kind.capitalize()} rule removed' if removed == 1 else f'Removed {removed} {kind} rules'
            self.toasts.add_toast(Adw.Toast.new(error or (message if removed else 'The rule already ended')))

        run_job(self, remove, done)

    def confirm_remove_inspected_rule(self, _control, rule):
        self.activate_rule_removal(None, GLib.Variant('s', rule.target), {rule.target: (rule,)}, True)

    def dismiss_connection_menu(self, *_args):
        if self.connection_menu is not None:
            self.connection_menu.popdown()

    def connection_menu_closed(self, menu):
        if self.connection_menu is menu:
            self.connection_menu = None
        self.workspace_overlay.remove_overlay(menu)

    def show_rule_editor(self, connection=None, *, action='deny', match_endpoint=False,
                         process_name=None, executables=(), destination_scope=None):
        self.refresh_firewall(reconcile=False)
        if (controls := self.firewall_panel.policy.management).rules_locked:
            self.show_firewall_rules(controls.notice)
            return
        if not self.firewall_panel.enabled:
            self.show_firewall_rules('Enable rules to add an entry.')
            return
        RuleEditor(self, self.get_application().firewall, connection, action, match_endpoint=match_endpoint,
                   process_name=process_name, executables=executables, destination_scope=destination_scope).present(self)

    def build_applicable_rules(self, connection, *, recorded):
        view = ApplicableRulesView(self, connection, recorded=recorded)
        view.refresh(self.firewall_panel.policy, self.inspector_rule_matcher, self.firewall_panel.load_error)
        return view

    def open_rule_blocklists(self, _button, rule, connection=None):
        BlocklistEntriesDialog(self, rule, connection).present(self)

    def edit_saved_rule(self, _button, rule):
        self.refresh_firewall(reconcile=False)
        if (controls := self.firewall_panel.policy.management).rules_locked:
            self.show_firewall_rules(controls.notice)
            return
        if rule not in self.firewall_panel.records:
            self.toasts.add_toast(Adw.Toast.new('This rule changed or is no longer available.'))
            return
        RuleEditor(self, self.get_application().firewall, None, original=rule).present(self)

    def toggle_saved_rule(self, control, rule):
        replacement = replace(rule, disabled=not rule.disabled)
        message = 'Rule disabled' if replacement.disabled else 'Rule enabled'
        self.update_saved_rule(control, rule, replacement, message)

    def change_saved_rule_priority(self, control, rule):
        dialog = RulePriorityDialog(rule)

        def apply(_dialog, _response):
            priority = dialog.selected_priority()
            if priority is not None and priority != rule.priority:
                self.update_saved_rule(control, rule, replace(rule, priority=priority), 'Rule priority updated')

        dialog.connect('response::save', apply)
        dialog.present(self)

    def update_saved_rule(self, control, rule, replacement, message):
        control.set_sensitive(False)
        firewall = self.get_application().firewall

        def done(_result, error):
            control.set_sensitive(True)
            if self.get_application() is not None:
                self.refresh_firewall()
                self.toasts.add_toast(Adw.Toast.new(error or message))

        run_job(self, lambda: firewall.update_rule(rule, replacement), done)

    def show_details(self):
        self.details_stack.set_visible_child_name('details')
        self.details_title.set_label('Details')
        if not self.demo:
            self.back_to_details.set_visible(False)
        self.right_split.set_show_sidebar(True)

    def block_reason_button(self, connection):
        button = Gtk.Button(label='Why was this blocked?', halign=Gtk.Align.START)
        button.connect('clicked', lambda _button: self.show_block_reason(connection))
        return button

    def explain_connection(self, _action, _target, connection):
        self.dismiss_connection_menu()
        show_connection_explanation(self, connection)

    def show_block_reason(self, connection):
        self.dismiss_connection_menu()
        self.refresh_firewall(reconcile=False)
        if explanation := explain_block(connection, self.firewall_panel.records):
            dialog = BlockReasonDialog(explanation, connection)
            if explanation.saved_rule_id:
                dialog.connect('response::view-rule',
                               lambda *_: self.show_firewall_rules(rule_id=explanation.saved_rule_id))
            if explanation.rule is not None and explanation.rule.blocklist:
                dialog.connect('response::view-blocklist', lambda *_:
                               self.open_rule_blocklists(None, explanation.rule, connection))
            dialog.present(self)

    def process_rules_button(self, connection):
        button = Gtk.Button(label='Rules affecting this process', halign=Gtk.Align.START)
        button.connect('clicked', lambda *_: self.show_firewall_rules(process=connection.app, observed=connection))
        return button

    def rules_affecting_process(self, process, rules, observed):
        rows = self.connection_history.with_current(self.policy_rows)
        if observed is not None:
            rows.append(observed)
        return process_rule_matches(
            process, rules, (row for row in rows if not self.hides(row)),
            known_executables=self.seen_processes.get(process, ()),
            blocklist_exclusions=self.blocklist_exclusions,
        )

    def show_firewall_rules(self, feedback='', *, action=None, target='', rule_id='', process='', observed=None):
        self.dismiss_connection_menu()
        self.refresh_firewall(reconcile=False)
        self.firewall_panel.focus_rule(rule_id)
        self.firewall_panel.focus_process(process, observed)
        if process and not action:
            action = 'all'
        if action:
            self.firewall_panel.views.set_active_name(action)
        self.firewall_panel.search.set_text(target)
        self.firewall_panel.set_feedback(feedback)
        self.details_stack.set_visible_child_name('firewall')
        self.details_title.set_label('Firewall')
        self.back_to_details.set_visible(True)
        self.right_split.set_show_sidebar(True)

    @staticmethod
    def process_details(connection):
        source = connection.owner_source
        historical = source == 'previous' or (connection.state == 'Closed' and bool(connection.pid))
        attribution = {'ss': 'Socket owner', 'proc': 'Matched socket inode', 'cgroup': 'Service or scope',
                       'opensnitch': 'OpenSnitch event'}.get(source)
        if source == 'udp-socket-create':
            yield 'Attribution', 'Socket creator'
        elif attribution or historical:
            yield 'Attribution', 'Last socket owner' if historical else attribution
        if len(connection.owners) > 1:
            owners = ', '.join(f'{owner.name} ({owner.pid})' for owner in connection.owners)
            yield ('Last owners' if historical else 'Owners'), owners
        else:
            yield ('Last PID' if historical else 'PID'), connection.pid or 'Unavailable'
        if connection.owners and connection.owners[0].executable:
            yield ('Primary executable' if len(connection.owners) > 1 else 'Executable'), connection.owners[0].executable
        if connection.owners and connection.owners[0].parent_pid:
            owner = connection.owners[0]
            caption = f'PID {owner.parent_pid}'
            yield 'Parent process', f'{owner.parent_name} ({caption})' if owner.parent_name else caption
            if owner.parent_executable:
                yield 'Parent executable', owner.parent_executable
        if not connection.pid and connection.uid is not None:
            yield 'Socket UID', str(connection.uid)
        if source == 'cgroup':
            yield 'Socket group', connection.cgroup

    def trace_controls(self, connection):
        report = self.saved_traces.get(connection.key)
        trace = report.trace if report is not None else None
        message = self.trace_errors.get(connection.key) or (trace.summary if trace is not None else '')
        if trace is not None and trace.responding:
            toggle = Gtk.ToggleButton(label='Route on map', active=report.on_map,
                                      tooltip_text='Show or hide this saved route on the map.')
            toggle.connect('toggled', lambda control: self.set_trace_visibility(connection, control.get_active()))
            self.inspector_trace_toggle = toggle
            controls = vertical(5, toggle)
            if self.tracing_key == connection.key:
                message = 'Tracing…'
        else:
            run = Gtk.Button(label=self.trace_action_label(connection.key), sensitive=self.can_trace(connection))
            run.set_tooltip_text('Send a short set of UDP traceroute probes to this endpoint.')
            run.connect('clicked', lambda _button: self.begin_trace(connection))
            controls = vertical(5, run)
        if message:
            status = label(message, 'muted')
            status.set_wrap(True)
            status.set_max_width_chars(28)
            controls.append(status)
        if trace is not None:
            expanded = connection.key in self.expanded_trace_hops
            hop_count = len(trace.hops)
            hops = vertical_scroll(self.trace_hops(trace), propagate_natural_height=True,
                                   min_content_height=min(hop_count * 44, 176), max_content_height=200)
            revealer = Gtk.Revealer(child=hops, reveal_child=expanded,
                                    transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN,
                                    transition_duration=CONTENT_TRANSITION_MS)
            toggle = Gtk.ToggleButton(label=self.traced_route_label(expanded, hop_count), active=expanded)
            toggle.connect('toggled', self.toggle_trace_hops, connection.key, revealer, hop_count)
            revealer.connect('notify::child-revealed', self.scroll_to_trace_hops)
            self.inspector_hops = toggle, revealer
            controls.append(toggle)
            controls.append(revealer)
            delete = Gtk.Button(label='Delete saved route…', sensitive=self.tracing_key != connection.key)
            delete.connect('clicked', lambda _button: self.confirm_trace_deletion(connection))
            controls.append(delete)
        return controls

    @staticmethod
    def traced_route_label(shown, hop_count):
        caption = 'Hide traced route' if shown else 'Show traced route'
        return f'{caption} ({format_hop_count(hop_count)})'

    def toggle_trace_hops(self, toggle, connection_key, revealer, hop_count):
        expanded = toggle.get_active()
        if expanded:
            self.expanded_trace_hops.add(connection_key)
        else:
            self.expanded_trace_hops.discard(connection_key)
        toggle.set_label(self.traced_route_label(expanded, hop_count))
        revealer.set_reveal_child(expanded)

    def show_saved_trace(self, connection_key):
        item = self.row_widgets.get(connection_key)
        if item is None or connection_key not in self.saved_traces:
            return
        self.expanded_trace_hops.add(connection_key)
        self.list.select_row(item)
        self.show_details()
        if self.inspector_hops is not None:
            toggle, revealer = self.inspector_hops
            self.trace_scroll_target = revealer
            toggle.set_active(True)
            toggle.grab_focus()
            self.scroll_to_trace_hops(revealer)

    def scroll_to_trace_hops(self, revealer, *_args):
        if revealer is not self.trace_scroll_target or not revealer.get_child_revealed():
            return
        self.trace_scroll_target = None
        revealer.add_tick_callback(self.scroll_revealed_hops)

    @staticmethod
    def scroll_revealed_hops(revealer, _clock):
        viewport = revealer.get_ancestor(Gtk.Viewport)
        if viewport is not None and revealer.get_child_revealed():
            scroll = Gtk.ScrollInfo.new()
            scroll.set_enable_horizontal(False)
            viewport.scroll_to(revealer, scroll)
        return GLib.SOURCE_REMOVE

    def set_trace_visibility(self, connection, show):
        key = connection.key
        report = self.saved_traces.get(key)
        if report is None or not report.trace.responding or report.on_map == show:
            return
        self.dismiss_connection_menu()
        self.saved_traces[key] = replace(report, on_map=show)
        self.save_traces()
        self.set_traced_route(connection, report.trace if show else None)
        if self.inspector_trace_toggle is not None and self.selected is not None and self.selected.key == key:
            self.inspector_trace_toggle.set_active(show)

    def save_traces(self):
        try:
            self.trace_store.save(self.saved_traces)
        except OSError:
            self.toasts.add_toast(Adw.Toast.new('Could not save traced routes to disk.'))

    def confirm_trace_deletion(self, connection):
        self.dismiss_connection_menu()
        dialog = Adw.AlertDialog(heading='Delete saved route?',
                                 body=f'Remove the saved hops for {connection.app} to {connection.endpoint}.')
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('delete', 'Delete route')
        dialog.set_response_appearance('delete', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.connect('response::delete', lambda *_: self.delete_saved_trace(connection))
        dialog.present(self)

    def delete_saved_trace(self, connection):
        key = connection.key
        if not self.workspace_persistence or key not in self.saved_traces or self.tracing_key == key:
            return
        remaining = self.saved_traces.copy()
        del remaining[key]
        try:
            self.trace_store.save(remaining)
        except OSError:
            self.toasts.add_toast(Adw.Toast.new('Could not delete the saved route.'))
            return
        self.saved_traces = remaining
        self.expanded_trace_hops.discard(key)
        self.trace_errors.pop(key, None)
        self.refresh_trace_result(connection, None)
        self.toasts.add_toast(Adw.Toast.new('Saved route deleted.'))

    def set_traced_route(self, connection, trace):
        self.atlas.set_trace(connection, trace)
        self.update_atlas()
        self.fit_button.set_sensitive(self.atlas.has_mapped_routes())

    def refresh_trace_result(self, connection, trace):
        self.set_traced_route(connection, trace)
        if self.filters.trace:
            self.refresh_filter_view()
        else:
            self.refresh_connections()
        self.show_inspector(self.selected)

    def can_trace(self, connection):
        logged = self.log_map_connection
        return (self.tracing_key is None and not connection.observed_verdict and local_account(connection, os.getuid())
                and (connection.key in self.row_widgets or (logged is not None and logged.key == connection.key)))

    def trace_action_label(self, key):
        if self.tracing_key == key:
            return 'Tracing…'
        return 'Trace again' if key in self.saved_traces or key in self.trace_errors else 'Trace route'

    def begin_trace(self, connection, *, from_menu=False):
        if not self.can_trace(connection):
            return
        if from_menu:
            self.dismiss_connection_menu()
            if self.selected is None or self.selected.key != connection.key:
                self.select_connection(connection)
            self.show_details()
        self.tracing_key = connection.key
        self.show_inspector(self.selected)
        Thread(target=self.probe_route, args=(connection,), name='route-trace', daemon=True).start()

    def probe_route(self, connection):
        trace = None
        message = ''
        try:
            trace = trace_route(connection.ip, self.host)
        except FileNotFoundError:
            message = 'Install traceroute to probe route hops.'
        except (OSError, ValueError, RuntimeError):
            message = 'The route probes could not run.'
        GLib.idle_add(self.finish_trace, connection, trace, message, priority=GLib.PRIORITY_DEFAULT)

    def finish_trace(self, connection, trace, message):
        self.tracing_key = None
        if self.get_application() is not None and self.workspace_persistence:
            key = connection.key
            if trace is None:
                self.trace_errors[key] = message
                self.show_inspector(self.selected)
            else:
                self.trace_errors.pop(key, None)
                if item := self.row_widgets.get(key):
                    connection = item.connection
                archived = replace(connection, state='Closed', firewall_rule=None, first_seen_at=0,
                                   last_seen=connection.last_seen or self.capture_time or time())
                previous = self.saved_traces.get(key)
                on_map = bool(trace.responding)
                if previous is not None and previous.trace.responding:
                    on_map = on_map and previous.on_map
                self.saved_traces[key] = SavedTrace(archived, trace, on_map)
                self.save_traces()
                self.refresh_trace_result(connection, trace if on_map else None)
        return GLib.SOURCE_REMOVE

    @staticmethod
    def trace_hops(trace):
        hops = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        hops.add_css_class('boxed-list')
        hops.set_tooltip_text('UDP probes estimate the path. Dashed map segments mark gaps in the trace.')
        for hop in trace.hops:
            title_text = hop.address or 'No reply'
            location = hop.place.display_label if hop.place else ''
            if hop.address and not location:
                location = 'Location unavailable'
            item = Adw.ActionRow(title=f'{hop.number}   {title_text}', subtitle=location, use_markup=False)
            if hop.milliseconds is not None:
                item.add_suffix(label(f'{hop.milliseconds:g} ms', 'mono', 'muted'))
            hops.append(item)
        if not trace.hops:
            hops.append(Adw.ActionRow(title='No hop information recorded'))
        return hops


class Application(Adw.Application):
    def __init__(self, demo=False):
        flatpak = Path('/.flatpak-info').is_file()
        app_id = 'io.github.gtksnitch.Monitor'
        if demo:
            app_id = f'{app_id}.Demo' if flatpak else 'io.github.gtksnitch.Concept'
        super().__init__(application_id=app_id,
                         flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.host = HostClient() if flatpak else None
        self.demo = demo
        self.favicons = None if demo else FaviconCache(self.on_favicon_cache_changed, enabled=False)
        self.application_icons = ApplicationIcons()
        self.application_icons_requested = False
        self.exported_icons = {}
        self.exported_icon_misses = {}
        self.exported_icons_loading = False
        self.monitor = None
        self.traffic_recorder = None
        self.history_restore = None
        self.after_history_restore = []
        self.device_location = None
        self.opensnitch = None
        self.wifi_profiles = None
        self.prompt_controller = None
        self.control_center = None
        self.control_center_shortcut = None
        self.shortcut_dialog = None
        self.traffic_tray = None
        self.setup_dialog = None
        self.setup_offered = False
        self.app_hash_reviews = {}
        self.pending_endpoint_sharing = None
        self.add_main_option('setup', 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             'Open the setup wizard', None)
        self.add_main_option('fullscreen', 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             'Show only the map in fullscreen', None)
        self.add_main_option('screensaver', 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             'Show the fullscreen map and request that the display stays awake', None)
        self.add_main_option('control-center', 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             'Open the compact network control window', None)
        self.add_main_option('review-app-hash', 0, GLib.OptionFlags.NONE, GLib.OptionArg.STRING,
                             'Review the executable hash of a watched app', 'APP_ID')
        self.set_accels_for_action('window.close', ['<Control>w'])
        self.set_accels_for_action('app.quit', ['<Control>q'])
        self.set_accels_for_action('win.search-connections', ['<Control>f'])
        if not self.demo:
            self.set_accels_for_action('win.from-now', ['<Control>k'])
            self.set_accels_for_action('app.control-center', ['<Control><Shift>m'])
        self.set_accels_for_action('win.map-fullscreen', ['F11'])
        self.set_accels_for_action('win.leave-map-fullscreen', ['Escape'])

    def do_startup(self):
        Adw.Application.do_startup(self)
        if not self.demo and self.host is None and os.environ.get('GTK_SNITCH_OPENSNITCH') == '1':
            try:
                self.opensnitch = OpenSnitch()
            except (FirewallError, ImportError, OSError, RuntimeError) as error:
                print(f'OpenSnitch integration unavailable: {error}', file=sys.stderr)
        self.firewall = self.host or FirewallRules(self.opensnitch)
        self.pause_stop = self.firewall.start_pause_scheduler() if self.host is None and not self.demo else None
        if not self.demo:
            self.wifi_profiles = self.host or WifiProfileMonitor(self.firewall)
            self.encrypted_dns = self.host or EncryptedDNS(profile_policy=self.firewall.read_policy)
            if self.host is None:
                self.firewall.profile_dns = self.encrypted_dns
                Thread(target=self.firewall.sync_profile_dns, name='gtksnitch-profile-dns', daemon=True).start()
                self.wifi_profiles.start()
        display = Gdk.Display.get_default()
        self.style_manager = Adw.StyleManager.get_for_display(display)
        # Libadwaita selects Adwaita-empty during initialization. Restore GTK's session setting.
        settings = Gtk.Settings.get_for_display(display)
        if settings.get_property('gtk-theme-name') == 'Adwaita-empty':
            settings.reset_property('gtk-theme-name')
            # A GTK 3 compatibility theme should use libadwaita's native GTK 4 styling.
            if settings.get_property('gtk-theme-name') in ('adw-gtk3', 'adw-gtk3-dark'):
                settings.set_property('gtk-theme-name', 'Adwaita-empty')
        self.style_manager.connect('notify::dark', self.update_appearance)
        workspace = WorkspacePreferences() if self.demo else load_workspace()
        quit_action = Gio.SimpleAction.new('quit', None)
        quit_action.connect('activate', self.quit_application)
        self.add_action(quit_action)
        theme = workspace.appearance
        self.style_manager.set_color_scheme(APPEARANCE_SCHEMES[theme])
        appearance = Gio.SimpleAction.new_stateful(
            'appearance', GLib.VariantType.new('s'), GLib.Variant('s', theme),
        )
        appearance.connect('change-state', self.change_appearance)
        self.add_action(appearance)
        if not self.demo:
            include_shared = Gio.SimpleAction.new_stateful(
                'include-shared-connections', None, GLib.Variant('b', workspace.include_shared_connections),
            )
            include_shared.connect('change-state', self.change_shared_connection_visibility)
            self.add_action(include_shared)
            share_endpoints = Gio.SimpleAction.new_stateful('share-endpoints', None, GLib.Variant('b', False))
            share_endpoints.connect('change-state', self.change_endpoint_sharing)
            self.add_action(share_endpoints)
            self.load_endpoint_sharing(share_endpoints)
            retention = Gio.SimpleAction.new_stateful(
                'traffic-history-retention', GLib.VariantType.new('u'), GLib.Variant('u', workspace.traffic_history_seconds),
            )
            retention.connect('change-state', self.change_traffic_retention)
            self.add_action(retention)
            custom_retention = Gio.SimpleAction.new('custom-traffic-history-retention', None)
            custom_retention.connect('activate', self.show_custom_traffic_retention)
            self.add_action(custom_retention)
        if self.favicons is not None:
            self.favicons.set_max_bytes(workspace.favicon_cache_bytes)
            self.favicons.set_enabled(workspace.fetch_favicons)
            fetch = Gio.SimpleAction.new_stateful('fetch-favicons', None, GLib.Variant('b', workspace.fetch_favicons))
            fetch.connect('change-state', self.change_favicon_fetch)
            self.add_action(fetch)
            clear = Gio.SimpleAction.new('clear-favicon-cache', None)
            clear.connect('activate', self.clear_favicon_cache)
            self.add_action(clear)
            limit = Gio.SimpleAction.new_stateful(
                'favicon-cache-limit', GLib.VariantType.new('u'), GLib.Variant('u', workspace.favicon_cache_bytes),
            )
            limit.connect('change-state', self.change_favicon_cache_limit)
            self.add_action(limit)
            custom = Gio.SimpleAction.new('custom-favicon-cache-limit', None)
            custom.connect('activate', self.show_custom_favicon_cache_limit)
            self.add_action(custom)
        css = Gtk.CssProvider()
        css.load_from_path(str(Path(__file__).parent / 'assets/style.css'))
        Gtk.StyleContext.add_provider_for_display(
            display, css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
        shortcut_motion = Gtk.CssProvider()
        Gtk.StyleContext.add_provider_for_display(display, shortcut_motion, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1)

        def refresh_shortcut_motion(settings, _property=None):
            shortcut_motion.load_from_string('' if motion_enabled(settings) else
                                             '.shortcut-keycap { transition-property: none; }')

        settings = Gtk.Settings.get_for_display(display)
        settings.connect('notify::gtk-enable-animations', refresh_shortcut_motion)
        if settings.find_property('gtk-interface-reduced-motion') is not None:
            settings.connect('notify::gtk-interface-reduced-motion', refresh_shortcut_motion)
        refresh_shortcut_motion(settings)
        if not self.demo:
            self.prompt_controller = ConnectionPromptController(self, workspace.prompt_defaults)
            try:
                policy, _ = self.firewall.read_policy_with_usage()
            except FirewallError:
                policy = FirewallState()
            self.prompt_controller.set_mode(policy.effective_mode(workspace.connection_mode))
            self.reading_rule_notifications = False
            self.rule_notification_details = {}
            notification_sound = Path(__file__).parent / 'assets/rule-notification.wav'
            self.rule_notification_sound = Gtk.MediaFile.new_for_filename(str(notification_sound))
            notification = Gio.SimpleAction.new('open-rule-notification', GLib.VariantType.new('s'))
            notification.connect('activate', self.open_rule_notification)
            self.add_action(notification)
            dns = Gio.SimpleAction.new('encrypted-dns', None)
            dns.connect('activate', lambda *_: self.show_encrypted_dns())
            self.add_action(dns)
            prompt_defaults = Gio.SimpleAction.new('connection-prompt-defaults', None)
            prompt_defaults.connect('activate', self.show_prompt_defaults)
            self.add_action(prompt_defaults)
            center = Gio.SimpleAction.new('control-center', None)
            center.connect('activate', lambda *_: self.show_control_center())
            self.add_action(center)
            shortcut_settings = Gio.SimpleAction.new('control-center-shortcut', None)
            shortcut_settings.connect('activate', self.show_control_center_shortcut)
            self.add_action(shortcut_settings)
            self.control_center_shortcut = ControlCenterShortcut(
                lambda token: self.show_control_center(activation_token=token),
                self.control_center_shortcut_changed, app_id=self.get_application_id(), flatpak=self.host is not None,
            )
            self.control_center_shortcut.restore(workspace.control_center_shortcut)
            if bus := self.get_dbus_connection():
                self.traffic_tray = TrafficTray(bus, self.get_application_id(), open_center=self.show_control_center,
                                               open_dashboard=self.present_window,
                                               quit_app=lambda: self.quit_application(None, None),
                                               active_changed=self.tray_availability_changed)
                self.traffic_tray.set_enabled(workspace.tray_traffic)
            tray = Gio.SimpleAction.new_stateful('tray-traffic', None, GLib.Variant('b', workspace.tray_traffic))
            tray.set_enabled(self.traffic_tray is not None)
            tray.connect('change-state', self.change_tray_traffic)
            self.add_action(tray)
            setup = Gio.SimpleAction.new('setup', None)
            setup.connect('activate', lambda *_: self.present_window(force_setup=True))
            self.add_action(setup)
            review_hash = Gio.SimpleAction.new('review-app-hash', GLib.VariantType.new('s'))
            review_hash.connect('activate', lambda _action, target: self.open_watched_hash_review(target.get_string()))
            self.add_action(review_hash)

    def show_encrypted_dns(self):
        self.present_window()
        window = self.dashboard_window()
        EncryptedDNSDialog(window, self.encrypted_dns).present(window)

    def show_prompt_defaults(self, *_args):
        if window := self.dashboard_window():
            def save(defaults):
                save_workspace(replace(window.workspace, prompt_defaults=defaults))
                window.workspace.prompt_defaults = defaults
                self.prompt_controller.defaults = defaults

            PromptDefaultsDialog(self.prompt_controller.defaults, window.firewall_panel.policy.profiles, save).present(window)

    def poll_rule_notifications(self):
        if self.reading_rule_notifications:
            return
        self.reading_rule_notifications = True

        def received(notices, error):
            self.reading_rule_notifications = False
            if error:
                return
            for notice in notices:
                record = notice['connection']
                row = Connection(**{**record, 'owners': tuple(ProcessOwner.from_record(owner)
                                                               for owner in record['owners'])})
                key = f'rule-notification/{notice["rule_id"]}/{row.key}'
                self.rule_notification_details[key] = row
                title = f'{row.app} · {row.status}'
                notification = Gio.Notification.new(title)
                notification.set_body(row.observed_host or row.endpoint)
                notification.set_default_action_and_target('app.open-rule-notification', GLib.Variant('s', key))
                self.send_notification(key, notification)
            if any(notice.get('sound') for notice in notices):
                sound = self.rule_notification_sound
                if not sound.get_playing():
                    if sound.get_ended():
                        sound.seek(0)
                    sound.play()
            while len(self.rule_notification_details) > 128:
                self.rule_notification_details.pop(next(iter(self.rule_notification_details)))

        run_application_job(self, self.firewall.take_rule_notifications, received)

    def open_rule_notification(self, _action, target):
        dialog = Adw.AlertDialog(heading='Connection notification')
        dialog.add_response('close', 'Close')
        dialog.set_close_response('close')
        dialog.set_default_response('close')
        if row := self.rule_notification_details.get(target.get_string()):
            entry = LogEntry(row, row.last_seen, row.observed_verdict, 0, row.last_seen, False)
            details = wrap_label(log_entry_text(entry))
            details.set_selectable(True)
            details.set_max_width_chars(48)
            dialog.set_extra_child(details)
            dialog.add_response('dashboard', 'Open in Dashboard')

            def open_details(*_args):
                self.present_window()
                window = self.dashboard_window()
                if window.map_only:
                    window.set_map_fullscreen(False)
                window.show_log_entry(entry)

            dialog.connect('response::dashboard', open_details)
        else:
            dialog.set_body('The connection details for this alert are no longer available.')
        self.present_standalone_alert(dialog)

    def open_watched_hash_review(self, identifier):
        if not valid_app_identity(identifier):
            return
        if identifier in self.app_hash_reviews:
            if dialog := self.app_hash_reviews[identifier]:
                dialog.present(None)
            return

        def closed(dialog):
            if self.app_hash_reviews.get(identifier) is dialog:
                self.app_hash_reviews.pop(identifier)

        dialog = AppHashReviewDialog()
        self.app_hash_reviews[identifier] = dialog
        dialog.connect('closed', closed)
        self.present_standalone_alert(dialog)

        def approve(app_id, executable, digest, old_digest):
            self.app_hash_reviews[identifier] = None  # The authorization job owns this review until it finishes.

            def finished(result, error):
                self.app_hash_reviews.pop(identifier)
                if not (result or error):
                    return
                if error:
                    message = 'Could not approve executable hash'
                else:
                    message = 'New hash approved and old hash revoked' if old_digest else 'Executable hash approved'
                feedback = Adw.AlertDialog(heading=message, body=error or identifier, body_use_markup=False)
                feedback.add_response('close', 'Close')
                feedback.set_default_response('close')
                feedback.set_close_response('close')
                self.present_standalone_alert(feedback)

            run_application_job(self, lambda: approve_reviewed_hash(self.firewall, app_id, executable, digest, old_digest),
                                finished)

        def reviewed(review, error):
            if self.app_hash_reviews.get(identifier) is not dialog:
                return
            if error:
                dialog.set_heading('Could not review executable hash')
                dialog.set_body(error)
            else:
                dialog.show_review(identifier, review['executable'], review, approve)

        run_application_job(self, lambda: self.firewall.review_watched_app_hash(identifier), reviewed)

    def present_standalone_alert(self, dialog):
        dialog.present(None)
        self.add_window(dialog.get_root())

    def do_command_line(self, command_line):
        options = command_line.get_options_dict()
        screensaver = options.contains('screensaver')
        if options.contains('setup') and not self.demo:
            self.present_window(force_setup=True)
        elif not self.demo and (review := options.lookup_value('review-app-hash', None)) is not None:
            self.open_watched_hash_review(review.get_string())
        elif options.contains('control-center') and not self.demo:
            self.show_control_center()
        elif screensaver or options.contains('fullscreen'):
            self.present_window(fullscreen=True, keep_awake=screensaver)
        else:
            self.activate()
        return 0

    def do_activate(self):
        self.present_window(offer_setup=True)

    def dashboard_window(self):
        return next((window for window in self.get_windows() if isinstance(window, AtlasWindow)), None)

    def quit_application(self, _action, _parameter):
        if window := self.dashboard_window():
            window.save_workspace_on_close(window)
        self.quit()

    def present_window(self, *, fullscreen=False, keep_awake=False, show=True,
                       offer_setup=False, force_setup=False):
        window = self.dashboard_window()
        created = window is None
        if window is None:
            window = AtlasWindow(self)
            if not self.demo:
                if self.traffic_recorder is None:
                    self.traffic_recorder = TrafficRecorder(
                        self.restore_traffic_history, window.workspace.traffic_history_seconds,
                        on_error=self.show_traffic_history_error,
                    )
                if self.traffic_recorder.error:
                    self.show_traffic_history_error(self.traffic_recorder.error)
                self.monitor = SocketMonitor(
                    window.on_snapshot, self.host, firewall=self.firewall,
                    include_shared=window.workspace.include_shared_connections,
                )
            if window.workspace.maximized:
                window.maximize()
        window.set_dark(self.style_manager.get_dark())
        if fullscreen:
            window.set_map_fullscreen(True, keep_awake=keep_awake)
            if self.setup_dialog is not None:
                self.setup_dialog.close()
        elif force_setup and window.map_only:
            window.set_map_fullscreen(False)
        needs_location = not self.demo and show and (created or not window.get_mapped()
                                                     and window.origin_source == 'detecting')
        if show:
            window.present()
        if created and not self.demo:
            self.load_application_icons()
        should_offer = offer_setup and not self.setup_offered and not window.workspace.setup_completed
        if not self.demo and show and (force_setup or should_offer):
            self.show_setup(window, locate_after=needs_location)
        elif needs_location and self.setup_dialog is None:
            self.locate_device(window)

    def show_setup(self, window, *, locate_after):
        if self.setup_dialog is not None:
            self.setup_dialog.present(window)
            return
        self.setup_offered = True
        read_status = self.host.read_setup_status if self.host else lambda: read_setup_status(self.firewall)
        terminal = self.host.open_setup_terminal if self.host else open_setup_terminal
        installer = self.host.install_setup_tool if self.host else install_setup_tool
        wizard = SetupWizard(window, read_status=read_status, open_terminal=terminal, install_tool=installer,
                             complete=lambda preferences: self.finish_setup(window, preferences))

        def closed(dialog):
            if self.setup_dialog is dialog:
                self.setup_dialog = None
                if locate_after and window.get_application() is self and window.get_mapped():
                    self.locate_device(window)

        self.setup_dialog = wizard
        wizard.connect('closed', closed)
        wizard.present(window)

    def finish_setup(self, window, preferences):
        save_workspace(replace(window.workspace, setup_completed=True, **preferences))
        window.workspace.setup_completed = True
        if preferences:
            self.lookup_action('appearance').change_state(GLib.Variant('s', preferences['appearance']))
            self.lookup_action('traffic-history-retention').change_state(
                GLib.Variant('u', preferences['traffic_history_seconds']),
            )
            self.lookup_action('fetch-favicons').change_state(GLib.Variant('b', preferences['fetch_favicons']))

    def show_control_center(self, *, activation_token=''):
        if self.control_center is None:
            self.control_center = ControlCenterWindow(
                self, change_mode=self.change_control_center_mode, show_dashboard=self.present_window,
                show_denial_log=self.show_control_center_denial_log,
            )
            self.control_center.connect('close-request', self.close_control_center)
            self.present_window(show=False)
            window = self.dashboard_window()
            window.set_hide_on_close(True)
            self.control_center.update_mode(self.prompt_controller.mode)
            if window.received_snapshot or window.capture_notice:
                rows = None if window.capture_notice else window.policy_rows
                self.control_center.update_capture(rows, window.chart.current_rates, notice=window.capture_notice,
                                                   hidden=bool(window.hidden_rows),
                                                   history=window.chart.history, hide=window.hides)
            else:
                window.refresh_control_center_history()
        if activation_token:
            self.control_center.set_startup_id(activation_token)
        self.control_center.present()

    def show_control_center_denial_log(self, scope, through):
        self.present_window()
        window = self.dashboard_window()
        if window is not None and not window.demo:
            if window.map_only:
                window.set_map_fullscreen(False)
            window.connection_log.scope_denials(scope, through)
            window.lookup_action('connection-log').change_state(GLib.Variant('b', True))

    def show_control_center_shortcut(self, *_args):
        window = self.get_active_window() or self.dashboard_window()
        if window is None or self.shortcut_dialog is not None:
            return
        if self.host:
            launcher = 'flatpak run io.github.gtksnitch.Monitor --control-center'
        else:
            executable = os.environ.get('APPIMAGE') or str(Path(__file__).resolve().parent.parent / 'run')
            launcher = join_arguments((executable, '--control-center'))
        self.shortcut_dialog = ControlCenterShortcutDialog(window, self.control_center_shortcut, launcher)
        self.shortcut_dialog.connect('closed', self.close_control_center_shortcut)
        self.shortcut_dialog.present(window)

    def close_control_center_shortcut(self, _dialog):
        self.shortcut_dialog = None

    def control_center_shortcut_changed(self):
        shortcut = self.control_center_shortcut
        if self.shortcut_dialog is not None:
            self.shortcut_dialog.refresh()
        if window := self.dashboard_window():
            if window.workspace.control_center_shortcut != shortcut.enabled:
                window.workspace.control_center_shortcut = shortcut.enabled
                window.queue_workspace_save()
            keep = self.keep_dashboard(window.firewall_panel.policy, self.prompt_controller.mode)
            window.set_hide_on_close(keep)
            if not keep and not window.get_visible():
                window.close()

    def change_control_center_mode(self, mode):
        window = self.dashboard_window()
        if window is None:
            return
        policy = window.firewall_panel.policy
        if policy.active_profile in policy.profile_modes:
            window.firewall_panel.profile_job(
                lambda: self.firewall.set_profile_mode(policy.active_profile, mode),
                'Profile mode updated.', report_error=True,
            )
        else:
            window.lookup_action('connection-mode').change_state(GLib.Variant('s', mode))

    def close_control_center(self, _window):
        self.control_center = None
        if window := self.dashboard_window():
            policy = window.firewall_panel.policy
            keep = self.keep_dashboard(policy, self.prompt_controller.mode)
            window.set_hide_on_close(keep)
            if not keep and not window.get_visible():
                window.close()
        return False

    def load_application_icons(self):
        if not self.application_icons_requested:
            self.application_icons_requested = True
            work = self.host.application_icons if self.host else installed_app_icons
            run_application_job(self, work, self.on_application_icons_loaded)

    def on_application_icons_loaded(self, records, _error):
        if isinstance(records, (list, tuple)):
            self.application_icons = ApplicationIcons(records)
            self.prompt_controller.refresh_icons()
            if window := self.dashboard_window():
                window.refresh_connections()

    def on_favicon_cache_changed(self, icons_changed):
        if window := self.dashboard_window():
            window.update_favicon_cache_usage()
            if icons_changed:
                window.refresh_connections()
                if window.atlas.hovered is not None:
                    window.atlas.trigger_tooltip_query()

    def clear_favicon_cache(self, _action, _parameter):
        try:
            self.favicons.clear()
        except OSError:
            message = 'Could not clear the favicon cache'
        else:
            self.on_favicon_cache_changed(True)
            message = 'Favicon cache cleared'
        if window := self.dashboard_window():
            window.toasts.add_toast(Adw.Toast.new(message))

    def resolve_process_icon(self, process, executables, desktop_ids, missing):
        theme = Gtk.IconTheme.get_for_display(Gdk.Display.get_default())
        for kind, value in self.application_icons.candidates(process, executables, desktop_ids):
            if kind == 'export':
                if gicon := self.exported_icons.get(value):
                    return 'gicon', gicon
                missing.add(value)
                continue
            available = theme.has_icon(value) if kind == 'theme' else os.access(value, os.R_OK)
            if available:
                return kind, value

    def load_exported_icons(self, desktop_ids):
        if self.host is None or self.exported_icons_loading:
            return
        now = GLib.get_monotonic_time()
        requested = tuple(sorted(key for key in desktop_ids if self.exported_icon_misses.get(key, 0) <= now)
                          [:ICON_BATCH_SIZE])
        if not requested:
            return
        self.exported_icons_loading = True

        def finish(icons, _error):
            self.exported_icons_loading = False
            if isinstance(icons, dict):
                self.exported_icons.update(icons)
            retry_after = GLib.get_monotonic_time() + 60 * GLib.USEC_PER_SEC
            for key in requested:
                if key not in self.exported_icons:
                    self.exported_icon_misses[key] = retry_after
            self.prompt_controller.refresh_icons()
            if active := self.dashboard_window():
                active.refresh_connections()

        run_application_job(self, lambda: self.host.exported_app_icons(requested), finish)

    def locate_device(self, window, *, recenter=False):
        if self.device_location is not None:
            self.device_location.close()
        self.device_location = DeviceLocation(lambda origin, source: window.apply_origin(
            origin, source, remember_view=recenter, ip_address=self.device_location.fallback_address,
        ))
        self.device_location.start(window)

    def restore_traffic_history(self, samples):
        if window := self.dashboard_window():
            def finished(_result):
                self.history_restore = None
                window.refresh_control_center_history()
                window.connection_log.history_ready = True
                window.refresh_connections()
                deferred, self.after_history_restore = self.after_history_restore, []
                for callback in deferred:
                    callback()

            self.history_restore = IdleWork(self.restore_history_steps(window, samples), finished)

    @staticmethod
    def restore_history_steps(window, samples):
        uid = os.getuid()
        for index, sample in enumerate(samples):
            samples[index] = sample.for_local_accounts(uid)
            yield
        yield from window.connection_review.restore_steps(samples, dismissed=window.dismissed_reviews)
        yield from window.chart.restore_steps(samples)

    def when_history_restored(self, callback):
        if self.history_restore is None:
            callback()
        else:
            self.after_history_restore.append(callback)

    def cancel_history_restore(self):
        if self.history_restore is not None:
            self.history_restore.cancel()
            self.history_restore = None
        self.after_history_restore.clear()

    def show_traffic_history_error(self, error):
        if window := self.dashboard_window():
            window.history_status.set_visible(bool(error))
            window.history_status.set_tooltip_text(error or None)
            if error:
                loaded = self.traffic_recorder is not None and self.traffic_recorder.history_loaded
                message = 'Some traffic history is missing.' if loaded else 'Saved traffic history unavailable.'
                window.toasts.add_toast(Adw.Toast.new(f'{message} {error}'))
                if not loaded and not window.connection_log.history_ready:
                    window.connection_log.history_ready = True
                    window.refresh_connections()

    def keep_dashboard(self, policy, mode):
        return (mode != 'default' or bool(policy.pause_until) or self.control_center is not None
                or bool(self.control_center_shortcut and self.control_center_shortcut.active)
                or policy.needs_background_bridge or bool(self.traffic_tray and self.traffic_tray.active))

    def tray_availability_changed(self):
        if window := self.dashboard_window():
            window.update_profile_connection_mode(window.firewall_panel.policy)

    def change_tray_traffic(self, action, value):
        enabled = value.get_boolean()
        action.set_state(value)
        if self.traffic_tray is not None:
            self.traffic_tray.set_enabled(enabled)
        if window := self.dashboard_window():
            window.workspace.tray_traffic = enabled
            window.queue_workspace_save()

    def reset_workspace(self, previous):
        previous.trace_store.clear()
        clear_workspace()
        clear_app_hash_replacement_choices()
        clear_control_center_layout()
        if self.control_center is not None:
            self.control_center.reset_widget_layout()
        clear_filter_sources()
        self.cancel_history_restore()
        if self.traffic_recorder is not None:
            self.traffic_recorder.clear()
        previous.workspace_persistence = False
        previous.cancel_workspace_save()
        previous.set_hide_on_close(False)
        self.prompt_controller.set_mode('default')
        self.prompt_controller.defaults = PromptDefaults()
        self.prompt_controller.reset_ask_choices()
        self.lookup_action('appearance').change_state(GLib.Variant('s', 'system'))
        self.lookup_action('fetch-favicons').change_state(GLib.Variant('b', False))
        self.lookup_action('tray-traffic').change_state(GLib.Variant('b', False))
        self.lookup_action('favicon-cache-limit').change_state(GLib.Variant('u', DEFAULT_FAVICON_CACHE_BYTES))
        self.lookup_action('traffic-history-retention').change_state(GLib.Variant('u', DEFAULT_TRAFFIC_HISTORY_SECONDS))
        self.lookup_action('include-shared-connections').change_state(GLib.Variant('b', False))
        self.change_endpoint_sharing(self.lookup_action('share-endpoints'), GLib.Variant('b', False))
        self.control_center_shortcut.disable()
        window = AtlasWindow(self)
        if self.monitor is not None:
            self.monitor.callback = window.on_snapshot
        if previous.received_snapshot:
            window.on_snapshot([row for row in previous.rows if local_account(row, os.getuid())], previous.geo_notice)
        else:
            window.refresh_control_center_history()
        window.set_dark(self.style_manager.get_dark())
        window.present()
        previous.close()
        self.locate_device(window)
        window.toasts.add_toast(Adw.Toast.new('GTKSnitch reset to defaults'))

    def do_shutdown(self):
        self.cancel_history_restore()
        if self.control_center_shortcut is not None:
            self.control_center_shortcut.close()
        if self.traffic_tray is not None:
            self.traffic_tray.close()
        if self.pause_stop is not None:
            self.pause_stop.set()
            try:
                self.firewall.resume_paused_rules(force=True)
            except (FirewallError, OSError) as error:
                print(f'Could not resume paused GTKSnitch rules: {error}', file=sys.stderr)
            self.encrypted_dns.close_dns_monitors()
        if isinstance(self.wifi_profiles, WifiProfileMonitor):
            self.wifi_profiles.close()
        if self.prompt_controller is not None:
            self.prompt_controller.stop()
        if self.device_location is not None:
            self.device_location.close()
        if self.monitor is not None:
            self.monitor.close()
        if self.traffic_recorder is not None:
            self.traffic_recorder.close()
        if self.opensnitch is not None:
            self.opensnitch.close()
        if self.favicons is not None:
            self.favicons.close()
        Adw.Application.do_shutdown(self)

    def change_appearance(self, action, value):
        theme = value.get_string()
        scheme = APPEARANCE_SCHEMES.get(theme)
        if scheme is not None:
            action.set_state(value)
            self.style_manager.set_color_scheme(scheme)
            window = self.dashboard_window()
            if window is not None and theme != window.workspace.appearance:
                window.workspace.appearance = theme
                window.queue_workspace_save()

    def change_favicon_fetch(self, action, value):
        enabled = value.get_boolean()
        self.favicons.set_enabled(enabled)
        action.set_state(value)
        if window := self.dashboard_window():
            window.workspace.fetch_favicons = enabled
            window.queue_workspace_save()
            if enabled:
                window.refresh_connections()

    def change_favicon_cache_limit(self, action, value):
        limit = value.get_uint32()
        if not valid_favicon_cache_limit(limit) or value == action.get_state():
            return
        self.favicons.set_max_bytes(limit)
        action.set_state(value)
        if window := self.dashboard_window():
            window.workspace.favicon_cache_bytes = limit
            window.update_favicon_cache_custom_menu()
            window.queue_workspace_save()

    def show_custom_favicon_cache_limit(self, _action, _parameter):
        if window := self.dashboard_window():
            window.show_custom_favicon_cache_limit(self.lookup_action('favicon-cache-limit'))

    def change_traffic_retention(self, action, value):
        seconds = value.get_uint32()
        if not valid_traffic_history_retention(seconds) or value == action.get_state():
            return
        action.set_state(value)
        if self.traffic_recorder is not None:
            self.traffic_recorder.set_retention(seconds)
        if window := self.dashboard_window():
            window.workspace.traffic_history_seconds = seconds
            window.update_traffic_retention_custom_menu()
            window.chart.set_retention(seconds)
            window.refresh_control_center_history()
            window.refresh_connections()
            window.queue_workspace_save()

    def change_shared_connection_visibility(self, action, value):
        enabled = value.get_boolean()
        action.set_state(value)
        if window := self.dashboard_window():
            window.workspace.include_shared_connections = enabled
            window.queue_workspace_save()
        if self.monitor is not None:
            self.monitor.include_shared = enabled
            self.monitor.poll()

    def load_endpoint_sharing(self, action):
        if self.host is None:
            action.set_state(GLib.Variant('b', EndpointSharing().allows(os.getuid())))
            return
        action.set_enabled(False)

        def loaded(enabled, _error):
            action.set_state(GLib.Variant('b', enabled is True))
            self.finish_endpoint_sharing_change(action)

        run_application_job(self, self.host.read_endpoint_sharing, loaded)

    def change_endpoint_sharing(self, action, value):
        if not action.get_enabled():
            self.pending_endpoint_sharing = value
            return
        enabled = value.get_boolean()
        setter = self.host.set_endpoint_sharing if self.host else EndpointSharing().set_enabled
        action.set_enabled(False)

        def finished(_result, error):
            if not error:
                action.set_state(value)
            if window := self.dashboard_window():
                if error:
                    window.toasts.add_toast(Adw.Toast.new(error))
                elif enabled:
                    window.toasts.add_toast(Adw.Toast.new('Your live endpoints are shared until you turn this off or restart Linux.'))
            self.finish_endpoint_sharing_change(action)

        if self.host is None:
            try:
                setter(enabled)
            except OSError as error:
                finished(None, str(error))
            else:
                finished(None, '')
        else:
            run_application_job(self, lambda: setter(enabled), finished)

    def finish_endpoint_sharing_change(self, action):
        action.set_enabled(True)
        if self.pending_endpoint_sharing is not None:
            value, self.pending_endpoint_sharing = self.pending_endpoint_sharing, None
            self.change_endpoint_sharing(action, value)

    def show_custom_traffic_retention(self, _action, _parameter):
        if window := self.dashboard_window():
            window.show_custom_traffic_retention(self.lookup_action('traffic-history-retention'))

    def update_appearance(self, manager, _property):
        # GTK updates CSS media queries on a scheme change. Refresh named themes
        # as well so themes with a separate gtk-dark.css pick up the new variant.
        Gtk.Settings.get_for_display(manager.get_display()).notify('gtk-theme-name')
        if window := self.dashboard_window():
            window.set_dark(manager.get_dark())


if __name__ == '__main__':
    if sys.argv[1:2] == ['cli']:
        from .cli import main

        raise SystemExit(main(sys.argv[2:]))
    demo = '--demo' in sys.argv[1:]
    raise SystemExit(Application(demo=demo).run([arg for arg in sys.argv if arg != '--demo']))
