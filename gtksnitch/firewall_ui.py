import re
from collections import Counter
from dataclasses import replace
from datetime import date, datetime
from logging import getLogger
from threading import Thread

from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk

from .connection_modes import (
    BOUND_RULE_DURATIONS,
    CONNECTION_MODES,
    MONITOR_RULE_ACTIONS,
)
from .firewall import (
    BACKEND_NAMES,
    DURATIONS,
    FIREWALLD_PRIORITY_MAX,
    FIREWALLD_PRIORITY_MIN,
    MAX_BACKUP_BYTES,
    MAX_BULK_RULES,
    NOTIFY_VERDICTS,
    RULE_PRIORITY_LIMITS,
    SHARED_PROFILE_LABEL,
    SHARED_RULE_LABEL,
    SUPPORTED_DURATIONS,
    FirewallError,
    FirewallState,
    Rule,
    profile_name,
    valid_listener_cgroup,
)
from .firewall_activity import (
    ACCOUNT_SCOPES,
    rule_priority,
    rule_priority_category,
    verified_programs,
)
from .live import networks_for_asn, parse_endpoint
from .preferences import (
    FIREWALL_RULE_PRIORITY_FILTERS,
    FIREWALL_RULE_SORTS,
    REMOVAL_HISTORY_SORTS,
    RemovalHistoryFilters,
    clear_origin,
    load_app_hash_replacement_choices,
    load_app_hash_replacement_state,
    read_removal_history_view,
    redo_app_hash_replacement_choices_reset,
    remember_app_hash_replacement_choice,
    reset_all_app_hash_replacement_choices,
    undo_app_hash_replacement_choices_reset,
)
from .route_animation import motion_enabled
from .rule_evidence import applicable_rules
from .rule_insights import (
    STALE_DAYS,
    inspect_rules,
    redundancy_signature,
    stale_signature,
)
from .ui import (
    CLEAR_FILTERS,
    EmptyState,
    content_box,
    dialog_layout,
    icon_button,
    set_feedback,
    symbolic_icon,
    vertical_scroll,
    wrap_label,
)


def run_job(window, work, finished):
    run_application_job(window.get_application(), work, finished)


def run_application_job(app, work, finished):
    app.hold()

    def worker():
        try:
            result = work()
            error = ''
        except (FirewallError, ValueError, OSError) as failure:
            result, error = None, str(failure)
        GLib.idle_add(complete, result, error)

    def complete(result, error):
        try:
            finished(result, error)
        finally:
            app.release()
        return GLib.SOURCE_REMOVE

    Thread(target=worker, name='firewall-operation', daemon=True).start()


def approve_reviewed_hash(firewall, identifier, executable, digest, old_digest):
    approved = firewall.approve_app_hash(identifier, executable, digest, old_digest or '')
    if approved and old_digest is not None:
        try:
            remember_app_hash_replacement_choice(identifier, bool(old_digest))
        except OSError as error:
            getLogger(__name__).warning('Could not remember the hash approval choice: %s', error)
    return approved


def make_shortcut_keycaps(keys):
    chord = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4, valign=Gtk.Align.CENTER)
    caps = {}
    for index, key in enumerate(keys):
        if index:
            chord.append(Gtk.Label(label='+', css_classes=['caption', 'dim-label']))
        cap = Gtk.Label(label=key, css_classes=['caption', 'shortcut-keycap'])
        chord.append(cap)
        caps[key] = cap
    return chord, caps


def make_shortcut_button(control, *keys):
    hint, caps = make_shortcut_keycaps(keys)
    button = Gtk.Button(child=hint, valign=Gtk.Align.CENTER, css_classes=['flat', 'shortcut-keycaps-button'])
    button.set_cursor_from_name('pointer')
    button.set_tooltip_text(control.get_tooltip_text())
    shortcut = '+'.join(keys)
    button.update_property(
        [Gtk.AccessibleProperty.LABEL, Gtk.AccessibleProperty.KEY_SHORTCUTS],
        [f'{control.get_label()} ({shortcut})', shortcut.replace('Ctrl', 'Control')],
    )
    return button, caps


def activate_shortcut_button(control):
    if not control.is_sensitive() or not control.get_mapped():
        return False
    control.emit('clicked')
    return True


def shortcut_hint_row(control, *shortcuts, visible=False):
    row = Adw.WrapBox(orientation=Gtk.Orientation.HORIZONTAL, child_spacing=6, line_spacing=4, visible=visible)
    row.append(control)
    for index, keys in enumerate(shortcuts):
        chord, _caps = make_shortcut_button(control, *keys)
        control.bind_property('sensitive', chord, 'sensitive', GObject.BindingFlags.SYNC_CREATE)
        chord.connect('clicked', lambda _hint: activate_shortcut_button(control))
        if index:
            alternative = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
            alternative.append(Gtk.Label(label='or', css_classes=['caption', 'dim-label']))
            alternative.append(chord)
            chord = alternative
        row.append(chord)
    return row


def add_undo_redo_shortcuts(widget, activate, undo, redo=None, *, scope=Gtk.ShortcutScope.LOCAL):
    controller = Gtk.ShortcutController(scope=scope, propagation_phase=Gtk.PropagationPhase.CAPTURE)
    bindings = [('<Control>z', undo)]
    undo.update_property([Gtk.AccessibleProperty.KEY_SHORTCUTS], ['Control+Z'])
    if redo is not None:
        bindings.extend((('<Control><Shift>z', redo), ('<Control>y', redo)))
        redo.update_property([Gtk.AccessibleProperty.KEY_SHORTCUTS], ['Control+Shift+Z Control+Y'])
    for trigger, control in bindings:
        controller.add_shortcut(Gtk.Shortcut.new(
            Gtk.ShortcutTrigger.parse_string(trigger), Gtk.CallbackAction.new(activate, control),
        ))
    widget.add_controller(controller)


def enum_row(group, title):
    row = Adw.ComboRow(title=title)
    group.add(row)
    return row


def parse_rule_ports(text):
    match = re.fullmatch(r'([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?', text.strip())
    if not match:
        raise ValueError('Enter a port or an inclusive range such as 8000-8010.')
    start, end = match.groups()
    first = int(start)
    last = int(end) if end is not None else first
    if not 1 <= first <= last <= 65535:
        raise ValueError('Enter ports between 1 and 65535 in ascending order.')
    return first, last if last != first else 0


def options(row, values):
    row.set_model(Gtk.StringList.new(values))


def profile_choices(profiles, *, shared=SHARED_PROFILE_LABEL):
    identifiers = ('', *sorted(profiles, key=lambda key: profiles[key].casefold()))
    return identifiers, [shared, *(profiles[key] for key in identifiers[1:])]


class RuleEditor(Adw.Dialog):
    def __init__(self, window, firewall, connection, action='deny', *, match_endpoint=False,
                 process_name=None, executables=(), original=None, destination_scope=None):
        title = ('Edit firewall rule' if original is not None else
                 f'New rule for {process_name}' if process_name is not None else 'New firewall rule')
        super().__init__(title=title, content_width=450, content_height=610)
        self.window = window
        self.firewall = firewall
        self.connection = connection
        self.original = original
        self.process_name = process_name
        self.destination_scope = destination_scope
        self.executables = executables if process_name is not None else verified_programs(connection)
        self.backends = []
        self.initial_action = action
        self.incoming_context = (original is None and process_name is None and connection is not None
                                 and connection.direction == 'incoming' and action in ('allow', 'deny', 'snooze'))
        self.scopes = ('address',)
        self.durations = ()
        self.busy = False
        group = Adw.PreferencesGroup()
        self.fields = group
        self.backend = enum_row(group, 'Firewall')
        self.backend.set_sensitive(original is None)
        self.direction = enum_row(group, 'Direction')
        options(self.direction, ['Outgoing', 'Incoming'])
        self.direction.set_selected(int(self.incoming_context or original is not None and original.direction == 'incoming'))
        self.source_network = Adw.EntryRow(title='Source IP or CIDR', text=original.source_network if original else
                                          connection.ip if self.incoming_context else '')
        group.add(self.source_network)
        self.local_address = Adw.EntryRow(title='Local IP address (optional)',
                                          text=original.local_address if original else '')
        group.add(self.local_address)
        if self.incoming_context and '%' not in connection.local_endpoint:
            try:
                address, _port = parse_endpoint(connection.local_endpoint)
            except ValueError:
                pass
            else:
                if not address.is_unspecified:
                    use_address = Gtk.Button(label='Use Detected', valign=Gtk.Align.CENTER)
                    use_address.set_tooltip_text(str(address))
                    use_address.connect('clicked', lambda *_: self.local_address.set_text(str(address)))
                    self.local_address.add_suffix(use_address)
        self.local_interface = Adw.EntryRow(title='Incoming interface (optional)',
                                            text=original.local_interface if original else '')
        self.local_interface.set_tooltip_text('Exact interface name, such as enp3s0 or wg0')
        group.add(self.local_interface)
        self.listener_cgroup = Adw.EntryRow(title='Listener cgroup (optional)',
                                            text=original.listener_cgroup if original else '')
        group.add(self.listener_cgroup)
        self.listener_unit = Adw.EntryRow(title='Socket unit', text=original.listener_unit if original else '')
        group.add(self.listener_unit)
        self.listener_manager = enum_row(group, 'Socket unit manager')
        options(self.listener_manager, ['System', 'Current user'])
        self.listener_manager.set_selected(1 if original and original.listener_user else 0)
        if self.incoming_context and valid_listener_cgroup(connection.cgroup):
            use_listener = Gtk.Button(label='Use Detected', valign=Gtk.Align.CENTER)
            use_listener.set_tooltip_text(connection.cgroup)
            use_listener.connect('clicked', lambda *_: self.listener_cgroup.set_text(connection.cgroup))
            self.listener_cgroup.add_suffix(use_listener)
        self.action = enum_row(group, 'Action')
        self.actions = ('deny', 'allow', 'snooze', 'ask', 'notify', 'hide')
        options(self.action, ['Block', 'Allow', 'Snooze', 'Ask', 'Notify', 'Hide'])
        initial_action = ('snooze' if original.snoozed else original.action) if original is not None else action
        self.action.set_selected(self.actions.index(initial_action))
        self.notify_on = enum_row(group, 'Notify on')
        options(self.notify_on, list(NOTIFY_VERDICTS.values()))
        self.notify_on.set_selected(tuple(NOTIFY_VERDICTS).index(original.notify_on) if original else 0)
        self.notify_on.set_visible(initial_action == 'notify')
        self.notify_sound = Adw.SwitchRow(title='Play a sound', active=bool(original and original.notify_sound))
        group.add(self.notify_sound)
        self.scope = enum_row(group, 'Match')
        self.account_scope = enum_row(group, 'Accounts')
        self.account_scope.set_visible(False)
        self.account_scopes = tuple(ACCOUNT_SCOPES)
        options(self.account_scope, list(ACCOUNT_SCOPES.values()))
        if original is not None:
            self.account_scope.set_selected(self.account_scopes.index(original.account_scope))
        self.program = enum_row(group, 'Executable')
        self.program_choices = (('', *self.executables) if self.process_name is not None and len(self.executables) > 1
                                else self.executables)
        options(self.program, [path or 'Choose an executable…' for path in self.program_choices])
        self.executable = Adw.EntryRow(title='Executable path')
        group.add(self.executable)
        self.verify_executable = Adw.SwitchRow(title='Verify executable fingerprint',
                                             active=bool(original and original.verify_executable))
        group.add(self.verify_executable)
        self.app_identity = Adw.EntryRow(title='Managed app ID (optional)', text=original.app_identity if original else '')
        group.add(self.app_identity)
        self.identity_sources = ('hashes', 'flatpak', 'arch')
        self.identity_source = enum_row(group, 'Managed identity source')
        options(self.identity_source, ['Approved hashes', 'Flatpak publisher', 'Signed Arch package'])
        self.identity_source.set_selected(1 if original and original.flatpak_publisher else
                                          2 if original and original.arch_package else 0)
        self.flatpak_helpers = Adw.SwitchRow(
            title='Include registered Flatpak helpers',
            subtitle='Apply the same rule to helpers listed by the administrator and verified against the signed app.',
            active=bool(original and original.flatpak_helpers),
        )
        group.add(self.flatpak_helpers)
        self.arch_helpers = Adw.SwitchRow(
            title='Include registered Arch package helpers',
            subtitle='Verify the helper against the signed package and the app’s registered systemd service or scope.',
            active=bool(original and original.arch_helpers),
        )
        group.add(self.arch_helpers)
        self.app_hash_row = Adw.ActionRow(title='Executable hash', visible=False)
        self.app_hash_button = Gtk.Button(label='Review…', valign=Gtk.Align.CENTER)
        self.app_hash_button.connect('clicked', self.review_executable_hash)
        self.app_hash_row.add_suffix(self.app_hash_button)
        self.app_hash_row.set_activatable_widget(self.app_hash_button)
        group.add(self.app_hash_row)
        self.approved_hashes_row = Adw.ActionRow(title='Approved hashes', visible=False)
        self.approved_hashes_button = Gtk.Button(label='Manage…', valign=Gtk.Align.CENTER)
        self.approved_hashes_button.connect('clicked', self.manage_approved_hashes)
        self.approved_hashes_row.add_suffix(self.approved_hashes_button)
        self.approved_hashes_row.set_activatable_widget(self.approved_hashes_button)
        group.add(self.approved_hashes_row)
        self.refresh_fingerprint = Adw.SwitchRow(title='Save a new fingerprint',
                                                subtitle='Enable this after verifying an executable update.')
        group.add(self.refresh_fingerprint)
        self.address = Adw.EntryRow(title='Destination IP')
        if connection is not None:
            self.address.set_text(connection.ip)
        group.add(self.address)
        self.domain = Adw.EntryRow(title='Domain')
        self.company = Adw.EntryRow(title='Company ASN')
        if connection is not None:
            self.domain.set_text(connection.host)
            if connection.asn is not None:
                self.company.set_text(f'AS{connection.asn}')
        if destination_scope is not None:
            scope, target = destination_scope
            (self.address if scope == 'address' else self.domain).set_text(target)
        group.add(self.domain)
        group.add(self.company)
        self.has_endpoint = (connection is not None and connection.protocol in ('TCP', 'UDP')
                             and 1 <= connection.port <= 65535)
        self.match_port = Adw.SwitchRow(
            title='Match destination ports',
            active=match_endpoint and self.has_endpoint)
        group.add(self.match_port)
        self.transport = enum_row(group, 'Transport')
        options(self.transport, ['TCP', 'UDP'])
        self.port = Adw.EntryRow(title='Destination port')
        group.add(self.port)
        if self.has_endpoint:
            self.port.set_text(str(connection.port))
            self.transport.set_selected(int(connection.protocol == 'UDP'))
        if self.incoming_context:
            local_port = connection.local_endpoint.rpartition(':')[2]
            self.port.set_text(local_port)
            self.transport.set_selected(int(connection.protocol == 'UDP'))
        self.duration = enum_row(group, 'Duration')
        self.profile = enum_row(group, 'Profile')
        policy = window.firewall_panel.policy
        self.profile_ids, profile_labels = profile_choices(policy.profiles, shared=SHARED_RULE_LABEL)
        options(self.profile, profile_labels)
        self.profile.set_selected(self.profile_ids.index(policy.active_profile))
        self.profile.set_visible(bool(policy.profiles))
        self.group = enum_row(group, 'Rule group')
        self.group_ids = ('', *sorted(policy.rule_groups, key=lambda key: policy.rule_groups[key].name.casefold()))
        options(self.group, ['No group', *(policy.rule_groups[key].name for key in self.group_ids[1:])])
        self.group.set_selected(self.group_ids.index(original.group) if original is not None else 0)
        self.group.set_visible(bool(policy.rule_groups))
        if original is not None:
            self.address.set_text(original.address)
            self.executable.set_text(original.executable)
            self.domain.set_text(original.hostname or original.domain)
            self.company.set_text(f'AS{original.asn}' if original.asn is not None else '')
            self.match_port.set_active(bool(original.port))
            self.transport.set_selected(int(original.protocol == 'udp'))
            self.port.set_text(original.port_text if original.port else '')
            self.profile.set_selected(self.profile_ids.index(original.profile))
        notes_row = Adw.ExpanderRow(title='Rule notes', subtitle='Optional', expanded=bool(original and original.notes))
        notes_view = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, top_margin=8, bottom_margin=8,
                                  left_margin=12, right_margin=12, accepts_tab=False)
        notes_view.update_property([Gtk.AccessibleProperty.LABEL], ['Rule notes'])
        self.notes_buffer = notes_view.get_buffer()
        if original and original.notes:
            self.notes_buffer.set_text(original.notes)
        notes_scroll = vertical_scroll(notes_view, min_content_height=88, max_content_height=140,
                                       propagate_natural_height=True)
        notes_row.add_row(Adw.PreferencesRow(child=notes_scroll))
        group.add(notes_row)
        if original and original.modified_at:
            stamp = datetime.fromtimestamp(original.modified_at)
            group.add(Adw.ActionRow(title='Last modified', subtitle=f'{stamp:%x %X}'))
        self.note = wrap_label('Checking available firewalls…', 'muted')
        self.target = wrap_label('', 'mono')
        self.error = wrap_label('', 'error')
        self.apply_caption = 'Save changes' if original is not None else 'Apply rule'
        self.apply_button = Gtk.Button(label=self.apply_caption, sensitive=False)
        self.apply_button.add_css_class('suggested-action')
        self.apply_button.connect('clicked', self.apply_rule)
        body = content_box()
        for widget in (group, self.note, self.target, self.error):
            body.append(widget)
        dialog_layout(self, body, self.apply_button)
        self.backend.connect('notify::selected', self.change_backend)
        self.action.connect('notify::selected', self.change_action)
        for row in (self.scope, self.account_scope, self.program, self.duration, self.transport, self.profile,
                    self.group, self.direction, self.listener_manager):
            row.connect('notify::selected', self.update_form)
        for row in (self.address, self.executable, self.domain, self.company, self.port, self.source_network, self.local_address,
                    self.local_interface, self.app_identity, self.listener_cgroup, self.listener_unit):
            row.connect('changed', self.update_form)
        self.identity_source.connect('notify::selected', self.update_form)
        for row in (self.match_port, self.verify_executable, self.refresh_fingerprint, self.flatpak_helpers,
                    self.arch_helpers):
            row.connect('notify::active', self.update_form)
        self.notes_buffer.connect('changed', self.update_form)
        run_job(window, firewall.available_backends, self.load_backends)

    def load_backends(self, backends, error):
        self.set_backends(backends or ())
        if error:
            self.error.set_label(error)

    def set_backends(self, backends):
        current = self.choice(self.backend, self.backends)
        needs_opensnitch = (self.process_name is not None or self.initial_action in MONITOR_RULE_ACTIONS or
                           self.destination_scope is not None and self.destination_scope[0] in ('domain', 'hostname'))
        self.backends = [entry for entry in backends if not needs_opensnitch or entry[0] == 'opensnitch']
        if self.incoming_context:
            self.backends = [entry for entry in self.backends if entry[0] in ('nftables', 'listener-guard')]
        if self.original is not None:
            saved_backend = self.original.backend, self.original.policy
            self.backends = [saved_backend] if saved_backend in self.backends else []
        options(self.backend, [f'{BACKEND_NAMES[name]} · {policy}' if policy else BACKEND_NAMES[name]
                               for name, policy in self.backends])
        if current in self.backends:
            self.backend.set_selected(self.backends.index(current))
        self.change_backend()

    def choice(self, row, choices):
        index = row.get_selected()
        return choices[index] if index < len(choices) else None

    def change_backend(self, *_args):
        choice = self.choice(self.backend, self.backends)
        name = choice[0] if choice else ''
        actions = ('deny', 'allow', 'snooze', 'ask', 'notify', 'hide') if name == 'opensnitch' else ('deny', 'allow', 'snooze')
        if name == 'listener-guard':
            actions = ('deny',)
        if self.actions != actions:
            previous_action = self.choice(self.action, self.actions)
            self.actions = actions
            options(self.action, ['Block', 'Allow', 'Snooze', 'Ask', 'Notify', 'Hide'][:len(actions)])
            self.action.set_selected(actions.index(previous_action) if previous_action in actions else 0)
        self.scopes = {
            'opensnitch': ('address', 'program_address', 'program', 'domain'),
            'nftables': ('address', 'company'),
        }.get(name, ('address',))
        if name == 'opensnitch':
            self.scopes += ('hostname', 'program_domain', 'program_hostname')
        if self.process_name is not None:
            self.scopes = ('program',)
        elif self.destination_scope is not None:
            self.scopes = (self.destination_scope[0],)
        titles = {'address': 'All apps → destination IP', 'program_address': 'Executable → destination IP',
                  'program': 'Executable → any destination', 'domain': 'All apps → domain',
                  'company': 'All apps → company network', 'hostname': 'All apps → exact hostname',
                  'program_domain': 'Executable → domain', 'program_hostname': 'Executable → exact hostname'}
        options(self.scope, [titles[scope] for scope in self.scopes])
        initial = 'program_address' if name == 'opensnitch' and self.executables else self.scopes[0]
        if name and (rule := self.original) is not None:
            initial = ('hostname' if rule.hostname else 'domain' if rule.domain else
                       'company' if rule.asn is not None else 'address' if rule.address else 'program')
            if rule.executable and initial != 'program':
                initial = f'program_{initial}'
        self.scope.set_selected(self.scopes.index(initial) if initial in self.scopes else 0)
        self.change_action()

    def change_action(self, *_args):
        choice = self.choice(self.backend, self.backends)
        name = choice[0] if choice else ''
        snooze = self.action.get_selected() == 2
        previous = self.choice(self.duration, self.durations)
        if previous is None and self.original is not None:
            previous = self.original.duration
        self.notify_on.set_visible(self.choice(self.action, self.actions) == 'notify')
        self.durations = ('hour', 'day') if name and snooze else tuple(
            duration for duration in SUPPORTED_DURATIONS.get(name, ())
            if duration not in BOUND_RULE_DURATIONS or (
                self.original and duration == self.original.duration
                and self.choice(self.action, self.actions) in ('allow', 'deny')
            )
        )
        options(self.duration, [DURATIONS[duration] for duration in self.durations])
        self.duration.set_selected(self.durations.index(previous) if previous in self.durations else 0)
        self.update_form()

    def is_incoming(self):
        choice = self.choice(self.backend, self.backends)
        return bool(choice and (choice[0] == 'listener-guard'
                                or choice[0] == 'nftables' and self.direction.get_selected() == 1))

    def update_note(self, scope):
        choice = self.choice(self.backend, self.backends)
        name = choice[0] if choice else ''
        notes = {
            'nftables': 'Matches apps in the selected account scope. Allow creates a GTKSnitch exception. Other firewall policies still apply.',
            'opensnitch': 'Process rules match the exact executable path. An open connection may need to reconnect.',
            'firewalld': 'Applies to all apps in the selected outgoing policy. An open connection may need to reconnect.',
        }
        note = notes.get(name, 'Connect an OpenSnitch daemon, configure an outgoing firewalld policy, or install nftables and Polkit.')
        if not name and self.original is not None:
            note = f'{self.original.backend_label} is unavailable. Connect it to edit this rule.'
        if self.incoming_context and not name:
            note = 'Install nftables and Polkit to create incoming rules.'
        if name == 'listener-guard':
            note = ('Blocks the current listeners of an active .socket unit. '
                    'Requires the host listener guard and systemd live listener support. '
                    'Create a new rule if the socket unit restarts.')
        elif self.is_incoming():
            local = self.local_address.get_text().strip()
            interface = self.local_interface.get_text().strip()
            listener = self.listener_cgroup.get_text().strip()
            if listener and (local or interface):
                note = 'Choose a listener cgroup or use the local IP and incoming interface fields.'
            elif interface:
                note = ('Matches packets arriving on this interface at the selected port. '
                        'Enter a local IP to narrow the rule to one address.')
            elif local:
                note = ('Applies across apps on this local address and port. An empty source matches any peer.')
            elif listener:
                note = ('Use one port on a running system socket unit, service, or desktop app with a verified listener. '
                        'Apps sharing a port need distinct local addresses or separate IP families. '
                        'The rule expires when its cgroup is removed. Allow creates a GTKSnitch exception.')
            else:
                note = ('An empty source matches any peer. Use a local IP or interface to narrow the endpoint, '
                        'or enter a cgroup to match a verified listener.')
        if self.process_name is not None:
            if not name:
                note = 'Connect the OpenSnitch daemon to create a process rule.'
            elif not self.executables:
                note = 'No executable path is verified for this process. Enter its absolute path to create a rule.'
            elif len(self.executables) > 1:
                note = 'Several executables use this process name. Choose the exact path to match.'
        if scope and scope.endswith(('domain', 'hostname')):
            note = ('Matches the domain and its subdomains in the name OpenSnitch reports.'
                    if scope.endswith('domain') else 'Matches the exact name OpenSnitch reports.')
            note += ' The reported name may come from a DNS cache or a DNS question.'
            if self.destination_scope is None and self.original is None and self.connection and (
                    self.connection.host and not self.connection.observed_host):
                note += ' The suggested name is inferred from the address.'
        elif scope == 'company':
            note = 'Block or snooze the public IP ranges listed for this ASN in the offline database. Shared infrastructure can include other companies.'
        if not name and scope in ('domain', 'hostname') and self.destination_scope is not None:
            note = 'Connect the OpenSnitch daemon to create this destination rule.'
        if self.account_scope.get_visible():
            account = self.choice(self.account_scope, self.account_scopes)
            if account == 'user':
                note += ' Matches sockets owned by your Linux account.'
            elif account == 'system':
                note += ' Matches root, system UIDs 1–999, and systemd dynamic service UIDs 61184–65519.'
        if self.action.get_selected() == 2:
            note += ' A snooze blocks traffic until the timer expires.'
        if self.choice(self.action, self.actions) == 'ask':
            note += (' GTKSnitch asks in Alert, Silent Allow, and Silent Deny when no OpenSnitch daemon rule matches.'
                     ' You can answer once or choose a scope and duration for the saved decision.')
        if self.choice(self.action, self.actions) == 'notify':
            note += ' A desktop notification follows the selected OpenSnitch verdict.'
        elif self.choice(self.action, self.actions) == 'hide':
            note += ' New traffic is counted without recording the connection details.'
        if self.verify_executable.get_visible() and self.verify_executable.get_active():
            note += (' GTKSnitch checks SHA-256 against the running file on new requests that reach its OpenSnitch helper. '
                     'A mismatch requires a one-time decision or is blocked by the helper.')
        identity_source = self.choice(self.identity_source, self.identity_sources)
        if self.identity_source.get_visible() and identity_source == 'flatpak':
            note += (' GTKSnitch checks the running file against the app commit and signer in the administrator’s '
                     'Flatpak publisher catalogue. Enter the executable path inside /app.')
        elif self.identity_source.get_visible() and identity_source == 'arch':
            note += (' GTKSnitch verifies the running file against pacman’s record for a signature-validated package. '
                     'Enter a managed app ID and its exact executable path under /usr.')
        elif self.app_identity.get_visible():
            note += (' A managed app ID follows approved executable versions across paths. '
                     'Use an ID from your administrator’s catalogue and an approved reference executable.')
        self.note.set_label(note)

    def selected_executable(self):
        return (self.choice(self.program, self.program_choices) if self.executables
                else self.executable.get_text().strip())

    def draft(self):
        choice = self.choice(self.backend, self.backends)
        scope = self.choice(self.scope, self.scopes)
        duration = self.choice(self.duration, self.durations)
        if not choice or not scope or not duration:
            raise ValueError('Choose a firewall, scope and duration.')
        backend, policy = choice
        action = self.choice(self.action, self.actions) or 'deny'
        shared_fields = {
            'snoozed': action == 'snooze',
            'disabled': bool(self.original and self.original.disabled),
            'group': self.choice(self.group, self.group_ids) or '',
            'profile': self.choice(self.profile, self.profile_ids) or '',
            'lifetime_anchor': self.original.lifetime_anchor if self.original and duration == self.original.duration else '',
            'notes': self.notes_buffer.get_text(*self.notes_buffer.get_bounds(), True),
        }
        verdict = 'deny' if action == 'snooze' else action
        if self.is_incoming():
            port, port_end = parse_rule_ports(self.port.get_text())
            if backend == 'listener-guard':
                return Rule(backend, verdict, duration, direction='incoming', port=port, port_end=port_end,
                            protocol=('tcp', 'udp')[self.transport.get_selected()],
                            listener_unit=self.listener_unit.get_text().strip(),
                            listener_user=self.listener_manager.get_selected() == 1, **shared_fields)
            return Rule(backend, verdict, duration, direction='incoming',
                        source_network=self.source_network.get_text().strip(), port=port, port_end=port_end,
                        protocol=('tcp', 'udp')[self.transport.get_selected()],
                        local_address=self.local_address.get_text().strip(),
                        local_interface=self.local_interface.get_text().strip(),
                        listener_cgroup=self.listener_cgroup.get_text().strip(), **shared_fields)
        address_scope = scope in ('address', 'program_address')
        process_scope = scope.startswith('program')
        address = self.address.get_text().strip() if address_scope else ''
        if address_scope and not address:
            raise ValueError('Enter a destination IP.')
        executable = ''
        if process_scope:
            executable = self.selected_executable()
            if not executable:
                raise ValueError('Enter an absolute executable path.')
        domain = self.domain.get_text().strip() if scope.endswith('domain') else ''
        hostname = self.domain.get_text().strip() if scope.endswith('hostname') else ''
        if scope.endswith(('domain', 'hostname')) and not (domain or hostname):
            raise ValueError('Enter a domain or hostname.')
        asn, organization = None, ''
        if scope == 'company':
            value = self.company.get_text().strip().upper().removeprefix('AS')
            if not value.isascii() or not value.isdecimal() or len(value) > 10:
                raise ValueError('Enter an ASN such as AS13335.')
            asn = int(value)
            if self.connection is not None and self.connection.asn == asn:
                organization = self.connection.organization
            elif self.original is not None and self.original.asn == asn:
                organization = self.original.organization
            if self.action.get_selected() == 1:
                raise ValueError('Choose Block or Snooze for a company network.')
        match_port = self.match_port.get_visible() and self.match_port.get_active()
        protocol, port, port_end = '', 0, 0
        if match_port:
            protocol = ('tcp', 'udp')[self.transport.get_selected()]
            port, port_end = parse_rule_ports(self.port.get_text())
        identity_enabled = backend == 'opensnitch' and bool(executable) and action == 'allow'
        verify = identity_enabled and self.verify_executable.get_active()
        app_identity = self.app_identity.get_text().strip() if identity_enabled and not verify else ''
        identity_source = self.choice(self.identity_source, self.identity_sources) if identity_enabled and not verify else ''
        keep_fingerprint = (verify and self.original and executable == self.original.executable
                            and not self.refresh_fingerprint.get_active())
        account = self.choice(self.account_scope, self.account_scopes) if backend == 'nftables' else 'all'
        return Rule(backend, verdict, duration, account_scope=account,
                    address=address, executable=executable, policy=policy, protocol=protocol, port=port, port_end=port_end,
                    domain=domain, hostname=hostname, asn=asn, organization=organization,
                    verify_executable=verify, executable_sha256=self.original.executable_sha256 if keep_fingerprint else '',
                    app_identity=app_identity,
                    flatpak_publisher=identity_source == 'flatpak',
                    flatpak_helpers=identity_source == 'flatpak' and self.flatpak_helpers.get_active(),
                    arch_package=identity_source == 'arch',
                    arch_helpers=identity_source == 'arch' and self.arch_helpers.get_active(),
                    priority=(self.original.priority if self.original is not None and action not in MONITOR_RULE_ACTIONS else 0),
                    notify_on=tuple(NOTIFY_VERDICTS)[self.notify_on.get_selected()] if action == 'notify' else 'both',
                    notify_sound=action == 'notify' and self.notify_sound.get_active(), **shared_fields)

    def update_form(self, *_args):
        scope = self.choice(self.scope, self.scopes)
        incoming = self.is_incoming()
        choice = self.choice(self.backend, self.backends)
        backend = choice[0] if choice else ''
        self.direction.set_visible(bool(choice and choice[0] == 'nftables' and self.destination_scope is None))
        verified_listener = backend == 'listener-guard'
        self.source_network.set_visible(incoming and not verified_listener)
        self.local_address.set_visible(incoming and not verified_listener)
        self.local_interface.set_visible(incoming and not verified_listener)
        self.listener_cgroup.set_visible(incoming and not verified_listener)
        self.listener_unit.set_visible(verified_listener)
        self.listener_manager.set_visible(verified_listener)
        self.scope.set_visible(not incoming)
        self.account_scope.set_visible(bool(choice and choice[0] == 'nftables' and not incoming))
        address_scope = not incoming and scope in ('address', 'program_address')
        self.address.set_visible(address_scope)
        self.address.set_title('Destination IPs')
        self.domain.set_visible(bool(not incoming and scope and scope.endswith(('domain', 'hostname'))))
        self.domain.set_title('Hostnames' if scope and scope.endswith('hostname') else 'Domains')
        self.company.set_visible(not incoming and scope == 'company')
        process_scope = bool(not incoming and scope and scope.startswith('program'))
        self.program.set_visible(process_scope and bool(self.executables))
        self.executable.set_visible(process_scope and not self.executables)
        self.match_port.set_visible(not incoming and bool(backend and scope)
                                    and (address_scope or backend == 'opensnitch')
                                    and (self.destination_scope is None or address_scope))
        action = self.choice(self.action, self.actions)
        fingerprint_visible = bool(process_scope and choice and choice[0] == 'opensnitch' and action == 'allow')
        self.verify_executable.set_visible(fingerprint_visible)
        identity_source = self.choice(self.identity_source, self.identity_sources)
        self.verify_executable.set_sensitive(not (self.app_identity.get_text().strip() or identity_source != 'hashes'))
        self.app_identity.set_visible(fingerprint_visible and not self.verify_executable.get_active())
        self.identity_source.set_visible(self.app_identity.get_visible())
        self.flatpak_helpers.set_visible(self.app_identity.get_visible() and identity_source == 'flatpak')
        self.arch_helpers.set_visible(self.app_identity.get_visible() and identity_source == 'arch')
        self.app_identity.set_title({'flatpak': 'Flatpak app ID', 'arch': 'Managed Arch package ID'}.get(
            identity_source, 'Managed app ID (optional)',
        ))
        show_hashes = (self.app_identity.get_visible() and bool(self.app_identity.get_text().strip())
                       and identity_source == 'hashes')
        self.app_hash_row.set_visible(show_hashes)
        self.approved_hashes_row.set_visible(show_hashes)
        self.app_hash_button.set_sensitive(bool(self.selected_executable()))
        self.refresh_fingerprint.set_visible(bool(fingerprint_visible and self.verify_executable.get_active()
                                                  and self.original and self.original.verify_executable))
        self.notify_sound.set_visible(action == 'notify')
        manual_port = incoming or self.match_port.get_visible() and self.match_port.get_active()
        if incoming:
            self.port.set_title('Local port' if verified_listener or self.listener_cgroup.get_text().strip()
                                else 'Local port or range')
        else:
            self.port.set_title('Destination port or range')
        self.transport.set_visible(manual_port)
        self.port.set_visible(manual_port)
        self.update_note(scope)
        if self.address.get_visible() or self.domain.get_visible():
            self.note.set_label(self.note.get_label() + ' Separate multiple destinations with commas.')
        self.error.set_label('')
        if self.busy:
            return
        try:
            rule = self.draft()
        except ValueError as error:
            self.target.set_label('')
            self.apply_button.set_sensitive(False)
            if (self.app_identity.get_visible() and (self.app_identity.get_text().strip() or identity_source != 'hashes')
                    or manual_port and self.port.get_text().strip()
                    or self.address.get_visible() and bool(self.address.get_text().strip())
                    or self.domain.get_visible() and bool(self.domain.get_text().strip())
                    or scope == 'company' and self.action.get_selected() == 1):
                self.error.set_label(str(error))
        else:
            self.target.set_label(f'{rule.title}\n{rule.target}')
            self.apply_button.set_sensitive(True)

    def run_hash_job(self, work, finished, caption, *, button=None):
        button = self.app_hash_button if button is None else button
        idle_caption = button.get_label()
        self.busy = True
        self.fields.set_sensitive(False)
        self.set_can_close(False)
        self.apply_button.set_sensitive(False)
        button.set_label(caption)
        self.error.set_label('')

        def done(result, error):
            self.busy = False
            self.fields.set_sensitive(True)
            self.set_can_close(True)
            button.set_label(idle_caption)
            self.update_form()
            if error:
                self.error.set_label(error)
                return
            finished(result)

        run_job(self.window, work, done)

    def manage_approved_hashes(self, _button):
        identifier = self.app_identity.get_text().strip()
        executable = self.selected_executable() or ''

        def show_hashes(listing):
            ApprovedAppHashesDialog(self.window, self.firewall, identifier, executable, listing).present(self.window)

        self.run_hash_job(
            lambda: self.firewall.list_app_hashes(identifier, executable),
            show_hashes, 'Reading…', button=self.approved_hashes_button,
        )

    def review_executable_hash(self, _button):
        identifier = self.app_identity.get_text().strip()
        executable = self.selected_executable()

        def show_review(review):
            dialog = AppHashReviewDialog()
            dialog.show_review(identifier, executable, review, self.approve_executable_hash)
            dialog.present(self.window)

        self.run_hash_job(
            lambda: self.firewall.review_app_hash(identifier, executable),
            show_review, 'Reading…',
        )

    def approve_executable_hash(self, identifier, executable, digest, old_digest):
        def approved(result):
            if result:
                message = 'New hash approved and old hash revoked' if old_digest else 'Executable hash approved'
                self.window.toasts.add_toast(Adw.Toast.new(message))

        self.run_hash_job(lambda: approve_reviewed_hash(self.firewall, identifier, executable, digest, old_digest),
                          approved, 'Authorizing…')

    def apply_rule(self, _button):
        try:
            rule = self.draft()
        except ValueError as error:
            self.error.set_label(str(error))
            return
        self.busy = True
        self.fields.set_sensitive(False)
        self.set_can_close(False)
        self.apply_button.set_sensitive(False)
        self.apply_button.set_label('Applying…')

        def done(result, error):
            self.busy = False
            self.fields.set_sensitive(True)
            self.set_can_close(True)
            self.apply_button.set_label(self.apply_caption)
            self.update_form()
            if error:
                self.error.set_label(error)
                return
            self.close()
            if self.window.get_application() is not None:
                self.window.refresh_firewall()
                if self.original is not None:
                    self.window.toasts.add_toast(Adw.Toast.new('Rule updated'))
                    return
                policy = self.window.firewall_panel.policy
                message = f'{result.title} applied.'
                if result.profile and result.profile != policy.active_profile:
                    message = f'Rule saved for {policy.profiles.get(result.profile, "its profile")}.'
                self.window.show_firewall_rules(message,
                                                action='all' if result.action in MONITOR_RULE_ACTIONS else result.action)

        def apply():
            target = rule
            if rule.asn is not None:
                prefixes = (self.original.prefixes if self.original is not None and self.original.asn == rule.asn
                            else networks_for_asn(rule.asn))
                target = replace(rule, prefixes=prefixes)
            return (self.firewall.update_rule(self.original, target) if self.original is not None
                    else self.firewall.change(target))

        run_job(self.window, apply, done)


class AppHashReviewDialog(Adw.AlertDialog):
    def __init__(self):
        super().__init__(heading='Review executable hash', body='Reading the current executable hash…',
                         body_use_markup=False)
        self.add_response('close', 'Close')
        self.set_default_response('close')
        self.set_close_response('close')

    def show_review(self, identifier, executable, review, approve):
        digest = review['sha256']
        can_approve = not (review['approved'] or review['authorization_error'])
        if review['approved']:
            body = 'This executable hash is already approved for the managed app ID.'
        elif error := review['authorization_error']:
            body = error
        else:
            body = ('Verify the software release before you approve it. An administrator must authorize adding '
                    'this hash for every rule that uses this managed app ID.')
        self.set_body(body)
        details = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        identity = wrap_label(f'{identifier}\n{executable}')
        identity.set_selectable(True)
        details.append(identity)
        comparison = Gtk.Grid(column_spacing=16, row_spacing=4, column_homogeneous=True)
        previous = review.get('previous_sha256')
        reference = review.get('reference_sha256')
        old_digest = previous or reference
        old_title = 'Approved reference SHA-256' if reference else 'Previous approved SHA-256'
        for column, (title, value) in enumerate(((old_title, old_digest), ('Current SHA-256', digest))):
            comparison.attach(wrap_label(title, 'heading'), column, 0, 1, 1)
            checksum = wrap_label(value or 'No comparison hash available', 'monospace' if value else 'dim-label')
            checksum.set_width_chars(22)
            checksum.set_max_width_chars(24)
            checksum.set_selectable(bool(value))
            comparison.attach(checksum, column, 1, 1, 1)
        details.append(comparison)
        revoke = None
        if can_approve and old_digest and old_digest != digest:
            revoke = Gtk.CheckButton(label='Revoke the old hash' if previous else 'Revoke the reference hash')
            details.append(revoke)
            replacement_error = review.get('replacement_error', 'Update the GTKSnitch host helper to replace hashes.')
            if replacement_error:
                revoke.set_sensitive(False)
                details.append(wrap_label(replacement_error, 'dim-label'))
        self.set_extra_child(details)
        if can_approve:
            self.set_response_label('close', 'Cancel')
            self.add_response('approve', 'Approve Hash…')
            self.set_response_appearance('approve', Adw.ResponseAppearance.SUGGESTED)
            has_revoke_choice = revoke is not None and revoke.get_sensitive()
            if has_revoke_choice:
                revoke.connect('toggled', self.update_approval_label)
                revoke.set_active(identifier in load_app_hash_replacement_choices())

            def on_approve(*_args):
                selected_hash = (old_digest if revoke.get_active() else '') if has_revoke_choice else None
                approve(identifier, executable, digest, selected_hash)

            self.connect('response::approve', on_approve)

    def update_approval_label(self, revoke):
        self.set_response_label('approve', 'Approve and Revoke…' if revoke.get_active() else 'Approve Hash…')


class ApprovedAppHashesDialog(Adw.Dialog):
    def __init__(self, window, firewall, identifier, executable, listing):
        super().__init__(title='Approved executable hashes', content_width=480, content_height=380)
        self.window = window
        self.firewall = firewall
        self.identifier = identifier
        self.executable = executable
        body = content_box()
        self.hash_identity_label = wrap_label(identifier, 'title-4')
        self.hash_identity_label.set_selectable(True)
        body.append(self.hash_identity_label)
        approval_group = Adw.PreferencesGroup()
        self.watch_switch = Adw.SwitchRow(title='Notify when approval is needed')
        self.watch_handler = self.watch_switch.connect('notify::active', self.change_watch)
        approval_group.add(self.watch_switch)
        self.hash_choice_row = Adw.ActionRow(title='Remembered hash approval choice')
        self.reset_hash_choice_button = Gtk.Button(label='Reset', valign=Gtk.Align.CENTER,
                                                   tooltip_text='Clear the saved approval choice for this app')
        self.reset_hash_choice_button.connect('clicked', self.reset_hash_choice)
        self.hash_choice_row.add_suffix(self.reset_hash_choice_button)
        self.hash_choice_row.set_activatable_widget(self.reset_hash_choice_button)
        approval_group.add(self.hash_choice_row)
        self.all_hash_choices_row = Adw.ActionRow(title='All remembered hash approval choices')
        self.reset_all_hash_choices_button = Gtk.Button(label='Reset All…', valign=Gtk.Align.CENTER)
        self.reset_all_hash_choices_button.connect('clicked', self.confirm_reset_all_hash_choices)
        self.all_hash_choices_row.add_suffix(self.reset_all_hash_choices_button)
        self.all_hash_choices_row.set_activatable_widget(self.reset_all_hash_choices_button)
        approval_group.add(self.all_hash_choices_row)
        self.undo_hash_choices_row = Adw.ActionRow(title='Undo last reset of all choices')
        self.undo_hash_choices_button = Gtk.Button(label='Undo', valign=Gtk.Align.CENTER,
                                                   tooltip_text='Undo reset (Ctrl+Z)')
        self.undo_hash_choices_button.connect('clicked', self.undo_hash_choices)
        self.undo_hash_choices_row.add_suffix(
            shortcut_hint_row(self.undo_hash_choices_button, ('Ctrl', 'Z'), visible=True),
        )
        self.undo_hash_choices_row.set_activatable_widget(self.undo_hash_choices_button)
        approval_group.add(self.undo_hash_choices_row)
        self.redo_hash_choices_row = Adw.ActionRow(title='Redo last reset of all choices')
        self.redo_hash_choices_button = Gtk.Button(label='Redo', valign=Gtk.Align.CENTER,
                                                   tooltip_text='Redo reset (Ctrl+Shift+Z or Ctrl+Y)')
        self.redo_hash_choices_button.connect('clicked', self.redo_hash_choices)
        self.redo_hash_choices_row.add_suffix(
            shortcut_hint_row(self.redo_hash_choices_button, ('Ctrl', 'Shift', 'Z'), ('Ctrl', 'Y'),
                              visible=True),
        )
        self.redo_hash_choices_row.set_activatable_widget(self.redo_hash_choices_button)
        approval_group.add(self.redo_hash_choices_row)
        add_undo_redo_shortcuts(self, self.activate_hash_choice_shortcut,
                                self.undo_hash_choices_button, self.redo_hash_choices_button)
        body.append(approval_group)
        self.hash_choice_feedback = wrap_label()
        body.append(self.hash_choice_feedback)
        self.watch_feedback = wrap_label()
        body.append(self.watch_feedback)
        body.append(wrap_label('SHA-256', 'dim-label'))
        self.hash_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=['boxed-list'])
        body.append(self.hash_list)
        self.empty = EmptyState('dialog-information-symbolic', compact=True)
        self.empty.update('This app ID has no approved hashes.')
        body.append(self.empty)
        self.feedback = wrap_label()
        body.append(self.feedback)
        dialog_layout(self, body)
        self.update_hash_choice()
        set_feedback(self.hash_choice_feedback, '')
        self.load_hashes(listing)

    def load_hashes(self, listing):
        self.hashes = listing['hashes']
        current = listing['current_sha256']
        authorization_error = listing['authorization_error']
        self.watch_path = listing.get('watch_path', '')
        self.watch_error = listing.get('watch_error', '') if 'watch_path' in listing else (
            'Update the GTKSnitch host helper to receive hash approval alerts.'
        )
        self.update_watch_switch()
        set_feedback(self.watch_feedback, self.watch_error, error=bool(self.watch_error))
        self.hash_list.remove_all()
        self.hash_list.set_visible(bool(self.hashes))
        self.empty.set_visible(not self.hashes)
        for digest in sorted(self.hashes, key=lambda value: value != current):
            row = Gtk.Box(spacing=12, margin_top=10, margin_bottom=10, margin_start=12, margin_end=12)
            text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, hexpand=True)
            label = wrap_label(digest, 'monospace')
            label.set_selectable(True)
            label.set_max_width_chars(36)
            text.append(label)
            if digest == current:
                text.append(wrap_label('Matches the selected executable', 'dim-label'))
            row.append(text)
            revoke = Gtk.Button(label='Revoke…', sensitive=not authorization_error, valign=Gtk.Align.CENTER)
            revoke.update_property([Gtk.AccessibleProperty.LABEL], [f'Revoke hash {digest}'])
            revoke.connect('clicked', self.confirm_revocation, digest)
            row.append(revoke)
            self.hash_list.append(Gtk.ListBoxRow(child=row, activatable=False, selectable=False))
        set_feedback(self.feedback, authorization_error)

    def update_watch_switch(self):
        self.watch_switch.handler_block(self.watch_handler)
        self.watch_switch.set_active(bool(self.watch_path))
        self.watch_switch.handler_unblock(self.watch_handler)
        self.watch_switch.set_subtitle(self.watch_path or self.executable or 'Choose an executable path in the rule editor.')
        self.watch_switch.set_sensitive(not self.watch_error and bool(self.watch_path or self.executable))

    def update_hash_choice(self):
        choices, before_reset, redo = load_app_hash_replacement_state()
        remembered = self.identifier in choices
        self.hash_choice_row.set_subtitle('Revoke the old hash' if remembered else 'No saved choice')
        self.reset_hash_choice_button.set_sensitive(remembered)
        count = len(choices)
        self.all_hash_choices_row.set_subtitle('1 saved choice' if count == 1 else f'{count} saved choices')
        self.reset_all_hash_choices_button.set_sensitive(bool(count))
        self.undo_hash_choices_row.set_visible(bool(before_reset))
        self.undo_hash_choices_button.set_sensitive(bool(before_reset))
        self.redo_hash_choices_row.set_visible(bool(redo))
        self.redo_hash_choices_button.set_sensitive(bool(redo))

    def reset_hash_choice(self, _button):
        self.apply_hash_choice_change(lambda: remember_app_hash_replacement_choice(self.identifier, False))

    def confirm_reset_all_hash_choices(self, _button):
        dialog = Adw.AlertDialog(
            heading='Reset all remembered hash approval choices?',
            body='The next hash review for each app will start with the revoke checkbox unchecked.',
        )
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('reset', 'Reset All')
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('reset', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect('response::reset', lambda *_: self.apply_hash_choice_change(reset_all_app_hash_replacement_choices))
        dialog.present(self.window)

    def undo_hash_choices(self, _button):
        self.apply_hash_choice_change(undo_app_hash_replacement_choices_reset)

    def redo_hash_choices(self, _button):
        self.apply_hash_choice_change(redo_app_hash_replacement_choices_reset)

    def activate_hash_choice_shortcut(self, _widget, _arguments, button):
        return self.window.get_visible_dialog() is self and activate_shortcut_button(button)

    def apply_hash_choice_change(self, work):
        focus = self.window.get_focus()
        self.set_busy(True)
        set_feedback(self.hash_choice_feedback, '')

        def done(_result, error):
            self.set_busy(False)
            set_feedback(self.hash_choice_feedback, error, error=bool(error))
            if self.window.get_visible_dialog() is self and self.window.get_focus() is None:
                if focus is None or not focus.get_mapped() or not focus.grab_focus():
                    self.hash_identity_label.grab_focus()

        run_job(self.window, work, done)

    def set_busy(self, busy):
        self.hash_list.set_sensitive(not busy)
        self.set_can_close(not busy)
        if busy:
            self.watch_switch.set_sensitive(False)
            self.reset_hash_choice_button.set_sensitive(False)
            self.reset_all_hash_choices_button.set_sensitive(False)
            self.undo_hash_choices_button.set_sensitive(False)
            self.redo_hash_choices_button.set_sensitive(False)
        else:
            self.update_watch_switch()
            self.update_hash_choice()

    def change_watch(self, switch, _property):
        enabled = switch.get_active()
        self.set_busy(True)
        set_feedback(self.watch_feedback, 'Saving…')

        def done(path, error):
            if not error:
                self.watch_path = path
            self.set_busy(False)
            set_feedback(self.watch_feedback, error, error=bool(error))

        run_job(self.window, lambda: self.firewall.set_app_hash_watch(self.identifier, self.executable, enabled), done)

    def confirm_revocation(self, _button, digest):
        body = f'Executables with this hash will lose approval for {self.identifier} on future connection requests.'
        if len(self.hashes) == 1:
            body += ' This is the last approved hash for the app ID.'
        dialog = Adw.AlertDialog(heading='Revoke executable hash?', body=body, body_use_markup=False)
        details = wrap_label(digest, 'monospace')
        details.set_selectable(True)
        dialog.set_extra_child(details)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('revoke', 'Revoke Hash…')
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('revoke', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect('response::revoke', lambda *_: self.revoke_hash(digest))
        dialog.present(self.window)

    def revoke_hash(self, digest):
        self.set_busy(True)
        set_feedback(self.feedback, 'Authorizing…')

        def work():
            if self.firewall.revoke_app_hash(self.identifier, digest):
                return self.firewall.list_app_hashes(self.identifier, self.executable)
            return None

        def done(listing, error):
            self.set_busy(False)
            if error:
                set_feedback(self.feedback, error, error=True)
            elif listing is None:
                set_feedback(self.feedback, 'Authorization cancelled.')
            else:
                self.load_hashes(listing)
                self.window.toasts.add_toast(Adw.Toast.new('Executable hash revoked'))

        run_job(self.window, work, done)


def saved_rule_actions(window, rule):
    yield 'edit', 'Edit rule', window.edit_saved_rule
    caption = 'Enable rule' if rule.disabled else 'Disable rule'
    yield 'toggle', caption, window.toggle_saved_rule
    if rule.backend in RULE_PRIORITY_LIMITS and rule.action not in MONITOR_RULE_ACTIONS:
        yield 'priority', 'Change priority', window.change_saved_rule_priority


def add_rule_menu(row, rule, items):
    menu = Gio.Menu()
    actions = Gio.SimpleActionGroup()
    button = Gtk.MenuButton(child=symbolic_icon('view-more-symbolic'), valign=Gtk.Align.CENTER, menu_model=menu,
                            tooltip_text='Rule actions', css_classes=['flat'])
    button.update_property([Gtk.AccessibleProperty.LABEL], [f'Rule actions for {rule.target}'])
    control = button.weak_ref()

    def activate(_action, _value, callback):
        if anchor := control():
            callback(anchor, rule)

    for key, caption, callback in items:
        action = Gio.SimpleAction.new(key, None)
        action.connect('activate', activate, callback)
        actions.add_action(action)
        menu.append(caption, f'rule.{key}')
    button.insert_action_group('rule', actions)
    row.add_suffix(button)


def rule_priority_label(rule):
    if rule.blocklist or rule.action in MONITOR_RULE_ACTIONS:
        return ''
    if rule.backend == 'opensnitch':
        return 'High priority' if rule.priority else 'Normal priority'
    if rule.backend == 'firewalld':
        return f'Priority {rule.priority}'
    return 'Fixed order'


def recorded_matches_label(count):
    return '1 recorded match' if count == 1 else f'{count:,} recorded matches'


class RulePriorityDialog(Adw.AlertDialog):
    def __init__(self, rule):
        self.rule = rule
        opensnitch = rule.backend == 'opensnitch'
        note = ('High priority runs before Normal priority among Ask rules.' if rule.action == 'ask' else
                'High priority runs before Normal GTKSnitch rules in OpenSnitch.'
                if opensnitch else
                'Lower numbers run earlier in this firewalld policy. Enter -32768 to 32767. The default is 0.')
        super().__init__(heading='Change rule priority', body=f'{rule.target}\n\n{note}', body_use_markup=False)
        group = Adw.PreferencesGroup()
        if opensnitch:
            self.control = enum_row(group, 'Priority')
            options(self.control, ['Normal', 'High'])
            self.control.set_selected(rule.priority)
            self.control.connect('notify::selected', self.update_save)
        else:
            self.control = Adw.EntryRow(title='Priority number', input_purpose=Gtk.InputPurpose.NUMBER)
            self.control.set_text(str(rule.priority))
            group.add(self.control)
            self.control.connect('changed', self.update_save)
        self.set_extra_child(group)
        self.add_response('cancel', 'Cancel')
        self.add_response('save', 'Apply')
        self.set_close_response('cancel')
        self.set_default_response('save')
        self.set_response_appearance('save', Adw.ResponseAppearance.SUGGESTED)
        self.update_save()

    def selected_priority(self):
        if self.rule.backend == 'opensnitch':
            return self.control.get_selected()
        text = self.control.get_text().strip()
        digits = text.removeprefix('-')
        if len(text) > 6 or not digits.isascii() or not digits.isdecimal():
            return None
        value = int(text)
        return value if FIREWALLD_PRIORITY_MIN <= value <= FIREWALLD_PRIORITY_MAX else None

    def update_save(self, *_args):
        value = self.selected_priority()
        self.set_response_enabled('save', value is not None and value != self.rule.priority)


class ApplicableRulesView(Gtk.Box):
    def __init__(self, window, connection, *, recorded=False):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.window = window
        self.connection = connection
        self.recorded = recorded
        self.rendered = None
        self.append(wrap_label('Applicable rules', 'section-title'))
        self.evidence = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.append(self.evidence)
        self.summary = wrap_label(css='muted')
        self.append(self.summary)
        self.rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.rows.add_css_class('boxed-list')
        self.append(self.rows)

    def refresh(self, policy, matcher, error):
        report = applicable_rules(self.connection, policy, matcher=matcher, recorded=self.recorded)
        mode = policy.effective_mode(self.window.workspace.connection_mode)
        counts = {item.rule.id: policy.recorded_match_counts[item.rule.id] for item in report.matches
                  if item.rule.id in policy.recorded_match_counts}
        model = report, error, policy.profiles, policy.rule_groups, mode, counts
        if self.rendered == model:
            return
        self.rendered = model
        while child := self.evidence.get_first_child():
            self.evidence.remove(child)
        if report.evidence:
            evidence = report.evidence
            if report.reported_at is not None:
                evidence += f'\n{datetime.fromtimestamp(report.reported_at):%b %d, %H:%M:%S}'
            self.evidence.append(wrap_label(evidence, 'muted'))
        if report.reported_rule_id and all(item.rule.id != report.reported_rule_id for item in report.matches):
            link = Gtk.Button(label='View reported rule', halign=Gtk.Align.START)
            link.connect('clicked', lambda *_: self.window.show_firewall_rules(rule_id=report.reported_rule_id))
            self.evidence.append(link)
        self.evidence.set_visible(self.evidence.get_first_child() is not None)
        note = error or ('Current GTKSnitch rules, in precedence order within each firewall. '
                         'Only reported events confirm a verdict.' if report.matches
                         else 'No current GTKSnitch rules match this connection.')
        while child := self.rows.get_first_child():
            self.rows.remove(child)
        self.rows.set_visible(bool(report.matches))
        for match in report.matches:
            rule = match.rule
            status = match.status
            scope = policy.profiles.get(rule.profile, SHARED_RULE_LABEL)
            if rule.group:
                scope = f'{scope} · {policy.rule_groups[rule.group].name}'
            caption = f'Reported rule ID · {status}' if rule.id == report.reported_rule_id else status
            if priority := rule_priority_label(rule):
                caption += f' · {priority}'
            details = f'{rule.target}\n{rule.backend_label} · {scope}\n{caption}'
            if match.precedence_reason:
                details += f'\n{match.precedence_reason}'
            if match.reported_hostname:
                basis = 'Reported DNS name' if self.connection.port == 53 else 'Reported hostname'
                details += f'\n{basis} · {match.reported_hostname} · Connection hostname unverified'
            if count := counts.get(rule.id):
                details += f'\n{recorded_matches_label(count)}'
            row = Adw.ActionRow(title=rule.title, subtitle=details,
                                subtitle_lines=0 if match.precedence_reason or match.reported_hostname else 4,
                                use_markup=False)
            row.set_tooltip_text(details)
            if rule.blocklist:
                entries = icon_button('view-list-bullet-symbolic', 'Inspect blocklist entries')
                entries.add_css_class('flat')
                entries.connect('clicked', lambda control, saved, reported=report.reported_rule_id:
                                self.window.open_rule_blocklists(
                                    control, saved, self.connection if saved.id == reported else None), rule)
                row.add_suffix(entries)
            elif status != 'Expired':
                add_rule_menu(row, rule, (*saved_rule_actions(self.window, rule),
                                          ('remove', 'Remove rule', self.window.confirm_remove_inspected_rule)))
            self.rows.append(row)
        fallback = {'alert': 'Ask', 'silent-allow': 'Allow', 'silent-deny': 'Block'}.get(
            mode, 'Use the daemon default',
        )
        self.summary.set_label(f'{note}\nOpenSnitch default for unmatched outgoing connections · {fallback}')


class BlockReasonDialog(Adw.AlertDialog):
    def __init__(self, explanation, connection):
        super().__init__(heading='Why was this blocked?', body=explanation.summary, body_use_markup=False)
        details = [('Evidence', explanation.source), ('Application', connection.app), ('Destination', connection.endpoint)]
        if connection.observed_host:
            details.append(('OpenSnitch-reported name', connection.observed_host))
        if rule := explanation.rule:
            scope = rule.target if rule.executable else f'All apps → {rule.target}'
            title = 'Current saved rule' if explanation.reported_rule else 'Rule'
            details.extend(((title, rule.title), ('Applies to', scope), ('Firewall', rule.backend_label)))
            if rule.expires_at is not None:
                details.append(('Rule expiry', f'{datetime.fromtimestamp(rule.expires_at):%b %d, %H:%M:%S}'))
        elif explanation.reported_rule:
            details.append(('Reported rule', explanation.reported_rule))
        if explanation.reported_at is not None:
            details.append(('Reported at', f'{datetime.fromtimestamp(explanation.reported_at):%b %d, %H:%M:%S}'))
        group = Adw.PreferencesGroup()
        for title, value in details:
            row = Adw.ActionRow(title=title, subtitle=value, use_markup=False, subtitle_lines=2)
            row.set_tooltip_text(value)
            group.add(row)
        self.set_extra_child(group)
        self.add_response('close', 'Close')
        self.set_close_response('close')
        self.set_default_response('close')
        if explanation.saved_rule_id:
            self.add_response('view-rule', 'View rule')
            self.set_response_appearance('view-rule', Adw.ResponseAppearance.SUGGESTED)
        if explanation.rule is not None and explanation.rule.blocklist:
            self.add_response('view-blocklist', 'View blocklist entry')


class RuleInsightsDialog(Adw.Dialog):
    def __init__(self, policy, coverage, stale, undo, manager):
        super().__init__(title='Rule Insights', content_width=540, content_height=520)
        self.manager = manager
        content = content_box()
        self.feedback = wrap_label()
        self.feedback.set_visible(False)
        self.findings = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        content.append(self.feedback)
        content.append(self.findings)
        self.undo_button = Gtk.Button(label='Undo Last Removal', tooltip_text='Undo the latest removal (Ctrl+Z)')
        self.undo_button.connect('clicked', self.confirm_undo)
        self.undo_hint_row = shortcut_hint_row(self.undo_button, ('Ctrl', 'Z'))
        self.history_button = Gtk.Button(label='Removal History')
        self.history_button.connect('clicked', self.show_removal_history)
        actions = Adw.WrapBox(child_spacing=6, line_spacing=4)
        actions.append(self.history_button)
        actions.append(self.undo_hint_row)
        add_undo_redo_shortcuts(self, self.activate_undo_shortcut, self.undo_button)
        self.set_undo(undo)
        self.render(policy, coverage, stale)
        dialog_layout(self, content, actions)

    def activate_undo_shortcut(self, _widget, _arguments, control):
        return self.manager.window.get_visible_dialog() is self and activate_shortcut_button(control)

    def render(self, policy, coverage, stale):
        while child := self.findings.get_first_child():
            self.findings.remove(child)
        coverage_group = Adw.PreferencesGroup(
            title='Covered rules',
            description='Another GTKSnitch rule takes precedence for the whole scope when both rules are active.',
        )
        redundant = tuple(entry for entry in coverage if not entry.overridden)
        if redundant:
            remove_all = Gtk.Button(label='Remove All Redundant Rules…', valign=Gtk.Align.CENTER)
            remove_all.connect('clicked', self.confirm_bulk_removal, redundant)
            coverage_group.set_header_suffix(remove_all)
        for entry in coverage:
            cover = entry.covering_rule
            verdict = 'Overrides this rule' if entry.overridden else 'Applies the same action'
            detail = f'{verdict} · {cover.title}\n{cover.target}'
            row = self.add_rule_row(coverage_group, policy, entry.rule, detail)
            row.add_suffix(self.rule_button('go-jump-symbolic', 'View covering rule', cover))
            if not entry.overridden:
                self.add_remove_button(row, 'Remove redundant rule', self.confirm_removal, entry)
        self.findings.append(coverage_group)
        if not coverage:
            self.findings.append(wrap_label('No covered rules found among the scopes and backends checked.', 'muted'))

        stale_group = Adw.PreferencesGroup(
            title='Stale rules',
            description=f'Permanent OpenSnitch rules whose last recorded match was at least {STALE_DAYS} days ago.',
        )
        if stale:
            remove_all_stale = Gtk.Button(label='Remove All Stale Rules…', valign=Gtk.Align.CENTER)
            remove_all_stale.connect('clicked', self.confirm_bulk_stale_removal, stale)
            stale_group.set_header_suffix(remove_all_stale)
        for entry in stale:
            when = datetime.fromtimestamp(entry.last_match).strftime('%b %d, %Y · %H:%M')
            row = self.add_rule_row(stale_group, policy, entry.rule, f'Last recorded match · {when}')
            self.add_remove_button(row, 'Remove stale rule', self.confirm_stale_removal, entry)
        self.findings.append(stale_group)
        if not stale:
            self.findings.append(wrap_label('No stale rules found in the recorded match history.', 'muted'))

    def add_rule_row(self, group, policy, rule, detail):
        scope = policy.profiles.get(rule.profile, SHARED_RULE_LABEL)
        subtitle = f'{rule.title} · {rule.backend_label} · {scope}\n{detail}'
        row = Adw.ActionRow(title=rule.target, subtitle=subtitle, use_markup=False, title_lines=2, subtitle_lines=4)
        row.set_tooltip_text(f'{rule.target}\n{subtitle}')
        view = self.rule_button('go-next-symbolic', 'View rule', rule)
        row.add_suffix(view)
        row.set_activatable_widget(view)
        group.add(row)
        return row

    def add_remove_button(self, row, caption, callback, entry):
        remove = Gtk.Button(icon_name='user-trash-symbolic', valign=Gtk.Align.CENTER, tooltip_text=caption)
        remove.add_css_class('flat')
        remove.update_property([Gtk.AccessibleProperty.LABEL], [f'{caption} for {entry.rule.target}'])
        remove.connect('clicked', callback, entry)
        row.add_suffix(remove)

    def rule_button(self, icon, caption, rule):
        button = Gtk.Button(icon_name=icon, tooltip_text=caption, valign=Gtk.Align.CENTER)
        button.add_css_class('flat')
        button.update_property([Gtk.AccessibleProperty.LABEL], [caption])

        def activate(_button):
            self.close()
            self.manager.window.show_firewall_rules(rule_id=rule.id)

        button.connect('clicked', activate)
        return button

    def confirm_removal(self, _button, entry):
        self.confirm_rule_removal(
            'Remove redundant rule?',
            f'{entry.rule.target}\n\nThe covering rule for {entry.covering_rule.target} will stay in place.',
            lambda: self.manager.firewall.remove_redundant_rule(entry.rule, entry.covering_rule),
            'Redundant rule removed.',
        )

    def confirm_stale_removal(self, _button, entry):
        self.confirm_rule_removal(
            'Remove stale rule?',
            f'{entry.rule.target}\n\nRemoving this rule can change how future connections are handled.',
            lambda: self.manager.firewall.remove_stale_rule(entry.rule, entry.last_match),
            'Stale rule removed.',
        )

    def confirm_bulk_stale_removal(self, _button, entries):
        count = len(entries)
        count_label = f'{count} stale rule' if count == 1 else f'{count} stale rules'
        signature = stale_signature(entries)
        self.confirm_rule_removal(
            'Remove all stale rules?',
            f'GTKSnitch will recheck the {count_label} listed in Insights. '
            'Removing these rules can change how future connections are handled.',
            lambda: self.manager.firewall.remove_all_stale_rules(signature),
            f'Removed {count_label}.',
        )

    def confirm_bulk_removal(self, _button, entries):
        count = len(entries)
        count_label = f'{count} redundant rule' if count == 1 else f'{count} redundant rules'
        signature = redundancy_signature(entries)
        self.confirm_rule_removal(
            'Remove all redundant rules?',
            f'GTKSnitch will recheck {count_label} before removing them. Covering rules will stay in place.',
            lambda: self.manager.firewall.remove_all_redundant_rules(signature),
            f'Removed {count_label}.',
        )

    def set_undo(self, undo):
        self.undo = undo
        batches = undo.get('batches', 1 if undo['count'] else 0)
        self.undo_button.set_label(f'Undo Last Removal ({batches})' if batches > 1 else 'Undo Last Removal')
        self.undo_hint_row.set_visible(bool(undo['count']))
        self.undo_button.set_sensitive(True)
        self.history_button.set_visible(bool(undo.get('history')))
        self.history_button.set_sensitive(True)
        if 'history' in undo:
            window = self.manager.window
            workspace = window.workspace
            selections = workspace.removal_history_selected
            remaining = {}
            for entry in undo['history']:
                batch = entry['id']
                available = {rule.get('id') for rule in entry['rules']}
                checked = tuple(identifier for identifier in selections.get(batch, ()) if identifier in available)
                if checked:
                    remaining[batch] = checked
            if selections != remaining:
                workspace.removal_history_selected = remaining
                window.queue_workspace_save()

    def show_removal_history(self, _button):
        dialog = Adw.Dialog(title='Removal History', content_width=680, content_height=550)
        window = self.manager.window
        workspace = window.workspace
        saved = workspace.removal_history_filters
        search = Gtk.SearchEntry(placeholder_text='Search removal history', hexpand=True)
        search.set_text(saved.query)
        search.update_property([Gtk.AccessibleProperty.LABEL], ['Search removal history'])
        filters = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=8,
                          margin_start=16, margin_end=16)
        search_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6, hexpand=True)
        search_row.append(search)

        def options_menu(label, description):
            controls = content_box(spacing=8)
            popover = Gtk.Popover(child=controls)
            return Gtk.MenuButton(label=label, tooltip_text=description, popover=popover), controls

        filter_menu, filter_controls = options_menu('Filters', 'Filter removals by date')
        view_menu, view_controls = options_menu('View', 'Sort or expand removal batches and reset the view')
        selection_menu, selection_controls = options_menu('Selection', 'Select or clear removal batches')
        search_row.append(filter_menu)
        search_row.append(view_menu)
        filters.append(search_row)
        clear_filters = Gtk.Button(label=CLEAR_FILTERS, sensitive=False)
        reset_view = Gtk.Button(label='Reset View Settings')
        reset_view.set_tooltip_text('Reset filters, sorting, expanded batches, and scroll positions in both views')
        undo_view_reset = Gtk.Button(label='Undo View Reset')
        undo_view_reset.set_tooltip_text('Restore the previous view settings (Ctrl+Z)')
        redo_view_reset = Gtk.Button(label='Redo View Reset')
        redo_view_reset.set_tooltip_text('Reapply the default settings for both views (Ctrl+Y or Ctrl+Shift+Z)')
        shortcut_keycaps = {}

        def shortcut_button(control, *keys):
            button, caps = make_shortcut_button(control, *keys)
            shortcut_keycaps[button] = caps
            return button

        undo_hint = shortcut_button(undo_view_reset, 'Ctrl', 'Z')
        redo_y_hint = shortcut_button(redo_view_reset, 'Ctrl', 'Y')
        redo_z_hint = shortcut_button(redo_view_reset, 'Ctrl', 'Shift', 'Z')
        redo_hint = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        redo_hint.append(redo_y_hint)
        redo_hint.append(Gtk.Label(label='or', css_classes=['caption', 'dim-label']))
        redo_hint.append(redo_z_hint)
        reset_history_actions = Adw.WrapBox(child_spacing=6, line_spacing=4)
        for control, hint in ((undo_view_reset, undo_hint), (redo_view_reset, redo_hint)):
            reset_history_actions.append(control)
            reset_history_actions.append(hint)

        def update_view_reset_buttons():
            can_undo = workspace.removal_history_view_undo is not None
            can_redo = not can_undo and workspace.removal_history_view_redo
            undo_view_reset.set_visible(can_undo)
            undo_hint.set_visible(can_undo)
            redo_view_reset.set_visible(can_redo)
            redo_hint.set_visible(can_redo)
            reset_history_actions.set_visible(can_undo or can_redo)

        update_view_reset_buttons()
        clear_selections = Gtk.Button(label='Clear Selections', sensitive=bool(workspace.removal_history_selected))
        clear_hidden = Gtk.Button(label='Clear Hidden Selections', sensitive=False)
        dates = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6, hexpand=True)
        filter_controls.append(Gtk.Label(label='Removal date', xalign=0, css_classes=['heading']))
        filter_controls.append(dates)
        filter_controls.append(clear_filters)
        show_selected = Gtk.ToggleButton(label='Selected only', sensitive=False)
        show_selected.set_tooltip_text('Review all checked rules, including those hidden by the search or dates.')
        restore_checked = Gtk.Button(label='Restore Selected Rules', sensitive=False)
        restore_checked.add_css_class('suggested-action')
        footer_bar = Gtk.ActionBar()
        footer_bar.pack_start(selection_menu)
        footer_bar.pack_end(restore_checked)
        select_all_batches = Gtk.CheckButton(label='Select All Batches', halign=Gtk.Align.START)
        select_all_batches.set_tooltip_text('Includes rules hidden by filters')
        select_matching_batches = Gtk.CheckButton(label='Select Matching Batches', halign=Gtk.Align.START)
        select_matching_batches.set_tooltip_text('Checks matching batches and clears hidden selections')
        matching_summary = Gtk.Label(hexpand=True, xalign=0, wrap=True)
        matching_summary.add_css_class('dim-label')
        matching_summary.set_tooltip_text('Hidden selections are checked rules in batches outside the current filters.')
        for control in (select_all_batches, select_matching_batches, clear_selections, clear_hidden):
            selection_controls.append(control)
        summary = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        summary.append(matching_summary)
        summary.append(show_selected)
        filters.append(summary)
        filters.append(reset_history_actions)

        def sort_preference():
            return 'removal_history_selected_sort' if show_selected.get_active() else 'removal_history_all_sort'

        def active_sort():
            return getattr(workspace, sort_preference())

        sort_modes = tuple(REMOVAL_HISTORY_SORTS)
        newest_index = sort_modes.index('newest')
        sort_control = Gtk.DropDown.new_from_strings(list(REMOVAL_HISTORY_SORTS.values()))
        sort_control.set_selected(sort_modes.index(active_sort()))
        reset_sort = Gtk.Button(label='Reset Sort')
        reset_sort.set_tooltip_text('Sort the current view by newest first')
        reset_both_sorts = Gtk.Button(label='Reset Both Sorts')
        reset_both_sorts.set_tooltip_text('Sort All Rules and Selected Rules by newest first')

        def update_sort_reset_buttons():
            reset_sort.set_sensitive(active_sort() != 'newest')
            reset_both_sorts.set_sensitive(
                workspace.removal_history_all_sort != 'newest' or workspace.removal_history_selected_sort != 'newest')

        update_sort_reset_buttons()
        sort_label = Gtk.Label(label='Sort by')
        sort_control.update_property([Gtk.AccessibleProperty.LABEL], ['Sort removal batches'])
        sort_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        sort_row.append(sort_label)
        sort_row.append(sort_control)
        view_controls.append(sort_row)
        for control in (reset_sort, reset_both_sorts, reset_view):
            view_controls.append(control)
        bounds = {'From': saved.start, 'To': saved.end}
        content = content_box()
        group = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        group.add_css_class('boxed-list')

        def sort_key(row):
            identifier, recorded, rule_count, index = row.history_order
            mode = active_sort()
            # Entries from older versions lack timestamps. Break ties using the original history order.
            timestamp = recorded if recorded is not None else 0
            newest = (recorded is None, -timestamp, index)
            if mode == 'newest':
                return newest
            if mode == 'oldest':
                return recorded is None, timestamp, index
            if show_selected.get_active():
                rule_count = len(workspace.removal_history_selected.get(identifier, ()))
            return (-rule_count if mode == 'most-rules' else rule_count), *newest

        def compare_batches(left, right):
            left_key, right_key = sort_key(left), sort_key(right)
            return (left_key > right_key) - (left_key < right_key)

        group.set_sort_func(compare_batches)
        history = self.undo['history']
        selectable_count = sum(entry['count'] for entry in history if all('id' in rule for rule in entry['rules']))
        batch_ids = {entry['id'] for entry in history}
        all_expanded = set(workspace.removal_history_expanded) & batch_ids
        selected_collapsed = set(workspace.removal_history_selected_collapsed) & batch_ids
        expand_all = Gtk.Button(label='Expand All', sensitive=False)
        collapse_all = Gtk.Button(label='Collapse All', sensitive=False)
        expansion_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        expansion_actions.add_css_class('linked')
        expansion_actions.append(expand_all)
        expansion_actions.append(collapse_all)
        view_controls.append(expansion_actions)
        rows = []
        changing_expansion = False

        def save_expansion(reviewing):
            preference = 'removal_history_selected_collapsed' if reviewing else 'removal_history_expanded'
            identifiers = tuple(sorted(selected_collapsed if reviewing else all_expanded))
            if identifiers != getattr(workspace, preference):
                setattr(workspace, preference, identifiers)
                window.queue_workspace_save()

        def update_expansion_buttons():
            visible_states = {row.get_expanded() for _, row, *_ in rows if row.get_visible()}
            expand_all.set_sensitive(False in visible_states)
            collapse_all.set_sensitive(True in visible_states)

        def remember_expansion(row, _property, identifier):
            reviewing = show_selected.get_active()
            overrides = selected_collapsed if reviewing else all_expanded
            # Selected batches start expanded. Each view stores exceptions to its default.
            overridden = row.get_expanded() != reviewing
            if overridden == (identifier in overrides):
                return
            if overridden:
                overrides.add(identifier)
            else:
                overrides.discard(identifier)
            if not changing_expansion:
                save_expansion(reviewing)
                update_expansion_buttons()

        def set_visible_expansion(expanded):
            nonlocal changing_expansion
            changing_expansion = True
            for _, row, *_ in rows:
                if row.get_visible():
                    row.set_expanded(expanded)
            changing_expansion = False
            save_expansion(show_selected.get_active())
            update_expansion_buttons()

        save_expansion(False)
        save_expansion(True)
        batch_selection_controls = {}
        syncing_all = False

        def update_selection_summary(*, resort=False):
            nonlocal syncing_all
            if syncing_all:
                return
            selections = workspace.removal_history_selected
            count = sum(len(rules) for rules in selections.values())
            reviewing = show_selected.get_active()
            matching_batches = matching_rules = matching_selectable = matching_selected = 0
            for identifier, row, rule_text, _, show_checked in rows:
                checked_count = len(selections.get(identifier, ()))
                if reviewing:
                    row.set_visible(checked_count > 0)
                    if checked_count:
                        show_checked(checked_count)
                if not row.get_visible():
                    continue
                rule_count = checked_count if reviewing else len(rule_text)
                matching_batches += 1
                matching_rules += rule_count
                if identifier in batch_selection_controls:
                    matching_selectable += rule_count
                    matching_selected += checked_count
            batch_name = 'batch' if matching_batches == 1 else 'batches'
            rule_label = '1 rule' if matching_rules == 1 else f'{matching_rules} rules'
            hidden_selected = count - matching_selected
            if reviewing:
                selected_label = '1 selected rule' if count == 1 else f'{count} selected rules'
                matching_summary.set_text(f'{matching_batches} {batch_name} · {selected_label}')
                if resort or active_sort() in ('most-rules', 'fewest-rules'):
                    group.invalidate_sort()
                group.set_visible(matching_batches > 0)
                empty.set_text('No rules selected.')
                empty.set_visible(matching_batches == 0)
            else:
                summary_parts = [f'{matching_batches} {batch_name}', rule_label]
                if count:
                    summary_parts.append(f'{matching_selected} selected')
                if hidden_selected:
                    summary_parts.append(f'{hidden_selected} hidden')
                matching_summary.set_text(' · '.join(summary_parts))
            only_matching = matching_selectable > 0 and count == matching_selectable == matching_selected
            syncing_all = True
            select_all_batches.set_sensitive(selectable_count > 0 and not reviewing)
            select_all_batches.set_active(selectable_count > 0 and count == selectable_count)
            select_all_batches.set_inconsistent(0 < count < selectable_count)
            select_matching_batches.set_sensitive(matching_selectable > 0 and not reviewing)
            select_matching_batches.set_active(only_matching)
            select_matching_batches.set_inconsistent(matching_selectable > 0 and count > 0 and not only_matching)
            syncing_all = False
            show_selected.set_sensitive(count > 0 or reviewing)
            clear_selections.set_sensitive(count > 0)
            clear_hidden.set_sensitive(hidden_selected > 0 and not reviewing)
            restore_checked.set_sensitive(count > 0)
            restore_checked.set_label(f'Restore Selected Rules ({count})' if count else 'Restore Selected Rules')
            update_expansion_buttons()

        for index, entry in enumerate(history):
            row, set_checked, show_checked = self.removal_history_row(dialog, entry, update_selection_summary)
            if set_checked is not None:
                batch_selection_controls[entry['id']] = (row, set_checked)
            row.set_expanded(entry['id'] in all_expanded)
            row.connect('notify::expanded', remember_expansion, entry['id'])
            rule_text = tuple(f'{rule["target"]} {rule["action"]} {rule["profile"]}'.casefold()
                              for rule in entry['rules'])
            recorded = entry['removed_at']
            row.history_order = (entry['id'], recorded, entry['count'], index)
            removed_on = datetime.fromtimestamp(recorded).date() if recorded is not None else None
            rows.append((entry['id'], row, rule_text, removed_on, show_checked))
            group.append(row)
        empty = wrap_label('No removals match your search.', 'muted')
        empty.set_visible(False)
        content.append(group)
        content.append(empty)

        def filter_history():
            if show_selected.get_active():
                return
            terms = search.get_text().casefold().split()
            start, end = bounds['From'], bounds['To']
            date_filter = start is not None or end is not None
            clear_filters.set_sensitive(bool(search.get_text()) or date_filter)
            reversed_range = start is not None and end is not None and start > end
            found = False
            for _, row, rule_text, removed_on, _ in rows:
                matches_date = not date_filter or (removed_on is not None
                               and (start is None or start <= removed_on) and (end is None or removed_on <= end))
                matches = matches_date and (not terms or any(all(term in text for term in terms) for text in rule_text))
                row.set_visible(matches)
                found |= matches
            group.set_visible(found)
            if reversed_range:
                empty.set_text('The From date must be on or before the To date.')
            else:
                empty.set_text('No removals match your filters.' if date_filter else 'No removals match your search.')
            empty.set_visible(not found)
            update_selection_summary()

        def apply_history_view():
            reviewing = show_selected.get_active()
            queue_scroll_restore()
            # Apply the expansion state while the rows are unmapped so the scroll range is ready at once.
            group.set_visible(False)
            sort_control.set_selected(sort_modes.index(active_sort()))
            if workspace.removal_history_selected_only != reviewing:
                workspace.removal_history_selected_only = reviewing
                window.queue_workspace_save()
            search.set_sensitive(not reviewing)
            filter_menu.set_sensitive(not reviewing)
            selections = workspace.removal_history_selected
            for identifier, row, _, _, show_checked in rows:
                if not reviewing:
                    show_checked()
                    row.set_expanded(identifier in all_expanded)
                elif identifier in selections:
                    row.set_expanded(identifier not in selected_collapsed)
            if reviewing:
                update_selection_summary(resort=True)
            else:
                group.invalidate_sort()
                filter_history()

        def change_sort(control, _property):
            mode = sort_modes[control.get_selected()]
            if mode != active_sort():
                setattr(workspace, sort_preference(), mode)
                window.queue_workspace_save()
                group.invalidate_sort()
            update_sort_reset_buttons()

        def reset_all_sorts():
            workspace.removal_history_all_sort = 'newest'
            workspace.removal_history_selected_sort = 'newest'
            sort_control.set_selected(newest_index)
            window.queue_workspace_save()
            group.invalidate_sort()
            update_sort_reset_buttons()

        def save_filters():
            new_filters = RemovalHistoryFilters(search.get_text(), bounds['From'], bounds['To'])
            if new_filters != workspace.removal_history_filters:
                workspace.removal_history_filters = new_filters
                window.queue_workspace_save()

        def set_bound(caption, value):
            bounds[caption] = value
            save_filters()
            filter_history()

        def search_changed(_entry):
            save_filters()
            filter_history()

        show_dates = {}
        for caption, value in bounds.items():
            control, show_date = self.removal_date_button(caption, value, set_bound)
            dates.append(control)
            show_dates[caption] = show_date

        def reset_filters():
            filter_menu.popdown()
            search.set_text('')
            for caption, show_date in show_dates.items():
                if bounds[caption] is not None:
                    show_date(None)
                    set_bound(caption, None)
            search.grab_focus()

        default_view = read_removal_history_view({})

        def history_focus():
            for button in (undo_view_reset, redo_view_reset):
                if button.get_visible():
                    return button
            return show_selected if show_selected.get_active() else search

        def apply_view_settings(settings):
            cancel_view_shortcut()
            queue_scroll_restore()
            for name, value in settings.items():
                setattr(workspace, name, value)
            all_expanded.clear()
            all_expanded.update(workspace.removal_history_expanded)
            all_expanded.intersection_update(batch_ids)
            selected_collapsed.clear()
            selected_collapsed.update(workspace.removal_history_selected_collapsed)
            selected_collapsed.intersection_update(batch_ids)
            save_expansion(False)
            save_expansion(True)
            restored_filters = workspace.removal_history_filters
            search.handler_block(search_handler)
            search.set_text(restored_filters.query)
            search.handler_unblock(search_handler)
            bounds.update(From=restored_filters.start, To=restored_filters.end)
            for caption, show_date in show_dates.items():
                show_date(bounds[caption])
            reviewing = workspace.removal_history_selected_only
            if show_selected.get_active() == reviewing:
                apply_history_view()
            else:
                show_selected.set_active(reviewing)
            update_sort_reset_buttons()
            window.queue_workspace_save()
            history_focus().grab_focus()

        def reset_view_settings(_button):
            view_menu.popdown()
            previous_settings = {name: getattr(workspace, name) for name in default_view}
            already_default = previous_settings == default_view
            if already_default and not workspace.removal_history_view_redo:
                return
            workspace.removal_history_view_undo = None if already_default else previous_settings
            workspace.removal_history_view_redo = False
            update_view_reset_buttons()
            apply_view_settings(default_view)
            adjustment.set_value(0)

        def undo_view_settings(_button):
            undo_settings = workspace.removal_history_view_undo
            if undo_settings is None:
                return
            workspace.removal_history_view_undo = None
            workspace.removal_history_view_redo = True
            update_view_reset_buttons()
            apply_view_settings(undo_settings)

        def set_all_selections(active, *, matching_only=False):
            nonlocal syncing_all
            if syncing_all:
                return
            syncing_all = True
            for row, set_checked in batch_selection_controls.values():
                set_checked(active and (not matching_only or row.get_visible()))
            if not active and workspace.removal_history_selected:
                workspace.removal_history_selected.clear()
                window.queue_workspace_save()
            syncing_all = False
            update_selection_summary()

        def clear_hidden_selections(_button):
            nonlocal syncing_all
            syncing_all = True
            for row, set_checked in batch_selection_controls.values():
                if not row.get_visible():
                    set_checked(False)
            syncing_all = False
            update_selection_summary()

        def confirm_checked_restore(_button):
            selections = workspace.removal_history_selected
            requests = tuple((entry['token'], entry['id'], selections[entry['id']])
                             for entry in history if entry['id'] in selections)
            hidden = sum(len(selections.get(identifier, ())) for identifier, row, *_ in rows if not row.get_visible())
            if requests:
                self.confirm_history_restore(dialog, requests, hidden)

        scroll = dialog_layout(dialog, content, top=filters)
        dialog.get_child().add_bottom_bar(footer_bar)
        adjustment = scroll.get_vadjustment()
        restoring_scroll = True

        def scroll_preference():
            return 'removal_history_selected_scroll' if show_selected.get_active() else 'removal_history_all_scroll'

        def remember_scroll(adjustment):
            if restoring_scroll or not scroll.get_mapped():
                return
            preference = scroll_preference()
            position = adjustment.get_value()
            if position != getattr(workspace, preference):
                setattr(workspace, preference, position)
                window.queue_workspace_save()

        def restore_scroll():
            nonlocal restoring_scroll
            adjustment.set_value(getattr(workspace, scroll_preference()))
            restoring_scroll = False
            return GLib.SOURCE_REMOVE

        def restore_after_layout(_scroll, _clock):
            # The tick precedes layout. Apply the offset after GTK updates the scroll range.
            GLib.idle_add(restore_scroll)
            return GLib.SOURCE_REMOVE

        def queue_scroll_restore():
            nonlocal restoring_scroll
            if not restoring_scroll:
                restoring_scroll = True
                scroll.add_tick_callback(restore_after_layout)

        def restore_initial_scroll(adjustment):
            if adjustment.get_page_size() > 0:
                adjustment.disconnect(restore_handler)
                restore_scroll()

        restore_handler = adjustment.connect('changed', restore_initial_scroll)
        adjustment.connect('value-changed', remember_scroll)
        expand_all.connect('clicked', lambda *_: set_visible_expansion(True))
        collapse_all.connect('clicked', lambda *_: set_visible_expansion(False))
        sort_control.connect('notify::selected', change_sort)
        reset_sort.connect('clicked', lambda *_: sort_control.set_selected(newest_index))
        reset_both_sorts.connect('clicked', lambda *_: reset_all_sorts())
        select_all_batches.connect('toggled', lambda button: set_all_selections(button.get_active()))
        select_matching_batches.connect('toggled', lambda button: set_all_selections(
            button.get_active(), matching_only=True))
        show_selected.connect('toggled', lambda *_: apply_history_view())
        clear_selections.connect('clicked', lambda *_: set_all_selections(False))
        clear_hidden.connect('clicked', clear_hidden_selections)
        restore_checked.connect('clicked', confirm_checked_restore)
        clear_filters.connect('clicked', lambda *_: reset_filters())
        reset_view.connect('clicked', reset_view_settings)
        undo_view_reset.connect('clicked', undo_view_settings)
        redo_view_reset.connect('clicked', reset_view_settings)
        shortcuts = Gtk.ShortcutController(propagation_phase=Gtk.PropagationPhase.CAPTURE)
        held_shortcut = None
        keycap_release_source = 0
        pressed_shortcut_keys = set()
        ctrl_mask = Gdk.ModifierType.CONTROL_MASK
        shift_mask = Gdk.ModifierType.SHIFT_MASK
        modifier_keys = {
            Gdk.KEY_Control_L: ctrl_mask, Gdk.KEY_Control_R: ctrl_mask,
            Gdk.KEY_Shift_L: shift_mask, Gdk.KEY_Shift_R: shift_mask,
        }

        def popup_open():
            return any(menu.get_popover().get_mapped() for menu in (filter_menu, view_menu, selection_menu))

        def click_view_shortcut(hint, button):
            nonlocal keycap_release_source
            if keycap_release_source or not hint.get_mapped() or popup_open():
                return

            def finish_release():
                nonlocal keycap_release_source
                keycap_release_source = 0
                if hint.get_mapped() and not popup_open():
                    button.emit('clicked')
                return GLib.SOURCE_REMOVE

            if motion_enabled(hint.get_settings()):
                # Let the 110 ms CSS release transition finish before swapping the controls.
                keycap_release_source = GLib.timeout_add(125, finish_release)
            else:
                finish_release()

        def update_shortcut_keycaps(state=0):
            modifier_down = {'Ctrl': bool(state & ctrl_mask), 'Shift': bool(state & shift_mask)}
            active_hint, active_keycode, _ = held_shortcut or (None, None, False)
            letter_down = active_keycode in pressed_shortcut_keys
            editing = isinstance(dialog.get_focus(), Gtk.Editable) or popup_open()
            for hint, caps in shortcut_keycaps.items():
                matches = (hint is active_hint if active_hint is not None else
                           not modifier_down['Shift'] or 'Shift' in caps)
                show_press = not keycap_release_source and not editing and hint.get_mapped() and matches
                for key, cap in caps.items():
                    if show_press and modifier_down.get(key, hint is active_hint and letter_down):
                        cap.add_css_class('shortcut-held')
                    else:
                        cap.remove_css_class('shortcut-held')

        def cancel_view_shortcut():
            nonlocal held_shortcut, keycap_release_source
            if keycap_release_source:
                GLib.source_remove(keycap_release_source)
                keycap_release_source = 0
            held_shortcut = None
            update_shortcut_keycaps()

        def clear_view_shortcut_keys(*_):
            pressed_shortcut_keys.clear()
            cancel_view_shortcut()

        def view_shortcut_focus_left(controller):
            cancel_view_shortcut()

            def clear_released_keys():
                # Undo and Redo swap focus between buttons in the same dialog.
                if not controller.contains_focus():
                    pressed_shortcut_keys.clear()
                return GLib.SOURCE_REMOVE

            GLib.idle_add(clear_released_keys)

        def hold_view_shortcut(_widget, _arguments, binding):
            nonlocal held_shortcut
            hint, needs_shift = binding
            if (isinstance(dialog.get_focus(), Gtk.Editable) or popup_open()
                    or not hint.get_mapped() or not hint.is_sensitive()):
                return False
            event = shortcuts.get_current_event()
            if not isinstance(event, Gdk.KeyEvent):
                return False
            keycode = event.get_keycode()
            if held_shortcut is None and not keycap_release_source and keycode not in pressed_shortcut_keys:
                held_shortcut = (hint, keycode, needs_shift)
            pressed_shortcut_keys.add(keycode)
            update_shortcut_keycaps(event.get_modifier_state())
            return True

        def press_view_shortcut_key(_controller, keyval, keycode, state):
            modifier = modifier_keys.get(keyval, 0)
            if held_shortcut is not None and keycode == held_shortcut[1]:
                pressed_shortcut_keys.add(keycode)
            if modifier or keycode in pressed_shortcut_keys:
                update_shortcut_keycaps(state | modifier)
            return keycode in pressed_shortcut_keys

        def release_view_shortcut(_controller, keyval, keycode, state):
            pressed_shortcut_keys.discard(keycode)
            state &= ~modifier_keys.get(keyval, 0)
            if held_shortcut is not None:
                hint, held_keycode, needs_shift = held_shortcut
                required_modifiers = ctrl_mask | shift_mask if needs_shift else ctrl_mask
                if held_keycode not in pressed_shortcut_keys and not (state & required_modifiers):
                    cancel_view_shortcut()
                    if hint.get_mapped() and hint.is_sensitive() and not isinstance(dialog.get_focus(), Gtk.Editable):
                        hint.emit('clicked')
                    return
            update_shortcut_keycaps(state)

        undo_view_reset.update_property([Gtk.AccessibleProperty.KEY_SHORTCUTS], ['Control+Z'])
        redo_view_reset.update_property([Gtk.AccessibleProperty.KEY_SHORTCUTS], ['Control+Shift+Z Control+Y'])
        for trigger, button, hint, needs_shift in (
            ('<Control>z', undo_view_reset, undo_hint, False),
            ('<Control>y', redo_view_reset, redo_y_hint, False),
            ('<Control><Shift>z', redo_view_reset, redo_z_hint, True),
        ):
            hint.connect('clicked', click_view_shortcut, button)
            shortcuts.add_shortcut(Gtk.Shortcut.new(
                Gtk.ShortcutTrigger.parse_string(trigger),
                Gtk.CallbackAction.new(hold_view_shortcut, (hint, needs_shift))))
        dialog.add_controller(shortcuts)
        shortcut_keys = Gtk.EventControllerKey(propagation_phase=Gtk.PropagationPhase.CAPTURE)
        shortcut_keys.connect('key-pressed', press_view_shortcut_key)
        shortcut_keys.connect('key-released', release_view_shortcut)
        dialog.add_controller(shortcut_keys)
        shortcut_focus = Gtk.EventControllerFocus()
        shortcut_focus.connect('leave', view_shortcut_focus_left)
        dialog.add_controller(shortcut_focus)
        dialog.connect('unmap', clear_view_shortcut_keys)
        search_handler = search.connect('changed', search_changed)
        if workspace.removal_history_selected_only:
            show_selected.set_active(True)
        else:
            filter_history()
        dialog.set_focus(history_focus())
        dialog.present(window)

    def confirm_history_restore(self, dialog, selections, hidden):
        count = sum(len(identifiers) for _, _, identifiers in selections)
        count_label = f'{count} rule' if count == 1 else f'{count} rules'
        batches = len(selections)
        batch_label = f'{batches} removal batch' if batches == 1 else f'{batches} removal batches'
        hidden_note = f'\n\nHidden by the current filters · {hidden} selected' if hidden else ''
        dialog.close()
        self.confirm_rule_removal(
            'Restore checked rules?',
            f'Restore {count_label} from {batch_label}. Temporary rules keep their original expiry.{hidden_note}',
            lambda: self.manager.firewall.restore_insights_selections(selections),
            f'Restored {count_label}.',
            restoring=True,
        )

    @staticmethod
    def removal_date_button(caption, initial, set_bound):
        button = Gtk.MenuButton()
        calendar = Gtk.Calendar()
        content = content_box()
        content.append(calendar)
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6, halign=Gtk.Align.END)
        clear = Gtk.Button(label='Clear')
        apply_date = Gtk.Button(label='Apply')
        apply_date.add_css_class('suggested-action')
        actions.append(clear)
        actions.append(apply_date)
        content.append(actions)
        button.set_popover(Gtk.Popover(child=content))

        def reflect(value):
            if value is not None:
                calendar.set_day(1)
                calendar.set_year(value.year)
                calendar.set_month(value.month - 1)
                calendar.set_day(value.day)
            label = value.strftime('%b %d, %Y') if value is not None else 'Any date'
            button.set_label(f'{caption} · {label}')
            clear.set_sensitive(value is not None)

        def commit(value):
            reflect(value)
            set_bound(caption, value)
            button.popdown()

        reflect(initial)
        clear.connect('clicked', lambda *_: commit(None))
        apply_date.connect('clicked', lambda *_: commit(date(*calendar.get_date().get_ymd())))
        return button, reflect

    def removal_history_row(self, dialog, entry, selection_changed):
        count = entry['count']
        count_label = f'{count} rule' if count == 1 else f'{count} rules'
        recorded = entry['removed_at']
        date = datetime.fromtimestamp(recorded).strftime('%b %d, %Y at %H:%M') if recorded is not None else ''
        subtitle = f'{date} · {count_label}' if date else count_label
        first_target = entry['rules'][0]['target']
        title = first_target if count == 1 else f'{first_target} and {count - 1} more'
        row = Adw.ExpanderRow(title=title, subtitle=subtitle, use_markup=False, title_lines=1)
        restore = Gtk.Button(label='Restore All' if count > 1 else 'Restore', valign=Gtk.Align.CENTER)
        restore.connect('clicked', lambda *_: self.choose_removal(dialog, entry))
        row.add_suffix(restore)
        can_select = all('id' in rule for rule in entry['rules'])
        bulk = count > 1
        set_checked = None
        details = []
        if can_select:
            window = self.manager.window
            batch = entry['id']
            saved = set(window.workspace.removal_history_selected.get(batch, ()))
            checks = {}
            syncing_selection = False
            select_all = Gtk.CheckButton(label='Select All', halign=Gtk.Align.START,
                                         margin_start=12, margin_top=6, margin_bottom=6)
            restore_selected = Gtk.Button(label='Restore Selected', sensitive=False)
            restore_selected.connect('clicked', lambda *_: self.choose_removal(
                dialog, entry, tuple(rule for rule in entry['rules'] if checks[rule['id']].get_active())))

            def sync_selection(*_):
                nonlocal syncing_selection
                if syncing_selection:
                    return
                checked = tuple(sorted(identifier for identifier, check in checks.items() if check.get_active()))
                selected_count = len(checked)
                if bulk:
                    syncing_selection = True
                    select_all.set_active(selected_count == count)
                    select_all.set_inconsistent(0 < selected_count < count)
                    syncing_selection = False
                    restore_selected.set_sensitive(selected_count > 0)
                    caption = f'Restore Selected ({selected_count})' if selected_count else 'Restore Selected'
                    restore_selected.set_label(caption)
                selections = window.workspace.removal_history_selected
                if checked != selections.get(batch, ()):
                    if checked:
                        selections[batch] = checked
                    else:
                        selections.pop(batch, None)
                    window.queue_workspace_save()
                    selection_changed()

            def set_checked(active):
                nonlocal syncing_selection
                if syncing_selection:
                    return
                syncing_selection = True
                for check in checks.values():
                    check.set_active(active)
                syncing_selection = False
                sync_selection()

            if bulk:
                select_all.connect('toggled', lambda button: set_checked(button.get_active()))
                row.add_row(select_all)

        for rule in entry['rules']:
            detail = Adw.ActionRow(title=rule['target'], subtitle=f'{rule["action"]} · {rule["profile"]}',
                                   use_markup=False, title_lines=2, subtitle_lines=2)
            if can_select:
                check = Gtk.CheckButton(valign=Gtk.Align.CENTER, active=rule['id'] in saved)
                check.update_property([Gtk.AccessibleProperty.LABEL], [f'Select {rule["target"]}'])
                check.connect('toggled', sync_selection)
                checks[rule['id']] = check
                details.append((detail, check))
                detail.add_prefix(check)
            if can_select and bulk:
                restore_rule = Gtk.Button(label='Restore', valign=Gtk.Align.CENTER)
                restore_rule.update_property([Gtk.AccessibleProperty.LABEL], [f'Restore {rule["target"]}'])
                restore_rule.connect('clicked', lambda _button, selected=rule:
                                     self.choose_removal(dialog, entry, (selected,)))
                detail.add_suffix(restore_rule)
            row.add_row(detail)
        if can_select and bulk:
            footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, halign=Gtk.Align.END,
                             margin_top=6, margin_bottom=6, margin_end=12)
            footer.append(restore_selected)
            row.add_row(footer)
        if can_select:
            sync_selection()

        def show_checked(selected_count=None):
            reviewing = selected_count is not None
            if reviewing:
                selected_label = '1 selected rule' if selected_count == 1 else f'{selected_count} selected rules'
                row.set_title(selected_label)
                row.set_subtitle(date)
            else:
                row.set_title(title)
                row.set_subtitle(subtitle)
            restore.set_visible(not reviewing or not bulk)
            if can_select and bulk:
                select_all.set_visible(not reviewing)
            for detail, check in details:
                detail.set_visible(not reviewing or check.get_active())

        return row, set_checked, show_checked

    def choose_removal(self, dialog, entry, selected=None):
        if selected == ():
            return
        dialog.close()
        count = len(selected) if selected is not None else entry['count']
        count_label = f'{count} rule' if count == 1 else f'{count} rules'
        token, removal_id = entry['token'], entry['id']
        firewall = self.manager.firewall
        if selected is None:
            heading = 'Restore selected removal?'
            scope = f'Restore {count_label} from this removal. '
            work = lambda: firewall.undo_insights_removal(token, removal_id)
        elif count == 1:
            rule = selected[0]
            heading = 'Restore selected rule?'
            scope = f'{rule["target"]}\n\n'
            work = lambda: firewall.undo_insights_removal(token, removal_id, rule['id'])
        else:
            heading = 'Restore selected rules?'
            scope = f'Restore {count_label} from this removal. '
            rule_ids = tuple(rule['id'] for rule in selected)
            work = lambda: firewall.restore_insights_selection(token, removal_id, rule_ids)
        self.confirm_rule_removal(
            heading,
            f'{scope}Temporary rules keep their original expiry.',
            work,
            f'Restored {count_label}.',
            restoring=True,
        )

    def confirm_undo(self, _button):
        count, token = self.undo['count'], self.undo['token']
        count_label = f'{count} rule' if count == 1 else f'{count} rules'
        older = self.undo.get('batches', 1) - 1
        history_note = ('\n\nOne older removal will still be available to undo.' if older == 1
                        else f'\n\n{older} older removals will still be available to undo.' if older > 1 else '')
        self.confirm_rule_removal(
            'Undo last removal?',
            f'Restore {count_label} from the last Rule Insights removal. Temporary rules keep their original expiry.'
            f'{history_note}',
            lambda: self.manager.firewall.undo_insights_removal(token),
            f'Restored {count_label}.',
            restoring=True,
        )

    def confirm_rule_removal(self, heading, body, work, success, *, restoring=False):
        confirmation = Adw.AlertDialog(
            heading=heading,
            body=body,
            body_use_markup=False,
        )
        confirmation.add_response('cancel', 'Cancel')
        confirmation.add_response('apply', 'Restore' if restoring else 'Remove')
        confirmation.set_default_response('cancel')
        confirmation.set_close_response('cancel')
        confirmation.set_response_appearance(
            'apply', Adw.ResponseAppearance.SUGGESTED if restoring else Adw.ResponseAppearance.DESTRUCTIVE,
        )
        confirmation.connect('response::apply', lambda *_: self.change_rules(work, success, restoring=restoring))
        confirmation.present(self.manager.window)

    def change_rules(self, work, success, *, restoring=False):
        manager = self.manager
        self.findings.set_sensitive(False)
        self.undo_button.set_sensitive(False)
        self.history_button.set_sensitive(False)
        self.feedback.set_text('Restoring rules…' if restoring else 'Removing rules…')
        self.feedback.remove_css_class('blocked')
        self.feedback.set_visible(True)

        def removed(_result, error):
            if manager.window.get_application() is None:
                return
            manager.window.refresh_firewall()
            policy = manager.policy
            self.render(policy, *inspect_rules(policy.rules, manager.last_used))
            failed = error or manager.load_error
            self.feedback.set_text(failed or success)
            if failed:
                self.feedback.add_css_class('blocked')
            self.findings.set_sensitive(not manager.load_error)
            manager.set_feedback(failed or success, error=bool(failed))
            run_job(manager.window, manager.firewall.insights_undo_info, lambda info, failure: self.set_undo(
                {'count': 0, 'token': ''} if failure else info))

        run_job(manager.window, work, removed)


class RuleManager(Gtk.Box):
    def __init__(self, window, firewall):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.add_css_class('firewall-panel')
        self.window = window
        self.firewall = firewall
        self.policy = FirewallState()
        self.profile_ids = ('',)
        self.syncing_profiles = False
        self.records = ()
        self.last_used = {}
        self.focused_rule_id = ''
        self.process_name = ''
        self.process_observation = None
        self.process_matches = {}
        self.rule_rows = {}
        self.load_error = ''
        self.enabled = True
        self.enabled_switch = Adw.SwitchRow(title='Enable rules', subtitle='All GTKSnitch rules', active=True)
        self.enabled_switch.connect('notify::active', self.change_enabled)
        self.policy_controls = Adw.ExpanderRow(title='Profiles and enforcement', use_markup=False)
        self.policy_controls.add_row(self.enabled_switch)
        policy_group = Adw.PreferencesGroup()
        policy_group.add(self.policy_controls)
        self.profile_select = Adw.ComboRow(title='Active profile')
        self.policy_controls.add_row(self.profile_select)
        self.profile_select.connect('notify::selected', self.change_profile)
        profile_controls = Adw.ActionRow(title='Profiles')
        self.add_profile = icon_button('list-add-symbolic', 'New profile')
        self.edit_profile = icon_button('document-edit-symbolic', 'Rename active profile')
        self.remove_profile = icon_button('user-trash-symbolic', 'Delete active profile')
        for control in (self.add_profile, self.edit_profile, self.remove_profile):
            control.add_css_class('flat')
            profile_controls.add_suffix(control)
        self.add_profile.connect('clicked', lambda *_: self.profile_name_dialog())
        self.edit_profile.connect('clicked', lambda *_: self.profile_name_dialog(self.policy.active_profile))
        self.remove_profile.connect('clicked', self.delete_active_profile)
        self.policy_controls.add_row(profile_controls)
        self.wifi_profiles = Adw.ActionRow(title='Network profile switching', activatable=True)
        self.wifi_profiles.add_prefix(Gtk.Image.new_from_icon_name('network-wireless-symbolic'))
        self.wifi_profiles.add_suffix(Gtk.Image.new_from_icon_name('go-next-symbolic'))
        self.wifi_profiles.connect('activated', self.show_wifi_profiles)
        self.policy_controls.add_row(self.wifi_profiles)
        networks = Adw.ActionRow(title='Known networks', activatable=True)
        networks.add_prefix(Gtk.Image.new_from_icon_name('network-workgroup-symbolic'))
        networks.add_suffix(Gtk.Image.new_from_icon_name('go-next-symbolic'))
        networks.connect('activated', self.show_known_networks)
        self.policy_controls.add_row(networks)
        self.profile_mode = Adw.ActionRow(title='Profile connection mode', activatable=True)
        self.profile_mode.add_suffix(Gtk.Image.new_from_icon_name('go-next-symbolic'))
        self.profile_mode.connect('activated', self.show_profile_mode)
        self.policy_controls.add_row(self.profile_mode)
        groups = Adw.ActionRow(title='Rule groups', activatable=True)
        groups.add_suffix(Gtk.Image.new_from_icon_name('go-next-symbolic'))
        groups.connect('activated', lambda *_: RuleGroupsDialog(self.window).present(self.window))
        self.policy_controls.add_row(groups)
        self.feedback = wrap_label('', 'dim-label')
        self.management_notice = wrap_label(css='dim-label')
        self.management_notice.set_visible(False)
        self.views = Adw.ToggleGroup()
        self.views.add_css_class('rule-tabs')
        for name, caption, tooltip in (
            ('all', 'All', 'Show all rules'),
            ('deny', 'Block', 'Show block rules'),
            ('allow', 'Allow', 'Show allow rules'),
            ('ask', 'Ask', 'Show Ask rules'),
        ):
            self.views.add(Adw.Toggle(name=name, label=caption, tooltip=tooltip))
        self.views.set_active_name('all')
        self.views.connect('notify::active-name', self.render)
        self.search = Gtk.SearchEntry(placeholder_text='Search rules', width_chars=9, max_width_chars=14, hexpand=True)
        self.search.update_property([Gtk.AccessibleProperty.LABEL], ['Search rules'])
        self.search.connect('search-changed', self.render)
        self.search_bar = Gtk.Box(spacing=6)
        self.search_bar.append(self.search)
        self.search_bar.append(self.build_sort_menu())
        self.search_bar.append(self.build_priority_filter())
        self.process_scope = Adw.ActionRow(subtitle='Executable rules and matches for observed connections',
                                           use_markup=False, title_lines=1, subtitle_lines=2)
        clear_process = icon_button('edit-clear-symbolic', 'Clear process scope')
        clear_process.add_css_class('flat')
        clear_process.connect('clicked', lambda *_: self.focus_process(''))
        self.process_scope.add_suffix(clear_process)
        process_group = Adw.PreferencesGroup(visible=False)
        process_group.add(self.process_scope)
        self.process_group = process_group
        self.reset_all_ask_choices_button = Gtk.Button(label='Reset All Remembered Choices',
                                                       halign=Gtk.Align.START, visible=False)
        self.reset_all_ask_choices_button.add_css_class('flat')
        self.reset_all_ask_choices_button.set_tooltip_text('Clear saved duration and scope for all Ask rules')
        self.reset_all_ask_choices_button.connect('clicked', self.reset_all_ask_choices)
        self.undo_ask_choices_reset_button = Gtk.Button(label='Undo Reset', valign=Gtk.Align.CENTER)
        self.undo_ask_choices_reset_button.add_css_class('flat')
        self.undo_ask_choices_reset_button.set_tooltip_text('Restore choices cleared by the last bulk reset (Ctrl+Z)')
        self.undo_ask_choices_reset_button.connect('clicked', self.undo_ask_choices_reset)
        self.undo_ask_choices_reset_row = shortcut_hint_row(self.undo_ask_choices_reset_button, ('Ctrl', 'Z'))
        self.redo_ask_choices_reset_button = Gtk.Button(label='Redo Reset', valign=Gtk.Align.CENTER)
        self.redo_ask_choices_reset_button.add_css_class('flat')
        self.redo_ask_choices_reset_button.set_tooltip_text('Reset choices restored by Undo Reset (Ctrl+Shift+Z or Ctrl+Y)')
        self.redo_ask_choices_reset_button.connect('clicked', self.redo_ask_choices_reset)
        self.redo_ask_choices_reset_row = shortcut_hint_row(
            self.redo_ask_choices_reset_button, ('Ctrl', 'Shift', 'Z'), ('Ctrl', 'Y'),
        )
        add_undo_redo_shortcuts(self, self.activate_ask_shortcut, self.undo_ask_choices_reset_button,
                                self.redo_ask_choices_reset_button, scope=Gtk.ShortcutScope.GLOBAL)
        self.show_all = Gtk.Button(label='Show all rules', visible=False)
        self.show_all.connect('clicked', self.show_all_rules)
        self.rules = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, valign=Gtk.Align.START)
        rule_content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.scroller = vertical_scroll(rule_content, vexpand=True, min_content_height=90)
        self.create = Gtk.Button(label='New rule')
        self.create.add_css_class('suggested-action')
        self.create.connect('clicked', self.new_rule)
        self.insights_button = Gtk.Button(label='Rule Insights')
        self.insights_button.connect('clicked', self.show_insights)
        rule_actions = Adw.WrapBox(child_spacing=6, line_spacing=6)
        rule_actions.append(self.create)
        rule_actions.append(self.insights_button)
        self.bulk_edit = Gtk.Button(label='Bulk edit…')
        self.bulk_edit.connect('clicked', self.show_bulk_edit)
        rule_actions.append(self.bulk_edit)
        self.reset_button = Gtk.Button(label='Reset GTKSnitch…')
        self.reset_button.add_css_class('flat')
        self.reset_button.connect('clicked', self.confirm_reset)
        self.backup_button = self.build_backup_menu()
        self.expired_rules_button = Gtk.Button(label='Expired rules…')
        self.expired_rules_button.connect('clicked', self.show_expired_rules)
        for child in (self.management_notice, policy_group, self.process_group, self.views, self.search_bar,
                      self.reset_all_ask_choices_button,
                      self.undo_ask_choices_reset_row, self.redo_ask_choices_reset_row,
                      self.show_all, self.feedback, self.rules):
            rule_content.append(child)
        self.append(self.scroller)
        footer = Adw.WrapBox(child_spacing=6, line_spacing=6)
        for child in (self.expired_rules_button, self.backup_button, self.reset_button):
            footer.append(child)
        self.append(rule_actions)
        self.append(footer)
        self.update_profile_select()
        self.set_feedback('')
        self.render()

    def build_sort_menu(self):
        saved_order = self.window.workspace.firewall_rule_sort
        action = Gio.SimpleAction.new_stateful('order', GLib.VariantType.new('s'), GLib.Variant('s', saved_order))
        action.connect('change-state', self.change_sort_order)
        actions = Gio.SimpleActionGroup()
        actions.add_action(action)
        self.insert_action_group('firewall-sort', actions)
        menu = Gio.Menu()
        for mode, caption in FIREWALL_RULE_SORTS.items():
            item = Gio.MenuItem.new(caption, None)
            item.set_action_and_target_value('firewall-sort.order', GLib.Variant('s', mode))
            menu.append_item(item)
        self.sort_button = Gtk.MenuButton(menu_model=menu)
        self.update_sort_label(saved_order)
        return self.sort_button

    def update_sort_label(self, mode):
        caption = f'Sort rules · {FIREWALL_RULE_SORTS[mode]}'
        icon = 'view-sort-ascending-symbolic' if mode == 'priority-ascending' else 'view-sort-descending-symbolic'
        self.sort_button.set_icon_name(icon)
        self.sort_button.set_tooltip_text(caption)
        self.sort_button.update_property([Gtk.AccessibleProperty.LABEL], [caption])

    def change_sort_order(self, action, value):
        mode = value.get_string()
        if mode in FIREWALL_RULE_SORTS and mode != self.window.workspace.firewall_rule_sort:
            action.set_state(value)
            self.window.workspace.firewall_rule_sort = mode
            self.update_sort_label(mode)
            self.render()
            self.window.queue_workspace_save()

    def build_priority_filter(self):
        saved_filter = self.window.workspace.firewall_rule_priority_filter
        filter_action = Gio.SimpleAction.new_stateful(
            'priority', GLib.VariantType.new('s'), GLib.Variant('s', saved_filter),
        )
        filter_action.connect('change-state', self.change_priority_filter)
        actions = Gio.SimpleActionGroup()
        actions.add_action(filter_action)
        self.priority_action = filter_action
        self.insert_action_group('firewall-filter', actions)
        menu = Gio.Menu()
        for category, caption in FIREWALL_RULE_PRIORITY_FILTERS.items():
            item = Gio.MenuItem.new(caption, None)
            item.set_action_and_target_value('firewall-filter.priority', GLib.Variant('s', category))
            menu.append_item(item)
        self.priority_filter_button = Gtk.MenuButton(icon_name='preferences-system-symbolic', menu_model=menu)
        self.update_priority_filter_label(saved_filter)
        return self.priority_filter_button

    def update_priority_filter_label(self, category):
        caption = f'Filter by priority · {FIREWALL_RULE_PRIORITY_FILTERS[category]}'
        self.priority_filter_button.set_tooltip_text(caption)
        self.priority_filter_button.update_property([Gtk.AccessibleProperty.LABEL], [caption])
        if category == 'all':
            self.priority_filter_button.remove_css_class('suggested-action')
        else:
            self.priority_filter_button.add_css_class('suggested-action')

    def change_priority_filter(self, action, value):
        category = value.get_string()
        workspace = self.window.workspace
        if category in FIREWALL_RULE_PRIORITY_FILTERS and category != workspace.firewall_rule_priority_filter:
            action.set_state(value)
            workspace.firewall_rule_priority_filter = category
            self.update_priority_filter_label(category)
            self.render()
            self.window.queue_workspace_save()

    def set_feedback(self, message, error=False):
        set_feedback(self.feedback, message, error=error)

    def clear_rule_filters(self, _button):
        self.search.set_text('')
        self.priority_action.change_state(GLib.Variant('s', 'all'))

    def new_rule(self, _button):
        view = self.views.get_active_name()
        self.window.show_rule_editor(action='deny' if view == 'all' else view)

    def show_bulk_edit(self, _button):
        from .rule_bulk_ui import BulkRuleDialog

        records = {rule.id: rule for rule in self.records if not rule.blocklist}
        visible = tuple(records[key] for key in self.rule_rows if key in records)
        if len(visible) > MAX_BULK_RULES:
            self.set_feedback(f'Use search or filters to show {MAX_BULK_RULES} rules or fewer before bulk editing.', error=True)
        elif visible:
            BulkRuleDialog(self, visible).present(self.window)

    def show_insights(self, button):
        button.set_sensitive(False)

        def analyze():
            policy, last_used = self.firewall.read_policy_with_usage()
            return policy, *inspect_rules(policy.rules, last_used), self.firewall.insights_undo_info()

        def loaded(result, error):
            button.set_sensitive(True)
            if self.window.get_application() is None:
                return
            if error:
                self.set_feedback(error, error=True)
                return
            dialog = RuleInsightsDialog(*result, self)
            dialog.present(self.window)

        run_job(self.window, analyze, loaded)

    def show_expired_rules(self, button):
        from .expired_rules_ui import ExpiredRulesDialog

        button.set_sensitive(False)

        def loaded(result, error):
            button.set_sensitive(True)
            if self.window.get_application() is None:
                return
            if error:
                self.set_feedback(error, error=True)
                return
            policy, _ = result
            ExpiredRulesDialog(policy.expired_rules).present(self.window)

        run_job(self.window, self.firewall.read_policy_with_usage, loaded)

    def focus_rule(self, identifier):
        if self.focused_rule_id != identifier:
            self.focused_rule_id = identifier
            if identifier:
                self.policy_controls.set_expanded(False)
            self.scroller.get_vadjustment().set_value(0)
            self.render()

    def current_process_matches(self):
        if self.process_name:
            return self.window.rules_affecting_process(self.process_name, self.records, self.process_observation)
        return {}

    def focus_process(self, process, observation=None):
        if (process, observation) == (self.process_name, self.process_observation):
            return
        self.process_name, self.process_observation = process, observation
        if process:
            self.process_scope.set_title(f'Rules for {process}')
            self.process_scope.set_tooltip_text(
                f'Rules for {process}\nBroader rules shown here match current or recently observed connections.',
            )
        self.process_matches = self.current_process_matches()
        self.scroller.get_vadjustment().set_value(0)
        self.render()

    def refresh_process_matches(self):
        if self.process_name and not self.focused_rule_id:
            matches = self.current_process_matches()
            if matches != self.process_matches:
                self.process_matches = matches
                self.render()

    def show_all_rules(self, _button):
        self.views.set_active_name('all')
        self.search.set_text('')
        self.activate_action('firewall-filter.priority', GLib.Variant('s', 'all'))
        self.focus_rule('')

    def update_profile_select(self):
        self.syncing_profiles = True
        self.profile_ids, labels = profile_choices(self.policy.profiles)
        options(self.profile_select, labels)
        self.profile_select.set_selected(self.profile_ids.index(self.policy.active_profile))
        self.syncing_profiles = False

    def change_profile(self, row, _property):
        if self.syncing_profiles or row.get_selected() >= len(self.profile_ids):
            return
        identifier = self.profile_ids[row.get_selected()]
        if identifier == self.policy.active_profile:
            return
        row.set_selected(self.profile_ids.index(self.policy.active_profile))
        self.switch_profile(identifier)

    def switch_profile(self, identifier, *, report_error=False):
        if not self.get_sensitive() or identifier == self.policy.active_profile or identifier not in self.profile_ids:
            return
        self.profile_job(lambda: self.firewall.set_active_profile(identifier),
                         'Profile switched.' if identifier else 'Using shared rules only.',
                         report_error=report_error)

    def profile_job(self, work, success, *, report_error=False):
        self.set_sensitive(False)
        self.set_feedback('Updating firewall profiles…')

        def finished(_result, error):
            self.set_sensitive(True)
            if self.window.get_application() is not None:
                self.window.refresh_firewall()
                if error and report_error:
                    toast = Adw.Toast.new(error)
                    toast.set_use_markup(False)
                    self.window.toasts.add_toast(toast)
            self.set_feedback(error or success, error=bool(error))

        run_job(self.window, work, finished)

    def show_wifi_profiles(self, _row):
        service = self.window.get_application().wifi_profiles
        self.wifi_profiles.set_sensitive(False)

        def loaded(result, error):
            self.wifi_profiles.set_sensitive(True)
            if self.window.get_application() is None:
                return
            if error:
                self.set_feedback(error, error=True)
                return
            settings, networks, status = result
            self.wifi_profiles_dialog(service, settings, networks, status)

        run_job(self.window, service.read_wifi_profiles, loaded)

    def show_known_networks(self, _row):
        from .known_networks_ui import KnownNetworksDialog

        KnownNetworksDialog(self.window, self.window.get_application().wifi_profiles).present(self.window)

    def show_profile_mode(self, _row):
        identifier = self.policy.active_profile
        if not identifier:
            return
        keys = ('', *CONNECTION_MODES)
        group = Adw.PreferencesGroup()
        mode = enum_row(group, 'Operation mode')
        options(mode, ['Use workspace mode', *CONNECTION_MODES.values()])
        mode.set_selected(keys.index(self.policy.profile_modes.get(identifier, '')))
        dialog = Adw.AlertDialog(heading='Profile connection mode', body=self.policy.profiles[identifier],
                                 body_use_markup=False)
        dialog.set_extra_child(group)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('save', 'Save')
        dialog.set_close_response('cancel')
        dialog.connect('response::save', lambda *_: self.profile_job(
            lambda: self.firewall.set_profile_mode(identifier, keys[mode.get_selected()]), 'Profile mode updated.'))
        dialog.present(self.window)

    def wifi_profiles_dialog(self, service, settings, networks, status):
        dialog = Adw.AlertDialog(
            heading='Network profile switching',
            body='Assign a firewall profile to Wi-Fi, Ethernet, or VPN connections. A manual choice lasts until the '
                 'network changes or the monitor restarts.',
        )
        group = Adw.PreferencesGroup()
        enabled = Adw.SwitchRow(title='Switch profiles automatically', active=settings['enabled'])
        enabled.set_use_markup(False)
        group.add(enabled)
        current = status['network']
        if current:
            enabled.set_subtitle(f'Connected to {current["name"]}')
        elif not status['error']:
            enabled.set_subtitle('No active network connection')
        notifications = Adw.SwitchRow(title='Show switch notifications',
                                      active=settings.get('show_notifications', True))
        notifications.set_visible('show_notifications' in settings)
        group.add(notifications)
        identifiers, labels = profile_choices(self.policy.profiles)
        fallback = enum_row(group, 'Fallback profile')
        fallback.set_subtitle('When the network is unassigned or disconnected')
        options(fallback, labels)
        fallback.set_selected(identifiers.index(settings['fallback']) if settings['fallback'] in identifiers else 0)
        saved = Adw.PreferencesGroup(title='Saved networks')
        if not networks:
            saved.set_description('No saved network connections found.')
        rows = {}
        counts = Counter(network['name'] for network in networks)
        for network in networks:
            identifier = network['uuid']
            row = Adw.ComboRow(use_markup=False, title=network['name'])
            saved.add(row)
            if current and identifier == current['uuid']:
                row.set_subtitle('Connected')
            elif counts[network['name']] > 1:
                row.set_subtitle(f'Connection ID {identifier[-8:]}')
            options(row, ['Use fallback', *labels[1:]])
            profile = settings['bindings'].get(identifier)
            row.set_selected(identifiers.index(profile) if profile in identifiers else 0)
            rows[identifier] = row

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        if status['error']:
            content.append(wrap_label(status['error'], 'muted'))
        content.append(group)
        content.append(saved)
        dialog.set_extra_child(vertical_scroll(content, max_content_height=340, propagate_natural_height=True))
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('save', 'Save')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('save', Adw.ResponseAppearance.SUGGESTED)

        def save(*_):
            bindings = {identifier: identifiers[row.get_selected()] for identifier, row in rows.items()
                        if row.get_selected()}
            automatic, default = enabled.get_active(), identifiers[fallback.get_selected()]
            show_notifications = notifications.get_active() if notifications.get_visible() else None
            self.profile_job(lambda: service.configure_wifi_profiles(automatic, default, bindings, show_notifications),
                             'Wi-Fi profile settings saved.')

        dialog.set_response_enabled('save', not self.policy.management.mode_locked)
        dialog.connect('response::save', save)
        dialog.present(self.window)

    def profile_name_dialog(self, identifier=''):
        title = 'Rename profile' if identifier else 'New profile'
        dialog = Adw.AlertDialog(heading=title)
        entry = Gtk.Entry(placeholder_text='Profile name', max_length=48)
        if identifier:
            entry.set_text(self.policy.profiles[identifier])
        dialog.set_extra_child(entry)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('save', 'Save')
        dialog.set_response_appearance('save', Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response('save')
        dialog.set_close_response('cancel')
        dialog.set_focus(entry)
        dialog.set_response_enabled('save', bool(entry.get_text()))

        def changed(_entry):
            try:
                profile_name(entry.get_text())
            except ValueError:
                dialog.set_response_enabled('save', False)
            else:
                dialog.set_response_enabled('save', True)

        def respond(_dialog, response):
            if response != 'save':
                return
            name = entry.get_text()
            if identifier:
                self.profile_job(lambda: self.firewall.rename_profile(identifier, name), 'Profile renamed.')
            else:
                self.profile_job(lambda: self.firewall.create_profile(name), 'Profile created.')

        entry.connect('changed', changed)
        entry.connect('activate', lambda *_: dialog.response('save') if dialog.get_response_enabled('save') else None)
        dialog.connect('response', respond)
        dialog.present(self.window)

    def delete_active_profile(self, _button):
        identifier = self.policy.active_profile
        if not identifier:
            return
        if any(rule.profile == identifier for rule in self.records):
            self.set_feedback('Move or remove this profile’s rules before deleting it.', error=True)
            return
        dialog = Adw.AlertDialog(heading='Delete profile?', body=self.policy.profiles[identifier], body_use_markup=False)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('delete', 'Delete')
        dialog.set_response_appearance('delete', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.connect('response::delete', lambda *_: self.profile_job(
            lambda: self.firewall.delete_profile(identifier), 'Profile deleted.',
        ))
        dialog.present(self.window)

    def move_rule(self, _button, rule):
        dialog = Adw.AlertDialog(heading='Move rule to profile', body=rule.target, body_use_markup=False)
        group = Adw.PreferencesGroup()
        row = enum_row(group, 'Profile')
        identifiers, names = profile_choices(self.policy.profiles, shared=SHARED_RULE_LABEL)
        options(row, names)
        row.set_selected(identifiers.index(rule.profile))
        dialog.set_extra_child(group)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('move', 'Move')
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')

        def respond(_dialog, response):
            if response == 'move':
                profile = identifiers[row.get_selected()]
                self.profile_job(lambda: self.firewall.move_rule(rule.id, profile), 'Rule moved.')

        dialog.connect('response', respond)
        dialog.present(self.window)

    def set_rules(self, policy, error, last_used):
        enabled, rules = policy.enabled, policy.rules
        profiles_changed = (self.policy.profiles, self.policy.active_profile) != (policy.profiles, policy.active_profile)
        groups_changed = self.policy.rule_groups != policy.rule_groups
        management_changed = self.policy.management != policy.management
        process_scope_changed = self.process_name and self.policy.blocklist_exclusions != policy.blocklist_exclusions
        changed_usage = last_used != self.last_used or self.policy.recorded_match_counts != policy.recorded_match_counts
        self.policy = policy
        controls = policy.management
        self.management_notice.set_label(controls.notice)
        self.management_notice.set_visible(bool(controls.notice))
        if profiles_changed:
            self.update_profile_select()
        profiles_available = not error and not controls.rules_locked and getattr(self.firewall, 'profiles_available', True)
        self.add_profile.set_sensitive(profiles_available)
        self.edit_profile.set_sensitive(profiles_available and bool(policy.active_profile))
        self.remove_profile.set_sensitive(profiles_available and bool(policy.active_profile))
        self.profile_select.set_sensitive(profiles_available and bool(policy.profiles))
        self.profile_mode.set_sensitive(profiles_available and not controls.settings_locked and bool(policy.active_profile))
        mode = policy.profile_modes.get(policy.active_profile)
        self.profile_mode.set_subtitle(CONNECTION_MODES.get(mode, 'Use workspace mode'))
        self.enabled = enabled
        self.enabled_switch.set_active(enabled)
        self.enabled_switch.set_subtitle('All GTKSnitch rules' if enabled else 'Rules are paused')
        self.enabled_switch.set_sensitive(not error and not controls.rules_locked)
        profile = policy.profiles.get(policy.active_profile, SHARED_PROFILE_LABEL)
        rule_status = 'Rules enabled' if enabled else 'Rules paused'
        self.policy_controls.set_subtitle('Status unavailable' if error else f'{profile} · {rule_status}')
        self.create.set_sensitive(enabled and not error and not controls.rules_locked)
        self.reset_button.set_sensitive(not controls.mode_locked)
        self.backup_actions.lookup_action('import-selected').set_enabled(not controls.rules_locked)
        for name in ('restore', 'undo'):
            self.backup_actions.lookup_action(name).set_enabled(not controls.mode_locked)
        self.last_used = last_used
        if (profiles_changed or groups_changed or management_changed or process_scope_changed
                or (self.records, self.load_error) != (rules, error)):
            self.records, self.load_error = rules, error
            self.process_matches = self.current_process_matches()
            self.render()
        elif changed_usage:
            for rule in rules:
                if row := self.rule_rows.get(rule.id):
                    self.update_rule_row(row, rule)

    def change_enabled(self, switch, _property):
        enabled = switch.get_active()
        if enabled == self.enabled:
            return
        switch.set_active(self.enabled)
        self.set_sensitive(False)
        self.set_feedback('Enabling rules…' if enabled else 'Disabling rules…')

        def done(_result, error):
            self.set_sensitive(True)
            if self.window.get_application() is not None:
                self.window.refresh_firewall()
            message = 'Firewall rules enabled.' if enabled else 'Firewall rules paused.'
            self.set_feedback(error or message, error=bool(error))

        run_job(self.window, lambda: self.firewall.set_enabled(enabled), done)

    def build_backup_menu(self):
        from .rule_transfer_ui import show_rule_export, show_rule_import

        menu = Gio.Menu()
        actions = Gio.SimpleActionGroup()
        for name, caption, activation in (
            ('export-selected', 'Export Selected Rules…', lambda: show_rule_export(self)),
            ('import-selected', 'Import Selected Rules…', lambda: show_rule_import(self)),
            ('export', 'Export Firewall Backup…', lambda: self.choose_backup_file(export=True)),
            ('restore', 'Restore Firewall Backup…', self.choose_backup_file),
        ):
            action = Gio.SimpleAction.new(name, None)
            action.connect('activate', lambda _action, _value, callback=activation: callback())
            actions.add_action(action)
            menu.append(caption, f'backup.{name}')
        item = Gio.MenuItem.new(None, None)
        item.set_attribute_value('custom', GLib.Variant('s', 'undo-restore'))
        menu.append_item(item)
        popover = Gtk.PopoverMenu.new_from_model(menu)

        def undo_restore(_action, _value):
            popover.popdown()
            self.load_backup_preview(self.firewall.read_undo_backup)

        undo = Gio.SimpleAction.new('undo', None)
        undo.connect('activate', undo_restore)
        actions.add_action(undo)
        undo_button = Gtk.Button(label='Undo Last Restore…', action_name='backup.undo', css_classes=['flat'],
                                 tooltip_text='Preview undo of the last firewall restore (Ctrl+Z)')
        popover.add_child(shortcut_hint_row(undo_button, ('Ctrl', 'Z'), visible=True), 'undo-restore')
        add_undo_redo_shortcuts(popover, lambda *_: activate_shortcut_button(undo_button), undo_button)
        self.insert_action_group('backup', actions)
        self.backup_actions = actions
        button = Gtk.MenuButton(label='Backup and restore', popover=popover)
        button.add_css_class('flat')
        return button

    def choose_backup_file(self, *, export=False):
        title = 'Export Firewall Backup' if export else 'Restore Firewall Backup'
        dialog = Gtk.FileDialog(title=title, initial_name='gtksnitch-firewall.json')

        def chosen(chooser, result, *_):
            try:
                file = chooser.save_finish(result) if export else chooser.open_finish(result)
            except GLib.Error as error:
                if not error.matches(Gtk.DialogError.quark(), Gtk.DialogError.DISMISSED):
                    self.set_feedback(error.message, error=True)
                return
            if export:
                self.export_backup(file)
            else:
                self.load_backup_preview(lambda: self.read_backup_file(file))

        start = dialog.save if export else dialog.open
        start(self.window, None, chosen)

    @staticmethod
    def read_backup_file(file):
        contents = bytearray()
        try:
            stream = file.read(None)
            try:
                while chunk := stream.read_bytes(65536, None).get_data():
                    contents.extend(chunk)
                    if len(contents) > MAX_BACKUP_BYTES:
                        raise ValueError('The firewall backup exceeds 16 MiB.')
            finally:
                stream.close(None)
        except GLib.Error as error:
            raise OSError(error.message) from error
        if b'\x00' in contents:
            raise ValueError('Choose a valid GTKSnitch JSON backup.')
        return contents.decode('utf-8')

    def export_backup(self, file):
        def export():
            contents = self.firewall.export_backup().encode('utf-8')
            try:
                file.replace_contents(contents, None, False,
                                      Gio.FileCreateFlags.PRIVATE | Gio.FileCreateFlags.REPLACE_DESTINATION, None)
            except GLib.Error as error:
                raise OSError(error.message) from error

        self.profile_job(export, 'Firewall backup exported.')

    def load_backup_preview(self, read):
        def inspect():
            payload = read()
            return payload, self.firewall.preview_backup(payload)

        def loaded(result, error):
            if self.window.get_application() is None:
                return
            if error:
                self.set_feedback(error, error=True)
            else:
                self.confirm_backup_restore(*result)

        run_job(self.window, inspect, loaded)

    def confirm_backup_restore(self, payload, preview):
        profiles = preview['profiles']
        mode = 'Rules enabled' if preview['enabled'] else 'Rules paused'
        lines = [f'{preview["rules"]} rules · {len(profiles)} named profiles',
                 f'Active profile · {preview["active"]}', mode]
        if profiles:
            lines.append(', '.join(profiles[:6]))
        if len(profiles) > 6:
            lines.append(f'{len(profiles) - 6} more profiles')
        if preview['skipped']:
            lines.append(f'{preview["skipped"]} expired or ended rules will be skipped.')
        if preview.get('turned_off'):
            lines.append(f'{preview["turned_off"]} listener rules will be off until you turn them on.')
        if preview['missing_wifi']:
            lines.append(f'{preview["missing_wifi"]} Wi-Fi bindings need to be reassigned on this machine.')
        if not preview['wifi_verified']:
            lines.append('Saved Wi-Fi connections could not be checked on this machine.')
        dialog = Adw.AlertDialog(
            heading='Restore firewall backup?',
            body='This replaces current GTKSnitch rules and profiles and saves an undo copy. '
                 'Subscribed blocklists stay configured.' + self.damaged_rules_notice(),
        )
        dialog.set_extra_child(wrap_label('\n'.join(lines)))
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('restore', 'Restore')
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('restore', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect('response::restore', lambda *_: self.profile_job(
            lambda: self.firewall.restore_backup(payload), 'Firewall backup restored.'))
        dialog.present(self.window)

    def damaged_rules_notice(self):
        if not self.load_error:
            return ''
        return ('\n\nThe current rules could not be read. GTKSnitch removes the ones it can still find, which may need '
                'administrator approval. Check firewalld for rules that stay behind.')

    def confirm_reset(self, _button):
        dialog = Adw.AlertDialog.new(
            'Reset GTKSnitch?',
            'This removes GTKSnitch rules, expired rule history, saved traffic and network history, and traced routes, then restores the '
            'default layout, appearance, filters, blocklists, and device location.' + self.damaged_rules_notice(),
        )
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('reset', 'Reset GTKSnitch')
        dialog.set_default_response('cancel')
        dialog.set_close_response('cancel')
        dialog.set_response_appearance('reset', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect('response', self.on_reset_response)
        dialog.present(self.window)

    def on_reset_response(self, _dialog, response):
        if response != 'reset':
            return
        self.set_sensitive(False)
        self.set_feedback('Resetting GTKSnitch…')

        def reset():
            self.firewall.reset()
            try:
                clear_origin()
            except OSError as error:
                raise FirewallError(f'Firewall rules were reset. The saved location could not be cleared. {error}') from error

        def done(_result, error):
            self.set_sensitive(True)
            app = self.window.get_application()
            if app is None:
                return
            if error:
                self.window.refresh_firewall()
                self.set_feedback(error, error=True)
            else:
                try:
                    app.reset_workspace(self.window)
                except OSError as failure:
                    self.window.refresh_firewall()
                    self.set_feedback(f'Could not clear the saved workspace. {failure}', error=True)

        run_job(self.window, reset, done)

    def render(self, *_args):
        focused = bool(self.focused_rule_id)
        view = self.views.get_active_name()
        order = self.window.workspace.firewall_rule_sort
        by_priority = not focused and order != 'default'
        self.views.set_visible(not focused)
        self.process_group.set_visible(bool(self.process_name) and not focused)
        self.search.set_visible(not focused)
        self.search_bar.set_visible(not focused)
        self.update_ask_choices_actions()
        self.create.set_visible(not focused)
        self.show_all.set_visible(focused)
        self.rule_rows.clear()
        self.bulk_edit.set_visible(not focused)
        self.bulk_edit.set_sensitive(False)
        while child := self.rules.get_first_child():
            self.rules.remove(child)
        if self.load_error:
            empty = EmptyState('dialog-warning-symbolic', compact=True)
            empty.update(self.load_error)
            self.rules.append(empty)
            return
        terms = self.search.get_text().casefold().split()
        words = [term for term in terms if not term.startswith('priority:')]
        exact_priorities = {term.removeprefix('priority:') for term in terms if term.startswith('priority:')}
        priority_filter = self.window.workspace.firewall_rule_priority_filter
        action_titles = {'deny': 'Blocked', 'allow': 'Allowed', 'ask': 'Ask', 'notify': 'Notifications', 'hide': 'Hidden'}
        groups = {} if by_priority else {action: [] for action in action_titles}
        for rule in reversed(self.records):
            if focused and rule.id != self.focused_rule_id:
                continue
            if not focused and self.process_name and rule.id not in self.process_matches:
                continue
            if not focused and view != 'all' and rule.action != view:
                continue
            if not focused and priority_filter != 'all' and rule_priority_category(rule) != priority_filter:
                continue
            if not focused and exact_priorities and (
                rule.backend != 'firewalld' or exact_priorities != {str(rule.priority)}
            ):
                continue
            if not focused and words:
                scope = self.policy.profiles.get(rule.profile, SHARED_RULE_LABEL)
                searchable = f'{rule.title} {rule.target} {rule.backend_label} {scope} {rule.notes}'.casefold()
                if not all(word in searchable for word in words):
                    continue
            key = rule.backend_label if by_priority else rule.action
            groups.setdefault(key, []).append(rule)
        for key in sorted(groups, key=str.casefold) if by_priority else groups:
            rules = groups[key]
            if not rules:
                continue
            group = Adw.PreferencesGroup(title=key if by_priority else action_titles[key])
            ordered = sorted(rules, key=rule_priority, reverse=order == 'priority') if by_priority else rules
            for rule in ordered:
                row = self.rule_row(rule, show_action=by_priority)
                self.rule_rows[rule.id] = row
                group.add(row)
            self.rules.append(group)
        self.bulk_edit.set_sensitive(not self.policy.management.rules_locked
                                     and any(rule.id in self.rule_rows and not rule.blocklist for rule in self.records))
        if not self.rule_rows:
            message = ('This rule is no longer available.' if focused else
                       'No rules match the current filters.' if priority_filter != 'all' else
                       'No rules match your search.' if terms else
                       'No rules match this process in the current view.' if self.process_name else
                       {'deny': 'Your blocklist is empty.', 'allow': 'Your allowlist is empty.'}
                       .get(view, 'No GTKSnitch rules yet.'))
            empty = EmptyState('system-search-symbolic', clear=self.clear_rule_filters, compact=True)
            empty.update(message, can_clear=not focused and bool(terms or priority_filter != 'all'))
            self.rules.append(empty)

    def rule_row(self, rule, *, show_action=False):
        title = rule.target
        if show_action:
            title = f'{rule.action_label} · {title}'
        row = Adw.ActionRow(title=title, use_markup=False)
        row.set_title_lines(2)
        row.set_subtitle_lines(4)
        self.update_rule_row(row, rule)
        if self.policy.management.rules_locked:
            return row
        items = list(saved_rule_actions(self.window, rule)) if not rule.blocklist else []
        if rule.action == 'ask':
            items.append(('reset', 'Reset remembered choices', self.reset_ask_choice))
        if self.policy.profiles and not rule.blocklist:
            items.append(('move', 'Move rule to profile', self.move_rule))
        items.append(('remove', 'Remove rule', self.remove))
        add_rule_menu(row, rule, items)
        return row

    def reset_ask_choice(self, _button, rule):
        self.window.get_application().prompt_controller.reset_ask_choice(rule.id)

    def update_ask_choices_actions(self):
        visible = not self.focused_rule_id and self.views.get_active_name() == 'ask'
        self.reset_all_ask_choices_button.set_visible(visible)
        controller = self.window.get_application().prompt_controller if visible else None
        self.undo_ask_choices_reset_row.set_visible(
            controller is not None and bool(controller.ask_choices_before_reset),
        )
        self.redo_ask_choices_reset_row.set_visible(
            controller is not None and bool(controller.ask_choices_redo),
        )

    def activate_ask_shortcut(self, _widget, _arguments, control):
        if self.window.get_visible_dialog() is not None or self.backup_button.get_popover().get_mapped():
            return False
        if isinstance(self.window.get_focus(), (Gtk.Editable, Gtk.TextView)):
            return False
        return activate_shortcut_button(control)

    def reset_all_ask_choices(self, _button):
        try:
            self.window.get_application().prompt_controller.reset_ask_choices(undoable=True)
        except OSError:
            self.set_feedback('Could not reset remembered Ask choices.', error=True)
        else:
            self.update_ask_choices_actions()
            self.set_feedback('Remembered choices reset for all Ask rules.')

    def undo_ask_choices_reset(self, _button):
        try:
            self.window.get_application().prompt_controller.undo_ask_choices_reset()
        except OSError:
            self.set_feedback('Could not restore remembered Ask choices.', error=True)
        else:
            self.update_ask_choices_actions()
            self.set_feedback('Remembered Ask choices restored.')

    def redo_ask_choices_reset(self, _button):
        try:
            self.window.get_application().prompt_controller.redo_ask_choices_reset()
        except OSError:
            self.set_feedback('Could not redo the Ask choices reset.', error=True)
        else:
            self.update_ask_choices_actions()
            self.set_feedback('Ask choices reset reapplied.')

    def update_rule_row(self, row, rule):
        expiry = rule.expires_at
        lifetime = (f'Until {datetime.fromtimestamp(expiry):%b %d, %H:%M}' if expiry is not None
                    else DURATIONS[rule.duration])
        if rule.snoozed:
            lifetime = f'Snoozed · {lifetime}'
        backend = rule.backend_label
        if priority := rule_priority_label(rule):
            backend += f' · {priority}'
        subtitle = f'{backend} · {lifetime}'
        usage = []
        if count := self.policy.recorded_match_counts.get(rule.id):
            usage.append(recorded_matches_label(count))
        if last_used := self.last_used.get(rule.id):
            usage.append(f'Last matched {datetime.fromtimestamp(last_used):%b %d, %H:%M:%S}')
        if usage:
            subtitle += f'\n{" · ".join(usage)}'
        if rule.action == 'notify':
            subtitle += f'\nNotify on: {NOTIFY_VERDICTS[rule.notify_on]}'
            if rule.notify_sound:
                subtitle += ' · Sound'
        if rule.verify_executable:
            subtitle += '\nVerify executable fingerprint'
        if rule.flatpak_publisher:
            subtitle += '\nVerify Flatpak publisher'
            if rule.flatpak_helpers:
                subtitle += ' · Includes registered helpers'
        elif rule.arch_package:
            subtitle += '\nVerify signed Arch package'
            if rule.arch_helpers:
                subtitle += ' · Includes registered helpers'
        elif rule.app_identity:
            subtitle += '\nVerify managed app identity'
        if rule.listener_cgroup:
            subtitle += ('\nCurrent socket unit listener' if rule.listener_cgroup.endswith('.socket')
                         else '\nCurrent listener instance')
            if rule.listener_wildcard_families:
                families = ', '.join(f'IPv{family}' for family in rule.listener_wildcard_families)
                subtitle += f'\nWildcard bindings · {families}'
            elif rule.listener_wildcard:
                subtitle += ' · Includes wildcard bindings'
            if rule.listener_addresses:
                subtitle += '\nVerified local addresses · ' + ', '.join(rule.listener_addresses)
        if rule.disabled:
            subtitle += '\nDisabled'
        if rule.group:
            group = self.policy.rule_groups[rule.group]
            subtitle += f'\n{group.name}' if group.enabled else f'\n{group.name} · Group disabled'
        if self.policy.profiles:
            scope = self.policy.profiles[rule.profile] if rule.profile else SHARED_RULE_LABEL
            if rule.profile and rule.profile != self.policy.active_profile:
                scope += ' · Inactive'
            subtitle += f'\n{scope}'
        if rule.modified_at:
            subtitle += f'\nModified {datetime.fromtimestamp(rule.modified_at):%x %X}'
        if rule.notes.strip():
            subtitle += f'\n{rule.notes.strip()}'
        if self.process_name and not self.focused_rule_id:
            evidence = {
                'executable': 'Matches this executable',
                'endpoint': 'Matches an observed connection',
                'possible-hostname': 'Possible hostname match',
                'possible-interface': 'Possible interface match',
                'reported': 'Reported by OpenSnitch',
            }.get(self.process_matches.get(rule.id))
            if evidence:
                subtitle = f'{evidence}\n{subtitle}'
        row.set_subtitle(subtitle)
        reference = f'\nReference executable {rule.executable}' if rule.app_identity else ''
        row.set_tooltip_text(f'{rule.target}{reference}\n{subtitle}')

    def remove(self, button, rule):
        button.set_sensitive(False)
        self.set_sensitive(False)
        self.set_feedback('Removing rule…')

        def done(_result, error):
            self.set_sensitive(True)
            self.set_feedback(error or 'Rule removed.', error=bool(error))
            if self.window.get_application() is not None:
                self.window.refresh_firewall()
            button.set_sensitive(True)

        run_job(self.window, lambda: self.firewall.change(rule, remove=True), done)


class RuleGroupsDialog(Adw.Dialog):
    def __init__(self, window):
        super().__init__(title='Rule groups', content_width=480, content_height=490)
        self.window = window
        self.firewall = window.get_application().firewall
        self.feedback = wrap_label(css='muted')
        self.rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.rows.add_css_class('boxed-list')
        empty = EmptyState('view-list-symbolic')
        empty.update('Create a local group or follow a group from a URL.')
        self.rows.set_placeholder(empty)
        content = content_box()
        content.append(self.feedback)
        content.append(self.rows)
        self.create = Gtk.Button(label='New group')
        self.create.connect('clicked', lambda *_: self.edit())
        self.follow = Gtk.Button(label='Follow URL…')
        self.follow.connect('clicked', self.follow_url)
        self.actions = Gtk.Box(spacing=6)
        self.actions.append(self.follow)
        self.actions.append(self.create)
        dialog_layout(self, content, self.actions)
        self.refresh()

    def refresh(self):
        from .rule_subscription_ui import check_rule_group, confirm_stop_following

        while row := self.rows.get_row_at_index(0):
            self.rows.remove(row)
        policy = self.window.firewall_panel.policy
        locked = policy.management.rules_locked
        self.create.set_sensitive(not locked)
        self.follow.set_sensitive(not locked)
        for identifier, group in sorted(policy.rule_groups.items(), key=lambda item: item[1].name.casefold()):
            count = sum(rule.group == identifier for rule in policy.rules)
            subscription = policy.rule_subscriptions.get(identifier)
            subtitle = '1 rule' if count == 1 else f'{count} rules'
            if subscription:
                subtitle += ' · Subscribed'
            row = Adw.ActionRow(title=group.name, subtitle=subtitle, use_markup=False)
            if subscription:
                row.set_tooltip_text(subscription.url)
                check = icon_button('view-refresh-symbolic', 'Check for group updates')
                check.connect('clicked', lambda _, key=identifier, saved=subscription: check_rule_group(self, key, saved.url))
                row.add_suffix(check)
                stop = icon_button('edit-clear-symbolic', 'Stop following this group')
                stop.set_sensitive(not locked)
                stop.connect('clicked', lambda _, key=identifier: confirm_stop_following(self, key))
                row.add_suffix(stop)
            export = icon_button('document-save-symbolic', 'Export group…')
            export.connect('clicked', lambda _, key=identifier: self.export_group(key))
            row.add_suffix(export)
            switch = Gtk.Switch(active=group.enabled, valign=Gtk.Align.CENTER, tooltip_text='Enable this group')
            switch.set_sensitive(not locked)
            switch.connect('state-set', self.toggle, identifier, group.name)
            row.add_suffix(switch)
            edit = Gtk.Button(icon_name='document-edit-symbolic', tooltip_text='Rename group',
                              valign=Gtk.Align.CENTER, sensitive=not locked)
            edit.connect('clicked', lambda _, key=identifier, saved=group: self.edit(key, saved))
            row.add_suffix(edit)
            remove = Gtk.Button(icon_name='user-trash-symbolic', tooltip_text='Remove empty group',
                              valign=Gtk.Align.CENTER, sensitive=not locked and not count and not subscription)
            remove.connect('clicked', lambda _, key=identifier: self.save(key, '', False))
            row.add_suffix(remove)
            self.rows.append(row)

    def follow_url(self, _button):
        from .rule_subscription_ui import follow_rule_group

        follow_rule_group(self)

    def export_group(self, identifier):
        from .rule_transfer_ui import save_rule_file

        save_rule_file(self, lambda: self.firewall.export_rule_group(identifier), title='Export rule group',
                       filename='gtksnitch-rule-group.json', success='Rule group exported.')

    def set_feedback(self, message, error=False):
        set_feedback(self.feedback, message, error=error)

    def group_changed(self, message=''):
        self.window.refresh_firewall()
        self.refresh()
        self.set_feedback(message)

    def run_group_job(self, work, progress, done):
        self.rows.set_sensitive(False)
        self.actions.set_sensitive(False)
        self.set_feedback(progress)

        def finished(result, error):
            self.rows.set_sensitive(True)
            self.actions.set_sensitive(True)
            if self.window.get_application() is None:
                return
            self.set_feedback(error, error=bool(error))
            if not error:
                done(result)

        run_job(self.window, work, finished)

    def toggle(self, _switch, enabled, identifier, name):
        self.save(identifier, name, enabled)
        return True  # Reflect the confirmed state after the firewall operation.

    def edit(self, identifier='', group=None):
        dialog = Adw.AlertDialog(heading='Rename rule group' if identifier else 'New rule group')
        fields = Adw.PreferencesGroup()
        name = Adw.EntryRow(title='Name')
        name.set_text(group.name if group else '')
        fields.add(name)
        dialog.set_extra_child(fields)
        dialog.add_response('cancel', 'Cancel')
        dialog.add_response('save', 'Save')
        dialog.set_close_response('cancel')
        dialog.set_response_enabled('save', bool(name.get_text().strip()))
        name.connect('changed', lambda *_: dialog.set_response_enabled('save', bool(name.get_text().strip())))
        dialog.connect('response::save', lambda *_: self.save(
            identifier, name.get_text(), group.enabled if group else True))
        dialog.present(self.window)

    def save(self, identifier, name, enabled):
        self.run_group_job(lambda: self.firewall.configure_rule_group(identifier, name, enabled),
                           'Saving rule group…', lambda _result: self.group_changed())
