from pathlib import PurePath

from gi.repository import Adw, Gio, GLib, Gtk, Pango

from .connection_modes import (
    PROMPT_DETAIL_LEVELS,
    PROMPT_DURATIONS,
    PROMPT_SCOPE_LABELS,
    PromptDefaults,
    prompt_durations,
)
from .firewall import DURATIONS, SHARED_RULE_LABEL
from .firewall_ui import options, profile_choices, run_application_job
from .icon_ui import set_process_image
from .preferences import (
    clear_ask_prompt_choices,
    load_ask_prompt_state,
    save_ask_prompt_state,
)
from .processes import APP_NAMES
from .ui import content_box, dialog_layout, set_feedback, vertical_scroll, wrap_label

PROMPT_NOTIFICATION = 'connection-prompt'
PROMPT_SETTLE_MS = 700


def prompt_duration_labels(durations):
    return ['Once', *(DURATIONS[duration] for duration in durations[1:])]


def endpoint_label(request):
    address = request['address']
    endpoint = f'[{address}]' if ':' in address else address
    return f"{endpoint}:{request['port']} · {request['protocol'].upper()}"


def application_name(request):
    executable = request['executable']
    binary = PurePath(executable).name if executable else ''
    return APP_NAMES.get(binary, binary) or 'Unknown application'


class PromptDefaultsDialog(Adw.Dialog):
    def __init__(self, defaults, profiles, save):
        super().__init__(title='Connection prompt defaults', content_width=510, content_height=430)
        self.save_defaults = save
        content = content_box()
        content.append(wrap_label('These choices prefill new prompts. Saved choices for individual Ask rules '
                                  'take precedence, and Ask answers use the matched rule’s profile and group.',
                                  'dim-label'))
        group = Adw.PreferencesGroup()
        self.detail = self.choice_row(group, 'Detail level', PROMPT_DETAIL_LEVELS.values(),
                                      tuple(PROMPT_DETAIL_LEVELS).index(defaults.detail))
        self.duration = self.choice_row(group, 'Rule lifetime', prompt_duration_labels(PROMPT_DURATIONS),
                                        PROMPT_DURATIONS.index(defaults.duration))
        self.scope = self.choice_row(group, 'Rule scope', PROMPT_SCOPE_LABELS.values(),
                                     tuple(PROMPT_SCOPE_LABELS).index(defaults.scope))
        identifiers, labels = profile_choices(profiles, shared=SHARED_RULE_LABEL)
        self.profile_ids = ('active', *identifiers)
        labels = ['Active profile when prompted', *labels]
        if defaults.profile not in self.profile_ids:
            self.profile_ids += (defaults.profile,)
            labels.append('Previously selected profile is unavailable')
        self.profile = self.choice_row(group, 'Rule profile', labels, self.profile_ids.index(defaults.profile))
        self.profile.set_subtitle('Applies when a regular prompt saves a rule.')
        content.append(group)
        self.feedback = wrap_label()
        self.feedback.set_visible(False)
        content.append(self.feedback)
        button = Gtk.Button(label='Save', css_classes=['suggested-action'])
        button.connect('clicked', self.save)
        dialog_layout(self, content, button)

    @staticmethod
    def choice_row(group, title, labels, selected):
        row = Adw.ComboRow(title=title, use_markup=False)
        options(row, list(labels))
        row.set_selected(selected)
        group.add(row)
        return row

    def save(self, _button):
        defaults = PromptDefaults(
            detail=tuple(PROMPT_DETAIL_LEVELS)[self.detail.get_selected()],
            scope=tuple(PROMPT_SCOPE_LABELS)[self.scope.get_selected()],
            duration=PROMPT_DURATIONS[self.duration.get_selected()],
            profile=self.profile_ids[self.profile.get_selected()],
        )
        try:
            self.save_defaults(defaults)
        except OSError as error:
            set_feedback(self.feedback, f'Could not save prompt defaults. {error}', error=True)
        else:
            self.close()


class ConnectionPromptDetails(Gtk.Box):
    def __init__(self, request, choice, remember_choice, reset_choice, *, defaults, profiles, active_profile):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.request = request
        self.ask_rule_id = request.get('ask_rule_id')
        self.remember_choice = remember_choice
        self.endpoint = endpoint_label(request)
        executable = request['executable']
        self.app_name = application_name(request)
        group = Adw.PreferencesGroup(title='Selected request', description=self.endpoint)
        self.application_row = Adw.ActionRow(title=self.app_name, use_markup=False, title_lines=1, subtitle_lines=1)
        self.application_detail = executable or f"PID {request['pid']}"
        self.app_icon = Gtk.Image(icon_name='application-x-executable-symbolic', pixel_size=24)
        self.application_row.add_prefix(self.app_icon)
        self.application_row.set_tooltip_text(executable or None)
        self.detail_toggle = Gtk.ToggleButton(label='Details', valign=Gtk.Align.CENTER)
        self.detail_toggle.set_active(defaults.detail == 'detailed')
        self.detail_toggle.connect('toggled', self.show_optional_details)
        self.application_row.add_suffix(self.detail_toggle)
        group.add(self.application_row)
        self.parent_row = None
        self.parent_icon = None
        if parent_pid := request.get('parent_pid'):
            parent_path = request.get('parent_executable', '')
            parent_name = PurePath(parent_path).name if parent_path else request.get('parent_name', '')
            parent_name = APP_NAMES.get(parent_name, parent_name)
            parent_description = f'{parent_name} · PID {parent_pid}' if parent_name else f'PID {parent_pid}'
            launcher = self.parent_row = Adw.ActionRow(title='Parent process', subtitle=parent_description,
                                                       use_markup=False, subtitle_lines=1)
            launcher.set_tooltip_text(f'{parent_description}\n{parent_path}' if parent_path else parent_description)
            self.parent_icon = Gtk.Image(icon_name='system-run-symbolic', pixel_size=24)
            launcher.add_prefix(self.parent_icon)
            group.add(launcher)
        self.show_optional_details(self.detail_toggle)
        candidates = request.get('hostname_candidates') or ()
        if hostname := request['hostname']:
            title = 'Reported DNS name' if request['port'] == 53 else 'Reported hostname'
            destination = Adw.ActionRow(title=title, subtitle=hostname, use_markup=False, subtitle_lines=1)
            destination.add_prefix(Gtk.Image(icon_name='network-server-symbolic'))
            destination.set_tooltip_text(hostname)
            group.add(destination)
        hostname_review = request.get('hostname_review')
        once_hint = 'Choose Allow to permit this connection once. Unanswered requests are blocked.'
        if hostname_review and request['port'] == 53:
            title = 'DNS question needs review'
            message = f'The saved rule covers more than DNS. {once_hint}'
        elif candidates:
            title = 'Several hostnames share this address'
            hint = once_hint if hostname_review else 'Hostname and domain scopes are unavailable for this prompt.'
            message = ', '.join(candidates) + '\n' + hint
        elif hostname_review:
            title = 'Hostname needs review'
            message = f'The reported name is unverified for this connection. {once_hint}'
        else:
            title = ''
        if title:
            warning = Adw.ActionRow(title=title, subtitle=message, use_markup=False, subtitle_lines=3)
            warning.add_prefix(Gtk.Image(icon_name='dialog-warning-symbolic'))
            warning.set_tooltip_text(message)
            group.add(warning)
        if ask_target := request.get('ask_rule_target'):
            matched = Adw.ActionRow(title='Matched Ask rule', subtitle=ask_target, use_markup=False, subtitle_lines=1)
            matched.add_prefix(Gtk.Image(icon_name='dialog-question-symbolic'))
            matched.set_tooltip_text(ask_target)
            group.add(matched)
        self.identity_warning = request.get('identity_warning', '')
        self.durations = prompt_durations(request)
        if self.identity_warning:
            warning = Adw.ActionRow(title='Application verification needs review', subtitle=self.identity_warning,
                                    use_markup=False)
            warning.add_prefix(Gtk.Image(icon_name='dialog-warning-symbolic'))
            group.add(warning)
        managed_once = request.get('managed_once', False)
        self.duration = Adw.ComboRow(
            title='Duration',
            subtitle=('Your administrator manages saved decisions.' if managed_once else
                      '' if executable else 'Executable path unavailable.'),
            sensitive=bool(executable) and len(self.durations) > 1,
        )
        options(self.duration, prompt_duration_labels(self.durations))
        group.add(self.duration)
        self.scopes = request.get('scopes', {'endpoint': request['address']})
        self.scope_keys = tuple(key for key in PROMPT_SCOPE_LABELS if key in self.scopes)
        self.scope = Adw.ComboRow(title='Scope', subtitle_lines=2, use_markup=False)
        options(self.scope, [PROMPT_SCOPE_LABELS[key] for key in self.scope_keys])
        group.add(self.scope)
        self.profile = None
        self.active_profile = active_profile
        self.missing_profile = False
        if ask_target:
            group.add(Adw.ActionRow(title='Save rule in', subtitle='Matched Ask rule’s profile and group'))
        else:
            profile = defaults.resolve_profile(profiles, active_profile)
            self.missing_profile = profile is None
            self.profile_ids, labels = profile_choices(profiles or {}, shared=SHARED_RULE_LABEL)
            self.profile = Adw.ComboRow(title='Save rule in', use_markup=False, subtitle_lines=2)
            options(self.profile, labels)
            self.profile.set_selected(self.profile_ids.index(profile) if profile is not None else 0)
            self.profile.connect('notify::selected', self.update_profile)
            group.add(self.profile)
            if self.missing_profile:
                choice = 'once', choice[1]
        self.duration_handler = self.duration.connect('notify::selected', self.duration_changed)
        self.scope_handler = self.scope.connect('notify::selected', self.scope_changed)
        self.apply_choice(choice)
        self.countdown = Gtk.Label(wrap=True, ellipsize=Pango.EllipsizeMode.END)
        self.countdown.add_css_class('caption')
        self.countdown.add_css_class('dim-label')
        self.append(group)
        if self.ask_rule_id:
            self.reset_button = Gtk.Button(label='Reset Remembered Choices', halign=Gtk.Align.START)
            self.reset_button.add_css_class('flat')
            self.reset_button.set_tooltip_text('Clear the saved duration and scope for this Ask rule')
            self.reset_button.connect('clicked', lambda _button: reset_choice(self.ask_rule_id))
            self.append(self.reset_button)
        self.append(self.countdown)
        self.update_countdown(request['seconds_left'])

    def show_optional_details(self, toggle):
        expanded = toggle.get_active()
        self.application_row.set_subtitle(self.application_detail if expanded else '')
        if self.parent_row is not None:
            self.parent_row.set_visible(expanded)

    def apply_choice(self, choice):
        duration, self.preferred_scope = choice
        duration_index = (self.durations.index(duration)
                          if self.request['executable'] and duration in self.durations else 0)
        scope_index = self.scope_keys.index(self.preferred_scope) if self.preferred_scope in self.scope_keys else 0
        with self.duration.handler_block(self.duration_handler), self.scope.handler_block(self.scope_handler):
            self.duration.set_selected(duration_index)
            self.scope.set_selected(scope_index if duration_index else 0)
            self.update_scope()

    def update_countdown(self, seconds):
        if self.identity_warning or self.request.get('hostname_review'):
            fallback = 'Blocking this connection'
        else:
            fallback = 'Using the OpenSnitch default'
        self.countdown.set_label(f'{fallback} in {seconds} s')

    def duration_changed(self, *_args):
        duration = self.durations[self.duration.get_selected()]
        if duration != 'once' and self.preferred_scope in self.scope_keys:
            self.scope.set_selected(self.scope_keys.index(self.preferred_scope))
        if self.ask_rule_id:
            self.remember_choice(self.ask_rule_id, duration=duration)
        self.update_scope()

    def scope_changed(self, *_args):
        if self.duration.get_selected() != 0:
            scope = self.scope_keys[self.scope.get_selected()]
            if scope != self.preferred_scope:
                self.preferred_scope = scope
                if self.ask_rule_id:
                    self.remember_choice(self.ask_rule_id, scope=scope)
        self.update_scope()

    def update_scope(self):
        once = self.duration.get_selected() == 0
        self.scope.set_sensitive(not once and len(self.scope_keys) > 1)
        if once:
            self.scope.set_selected(0)
        scope = self.scope_keys[self.scope.get_selected()]
        if once:
            detail = 'Once applies to this connection.'
        elif scope == 'endpoint':
            detail = self.endpoint
        elif scope == 'domain':
            detail = f"{self.scopes['domain']} and its subdomains"
        else:
            detail = self.scopes[scope]
        if not once and scope in ('hostname', 'domain'):
            detail += (f' · {self.request["protocol"].upper()} port 53 only' if self.request['port'] == 53
                       else ' · Reported by OpenSnitch')
        self.scope.set_subtitle(detail)
        self.scope.set_tooltip_text(detail)
        self.update_profile()

    def update_profile(self, *_args):
        if self.profile is None:
            return
        once = self.duration.get_selected() == 0
        self.profile.set_sensitive(not once and len(self.profile_ids) > 1)
        profile = self.selected_profile()
        if once:
            subtitle = ('The default profile is unavailable. No rule will be saved.' if self.missing_profile else
                        'Once does not save a rule.')
        elif profile and profile != self.active_profile:
            subtitle = 'The saved rule applies when this profile is active.'
        else:
            subtitle = ''
        self.profile.set_subtitle(subtitle)

    def selected_profile(self):
        return self.profile_ids[self.profile.get_selected()] if self.profile is not None else ''

    def update_icons(self, application):
        missing = set()
        request = self.request
        executable = request['executable']
        desktop_id = request.get('desktop_id')
        icon = application.resolve_process_icon(self.app_name, (executable,) if executable else (),
                                                (desktop_id,) if desktop_id else (), missing)
        set_process_image(self.app_icon, icon or ('theme', 'application-x-executable-symbolic'))
        if self.parent_icon is not None:
            parent = request.get('parent_executable')
            icon = application.resolve_process_icon(request.get('parent_name', ''), (parent,) if parent else (),
                                                    (), missing)
            set_process_image(self.parent_icon, icon or ('theme', 'system-run-symbolic'))
        if missing:
            application.load_exported_icons(missing)


class ConnectionPromptDialog(Adw.Dialog):
    def __init__(self, respond, ask_choices, remember_choice, reset_choice, get_defaults):
        super().__init__(title='GTKSnitch Connection Requests', content_width=480, content_height=650, can_close=False)
        self.respond = respond
        self.ask_choices = ask_choices
        self.remember_choice = remember_choice
        self.reset_choice = reset_choice
        self.get_defaults = get_defaults
        self.rows = {}
        self.details = {}
        self.answering = set()
        self.settle_source = 0
        self.queue_heading = Gtk.Label(xalign=0)
        self.queue_heading.add_css_class('heading')
        self.queue = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE, activate_on_single_click=True)
        self.queue.add_css_class('boxed-list')
        self.queue.connect('row-selected', self.selection_changed)
        self.queue.connect('row-activated', lambda box, row: box.select_row(row))
        self.stack = Gtk.Stack(vhomogeneous=False)
        self.actions = Gtk.Box(spacing=8, homogeneous=True, margin_start=16, margin_end=16,
                               margin_top=12, margin_bottom=16)
        for label, response in (('Use default', 'default'), ('Block', 'deny'), ('Allow', 'allow')):
            button = Gtk.Button(label=label)
            button.connect('clicked', lambda _button, action: self.answer(action), response)
            if response == 'default':
                self.default_action = button
            if response == 'deny':
                button.add_css_class('destructive-action')
            self.actions.append(button)
        self.connect('close-attempt', lambda _dialog: self.answer('default'))

        content = content_box(spacing=10)
        for child in (self.queue_heading, self.queue, self.stack):
            content.append(child)
        self.toasts = Adw.ToastOverlay(child=vertical_scroll(content, vexpand=True))
        layout = Adw.ToolbarView(content=self.toasts)
        layout.add_top_bar(Adw.HeaderBar())
        layout.add_bottom_bar(self.actions)
        self.set_child(layout)

    def update_requests(self, requests, answering, *, profiles=None, active_profile=''):
        selected = self.selected_identifier()
        self.answering = answering
        identifiers = {request['identifier'] for request in requests}
        for identifier in self.rows.keys() - identifiers:
            row, _timer = self.rows.pop(identifier)
            self.queue.remove(row)
            self.stack.remove(self.details.pop(identifier))
        for request in requests:
            identifier = request['identifier']
            old = self.details.get(identifier)
            if old is not None and old.request.get('hostname_candidates') != request.get('hostname_candidates'):
                self.stack.remove(old)
                self.details.pop(identifier)
            if identifier not in self.rows:
                endpoint = endpoint_label(request)
                hostname = '' if request.get('hostname_candidates') else request['hostname']
                row = Adw.ActionRow(title=application_name(request), use_markup=False, title_lines=1, subtitle_lines=1,
                                    subtitle=f'{hostname} · {endpoint}' if hostname else endpoint, activatable=True)
                row.prompt_identifier = identifier
                row.set_tooltip_text(row.get_subtitle())
                timer = Gtk.Label(valign=Gtk.Align.CENTER)
                timer.add_css_class('dim-label')
                timer.add_css_class('numeric')
                row.add_suffix(timer)
                self.rows[identifier] = row, timer
                self.queue.append(row)
            if identifier not in self.details:
                defaults = self.get_defaults()
                choice = self.ask_choices.get(request.get('ask_rule_id'), defaults.choice)
                if old is not None:
                    choice = old.durations[old.duration.get_selected()], old.scope_keys[old.scope.get_selected()]
                    if choice[1] not in request['scopes']:
                        choice = 'once', 'endpoint'
                    row, _timer = self.rows[identifier]
                    row.set_subtitle(endpoint_label(request))
                    row.set_tooltip_text(row.get_subtitle())
                details = self.details[identifier] = ConnectionPromptDetails(
                    request, choice, self.remember_choice, self.reset_choice, defaults=defaults,
                    profiles=profiles, active_profile=active_profile,
                )
                self.stack.add_named(details, identifier)
                if old is not None and old.profile is not None and details.profile is not None:
                    profile = old.selected_profile()
                    if profile in details.profile_ids:
                        details.profile.set_selected(details.profile_ids.index(profile))
            _row, timer = self.rows[identifier]
            seconds = request['seconds_left']
            timer.set_label(f'{seconds} s')
            details = self.details[identifier]
            details.active_profile = active_profile
            details.update_profile()
            details.update_countdown(seconds)
        count = len(requests)
        self.queue_heading.set_label(f'{count} pending connection request' + ('s' if count != 1 else ''))
        self.select(selected if selected in self.rows else next(iter(self.rows), None))
        if self.selected_identifier() != selected:
            self.settle()
        self.selection_changed()

    def settle(self):
        """Ignore clicks and keys that were aimed at whatever was on screen before this request."""
        if self.settle_source:
            GLib.source_remove(self.settle_source)
        self.settle_source = GLib.timeout_add(PROMPT_SETTLE_MS, self.finish_settling)

    def finish_settling(self):
        self.settle_source = 0
        self.selection_changed()
        return GLib.SOURCE_REMOVE

    def reset_rule_choices(self, rule_id=None):
        choice = self.get_defaults().choice
        for details in self.details.values():
            if details.ask_rule_id and (rule_id is None or details.ask_rule_id == rule_id):
                details.apply_choice(choice)

    def apply_rule_choices(self, choices):
        for details in self.details.values():
            if details.ask_rule_id in choices:
                details.apply_choice(choices[details.ask_rule_id])

    def selected_identifier(self):
        if row := self.queue.get_selected_row():
            return row.prompt_identifier

    def select(self, identifier):
        if identifier in self.rows:
            self.queue.select_row(self.rows[identifier][0])

    def selection_changed(self, *_args):
        identifier = self.selected_identifier()
        self.actions.set_sensitive(identifier is not None and identifier not in self.answering and not self.settle_source)
        if identifier in self.details:
            details = self.details[identifier]
            guarded = details.identity_warning or details.request.get('hostname_review')
            self.default_action.set_label('Dismiss' if guarded else 'Use default')
            self.stack.set_visible_child(details)

    def answer(self, action):
        identifier = self.selected_identifier()
        if identifier is None or identifier in self.answering or self.settle_source:
            return
        details = self.details[identifier]
        duration = 'once' if action == 'default' else details.durations[details.duration.get_selected()]
        scope = 'endpoint' if duration == 'once' else details.scope_keys[details.scope.get_selected()]
        profile = '' if duration == 'once' else details.selected_profile()
        self.respond(identifier, action, duration, scope, profile)


class ConnectionPromptController:
    def __init__(self, application, defaults=PromptDefaults()):
        self.application = application
        self.firewall = application.firewall
        self.defaults = defaults
        self.profiles = None
        self.active_profile = ''
        self.ask_choices, self.ask_choices_before_reset, self.ask_choices_redo = load_ask_prompt_state()
        self.source = 0
        self.polling = False
        self.answering = set()
        self.resolved = set()
        self.requests = []
        self.report_availability = False
        self.mode = self.polled_mode = 'default'
        self.dialog = None
        self.notified = None
        focus = Gio.SimpleAction.new('focus-connection-prompt', GLib.VariantType.new('s'))
        focus.connect('activate', self.focus)
        application.add_action(focus)

    def remember_ask_choice(self, rule_id, *, duration=None, scope=None):
        previous = self.ask_choices.get(rule_id, self.defaults.choice)
        choice = (duration or previous[0], scope or previous[1])
        if choice != previous:
            self.ask_choices[rule_id] = choice
            try:
                save_ask_prompt_state(self.ask_choices, self.ask_choices_before_reset, self.ask_choices_redo)
            except OSError:
                self.toast('Could not save Ask prompt choices.')

    def reset_ask_choices(self, *, undoable=False):
        if undoable:
            before_reset = self.ask_choices.copy() or self.ask_choices_before_reset
            save_ask_prompt_state({}, before_reset, {})
        else:
            clear_ask_prompt_choices()
            before_reset = {}
        self.ask_choices_before_reset = before_reset
        self.ask_choices_redo.clear()
        self.ask_choices.clear()
        if self.dialog is not None:
            self.dialog.reset_rule_choices()

    def undo_ask_choices_reset(self):
        if not self.ask_choices_before_reset:
            return
        restored = {rule_id: choice for rule_id, choice in self.ask_choices_before_reset.items()
                    if rule_id not in self.ask_choices}
        save_ask_prompt_state(self.ask_choices | restored, {}, restored)
        self.ask_choices.update(restored)
        self.ask_choices_before_reset.clear()
        self.ask_choices_redo = restored
        if self.dialog is not None:
            self.dialog.apply_rule_choices(restored)

    def redo_ask_choices_reset(self):
        if not self.ask_choices_redo:
            return
        cleared = {rule_id: choice for rule_id, choice in self.ask_choices_redo.items()
                   if self.ask_choices.get(rule_id) == choice}
        remaining = {rule_id: choice for rule_id, choice in self.ask_choices.items() if rule_id not in cleared}
        save_ask_prompt_state(remaining, cleared, {})
        for rule_id in cleared:
            del self.ask_choices[rule_id]
        self.ask_choices_before_reset = cleared
        self.ask_choices_redo.clear()
        if self.dialog is not None:
            self.dialog.apply_rule_choices(dict.fromkeys(cleared, self.defaults.choice))

    def reset_ask_choice(self, rule_id):
        if rule_id in self.ask_choices:
            updated = self.ask_choices.copy()
            del updated[rule_id]
            try:
                save_ask_prompt_state(updated, self.ask_choices_before_reset, self.ask_choices_redo)
            except OSError:
                self.toast('Could not reset Ask prompt choices.')
                return
            del self.ask_choices[rule_id]
        if self.dialog is not None:
            self.dialog.reset_rule_choices(rule_id)
        self.toast('Remembered choices reset')

    def set_mode(self, mode, *, report_availability=False):
        self.mode = mode
        self.report_availability = report_availability
        if mode == 'default':
            self.stop()
            self.poll()
            return
        if not self.source:
            self.application.hold()
            self.source = GLib.timeout_add(500, self.poll)
        self.application.load_application_icons()
        self.poll()

    def stop(self):
        self.mode = 'default'
        if self.source:
            GLib.source_remove(self.source)
            self.source = 0
            self.application.release()
        self.show_requests([])

    def effective_mode(self):
        window = self.application.dashboard_window()
        if self.mode == 'alert' and window is not None and window.get_mapped() and window.map_only:
            return 'default'
        return self.mode

    def poll(self):
        mode = self.effective_mode()
        if mode == 'default':
            self.show_requests([])
        if not self.polling and (mode != 'default' or mode != self.polled_mode):
            self.polling = True
            self.polled_mode = mode
            run_application_job(self.application, lambda: self.firewall.poll_connection_mode(mode),
                                lambda result, error: self.receive(mode, result, error))
        return GLib.SOURCE_CONTINUE

    def receive(self, mode, result, error):
        self.polling = False
        if mode != self.effective_mode():
            self.poll()
            return
        if self.report_availability:
            self.report_availability = False
            if error or not result['available']:
                self.toast(error or 'This mode needs a connected OpenSnitch daemon and active firewall rules.')
        if mode == 'default':
            return
        if error:
            self.show_requests([])
            return
        self.profiles = result.get('profiles')
        self.active_profile = result.get('active_profile', '')
        requests = result.get('prompts')
        if requests is None:
            request = result.get('prompt')
            requests = [request] if request else []
        self.resolved.intersection_update(request['identifier'] for request in requests)
        self.show_requests([request for request in requests if request['identifier'] not in self.resolved])

    def show_requests(self, requests):
        previous = [request['identifier'] for request in self.requests]
        self.requests = requests
        if not requests:
            self.dismiss()
            return
        if self.dialog is None:
            dialog = self.dialog = ConnectionPromptDialog(
                self.respond, self.ask_choices, self.remember_ask_choice, self.reset_ask_choice,
                lambda: self.defaults,
            )
            dialog.update_requests(requests, self.answering, profiles=self.profiles, active_profile=self.active_profile)
            self.refresh_icons()
            dialog.present(None)
            dialog.get_root().connect('notify::is-active', self.on_window_active)
            GLib.timeout_add(350, self.offer_notification, dialog)
        else:
            self.dialog.update_requests(requests, self.answering, profiles=self.profiles,
                                        active_profile=self.active_profile)
            if previous != [request['identifier'] for request in requests]:
                self.refresh_icons()
                self.offer_notification(self.dialog)

    def refresh_icons(self):
        if self.dialog is not None:
            for details in self.dialog.details.values():
                details.update_icons(self.application)

    def focus(self, _action, identifier):
        if self.dialog is not None:
            self.dialog.select(identifier.get_string())
            self.dialog.present(None)

    def offer_notification(self, dialog):
        if dialog is not self.dialog or (root := dialog.get_root()) is None or root.is_active():
            return GLib.SOURCE_REMOVE
        request = self.requests[0]
        identifier = request['identifier']
        count = len(self.requests)
        if self.notified == (identifier, count):
            return GLib.SOURCE_REMOVE
        title = 'New outgoing connection' if count == 1 else f'{count} pending connection requests'
        notification = Gio.Notification.new(title)
        details = dialog.details[identifier]
        destination = request['hostname'] or request['address']
        notification.set_body(f'{details.app_name} → {destination}')
        if icon := details.app_icon.get_gicon():
            notification.set_icon(icon)
        elif name := details.app_icon.get_icon_name():
            notification.set_icon(Gio.ThemedIcon.new(name))
        notification.set_default_action_and_target('app.focus-connection-prompt', GLib.Variant('s', identifier))
        self.application.send_notification(PROMPT_NOTIFICATION, notification)
        self.notified = identifier, count
        return GLib.SOURCE_REMOVE

    def on_window_active(self, window, _property):
        if self.dialog is not None and self.dialog.get_root() == window and window.is_active():
            self.withdraw_notification()

    def withdraw_notification(self):
        if self.notified is not None:
            self.application.withdraw_notification(PROMPT_NOTIFICATION)
            self.notified = None

    def dismiss(self):
        if self.dialog is not None:
            dialog, self.dialog = self.dialog, None
            self.withdraw_notification()
            dialog.force_close()

    def respond(self, identifier, response, duration, scope, profile):
        self.answering.add(identifier)
        self.dialog.selection_changed()

        def finished(result, error):
            self.answering.discard(identifier)
            if result in ('answered', 'saved', 'expired'):
                self.resolved.add(identifier)
                self.show_requests([request for request in self.requests if request['identifier'] != identifier])
            elif self.dialog is not None:
                self.dialog.selection_changed()
            window = self.application.dashboard_window()
            if window is not None and duration != 'once' and result in ('answered', 'saved'):
                window.refresh_firewall()
            if error or (result == 'expired' and response != 'default'):
                self.toast(error or 'The connection request expired.')
            elif result == 'saved':
                self.toast('Rule saved. The connection request expired.')
            self.poll()

        run_application_job(self.application,
                            lambda: self.firewall.answer_connection_prompt(identifier, response, duration, scope, profile),
                            finished)

    def toast(self, message):
        window = self.application.dashboard_window()
        root = self.dialog.get_root() if self.dialog is not None else None
        if root is not None and root.is_active():
            toast = Adw.Toast.new(message)
            toast.set_use_markup(False)
            self.dialog.toasts.add_toast(toast)
        elif window is not None and window.get_mapped():
            toast = Adw.Toast.new(message)
            toast.set_use_markup(False)
            window.toasts.add_toast(toast)
        else:
            notification = Gio.Notification.new('GTKSnitch connection prompt')
            notification.set_body(message)
            self.application.send_notification('connection-prompt-status', notification)
