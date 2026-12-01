"""GTK selection dialogs for firewall rule transfer files."""

from datetime import datetime

from gi.repository import Adw, Gio, GLib, Gtk

from .firewall import DURATIONS, NOTIFY_VERDICTS, SHARED_RULE_LABEL, Rule
from .firewall_ui import rule_priority_label, run_job
from .ui import vertical_scroll


def show_rule_export(manager):
    policy = manager.policy
    rows = [
        {'rule': rule.to_record(), 'profile': policy.profiles.get(rule.profile, SHARED_RULE_LABEL),
         'group': group.name if group else '', 'group_enabled': group.enabled if group else True,
         'available': True, 'reason': ''}
        for rule in policy.rules if not (rule.blocklist or rule.lifetime_anchor or rule.listener_unit)
        for group in (policy.rule_groups.get(rule.group),)
    ]
    if not rows:
        manager.set_feedback('There are no rules available to export.')
        return
    show_selection(manager, rows, export=True, confirm=lambda identifiers: save_selected_rules(manager, identifiers))


def save_selected_rules(manager, identifiers):
    save_rule_file(manager, lambda: manager.firewall.export_selected_rules(identifiers),
                   title='Save selected rules', filename='gtksnitch-selected-rules.json',
                   success='Selected rules exported.')


def save_rule_file(manager, get_payload, *, title, filename, success):
    dialog = Gtk.FileDialog(title=title, initial_name=filename)

    def chosen(chooser, result, *_args):
        try:
            file = chooser.save_finish(result)
        except GLib.Error as error:
            report_file_error(manager, error)
            return

        def write():
            contents = get_payload().encode('utf-8')
            try:
                file.replace_contents(contents, None, False,
                                      Gio.FileCreateFlags.PRIVATE | Gio.FileCreateFlags.REPLACE_DESTINATION, None)
            except GLib.Error as error:
                raise OSError(error.message) from error

        def finished(_result, error):
            if manager.window.get_application() is not None:
                manager.set_feedback(error or success, error=bool(error))

        run_job(manager.window, write, finished)

    dialog.save(manager.window, None, chosen)


def show_rule_import(manager):
    dialog = Gtk.FileDialog(title='Open selected rules file')

    def chosen(chooser, result, *_args):
        try:
            file = chooser.open_finish(result)
        except GLib.Error as error:
            report_file_error(manager, error)
            return

        def inspect():
            payload = manager.read_backup_file(file)
            return payload, manager.firewall.preview_rule_import(payload)

        def loaded(result, error):
            if manager.window.get_application() is None:
                return
            if error:
                manager.set_feedback(error, error=True)
                return
            payload, rows = result

            def merge(identifiers):
                manager.profile_job(lambda: manager.firewall.import_selected_rules(payload, identifiers),
                                    'Selected rules imported as disabled.')

            show_selection(manager, rows, export=False, confirm=merge)

        run_job(manager.window, inspect, loaded)

    dialog.open(manager.window, None, chosen)


def show_selection(manager, records, *, export, confirm):
    dialog = Adw.AlertDialog(
        heading='Export selected rules' if export else 'Review rules to import',
        body=('Choose the rules to include in the file. The export includes their notes.' if export else
              'Review and select rules to add. Imported rules stay disabled until you enable them in the rule list.'),
    )
    dialog.add_response('cancel', 'Cancel')
    dialog.add_response('apply', 'Continue' if export else 'Import Selected')
    dialog.set_close_response('cancel')
    dialog.set_default_response('cancel')
    dialog.set_response_appearance('apply', Adw.ResponseAppearance.SUGGESTED)
    dialog.set_response_enabled('apply', False)

    choices = {}
    rules = Adw.PreferencesGroup()
    for record in records:
        rule = Rule(**record['rule'])
        caption = display_text(rule.target)
        details = rule_details(rule, record, export)
        row = Adw.ActionRow(title=caption, subtitle=details, use_markup=False)
        row.set_tooltip_text(f'{caption}\n{details}')
        if record['available']:
            checkbox = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            checkbox.update_property([Gtk.AccessibleProperty.LABEL], [f'{rule.action_label} {caption}'])
            row.add_prefix(checkbox)
            row.set_activatable_widget(checkbox)
            choices[rule.id] = checkbox
            checkbox.connect('toggled', lambda _check: dialog.set_response_enabled(
                'apply', any(choice.get_active() for choice in choices.values()),
            ))
        rules.add(row)

    def respond(_dialog, response):
        if response == 'apply':
            confirm([identifier for identifier, choice in choices.items() if choice.get_active()])

    scroll = vertical_scroll(rules, max_content_height=390, propagate_natural_height=True)
    dialog.set_extra_child(scroll)
    dialog.connect('response', respond)
    dialog.present(manager.window)


def rule_details(rule, record, export):
    expiry = rule.expires_at
    duration = DURATIONS[rule.duration] if expiry is None else f'Until {datetime.fromtimestamp(expiry):%b %d, %H:%M}'
    profile = f'{record["profile"]} · New profile' if record.get('new_profile') else record['profile']
    details = [f'{rule.action_label} · {display_text(rule.backend_label)} · {duration}', profile]
    if record['group']:
        group = record['group']
        if record.get('new_group'):
            group += ' · New group'
        if not record['group_enabled']:
            group += ' · Group disabled'
        details.append(group)
    if priority := rule_priority_label(rule):
        details.append(priority)
    if rule.action == 'notify':
        details.append(f'Notify on {NOTIFY_VERDICTS[rule.notify_on].lower()}')
        if rule.notify_sound:
            details.append('Play a sound')
    if rule.verify_executable:
        details.append(f'Executable SHA-256 {rule.executable_sha256}')
    if rule.app_identity:
        details.append(f'Managed app ID {rule.app_identity}')
    if rule.prefixes:
        details.append(f'{len(rule.prefixes)} network ranges')
    if export and rule.disabled:
        details.append('Disabled')
    if rule.notes.strip():
        details.append(rule.notes.strip())
    if record['reason']:
        details.append(record['reason'])
    return '\n'.join(details)


def display_text(text):
    return text if text.isprintable() else repr(text)


def report_file_error(manager, error):
    if not any(error.matches(Gtk.DialogError.quark(), code)
               for code in (Gtk.DialogError.DISMISSED, Gtk.DialogError.CANCELLED)):
        manager.set_feedback(error.message, error=True)
