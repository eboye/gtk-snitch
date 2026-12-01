"""Select and batch-edit rules in the current firewall view."""

from gi.repository import Adw, Gtk

from .firewall import MAX_BULK_RULES, SHARED_RULE_LABEL
from .firewall_ui import enum_row, options, profile_choices, run_job
from .ui import content_box, dialog_layout, set_feedback, wrap_label


class BulkRuleDialog(Adw.Dialog):
    def __init__(self, manager, rules):
        super().__init__(title='Bulk edit rules', content_width=540, content_height=550)
        self.manager = manager
        self.checked = set()
        self.checks = []
        self.rules = rules
        self.busy = False
        body = content_box()
        self.feedback = wrap_label(css='dim-label')
        body.append(self.feedback)

        edits = Adw.PreferencesGroup(title='Changes')
        self.status = enum_row(edits, 'Rule status')
        options(self.status, ['Keep current', 'Enable', 'Disable'])
        identifiers, labels = profile_choices(manager.policy.profiles, shared=SHARED_RULE_LABEL)
        self.profile_ids = (None, *identifiers)
        self.profile = enum_row(edits, 'Move to profile')
        options(self.profile, ['Keep current', *labels])
        self.profile.set_visible(bool(manager.policy.profiles))
        body.append(edits)

        selection = Adw.PreferencesGroup(title='Rules in the current view')
        actions = Gtk.Box(spacing=6)
        all_rules = Gtk.Button(label='Select all')
        all_rules.connect('clicked', lambda *_: self.select_all(True))
        actions.append(all_rules)
        clear = Gtk.Button(label='Clear selection')
        clear.connect('clicked', lambda *_: self.select_all(False))
        actions.append(clear)
        selection.set_header_suffix(actions)
        for rule in rules:
            scope = manager.policy.profiles.get(rule.profile, SHARED_RULE_LABEL)
            row = Adw.ActionRow(title=rule.target, subtitle=f'{rule.title} · {rule.backend_label}\n{scope}',
                                title_lines=2, subtitle_lines=2, use_markup=False, activatable=True)
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            check.update_property([Gtk.AccessibleProperty.LABEL], [f'Select {rule.target}'])
            check.connect('toggled', self.toggle_rule, rule.id)
            row.add_prefix(check)
            row.set_activatable_widget(check)
            self.checks.append(check)
            selection.add(row)
        body.append(selection)

        self.apply = Gtk.Button(label='Apply changes', css_classes=['suggested-action'])
        self.apply.connect('clicked', self.apply_changes)
        self.scroll = dialog_layout(self, body, self.apply)
        for row in (self.status, self.profile):
            row.connect('notify::selected', self.update_form)
        self.update_form()

    def toggle_rule(self, check, identifier):
        if check.get_active():
            self.checked.add(identifier)
        else:
            self.checked.discard(identifier)
        self.update_form()

    def select_all(self, checked):
        for check in self.checks:
            check.set_active(checked)

    def edits(self):
        return (None, True, False)[self.status.get_selected()], self.profile_ids[self.profile.get_selected()]

    def update_form(self, *_args):
        selected = len(self.checked)
        noun = 'rule' if selected == 1 else 'rules'
        self.apply.set_label(f'Apply to {selected} {noun}' if selected else 'Apply changes')
        self.apply.set_sensitive(not self.busy and 0 < selected <= MAX_BULK_RULES
                                 and any(value is not None for value in self.edits()))

    def apply_changes(self, _button):
        if not self.apply.get_sensitive():
            return
        selected = tuple(rule for rule in self.rules if rule.id in self.checked)
        enabled, profile = self.edits()
        self.busy = True
        self.set_can_close(False)
        self.scroll.set_sensitive(False)
        self.update_form()
        set_feedback(self.feedback, 'Updating selected rules…')

        def done(count, error):
            self.busy = False
            self.set_can_close(True)
            self.scroll.set_sensitive(True)
            self.update_form()
            if error:
                set_feedback(self.feedback, error, error=True)
                return
            self.manager.window.refresh_firewall()
            noun = 'rule' if count == 1 else 'rules'
            self.manager.set_feedback(f'Updated {count} {noun}.' if count else 'The selected rules already match these settings.')
            self.close()

        run_job(self.manager.window,
                lambda: self.manager.firewall.bulk_update_rules(selected, enabled=enabled, profile=profile),
                done)
