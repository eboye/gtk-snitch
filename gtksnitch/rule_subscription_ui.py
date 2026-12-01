from gi.repository import Adw, Gtk

from .firewall import Rule
from .firewall_ui import run_job
from .rule_subscriptions import download_rule_group
from .rule_transfer_ui import display_text, rule_details
from .ui import EmptyState, content_box, dialog_layout, set_feedback, wrap_label

CHANGE_LABELS = {'new': 'New rule', 'updated': 'Updated rule', 'removed': 'Removed by publisher'}


def follow_rule_group(groups):
    prompt = Adw.AlertDialog(
        heading='Follow a rule group',
        body='Enter the HTTPS URL of a GTKSnitch group export. Check for updates from Rule groups and choose which changes to apply.',
    )
    fields = Adw.PreferencesGroup()
    url = Adw.EntryRow(title='HTTPS URL', input_purpose=Gtk.InputPurpose.URL)
    name = Adw.EntryRow(title='Local name (optional)')
    fields.add(url)
    fields.add(name)
    prompt.set_extra_child(fields)
    prompt.add_response('cancel', 'Cancel')
    prompt.add_response('review', 'Review group')
    prompt.set_close_response('cancel')
    prompt.set_response_enabled('review', False)
    prompt.set_response_appearance('review', Adw.ResponseAppearance.SUGGESTED)
    url.connect('changed', lambda *_: prompt.set_response_enabled('review', bool(url.get_text().strip())))
    prompt.connect('response::review', lambda *_: check_rule_group(groups, '', url.get_text().strip(), name.get_text().strip()))
    prompt.present(groups.window)


def check_rule_group(groups, identifier, url, name=''):
    def check():
        payload = download_rule_group(url)
        return payload, groups.firewall.preview_rule_subscription(identifier, url, name, payload)

    def loaded(result):
        payload, review = result
        SubscriptionReview(groups, identifier, url, name, payload, review).present(groups.window)

    groups.run_group_job(check, 'Checking rule group…', loaded)


def confirm_stop_following(groups, identifier):
    dialog = Adw.AlertDialog(heading='Stop following this group?',
                             body='The group and its saved rules stay in your firewall.')
    dialog.add_response('cancel', 'Cancel')
    dialog.add_response('stop', 'Stop following')
    dialog.set_close_response('cancel')
    dialog.connect('response::stop', lambda *_: groups.run_group_job(
        lambda: groups.firewall.stop_rule_subscription(identifier), 'Updating rule group…',
        done=lambda _result: groups.group_changed('Stopped following this group.'),
    ))
    dialog.present(groups.window)


class SubscriptionReview(Adw.Dialog):
    def __init__(self, groups, identifier, url, name, payload, review):
        super().__init__(title='Review rule group', content_width=580, content_height=520)
        self.groups = groups
        self.identifier = identifier
        self.request = identifier, url, name, payload
        self.revision = review['revision']
        self.choices = {}
        body = content_box()
        body.append(wrap_label(
            'New rules start disabled. Approving an update or removal can change rules already in effect.',
            'dim-label',
        ))
        self.feedback = wrap_label()
        self.feedback.set_visible(False)
        body.append(self.feedback)
        self.entries = Adw.PreferencesGroup(title=review['name'], description=url, visible=bool(review['changes']))
        for item in review['changes']:
            self.entries.add(self.change_row(item))
        body.append(self.entries)
        if not review['changes']:
            empty = EmptyState('emblem-ok-symbolic')
            empty.update('No rule changes to review.' if identifier else 'This group has no rules yet.')
            body.append(empty)
        caption = 'Apply selected' if identifier else 'Follow group'
        self.apply = Gtk.Button(label=caption, css_classes=['suggested-action'])
        self.update_apply()
        self.apply.connect('clicked', self.save)
        dialog_layout(self, body, self.apply)

    def change_row(self, item):
        before = Rule(**item['before']) if item['before'] else None
        after = Rule(**item['after']) if item['after'] else None
        rule = after or before
        label = CHANGE_LABELS[item['change']]
        summary = f'{label} · {rule.action_label}' if rule else label
        if item['reason']:
            summary = f'{summary} · {item["reason"]}'
        title = display_text(rule.target) if rule else 'Rule already absent locally'
        row = Adw.ExpanderRow(title=title, subtitle=summary, use_markup=False)
        if item['available']:
            check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            check.update_property([Gtk.AccessibleProperty.LABEL], [f'{label} · {title}'])
            check.connect('toggled', self.update_apply)
            self.choices[item['id']] = check
            row.add_prefix(check)
        for label, entry, profile in (('Current', before, item['before_profile']),
                                      ('Proposed', after, item['after_profile'])):
            if entry is not None:
                details = rule_details(entry, {'profile': profile, 'group': '', 'reason': ''}, export=True)
                if not entry.disabled:
                    details += '\nEnabled'
                row.add_row(Adw.ActionRow(title=f'{label} · {display_text(entry.target)}',
                                          subtitle=details, use_markup=False))
        return row

    def update_apply(self, *_):
        locked = self.groups.window.firewall_panel.policy.management.rules_locked
        self.apply.set_sensitive(not locked and (not self.identifier or any(check.get_active() for check in self.choices.values())))

    def save(self, _button):
        selected = [identifier for identifier, check in self.choices.items() if check.get_active()]
        self.entries.set_sensitive(False)
        self.apply.set_sensitive(False)
        self.set_can_close(False)
        set_feedback(self.feedback, 'Saving rule group…')

        def finished(_group, error):
            self.set_can_close(True)
            if self.groups.window.get_application() is None:
                return
            if error:
                self.entries.set_sensitive(True)
                self.update_apply()
                set_feedback(self.feedback, error, error=True)
            else:
                self.close()
                self.groups.group_changed('Rule group updated.' if self.identifier else 'Now following this rule group.')

        run_job(self.groups.window, lambda: self.groups.firewall.apply_rule_subscription(
            *self.request, selected, self.revision,
        ), finished)
