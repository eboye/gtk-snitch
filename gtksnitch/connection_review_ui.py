from datetime import datetime

from gi.repository import Adw, Gtk

from .connection_modes import CONNECTION_MODES
from .connection_review import review_groups
from .ui import EmptyState, content_box, dialog_layout, icon_button

GROUPINGS = ('process', 'destination')


class ReviewDialog(Adw.Dialog):
    def __init__(self, window):
        super().__init__(title='Needs Review', content_width=600, content_height=560)
        self.window = window
        self.groups = {}
        self.expanded = {}
        self.grouping = GROUPINGS[0]
        self.group_by = Adw.ComboRow(title='Group by', model=Gtk.StringList.new(['Process', 'Destination']))
        self.group_by.connect('notify::selected', lambda *_: self.reload())
        controls = Adw.PreferencesGroup()
        controls.add(self.group_by)
        self.empty = EmptyState('task-due-symbolic')
        self.entries = Adw.PreferencesGroup()
        content = content_box()
        content.append(controls)
        content.append(self.empty)
        content.append(self.entries)
        refresh = icon_button('view-refresh-symbolic', 'Refresh review inbox')
        refresh.connect('clicked', lambda _button: self.reload())
        dialog_layout(self, content, refresh)
        self.reload()

    def reload(self):
        self.expanded[self.grouping] = {key for key, row in self.groups.items() if row.get_expanded()}
        for row in self.groups.values():
            self.entries.remove(row)
        self.groups.clear()
        self.grouping = GROUPINGS[self.group_by.get_selected()]
        self.window.update_review_inbox()
        items = self.window.review_items
        self.empty.set_visible(not items)
        self.empty.update('Could not check firewall rules.' if self.window.review_error
                             else 'No connections need review.')
        for group in review_groups(items, self.grouping):
            row = self.group_row(group)
            self.groups[group.key] = row
            self.entries.add(row)

    def group_row(self, group):
        count = len(group.items)
        summary = '1 endpoint' if count == 1 else f'{count} endpoints'
        detail = {
            'program': group.target,
            'domain': 'All apps · includes subdomains',
            'hostname': 'All apps · exact hostname',
            'address': 'All apps · exact IP',
        }.get(group.scope)
        if not detail:
            detail = ('Review incoming endpoints individually' if group.incoming else
                      'Executable path unavailable or ambiguous' if self.grouping == 'process' else
                      'Destination unavailable')
        row = Adw.ExpanderRow(title=group.title, subtitle=f'{summary} · {detail}',
                              use_markup=False, expanded=group.key in self.expanded.get(self.grouping, ()))
        if group.scope:
            button = Gtk.Button(label='Create rule…', valign=Gtk.Align.CENTER)
            button.set_tooltip_text(f'Create one rule for {group.target}')
            button.connect('clicked', self.edit_group_rule, group)
            row.add_suffix(button)
        for item in group.items:
            row.add_row(self.endpoint_row(item))
        return row

    def endpoint_row(self, item):
        row = item.connection
        first = datetime.fromtimestamp(item.first_seen).strftime('%x %X')
        last = datetime.fromtimestamp(item.last_seen).strftime('%x %X')
        times = f'First seen {first}\nLast seen {last}'
        if mode := CONNECTION_MODES.get(row.review_mode):
            times = f'{row.status} by OpenSnitch · {mode}\n{times}'
        label = f'{row.protocol} · {row.endpoint}'
        host = item.path[-1]
        if host != row.ip:
            label = f'{host} · {label}'
        if self.grouping == 'destination':
            endpoint = Adw.ActionRow(title=row.app, use_markup=False, subtitle=f'{label}\n{times}')
        else:
            endpoint = Adw.ActionRow(title=label, use_markup=False, subtitle=times)
        for caption, action in (('Allow…', 'allow'), ('Block…', 'deny')):
            button = Gtk.Button(label=caption, valign=Gtk.Align.CENTER)
            button.connect('clicked', self.edit_rule, item, action)
            endpoint.add_suffix(button)
        dismiss = icon_button('edit-clear-symbolic', 'Dismiss this endpoint')
        dismiss.add_css_class('flat')
        dismiss.connect('clicked', self.dismiss, item)
        endpoint.add_suffix(dismiss)
        return endpoint

    def current_item(self, key):
        self.window.update_review_inbox()
        return next((item for item in self.window.review_items if item.key == key), None)

    def edit_rule(self, _button, item, action):
        if (current := self.current_item(item.key)) is None:
            self.reload()
            return
        self.close()
        self.window.show_rule_editor(current.connection, action=action, match_endpoint=True)

    def edit_group_rule(self, _button, group):
        self.window.update_review_inbox()
        if not any(entry.key == group.key for entry in review_groups(self.window.review_items, self.grouping)):
            self.reload()
            return
        self.close()
        if group.scope == 'program':
            self.window.show_rule_editor(process_name=group.title, executables=(group.target,))
        else:
            self.window.show_rule_editor(destination_scope=(group.scope, group.target))

    def dismiss(self, _button, item):
        if self.current_item(item.key) is not None:
            self.window.dismiss_review_item(item.key)
        self.reload()
