from collections import Counter
from datetime import datetime

from gi.repository import Adw, Gtk

from .firewall_ui import profile_choices, run_job
from .ui import (
    EmptyState,
    content_box,
    dialog_layout,
    icon_button,
    set_feedback,
    wrap_label,
)

FILTERS = ('All networks', 'Connected', 'Assigned', 'With history')


class KnownNetworksDialog(Adw.Dialog):
    def __init__(self, window, service):
        super().__init__(title='Known networks', content_width=600, content_height=560)
        self.window = window
        self.service = service
        self.rows = {}
        self.search = Gtk.SearchEntry(placeholder_text='Search networks or profiles', hexpand=True)
        self.search.update_property([Gtk.AccessibleProperty.LABEL], ['Search networks or profiles'])
        self.search.connect('search-changed', self.filter_rows)
        self.scope = Gtk.DropDown.new_from_strings(list(FILTERS))
        self.scope.update_property([Gtk.AccessibleProperty.LABEL], ['Filter known networks'])
        self.scope.connect('notify::selected', self.filter_rows)
        filters = Adw.WrapBox(child_spacing=6, line_spacing=6)
        filters.append(self.search)
        filters.append(self.scope)
        self.automation = wrap_label(css='dim-label')
        self.notice = wrap_label(css='dim-label')
        self.feedback = wrap_label()
        self.networks = Adw.PreferencesGroup()
        self.empty = EmptyState('network-workgroup-symbolic', clear=self.clear_filters)
        for widget in (self.automation, self.notice, self.feedback, self.networks, self.empty):
            widget.set_visible(False)
        content = content_box()
        for widget in (filters, self.automation, self.notice, self.feedback, self.networks, self.empty):
            content.append(widget)
        self.refresh = icon_button('view-refresh-symbolic', 'Refresh known networks')
        self.refresh.connect('clicked', self.reload)
        dialog_layout(self, content, self.refresh)
        self.reload()

    def reload(self, *_):
        self.run(self.service.read_known_networks, 'Reading known networks…')

    def run(self, work, progress, *, changed=False):
        self.refresh.set_sensitive(False)
        self.networks.set_sensitive(False)
        set_feedback(self.feedback, progress)

        def loaded(data, error):
            self.refresh.set_sensitive(True)
            self.networks.set_sensitive(True)
            if self.window.get_application() is None:
                return
            if not error:
                self.render(data)
                if changed:
                    self.window.refresh_firewall(reconcile=False)
            set_feedback(self.feedback, error or ('Profile assignment saved.' if changed else ''), error=bool(error))

        run_job(self.window, work, loaded)

    def render(self, data):
        expanded = {key for key, (row, _record, _text) in self.rows.items() if row.get_expanded()}
        for row, _record, _text in self.rows.values():
            self.networks.remove(row)
        self.rows.clear()
        self.automation.set_label('Automatic profile switching is off. Enable it in Network profile switching to use these assignments.')
        self.automation.set_visible(not data['enabled'])
        self.notice.set_label(data['notice'])
        self.notice.set_visible(bool(data['notice']))
        profiles = data['profiles']
        profile_ids, names = profile_choices(profiles)
        names = ('Use fallback', *names[1:])
        counts = Counter(row['name'] for row in data['networks'])
        for record in data['networks']:
            identifier = record['uuid']
            subtitle = []
            if record['kind']:
                subtitle.append(record['kind'])
            subtitle.append('Connected' if record['active'] else 'Saved' if record['saved'] else 'Unavailable')
            if counts[record['name']] > 1:
                subtitle.append(f'ID {identifier[-8:]}')
            visits = sorted(record['visits'], reverse=True)
            if visits:
                subtitle.append(f'Last observed {datetime.fromtimestamp(visits[0]):%x %X}')
            row = Adw.ExpanderRow(title=record['name'], subtitle=' · '.join(subtitle), use_markup=False,
                                  expanded=identifier in expanded)
            assigned = profile_ids.index(record['profile']) if record['profile'] in profile_ids else 0
            choice = Gtk.DropDown.new_from_strings(list(names))
            choice.set_selected(assigned)
            choice.set_valign(Gtk.Align.CENTER)
            choice.set_sensitive(not data.get('assignments_locked'))
            choice.update_property([Gtk.AccessibleProperty.LABEL], [f'Firewall profile for {record["name"]}'])
            choice.connect('notify::selected', self.assign, identifier, profile_ids, assigned)
            row.add_suffix(choice)
            for visit in visits:
                row.add_row(Adw.ActionRow(title=f'Observed activation · {datetime.fromtimestamp(visit):%x %X}'))
            if not visits:
                row.add_row(Adw.ActionRow(title='No activations recorded by GTKSnitch'))
            self.networks.add(row)
            searchable = ' '.join((record['name'], identifier, record['kind'], names[assigned])).casefold()
            self.rows[identifier] = row, record, searchable
        self.filter_rows()

    def assign(self, choice, _property, identifier, profiles, previous):
        if (selected := choice.get_selected()) == previous or selected >= len(profiles):
            return
        choice.set_selected(previous)

        def save():
            self.service.assign_known_network(identifier, profiles[selected])
            return self.service.read_known_networks()

        self.run(save, 'Saving profile assignment…', changed=True)

    def filter_rows(self, *_):
        terms = self.search.get_text().casefold().split()
        mode = self.scope.get_selected()
        matches = 0
        for row, record, text in self.rows.values():
            relevant = (True, record['active'], bool(record['profile']), bool(record['visits']))
            visible = relevant[mode] and all(term in text for term in terms)
            row.set_visible(visible)
            matches += visible
        self.networks.set_visible(matches > 0)
        self.empty.set_visible(matches == 0)
        narrowed = bool(terms or mode)
        self.empty.update('No networks match the current filters.' if narrowed else 'No known networks.',
                          can_clear=narrowed)

    def clear_filters(self, _button):
        self.search.set_text('')
        self.scope.set_selected(0)
