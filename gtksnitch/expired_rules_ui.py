from datetime import datetime

from gi.repository import Adw, Gtk

from .firewall import MAX_EXPIRED_RULES
from .ui import EmptyState, content_box, dialog_layout, wrap_label

EXPIRY_REASONS = {
    'boot': 'From a previous boot',
    'timer': 'Time limit reached',
    'process': 'Process no longer verified',
    'session': 'Login session no longer verified',
    'listener': 'Listener instance ended',
}


class ExpiredRulesDialog(Adw.Dialog):
    def __init__(self, expired_rules):
        super().__init__(title='Expired Rules', content_width=560, content_height=500)
        content = content_box()
        content.append(wrap_label(f'GTKSnitch keeps up to {MAX_EXPIRED_RULES} expired rules on this device for review.'))
        self.search = Gtk.SearchEntry(placeholder_text='Search expired rules', visible=bool(expired_rules))
        self.search.update_property([Gtk.AccessibleProperty.LABEL], ['Search expired rules'])
        self.search.connect('search-changed', self.filter_rules)
        content.append(self.search)
        self.group = Adw.PreferencesGroup()
        self.rows = []
        for rule in expired_rules:
            date = datetime.fromtimestamp(rule.expires_at if rule.expires_at is not None else rule.created)
            when = 'Expired' if rule.expires_at is not None else 'Created'
            date_text = f'{when} {date:%b %d, %Y · %H:%M}'
            subtitle = f'{rule.title} · {rule.backend} · {rule.profile}\n{EXPIRY_REASONS[rule.reason]} · {date_text}'
            row = Adw.ActionRow(title=rule.target, subtitle=subtitle, use_markup=False, title_lines=2)
            row.set_tooltip_text(rule.target)
            self.group.add(row)
            self.rows.append((row, f'{rule.target} {subtitle}'.casefold()))
        content.append(self.group)
        self.empty = EmptyState('document-open-recent-symbolic', clear=lambda _button: self.search.set_text(''))
        content.append(self.empty)
        self.filter_rules(self.search)
        dialog_layout(self, content)

    def filter_rules(self, search):
        terms = search.get_text().casefold().split()
        matches = 0
        for row, text in self.rows:
            visible = all(term in text for term in terms)
            row.set_visible(visible)
            matches += visible
        self.group.set_visible(matches > 0)
        self.empty.set_visible(matches == 0)
        if not matches:
            message = 'No expired rules match your search.' if terms else 'No temporary rules have expired.'
            self.empty.update(message, can_clear=bool(terms))
