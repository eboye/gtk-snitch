import os
from time import monotonic, sleep
from types import SimpleNamespace
from unittest import TestCase, skipUnless

import gi

gi.require_version('Adw', '1')
gi.require_version('Gtk', '4.0')
from gi.repository import Adw, GLib, Gtk

from gtksnitch.firewall import FirewallState
from gtksnitch.firewall_ui import RuleInsightsDialog
from gtksnitch.preferences import WorkspacePreferences


def descendants(widget):
    yield widget
    child = widget.get_first_child()
    while child is not None:
        yield from descendants(child)
        child = child.get_next_sibling()


@skipUnless(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'), 'GTK display required')
class RemovalHistoryUITests(TestCase):
    def test_search_and_restore_are_visible_with_secondary_controls_in_menus(self):
        Adw.init()
        window = Adw.Window(default_width=1050, default_height=800)
        self.addCleanup(window.destroy)
        window.workspace = WorkspacePreferences()
        window.queue_workspace_save = lambda: None
        rule = {'id': 'rule-1', 'target': 'telemetry.example', 'action': 'Block', 'profile': 'Public Wi-Fi'}
        history = [{'id': 'batch-1', 'removed_at': 1_790_000_000, 'count': 1,
                    'token': 'undo', 'rules': [rule]}]
        insights = RuleInsightsDialog(FirewallState(), (), (), {'count': 1, 'history': history},
                                      SimpleNamespace(window=window))
        window.present()
        insights.show_removal_history(None)
        dialog = window.get_visible_dialog()
        self.assertEqual(dialog.get_title(), 'Removal History')
        deadline = monotonic() + 2
        while monotonic() < deadline and not any(isinstance(widget, Gtk.SearchEntry) and widget.get_mapped()
                                                 for widget in descendants(dialog)):
            GLib.MainContext.default().iteration(False)
            sleep(.005)
        widgets = list(descendants(dialog))
        menus = {widget.get_label(): widget for widget in widgets if isinstance(widget, Gtk.MenuButton)}
        self.assertTrue({'Filters', 'View', 'Selection'} <= menus.keys())
        search = next(widget for widget in widgets if isinstance(widget, Gtk.SearchEntry) and widget.get_mapped())
        restore = next(widget for widget in widgets if isinstance(widget, Gtk.Button) and widget.get_mapped()
                       and (widget.get_label() or '').startswith('Restore Selected'))
        for label, control in (('Filters', 'Clear filters'), ('View', 'Reset View Settings'),
                               ('Selection', 'Select All Batches')):
            self.assertTrue(any(isinstance(widget, (Gtk.Button, Gtk.CheckButton)) and widget.get_label() == control
                                for widget in descendants(menus[label].get_popover())))
        self.assertFalse(restore.is_sensitive())
        select_all = next(widget for widget in descendants(menus['Selection'].get_popover())
                          if isinstance(widget, Gtk.CheckButton) and widget.get_label() == 'Select All Batches')
        select_all.set_active(True)
        self.assertTrue(restore.is_sensitive())
        self.assertEqual(window.workspace.removal_history_selected, {'batch-1': ('rule-1',)})
        search.set_text('unmatched destination')
        self.assertTrue(any(isinstance(widget, Gtk.Label) and '1 hidden' in widget.get_text() for widget in widgets))
        selected_only = next(widget for widget in widgets if isinstance(widget, Gtk.ToggleButton)
                             and widget.get_label() == 'Selected only')
        selected_only.set_active(True)
        self.assertFalse(search.is_sensitive())
        self.assertTrue(menus['View'].is_sensitive())
        self.assertTrue(restore.is_sensitive())
