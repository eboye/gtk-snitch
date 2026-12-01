from dataclasses import dataclass

import gi

gi.require_version('Gtk', '4.0')
from gi.repository import Gtk


@dataclass(frozen=True)
class RoutePalette:
    paper: tuple
    ink: tuple
    allowed: tuple
    denied: tuple
    blocked: tuple
    route_highlight: tuple
    vpn: tuple


class ThemeColor(Gtk.Widget):
    def __init__(self, role, changed):
        super().__init__(can_target=False, accessible_role=Gtk.AccessibleRole.NONE)
        self.changed = changed
        self.add_css_class(f'gtksnitch-color-{role}')

    def do_css_changed(self, change):
        Gtk.Widget.do_css_changed(self, change)
        self.changed()


class ThemeColors(Gtk.Box):
    def __init__(self, changed):
        # Sample the computed foreground colors with GTK's normal CSS cascade.
        super().__init__(can_target=False, accessible_role=Gtk.AccessibleRole.NONE,
                         halign=Gtk.Align.START, valign=Gtk.Align.START)
        self.samples = {}
        for role in ('surface', 'foreground', 'success', 'warning', 'error', 'accent'):
            sample = ThemeColor(role, changed)
            self.samples[role] = sample
            self.append(sample)

    def rgb(self, role):
        color = self.samples[role].get_color()
        return color.red, color.green, color.blue

    def route_palette(self):
        allowed = self.rgb('success')
        highlight = tuple(channel + (1 - channel) * .18 for channel in allowed)
        return RoutePalette(self.rgb('surface'), self.rgb('foreground'), allowed, self.rgb('warning'),
                            self.rgb('error'), highlight, self.rgb('accent'))
