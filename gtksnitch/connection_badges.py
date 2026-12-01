from gi.repository import Gtk, Pango

from .connections import UDP_PEER_STATE


STATE_COLORS = {
    'Connected': 'allowed',
    UDP_PEER_STATE: 'allowed',
    'Connecting': 'connection-pending',
    'Closing': 'connection-warning',
    'Allowed': 'allowed',
    'Allowlisted': 'allowed',
    'Blocked': 'blocked',
    'Denied': 'denied',
    'Rejected': 'denied',
    'Snoozed': 'denied',
}


def update_state_badge(badge, state, text=None):
    text = state if text is None else text
    styles = ['connection-badge']
    if color := STATE_COLORS.get(state):
        styles.append(color)
    if badge.get_label() != text:
        badge.set_label(text)
    if badge.get_css_classes() != styles:
        badge.set_css_classes(styles)
    badge.set_visible(bool(text))
    badge.set_tooltip_text(text or None)


def state_badge(state, text=None):
    badge = Gtk.Label(halign=Gtk.Align.START, valign=Gtk.Align.CENTER,
                      ellipsize=Pango.EllipsizeMode.END, max_width_chars=20)
    update_state_badge(badge, state, text)
    return badge
