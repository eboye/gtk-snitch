from functools import cache

from gi.repository import Adw, GLib, Gtk, Pango

CLEAR_FILTERS = 'Clear filters'


def wrap_label(text='', css=None):
    widget = Gtk.Label(label=text, wrap=True, xalign=0, wrap_mode=Pango.WrapMode.WORD_CHAR)
    if css:
        widget.add_css_class(css)
    return widget


def content_box(*, spacing=12):
    return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing,
                   margin_top=16, margin_bottom=16, margin_start=16, margin_end=16)


def vertical_scroll(child, **properties):
    return Gtk.ScrolledWindow(child=child, hscrollbar_policy=Gtk.PolicyType.NEVER,
                              overlay_scrolling=True, **properties)


def dialog_layout(dialog, content, button=None, *, top=None):
    header = Adw.HeaderBar()
    if button is not None:
        header.pack_end(button)
    scroll = vertical_scroll(content, vexpand=True)
    view = Adw.ToolbarView(content=scroll)
    view.add_top_bar(header)
    if top is not None:
        view.add_top_bar(top)
    dialog.set_child(view)
    return scroll


def set_feedback(label, text, *, error=False):
    label.set_label(text)
    label.set_visible(bool(text))
    if error:
        label.add_css_class('error')
    else:
        label.remove_css_class('error')


def readable_icon(theme, names, size, scale=1, direction=Gtk.TextDirection.LTR):
    for name in names:
        if not theme.has_icon(name):
            continue
        icon = theme.lookup_icon(name, (), size, scale, direction, Gtk.IconLookupFlags.FORCE_SYMBOLIC)
        # Some installed theme entries point to files that are absent in the sandbox.
        file = icon.get_file()
        if file is None or file.get_basename().startswith(('image-missing.', 'image-missing-symbolic.')):
            continue
        try:
            file.read(None).close(None)
        except GLib.Error:
            continue
        return icon
    return None


@cache
def fallback_icon_theme():
    theme = Gtk.IconTheme.new()
    theme.set_theme_name('Adwaita')
    return theme


def symbolic_icon(*names, pixel_size=16):
    image = Gtk.Image(pixel_size=pixel_size, valign=Gtk.Align.CENTER)
    theme = Gtk.IconTheme.get_for_display(image.get_display())
    args = names, pixel_size, image.get_scale_factor(), image.get_direction()
    if icon := readable_icon(theme, *args) or readable_icon(fallback_icon_theme(), *args):
        image.set_from_paintable(icon)
    else:
        image.set_visible(False)
    return image


def icon_button(icon, caption):
    button = Gtk.Button(child=symbolic_icon(icon), tooltip_text=caption, valign=Gtk.Align.CENTER)
    button.update_property([Gtk.AccessibleProperty.LABEL], [caption])
    return button


class EmptyState(Gtk.CenterBox):
    def __init__(self, icon, *, clear=None, compact=False):
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, halign=Gtk.Align.CENTER,
                          margin_top=8, margin_bottom=8, margin_start=12, margin_end=12)
        image = symbolic_icon(icon, 'dialog-information-symbolic', pixel_size=20 if compact else 24)
        image.add_css_class('dim-label')
        content.append(image)
        self.message = Gtk.Label(xalign=.5, justify=Gtk.Justification.CENTER, wrap=True,
                                 wrap_mode=Pango.WrapMode.WORD_CHAR, max_width_chars=60,
                                 css_classes=['dim-label'])
        content.append(self.message)
        self.clear = None
        if clear is not None:
            self.clear = Gtk.Button(label=CLEAR_FILTERS, halign=Gtk.Align.CENTER, visible=False,
                                    css_classes=['pill'], margin_top=4)
            self.clear.connect('clicked', clear)
            content.append(self.clear)
        self.set_center_widget(content)

    def update(self, message, *, can_clear=False):
        self.message.set_label(message)
        if self.clear is not None:
            self.clear.set_visible(can_clear)
