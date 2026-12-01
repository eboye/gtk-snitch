from gi.repository import Gio, Gtk


def set_process_image(image, spec):
    if getattr(image, 'application_icon_spec', None) == spec:
        return
    image.application_icon_spec = spec
    if spec is None:
        image.clear()
    elif spec[0] == 'theme':
        image.set_from_icon_name(spec[1])
    elif spec[0] == 'gicon':
        image.set_from_gicon(spec[1])
    else:
        image.set_from_gicon(Gio.FileIcon.new(Gio.File.new_for_path(spec[1])))


def with_logo(caption, logo):
    if logo is None:
        return caption
    image = Gtk.Image.new_from_gicon(logo)
    image.set_pixel_size(16)
    content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
    content.append(image)
    content.append(caption)
    return content
