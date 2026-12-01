import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Gsk', '4.0')
from gi.repository import Graphene, Gsk, Gtk


BLUR_RADIUS = 12


class MapBackdrop(Gtk.Widget):
    def __init__(self, source, radius):
        super().__init__(can_target=False, hexpand=True, vexpand=True)
        self.source = source
        self.radius = radius
        source.connect_object('invalidate-contents', Gtk.Widget.queue_draw, self)

    def do_snapshot(self, snapshot):
        atlas = self.source.get_widget()
        valid, point = self.compute_point(atlas, Graphene.Point().init(0, 0))
        width, height = self.get_width(), self.get_height()
        if not valid or not width or not height:
            return

        bounds = Graphene.Rect().init(0, 0, width, height)
        corners = Gsk.RoundedRect()
        corners.init_from_rect(bounds, self.radius)
        padding = BLUR_RADIUS * 2
        sample = Graphene.Rect().init(-padding, -padding, width + 2 * padding, height + 2 * padding)

        snapshot.push_rounded_clip(corners)
        snapshot.push_blur(BLUR_RADIUS)
        snapshot.push_clip(sample)
        snapshot.save()
        snapshot.translate(Graphene.Point().init(-point.x, -point.y))
        self.source.snapshot(snapshot, atlas.get_width(), atlas.get_height())
        snapshot.restore()
        snapshot.pop()
        snapshot.pop()
        snapshot.pop()


def map_glass(content, source, radius):
    panel = Gtk.Overlay(child=MapBackdrop(source, radius))
    panel.add_overlay(content)
    panel.set_measure_overlay(content, True)
    return panel
