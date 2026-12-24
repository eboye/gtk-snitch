import math
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

import cairo
from gi.repository import GLib

from gtksnitch.atlas import GLOBE_ROTATION_DEGREES_PER_SECOND, Atlas
from gtksnitch.cartography import DARK, LIGHT, label_texture, surface_texture
from gtksnitch.globe import GlobeMap, GlobeProjection, raised_route, vector


class GlobeTests(TestCase):
    def test_geographic_label_texture_is_reused_at_the_same_theme_and_scale(self):
        texture, *metrics = label_texture('Belgrade', 9, False, DARK, 1)
        self.assertIs(label_texture('Belgrade', 9, False, DARK, 1)[0], texture)
        self.assertIsNot(label_texture('Belgrade', 9, False, LIGHT, 1)[0], texture)
        doubled, *doubled_metrics = label_texture('Belgrade', 9, False, DARK, 2)
        self.assertEqual(doubled_metrics, metrics)
        self.assertEqual(doubled.get_width(), 2 * texture.get_width())
        self.assertEqual(doubled.get_height(), 2 * texture.get_height())

    def test_unavailable_vulkan_is_tried_once_before_falling_back(self):
        atlas = SimpleNamespace(try_vulkan_globe=True, vulkan_globe=None, get_realized=lambda: True)
        with patch('gtksnitch.atlas.VulkanGlobe', side_effect=RuntimeError('No Vulkan device')) as create:
            self.assertFalse(Atlas.draw_vulkan_globe(atlas, None, None, 800, 600, moving=True))
            self.assertFalse(Atlas.draw_vulkan_globe(atlas, None, None, 800, 600, moving=False))
            create.assert_called_once_with()

    def test_surface_texture_copies_pixels_in_one_block(self):
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, 3, 2)
        cr = cairo.Context(surface)
        cr.set_source_rgb(.2, .5, .7)
        cr.paint()
        with patch('gtksnitch.cartography.GLib.Bytes.new', wraps=GLib.Bytes.new) as create:
            texture = surface_texture(surface)
        # PyGObject converts other buffer types one byte at a time.
        self.assertIs(type(create.call_args.args[0]), bytes)
        downloaded = bytearray(4 * 3 * 2)
        texture.download(downloaded, 12)
        self.assertEqual((texture.get_width(), texture.get_height()), (3, 2))

    def test_dragging_the_flat_map_reuses_a_wider_basemap(self):
        atlas = Atlas(Mock(), Mock(), Mock())
        atlas.zoom, atlas.drag_center = 4, (0, 0)
        scale = min(800 / 365, 600 / 168) * 4
        texture = SimpleNamespace(get_width=lambda: 1200, get_height=lambda: 900)
        with patch.object(atlas, 'render_basemap', return_value=texture) as render:
            for pixels in (0, 50, 190):
                atlas.set_center(-pixels / scale, 0)
                _, x, y = atlas.drag_basemap(800, 600, scale)
                self.assertAlmostEqual(x, -200 + pixels)
                self.assertAlmostEqual(y, -150)
            render.assert_called_once()
            atlas.set_center(-250 / scale, 0)
            _, x, _ = atlas.drag_basemap(800, 600, scale)
            self.assertAlmostEqual(x, -200)
            self.assertEqual(render.call_count, 2)
            atlas.basemap.set_palette(DARK)
            atlas.drag_basemap(800, 600, scale)
            self.assertEqual(render.call_count, 3)

    def test_auto_rotation_advances_on_each_sixty_hertz_frame(self):
        snapshots = []
        atlas = SimpleNamespace(globe_rotation_time=None, center_lon=0)
        atlas.queue_draw = lambda: snapshots.append(atlas.center_lon)
        for timestamp in (0, 16_667, 33_333, 50_000):
            Atlas.rotate_globe_frame(atlas, None, SimpleNamespace(get_frame_time=lambda t=timestamp: t))
        self.assertEqual(len(snapshots), 3)
        self.assertAlmostEqual(snapshots[-1], .05 * GLOBE_ROTATION_DEGREES_PER_SECOND)

    def test_visible_surface_points_round_trip_across_antimeridian(self):
        globe = GlobeProjection(179, 40, 320, 200, 170)
        self.assertEqual(globe.surface(179, 40), (320, 200))
        self.assertIsNone(globe.surface(-1, -40))
        self.assertIsNone(globe.location(491, 200))
        x, y = globe.surface(-175, 57)
        lon, lat = globe.location(x, y)
        self.assertAlmostEqual(lon, -175)
        self.assertAlmostEqual(lat, 57)

    def test_raised_routes_touch_surface_at_their_ends(self):
        route = raised_route(-45, 0, 45, 0)
        self.assertEqual(route[0], vector(-45, 0))
        self.assertEqual(route[-1], vector(45, 0))
        self.assertGreater(math.hypot(*route[len(route) // 2]), 1.1)

    def test_backside_routes_are_occluded_but_raised_limb_routes_are_visible(self):
        globe = GlobeProjection(0, 0, 100, 100, 100)
        self.assertFalse(globe.visible_route(raised_route(145, -10, 160, 10)))
        spans = globe.visible_route(raised_route(35, 0, 125, 0))
        self.assertTrue(spans)
        self.assertGreater(max(x for span in spans for x, _ in span), 200)
        self.assertIsNone(globe.surface(125, 0))

    def test_texture_filters_across_the_antimeridian(self):
        source = cairo.ImageSurface(cairo.FORMAT_RGB24, 4, 2)
        pixels = source.get_data().cast('I')
        for offset in (0, 4):
            pixels[offset] = 0xFF0000
            pixels[offset + 3] = 0x0000FF
        source.mark_dirty()
        globe = GlobeMap()
        globe.palette = SimpleNamespace(water=(0, 0, 0))
        globe.source = source
        basemap = SimpleNamespace(palette=globe.palette)
        projection = GlobeProjection(180, 0, 0, 0, 10)
        texture = globe.render(basemap, projection, 1, 1, 1, 1)
        self.assertEqual(texture.get_data().cast('I')[0] & 0xFFFFFF, 0x800080)

    def test_zoom_renders_the_viewport_in_display_pixels(self):
        globe = GlobeMap()
        globe.palette = SimpleNamespace(water=(0, 0, 0), paper=(0, 0, 0), river=(0, 0, 0))
        globe.source = cairo.ImageSurface(cairo.FORMAT_RGB24, 4, 2)
        basemap = SimpleNamespace(palette=globe.palette)
        view = cairo.ImageSurface(cairo.FORMAT_RGB24, 400, 300)
        projection = GlobeProjection(10, 40, 200, 150, 500)
        globe.draw(cairo.Context(view), basemap, projection, 400, 300, scale_factor=2)
        self.assertEqual((globe.image.get_width(), globe.image.get_height()), (800, 600))
