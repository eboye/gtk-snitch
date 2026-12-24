from collections import defaultdict
from dataclasses import dataclass
import logging
import math

import cairo
import gi

gi.require_version('Adw', '1')
gi.require_version('Gdk', '4.0')
gi.require_version('Graphene', '1.0')
gi.require_version('Gtk', '4.0')
gi.require_version('PangoCairo', '1.0')
from gi.repository import Adw, Gdk, GLib, GObject, Graphene, Gtk, Pango, PangoCairo

from .cartography import Basemap, DARK, LIGHT, overlaps, surface_texture
from .connections import Connection
from .firewall_activity import connection_status
from .globe import GLOBE_MAX_ZOOM, GlobeMap, GlobeProjection, coordinates, midpoint, raised_route, vector
from .globe_vulkan import VULKAN_ERRORS, VulkanGlobe
from .icon_ui import with_logo
from .organization_logos import connection_destination_logo, organization_logo
from .route_animation import (
    UNFOCUSED_OPACITY, GlobeRoutePath, RouteAnimation, RoutePath, draw_globe_stripes,
    is_open, motion_enabled, route_lift, route_top,
    track_activity,
)


COMPACT_MAP_WIDTH = 600
ORIGIN_ZOOM = 3.5
MIN_MANUAL_ZOOM = .65
DRAG_OVERSCAN = 1.5
ROUTE_FOCUS_MS = 450
ROUTE_HIT_RADIUS = 7
GLOBE_ROTATION_DEGREES_PER_SECOND = 6
GLOBE_MOTION_PIXELS = 1152
FULLSCREEN_GLOBE_MOTION_PIXELS = 896
MAP_TOOLTIP = 'Drag to pan. Scroll to zoom. Click a route to select it or a pin to filter by location.'


@dataclass(frozen=True)
class DestinationPin:
    x: float
    y: float
    label_bounds: tuple[float, float, float, float] | None
    connection: Connection
    locations: frozenset[tuple[str, str]]
    has_route: bool


def wrap_longitude(lon):
    return (lon + 180) % 360 - 180


def longitude_extent(longitudes):
    ordered = sorted({lon % 360 for lon in longitudes})
    gaps = [(right - left, right) for left, right in
            zip(ordered, ordered[1:] + [ordered[0] + 360])]
    gap, west = max(gaps)
    span = 360 - gap
    return west + span / 2, span


def fit_route(places, width, height):
    # Unwrap each leg the same way it is drawn, keeping the whole trace contiguous.
    points = [(places[0].lon, places[0].lat)]
    for place in places[1:]:
        previous = points[-1][0]
        points.append((previous + wrap_longitude(place.lon - previous), place.lat))
    west, east = min(lon for lon, _ in points), max(lon for lon, _ in points)
    south, north = min(lat for _, lat in points), max(lat for _, lat in points)
    legs = [(end_lon - start_lon, -start_lat, -end_lat)
            for (start_lon, start_lat), (end_lon, end_lat) in zip(points, points[1:])]
    base_scale = min(width / 365, height / 168)
    limit = min(width * .82 / max(east - west, 15), height * .72 / max(north - south, 10), 24 * base_scale)

    def measure(scale):
        top, bottom = -north * scale, -south * scale
        for dx, start, end in legs:
            lift = route_lift(dx * scale, (end - start) * scale)
            top = min(top, route_top(start * scale, end * scale, lift))
        lat = min(89, max(-89, -(top + bottom) / (2 * scale)))
        return max(-lat * scale - top, bottom + lat * scale), lat

    extent, lat = measure(limit)
    if extent > height * .36:
        low, high = 0, limit
        # Lift is capped in screen pixels, so recalculate the curves as the scale changes.
        for _ in range(16):
            middle = (low + high) / 2
            if measure(middle)[0] <= height * .36:
                low = middle
            else:
                high = middle
        limit = low
        _, lat = measure(limit)
    return wrap_longitude((west + east) / 2), lat, limit / base_scale


class Atlas(Gtk.Widget):
    @GObject.Property(type=bool, default=False, flags=GObject.ParamFlags.READABLE)
    def globe_rotating(self):
        return self.globe_rotation_tick is not None

    def __init__(self, select, choose_origin, theme_colors, view_changed=None, *,
                 connection_menu=None, filter_location=None, map_hint_dismissed=False, favicons=None):
        super().__init__(hexpand=True, vexpand=True)
        self.set_size_request(-1, 170)
        self.map_hint_dismissed = map_hint_dismissed
        self.favicons = favicons
        self.set_has_tooltip(True)
        self.connect('query-tooltip', self.query_route_tooltip)
        self.set_cursor_from_name('grab')
        self.select = select
        self.filter_location = filter_location
        self.choose_origin = choose_origin
        self.theme_colors = theme_colors
        self.placing_origin = False
        self.map_only = False
        self.heading_overlay = None
        self.fitted_origin_routes = False
        self.rows = []
        self.marker_rows = ()
        self.map_locations = frozenset()
        self.show_archived = False
        self.activity = {}
        self.capture_available = True
        self.animation = RouteAnimation()
        self.origin = None
        self.globe = False
        self.globe_map = GlobeMap()
        self.vulkan_globe = None
        self.try_vulkan_globe = True
        self.globe_rotation_tick = None
        self.globe_rotation_time = None
        self.fit_mode = None
        self.fit_size = None
        self.remember_fit = False
        self.selected = None
        self.view_before_selection = None
        self.traces = {}
        self.points = []
        self.route_targets = []
        self.pointer = (None, None)
        self.hovered = None
        self.hovered_snooze = None
        self.cursor_name = 'grab'
        self.drag_center = None
        self.map_dragged = False
        self.texture = None
        self.texture_key = None
        self.drag_texture = None
        self.basemap = Basemap()
        self.view_transition = None
        self.transition_backdrop = None
        self.start_view_tick = None
        target = Adw.CallbackAnimationTarget.new(self.animate_view_frame)
        self.view_animation = Adw.TimedAnimation.new(self, 0, 1, ROUTE_FOCUS_MS, target)
        self.view_animation.set_easing(Adw.Easing.EASE_IN_OUT_CUBIC)
        self.restore_view((0, 0, 1))
        self.view_changed = view_changed

        drag = Gtk.GestureDrag.new()
        drag.connect('drag-begin', self.drag_begin)
        drag.connect('drag-update', self.drag_update)
        drag.connect('drag-end', self.drag_end)
        self.add_controller(drag)

        click = Gtk.GestureClick.new()
        click.connect('pressed', self.on_map_pressed)
        click.connect('released', self.click_at)
        self.add_controller(click)

        if connection_menu is not None:
            secondary_click = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
            secondary_click.connect('pressed', self.show_route_menu, connection_menu)
            self.add_controller(secondary_click)

        scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect('scroll', self.scroll)
        self.add_controller(scroll)

        motion = Gtk.EventControllerMotion.new()
        motion.connect('enter', self.move_pointer)
        motion.connect('motion', self.move_pointer)
        motion.connect('leave', self.clear_pointer)
        self.add_controller(motion)

        pinch = Gtk.GestureZoom.new()
        pinch.connect('begin', self.pinch_begin)
        pinch.connect('scale-changed', self.pinch_scale)
        self.add_controller(pinch)

    def record_capture(self, previous, rows):
        before = previous if self.capture_available else ()
        self.activity = track_activity(before, rows, self.activity, GLib.get_monotonic_time())
        self.capture_available = True

    def update(self, rows, origin, selected, *, show_archived=False, marker_rows=(), map_locations=frozenset()):
        if self.fit_mode in ('origin', 'connections'):
            if (origin != self.origin or {row.vpn_exit for row in rows if row.vpn_exit}
                    != {row.vpn_exit for row in self.rows if row.vpn_exit}):
                self.fit_size = None
        if self.fit_mode in ('selection', 'trace'):
            if selected != self.selected:
                self.fit_mode = None
                self.stop_view_animation()
            elif origin != self.origin or self.selected_places(rows) != self.selected_places(self.rows):
                self.fit_size = None
        self.rows = rows
        self.marker_rows = marker_rows
        self.map_locations = map_locations
        self.show_archived = show_archived
        self.origin = origin
        if self.fit_mode == 'origin' and not self.fitted_origin_routes and self.has_mapped_routes():
            self.fitted_origin_routes = True
            self.fit_size = None
        if selected is None and self.selected is not None and self.view_before_selection is not None:
            self.request_fit('return', remember=False)
        self.selected = selected
        self.queue_draw()

    def pause_capture(self):
        self.capture_available = False
        self.activity.clear()
        self.queue_draw()

    def set_dark(self, dark):
        palette = DARK if dark else LIGHT
        if palette != self.basemap.palette:
            self.basemap.set_palette(palette)
            self.texture_key = None
            self.transition_backdrop = None
            self.queue_draw()

    def place_origin(self, enabled):
        if enabled:
            self.set_globe_rotation(False)
        self.placing_origin = enabled
        self.update_hover()

    def set_map_only(self, enabled):
        self.map_only = enabled
        if enabled:
            self.cancel_view_fit()
        self.set_can_target(not enabled)
        self.set_has_tooltip(not enabled)
        self.update_hover()
        self.queue_draw()

    def reset(self):
        self.restore_view((self.origin.lon, self.origin.lat, 1) if self.globe and self.origin else (0, 0, 1))
        self.notify_view_changed()

    def set_globe(self, enabled, view=None):
        self.set_globe_rotation(False)
        self.globe = enabled
        self.points.clear()
        self.route_targets.clear()
        if view is None:
            view = (self.origin.lon, self.origin.lat, 1 if enabled else ORIGIN_ZOOM) if self.origin else (0, 0, 1)
        self.restore_view(view)
        self.update_hover()
        if self.selected is not None:
            self.fit_selection()

    def globe_projection(self, width, height):
        return GlobeProjection(self.center_lon, self.center_lat, width / 2, height / 2,
                               min(width, height) * .39 * self.zoom)

    def set_globe_rotation(self, enabled):
        enabled = bool(enabled and self.globe and not self.placing_origin)
        if enabled == self.globe_rotating:
            return
        if enabled:
            self.cancel_view_fit()
            self.globe_rotation_tick = self.add_tick_callback(self.rotate_globe_frame)
        else:
            self.remove_tick_callback(self.globe_rotation_tick)
            self.globe_rotation_tick = None
            self.globe_rotation_time = None
            self.notify_view_changed(navigated=True)
        self.notify('globe-rotating')
        self.update_hover()
        self.trigger_tooltip_query()
        self.queue_draw()

    def rotate_globe_frame(self, _widget, clock):
        now = clock.get_frame_time()
        previous = self.globe_rotation_time
        self.globe_rotation_time = now
        if previous is not None and (elapsed := now - previous) > 0:
            seconds = min(elapsed / GLib.USEC_PER_SEC, .2)
            self.center_lon = wrap_longitude(self.center_lon + seconds * GLOBE_ROTATION_DEGREES_PER_SECOND)
            self.queue_draw()
        return GLib.SOURCE_CONTINUE

    def get_view(self):
        return self.center_lon, self.center_lat, self.zoom

    def restore_view(self, view):
        self.cancel_view_fit()
        self.center_lon, self.center_lat, self.zoom = view
        if self.globe:
            self.zoom = min(GLOBE_MAX_ZOOM, max(MIN_MANUAL_ZOOM, self.zoom))
        self.queue_draw()

    def notify_view_changed(self, *, navigated=False):
        if navigated and not self.map_hint_dismissed:
            self.map_hint_dismissed = True
            self.trigger_tooltip_query()
        if self.view_changed is not None:
            self.view_changed(self.get_view(), self.map_hint_dismissed)

    def focus_origin(self, *, fit_routes=False, remember=False):
        if self.origin:
            self.cancel_view_fit()
            self.center_lon = self.origin.lon
            self.center_lat = self.origin.lat
            self.zoom = 1 if self.globe else ORIGIN_ZOOM
            if fit_routes:
                self.fitted_origin_routes = self.has_mapped_routes()
                self.request_fit('origin', remember=remember)
            if remember:
                self.notify_view_changed()
            self.queue_draw()

    def has_mapped_routes(self):
        return bool(self.overview_places())

    def overview_places(self):
        places = [place for row in self.rows
                  if self.show_archived or is_open(row) or row.observed_verdict or row.key in self.traces
                  for place in self.connection_places(row)]
        places.extend(place for row in self.rows for place, _, _ in self.route_waypoints(row))
        return places

    def fit_connections(self):
        if not self.has_mapped_routes():
            return False
        self.cancel_view_fit()
        self.request_fit('connections')
        return True

    def set_trace(self, connection, trace):
        if trace is None:
            self.traces.pop(connection.key, None)
        else:
            self.traces[connection.key] = trace
        if connection.key == self.selected:
            self.fit_selection()
        else:
            self.queue_draw()

    def fit_selection(self):
        if self.selected is not None:
            _, waypoints = self.traced_route()
            mode = 'trace' if waypoints else 'selection'
            self.request_fit(mode, remember=False)

    def connection_places(self, row):
        places = (row.place,) if row.key in self.traces else (row.vpn_exit, row.place)
        return tuple(place for place in places if place is not None)

    def selected_places(self, rows):
        return next((self.connection_places(row) for row in rows if row.key == self.selected), ())

    def request_fit(self, mode, *, remember=True):
        self.set_globe_rotation(False)
        if mode not in ('selection', 'trace'):
            self.stop_view_animation()
        self.fit_mode = mode
        self.fit_size = None
        self.remember_fit = remember
        self.queue_draw()

    def route_waypoints(self, row):
        trace = self.traces.get(row.key)
        return tuple(trace.waypoints(row)) if trace is not None else ()

    def traced_route(self):
        if self.selected in self.traces:
            row = next((row for row in self.rows if row.key == self.selected), None)
            if row is not None:
                return row, self.route_waypoints(row)
        return None, ()

    def fit_view(self, width, height, mode):
        if self.origin is not None and mode in ('origin', 'connections'):
            if self.globe:
                return self.origin.lon, self.origin.lat, 1
            return self.fit_around_origin(width, height, max_zoom=ORIGIN_ZOOM if mode == 'origin' else 24)
        if mode == 'trace':
            _, waypoints = self.traced_route()
            places = [place for place, _, _ in waypoints]
        elif mode == 'selection':
            places = list(self.selected_places(self.rows))
        else:
            places = self.overview_places()
        if not places:
            return
        if self.origin and mode in ('selection', 'trace'):
            places.insert(0, self.origin)
        if self.globe:
            lon, lat = midpoint(places[0], places[-1])
            if mode == 'selection' and len(places) > 2:
                center = tuple(map(sum, zip(*(vector(place.lon, place.lat) for place in places))))
                if math.hypot(*center) > .01:
                    lon, lat = coordinates(*center)
            if mode in ('selection', 'trace') and self.origin:
                projection = GlobeProjection(lon, lat, 0, 0, 1)
                spans = (math.hypot(*projection.camera(point)[:2])
                         for start, end in zip(places, places[1:])
                         for point in raised_route(start.lon, start.lat, end.lon, end.lat))
                return lon, lat, min(GLOBE_MAX_ZOOM, .92 / max(max(spans, default=0), .23))
            return lon, lat, 1
        if mode in ('selection', 'trace'):
            return fit_route(places, width, height)

        center_lon, span_lon = longitude_extent(place.lon for place in places)
        south, north = min(place.lat for place in places), max(place.lat for place in places)
        base_scale = min(width / 365, height / 168)
        fit_scale = min(width * .82 / max(span_lon, 15), height * .72 / max(north - south, 10))
        zoom = max(1, min(24, fit_scale / base_scale))
        return wrap_longitude(center_lon), min(89, max(-89, (south + north) / 2)), zoom

    def focus_view(self, view):
        if self.view_transition is not None and self.view_transition[1] == view:
            return
        self.stop_view_animation()
        start = self.get_view()
        if view is None:
            return
        if start == view or not motion_enabled(self.get_settings()):
            self.center_lon, self.center_lat, self.zoom = view
            self.finish_view_animation()
            return
        self.view_transition = start, view
        # Let GTK present the prepared backdrop before starting the animation clock.
        self.start_view_tick = self.add_tick_callback(self.play_view_animation)

    def play_view_animation(self, _widget, _clock):
        self.start_view_tick = None
        self.view_animation.play()
        return GLib.SOURCE_REMOVE

    def animate_view_frame(self, progress, *_args):
        if self.view_transition is None:
            return
        start, end = self.view_transition
        finished = progress >= 1 or not motion_enabled(self.get_settings())
        if finished:
            view = end
            self.finish_view_animation()
        else:
            lon, lat, zoom = start
            # Use the short path around the globe and a constant rate of change in zoom before easing.
            view = (wrap_longitude(lon + wrap_longitude(end[0] - lon) * progress),
                    lat + (end[1] - lat) * progress,
                    zoom * (end[2] / zoom) ** progress)
        if finished or view != self.get_view():
            self.center_lon, self.center_lat, self.zoom = view
            self.queue_draw()

    def finish_view_animation(self):
        self.view_transition = None
        self.transition_backdrop = None
        if self.fit_mode == 'return':
            self.fit_mode = None
            self.view_before_selection = None

    def cancel_view_fit(self):
        self.set_globe_rotation(False)
        self.fit_mode = None
        self.view_before_selection = None
        self.stop_view_animation()

    def stop_view_animation(self):
        if self.view_transition is not None:
            self.view_transition = None
            self.transition_backdrop = None
            if self.start_view_tick is not None:
                self.remove_tick_callback(self.start_view_tick)
                self.start_view_tick = None
            self.view_animation.reset()

    def render_basemap(self, width, height, project, scale, zoom):
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, height)
        self.basemap.draw(cairo.Context(surface), project, width, height, scale, zoom)
        return surface_texture(surface)

    def drag_basemap(self, width, height, scale):
        """Slide a basemap wider than the viewport, drawing it again only when the drag leaves it."""
        key = width, height, self.zoom, self.basemap.palette
        if self.drag_texture is not None and self.drag_texture[0] == key:
            _, texture, lon, lat = self.drag_texture
            x = (width - texture.get_width()) / 2 - wrap_longitude(self.center_lon - lon) * scale
            y = (height - texture.get_height()) / 2 + (self.center_lat - lat) * scale
            if x <= 0 and y <= 0 and x + texture.get_width() >= width and y + texture.get_height() >= height:
                return texture, x, y

        lon, lat = self.center_lon, self.center_lat
        # The basemap repeats three times, which covers 360 degrees on either side of any center.
        wide = math.ceil(min(width * DRAG_OVERSCAN, max(width, 720 * scale)))
        tall = math.ceil(height * DRAG_OVERSCAN)

        def project(lng, latitude):
            return wide / 2 + (lng - lon) * scale, tall / 2 - (latitude - lat) * scale

        texture = self.render_basemap(wide, tall, project, scale, self.zoom)
        self.texture_key = None  # The basemap's cached towns now belong to this wider area.
        self.drag_texture = key, texture, lon, lat
        return texture, (width - wide) / 2, (height - tall) / 2

    def prepare_transition_backdrop(self, width, height):
        (start_lon, start_lat, start_zoom), (end_lon, end_lat, end_zoom) = self.view_transition
        end_lon = start_lon + wrap_longitude(end_lon - start_lon)
        base_scale = min(width / 365, height / 168)
        start_scale, end_scale = base_scale * start_zoom, base_scale * end_zoom
        start_x, start_y = width / (2 * start_scale), height / (2 * start_scale)
        end_x, end_y = width / (2 * end_scale), height / (2 * end_scale)
        if (self.texture_key == (width, height, start_zoom, start_lon, start_lat)
                and abs(end_lon - start_lon) + end_x <= start_x
                and abs(end_lat - start_lat) + end_y <= start_y):
            return self.texture, start_lon, start_lat, start_scale, start_zoom

        # The viewport edges stay inside the union of the two views with exponential zoom.
        west, east = min(start_lon - start_x, end_lon - end_x), max(start_lon + start_x, end_lon + end_x)
        south, north = min(start_lat - start_y, end_lat - end_y), max(start_lat + start_y, end_lat + end_y)
        lon, lat = wrap_longitude((west + east) / 2), (south + north) / 2
        span_x, span_y = east - west, north - south
        raster_scale = min(max(start_scale, end_scale), 1200 / span_x, 800 / span_y)
        raster_width = math.ceil(span_x * raster_scale)
        raster_height = math.ceil(span_y * raster_scale)
        detail = min(start_zoom, end_zoom, 12, 365 / span_x, 168 / span_y)

        def project(lng, latitude):
            return (raster_width / 2 + (lng - lon) * raster_scale,
                    raster_height / 2 - (latitude - lat) * raster_scale)

        texture = self.render_basemap(raster_width, raster_height, project, raster_scale, detail)
        self.texture_key = None  # Rendering the backdrop also changes the basemap's cached towns.
        return texture, lon, lat, raster_scale, detail

    def draw_transition_backdrop(self, snapshot, width, height, scale):
        size = width, height
        if self.transition_backdrop is None or self.transition_backdrop[0] != size:
            self.transition_backdrop = size, self.prepare_transition_backdrop(width, height)
        texture, lon, lat, raster_scale, detail = self.transition_backdrop[1]
        draw_width = texture.get_width() * scale / raster_scale
        draw_height = texture.get_height() * scale / raster_scale
        x = (width - draw_width) / 2 - wrap_longitude(self.center_lon - lon) * scale
        y = (height - draw_height) / 2 + (self.center_lat - lat) * scale
        snapshot.push_clip(Graphene.Rect().init(0, 0, width, height))
        snapshot.append_texture(texture, Graphene.Rect().init(x, y, draw_width, draw_height))
        snapshot.pop()
        return min(self.zoom, detail)

    def fit_around_origin(self, width, height, *, max_zoom):
        places = self.overview_places()
        lon_distance = max((abs(wrap_longitude(place.lon - self.origin.lon)) for place in places), default=0)
        lat_distance = max((abs(place.lat - self.origin.lat) for place in places), default=0)
        fit_scale = min(width * .44 / max(lon_distance, 7.5), height * .38 / max(lat_distance, 5))
        zoom = min(max_zoom, fit_scale / min(width / 365, height / 168))
        return self.origin.lon, self.origin.lat, zoom

    def scale(self, width, height):
        if self.globe:
            return min(width, height) * .39 * self.zoom * math.pi / 180
        return min(width / 365, height / 168) * self.zoom

    def resize_map(self, multiplier, x=None, y=None):
        self.cancel_view_fit()
        width, height = self.get_width(), self.get_height()
        old_scale = self.scale(width, height)
        old_zoom = self.zoom
        self.zoom = max(min(self.zoom, MIN_MANUAL_ZOOM), min(GLOBE_MAX_ZOOM if self.globe else 96, self.zoom * multiplier))
        new_scale = self.scale(width, height)
        if not self.globe and x is not None and y is not None and old_scale and new_scale:
            self.set_center(
                self.center_lon + (x - width / 2) * (1 / old_scale - 1 / new_scale),
                self.center_lat - (y - height / 2) * (1 / old_scale - 1 / new_scale),
            )
        self.notify_view_changed(navigated=self.zoom != old_zoom)
        self.queue_draw()

    def set_center(self, lon, lat):
        self.center_lon = wrap_longitude(lon)
        self.center_lat = min(89, max(-89, lat))

    def move_pointer(self, _controller, x, y):
        self.pointer = x, y
        self.update_hover()

    def clear_pointer(self, _controller):
        self.pointer = None, None
        self.update_hover()

    def can_hover(self):
        return (not self.map_only and not self.placing_origin
                and self.drag_center is None and self.view_transition is None)

    def query_route_tooltip(self, _widget, x, y, keyboard_mode, tooltip):
        if self.globe_rotating or not self.can_hover():
            return False
        point = None if keyboard_mode or self.filter_location is None else self.destination_at(x, y)
        if point is not None and point.locations:
            caption = ('Remove location filter' if point.locations <= self.map_locations
                       else 'Filter by location')
            tooltip.set_text(f'{point.connection.location_label}\n{caption}')
            return True
        row = None if keyboard_mode else self.connection_at(x, y)
        if row is None:
            if self.map_hint_dismissed:
                return False
            tooltip.set_text(MAP_TOOLTIP.replace('pan', 'rotate', 1) if self.globe else MAP_TOOLTIP)
        else:
            likely = row.service_host and not row.observed_host
            destination = f'{row.destination} (likely)' if likely else row.destination
            logo = connection_destination_logo(row, getattr(self, 'favicons', None))
            provider_logo = organization_logo(row.organization)
            lines = [(row.app, None), (destination, logo)]
            if row.organization and row.organization != row.destination:
                lines.append((row.organization, provider_logo))
            if row.endpoint != row.destination:
                lines.append((row.endpoint, None))
            if row.place and row.place.label:
                lines.append((row.location_label, None))
            if row.vpn_interface:
                lines.append((f'VPN · {row.vpn_interface} · {row.vpn_location}', None))
            if row.classification:
                lines.append((row.classification, None))
            status, caption = connection_status(row)
            if row.observed_verdict:
                lines.append((f'{status} by OpenSnitch', None))
                if row.observed_rule:
                    lines.append((row.observed_rule, None))
            elif status == 'Snoozed':
                lines.append((caption, None))
            if logo is not None:
                content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
                for text, image in lines:
                    caption = Gtk.Label(label=text, xalign=0, wrap=True, max_width_chars=44,
                                        wrap_mode=Pango.WrapMode.WORD_CHAR)
                    content.append(with_logo(caption, image))
                tooltip.set_custom(content)
            else:
                if provider_logo is not None:
                    tooltip.set_icon_from_gicon(provider_logo)
                tooltip.set_text('\n'.join(text for text, _image in lines))
        return True

    def update_hover(self, *, defer_redraw=False):
        row = None
        pin = None
        if not self.globe_rotating and self.pointer[0] is not None and self.can_hover():
            if self.filter_location is not None:
                pin = self.destination_at(*self.pointer)
            if pin is None or not pin.locations:
                row = self.connection_at(*self.pointer)
        hovered = row.key if row is not None else None
        status, caption = connection_status(row) if row is not None else (None, None)
        snooze = caption if status == 'Snoozed' else None
        snooze_changed = snooze != self.hovered_snooze
        self.hovered_snooze = snooze
        cursor = ('grabbing' if self.drag_center is not None else 'crosshair' if self.placing_origin
                  else 'pointer' if hovered is not None or pin is not None else 'grab')
        if cursor != self.cursor_name:
            self.set_cursor_from_name(cursor)
            self.cursor_name = cursor
        if hovered != self.hovered:
            self.hovered = hovered
            if defer_redraw:
                GLib.idle_add(self.refresh_hover)
            else:
                self.queue_draw()
        elif defer_redraw and snooze_changed:
            GLib.idle_add(self.trigger_tooltip_query)

    def refresh_hover(self):
        self.queue_draw()
        self.trigger_tooltip_query()

    def scroll(self, _controller, _dx, dy):
        self.resize_map(1.22 ** -dy, *self.pointer)
        return True

    def pinch_begin(self, *_args):
        self.pinch_zoom = 1

    def pinch_scale(self, gesture, zoom):
        if zoom <= 0:
            return
        valid, x, y = gesture.get_bounding_box_center()
        self.resize_map(zoom / self.pinch_zoom, x if valid else None, y if valid else None)
        self.pinch_zoom = zoom

    def drag_begin(self, *_args):
        self.drag_center = None

    def drag_update(self, _gesture, x, y):
        if math.hypot(x, y) < 4:
            return
        scale = self.scale(self.get_width(), self.get_height())
        if scale:
            self.map_dragged = True
            self.cancel_view_fit()
            if self.drag_center is None:
                self.drag_center = self.center_lon, self.center_lat
                self.update_hover()
            lon, lat = self.drag_center
            horizontal_scale = scale * max(.25, math.cos(math.radians(lat))) if self.globe else scale
            self.set_center(lon - x / horizontal_scale, lat + y / scale)
            self.notify_view_changed(navigated=True)
            self.queue_draw()

    def drag_end(self, *_args):
        self.drag_center = None
        self.drag_texture = None
        self.update_hover()
        self.queue_draw()

    def on_map_pressed(self, *_args):
        self.map_dragged = False

    def click_at(self, gesture, _count, x, y):
        if self.map_dragged:
            return
        if self.placing_origin:
            width, height = self.get_width(), self.get_height()
            if self.globe:
                location = self.globe_projection(width, height).location(x, y)
                if location is not None:
                    lon, lat = location
                    self.choose_origin(lat, lon)
                    gesture.set_state(Gtk.EventSequenceState.CLAIMED)
                return
            scale = self.scale(width, height)
            lat = self.center_lat - (y - height / 2) / scale
            lon = (self.center_lon + (x - width / 2) / scale + 180) % 360 - 180
            if -90 <= lat <= 90:
                self.choose_origin(lat, lon)
                gesture.set_state(Gtk.EventSequenceState.CLAIMED)
            return

        if not self.map_only and self.filter_location is not None:
            point = self.destination_at(x, y)
            if point is not None and point.locations:
                self.set_globe_rotation(False)
                self.filter_location(point.locations)
                gesture.set_state(Gtk.EventSequenceState.CLAIMED)
                return
        row = self.connection_at(x, y)
        if row is not None or self.selected is not None:
            self.set_globe_rotation(False)
            self.select(row)
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)

    def destination_at(self, x, y):
        if not self.points:
            return None
        nearest = min(reversed(self.points), key=lambda point: math.hypot(point.x - x, point.y - y))
        distance = math.hypot(nearest.x - x, nearest.y - y)
        if distance <= 6:
            return nearest
        for point in reversed(self.points):
            bounds = point.label_bounds
            if bounds and bounds[0] <= x <= bounds[2] and bounds[1] <= y <= bounds[3]:
                return point
        return nearest if distance <= 10 else None

    def connection_at(self, x, y):
        point = self.destination_at(x, y)
        if point is not None and point.has_route:
            return point.connection
        return self.route_at(x, y)

    def route_at(self, x, y):
        nearest = None
        distance = ROUTE_HIT_RADIUS ** 2
        for path, row in reversed(self.route_targets):
            candidate = path.distance_squared(x, y, ROUTE_HIT_RADIUS)
            if candidate < distance:
                nearest, distance = row, candidate
        return nearest

    def show_route_menu(self, gesture, _count, x, y, connection_menu):
        if not self.can_hover():
            return
        row = self.connection_at(x, y)
        if row is None:
            return

        self.set_globe_rotation(False)
        gesture.set_state(Gtk.EventSequenceState.CLAIMED)
        connection_menu(self, row, x, y)

    def draw_vulkan_globe(self, snapshot, globe, width, height, moving):
        if not self.try_vulkan_globe or not self.get_realized():
            return False
        try:
            if self.vulkan_globe is None:
                self.vulkan_globe = VulkanGlobe()
            motion_limit = FULLSCREEN_GLOBE_MOTION_PIXELS if self.map_only else GLOBE_MOTION_PIXELS
            self.vulkan_globe.draw(snapshot, self.globe_map, self.basemap, globe, width, height,
                                   self.get_scale_factor(), motion_limit=motion_limit if moving else None)
        except VULKAN_ERRORS as error:
            logging.getLogger(__name__).debug('Using CPU globe renderer: %s', error)
            self.try_vulkan_globe = False
            self.vulkan_globe = None
            return False
        return True

    def do_snapshot(self, snapshot):
        width, height = self.get_width(), self.get_height()
        if self.fit_mode and (width, height) != self.fit_size and width > 0 and height > 0:
            self.fit_size = (width, height)
            previous = self.get_view()
            if self.fit_mode == 'return':
                self.focus_view(self.view_before_selection)
            else:
                view = self.fit_view(width, height, self.fit_mode)
                if self.fit_mode in ('selection', 'trace'):
                    if view is not None and self.view_before_selection is None:
                        self.view_before_selection = previous
                    self.focus_view(view)
                elif view is not None:
                    self.center_lon, self.center_lat, self.zoom = view
            if self.remember_fit and self.get_view() != previous:
                self.notify_view_changed()
        scale = self.scale(width, height)
        if not scale:
            return
        self.route_palette = palette = self.theme_colors.route_palette()
        globe = self.globe_projection(width, height) if self.globe else None

        def project(lon, lat):
            if globe is not None:
                return globe.surface(lon, lat) or (math.inf, math.inf)
            return width / 2 + (lon - self.center_lon) * scale, height / 2 - (lat - self.center_lat) * scale

        def nearest(lon, center):
            return center + (lon - center + 180) % 360 - 180

        bounds = Graphene.Rect().init(0, 0, width, height)
        gpu_drawn = False
        routes_surface = None
        fullscreen_rotation = self.map_only and self.globe_rotating
        if globe is not None:
            label_zoom = min(4, self.zoom)
            moving = self.globe_rotating or self.drag_center is not None or self.view_transition is not None
            gpu_drawn = self.draw_vulkan_globe(snapshot, globe, width, height, moving)
            if gpu_drawn and fullscreen_rotation:
                routes_surface = cairo.RecordingSurface(cairo.CONTENT_COLOR_ALPHA, (0, 0, width, height))
                cr = cairo.Context(routes_surface)
            else:
                cr = snapshot.append_cairo(bounds)
            if not gpu_drawn:
                self.globe_map.draw(cr, self.basemap, globe, width, height, scale_factor=self.get_scale_factor(),
                                    moving=moving)
        elif self.view_transition is not None:
            label_zoom = self.draw_transition_backdrop(snapshot, width, height, scale)
        else:
            label_zoom = self.zoom
            texture_key = (width, height, self.zoom, self.center_lon, self.center_lat)
            if self.drag_center is not None and texture_key != self.texture_key:
                texture, x, y = self.drag_basemap(width, height, scale)
                snapshot.push_clip(bounds)
                snapshot.append_texture(texture, Graphene.Rect().init(x, y, texture.get_width(), texture.get_height()))
                snapshot.pop()
            else:
                if texture_key != self.texture_key:
                    self.texture = self.render_basemap(width, height, project, scale, self.zoom)
                    self.texture_key = texture_key
                snapshot.append_texture(self.texture, bounds)
        if globe is None:
            cr = snapshot.append_cairo(bounds)

        rows = self.rows
        traces = {row.key: waypoints for row in rows if (waypoints := self.route_waypoints(row))}
        destinations = defaultdict(list)
        for row in rows:
            if row.place:
                destinations[(round(row.place.lat, 2), round(row.place.lon, 2))].append(row)
        destination_groups = sorted(destinations.values(), key=len, reverse=True)

        pulse_routes = []
        inline_pulses = (GLib.get_monotonic_time()
                         if gpu_drawn and fullscreen_rotation and motion_enabled(self.get_settings())
                         else None)
        self.route_targets.clear()
        home_lon = nearest(self.origin.lon, self.center_lon) if self.origin else None
        device_point = (min(96, width * .13), height * .72)
        route_groups = []
        for group in destination_groups:
            sockets = [row for row in group if not row.observed_blocked and row.key not in traces]
            attempts = [row for row in group if row.observed_blocked]
            paths = defaultdict(list)
            for row in sockets:
                paths[row.vpn_interface, row.vpn_exit].append(row)
            route_groups.extend(paths.values())
            if attempts:
                route_groups.append(attempts)
        route_groups.extend([row] for row in rows if row.key in traces)
        route_groups.extend([row] for row in rows if row.vpn_exit and not row.place and row.key not in traces)
        focused_group, focused_row = next(
            ((group, row) for group in route_groups for row in group if row.key == self.selected),
            (None, None),
        )
        hovered = self.hovered if self.view_transition is None else None
        exits = {}
        focused_exit = focused_row.vpn_exit if focused_row is not None and focused_row.key not in traces else None
        for group in sorted(route_groups, key=lambda group: group is focused_group):
            selected = group is focused_group
            route_rows = [focused_row] if selected else group
            primary = route_rows[0]
            trace = traces.get(primary.key)
            legs = trace or [(place, None, False) for place in self.connection_places(primary)]
            tunnel = bool(primary.vpn_interface and not trace)
            exit_place = primary.vpn_exit if tunnel else None
            draw_tunnel = exit_place is None or selected or (exit_place not in exits and exit_place != focused_exit)
            if exit_place is not None:
                exits.setdefault(exit_place, UNFOCUSED_OPACITY if focused_group is not None else 1)
                if selected:
                    exits[exit_place] = 1
            self.draw_route(cr, route_rows, legs, home_lon, device_point, project, nearest, pulse_routes,
                            selected=selected, dimmed=focused_group is not None and not selected,
                            hovered=route_rows[0].key == hovered, globe=globe, tunnel=tunnel, draw_tunnel=draw_tunnel,
                            inline_pulses=inline_pulses)

        self.points = []
        compact = width <= COMPACT_MAP_WIDTH
        legend_width = (286 if any(row.observed_blocked and row.place for row in rows)
                        else 260 if any(row.blocked and row.place for row in rows) else 209)
        if any(row.vpn_interface and not row.vpn_exit for row in rows):
            legend_width += 126
        elif any(row.vpn_interface for row in rows):
            legend_width += 62
        if self.map_only:
            occupied = [(width - 340, height - 44, width, height)]
        else:
            occupied = [(0, height - (68 if compact else 52), legend_width, height),
                        (width - 258, height - 71, width, height)]
            heading = self.heading_overlay() if self.heading_overlay is not None else None
            if heading is not None and heading.get_width() and heading.get_height():
                valid, bounds = heading.compute_bounds(self)
                if valid:
                    x, y = bounds.get_x(), bounds.get_y()
                    occupied.append((x - 6, y - 6, x + bounds.get_width() + 6, y + bounds.get_height() + 6))
        pin_text = PangoCairo.create_layout(cr)
        font = Pango.FontDescription.from_string('Sans Bold')
        font.set_absolute_size(10.5 * Pango.SCALE)
        pin_text.set_font_description(font)
        if self.origin:
            origin_point = globe.surface(home_lon, self.origin.lat) if globe else project(home_lon, self.origin.lat)
        else:
            origin_point = device_point if route_groups and globe is None else None
        if origin_point is not None:
            x, y = origin_point
            origin_label = (self.origin.short_label or 'Your location') if self.origin else 'This device · origin unset'
            self.dot(cr, x, y, palette.allowed, 6, home=True)
            bounds = self.label(cr, pin_text, x, y, origin_label, palette.allowed, width, height, occupied)
            if bounds:
                occupied.append(bounds)
            occupied.append((x - 7, y - 7, x + 7, y + 7))

        drawn_hops = set()
        for key in sorted(traces, key=lambda key: key != self.selected):
            opacity = UNFOCUSED_OPACITY if focused_group is not None and key != self.selected else 1
            for place, number, _ in traces[key]:
                coordinate = place.lat, place.lon
                if number is None or coordinate in drawn_hops:
                    continue
                x, y = project(nearest(place.lon, self.center_lon), place.lat)
                if not (0 <= x <= width and 0 <= y <= height):
                    continue
                self.dot(cr, x, y, palette.allowed, 3.5, opacity=opacity)
                name = place.short_label or 'Hop'
                bounds = self.label(cr, pin_text, x, y, f'{number} · {name}', palette.ink,
                                    width, height, occupied, opacity=opacity)
                if bounds:
                    occupied.append(bounds)
                drawn_hops.add(coordinate)
                occupied.append((x - 5, y - 5, x + 5, y + 5))

        for place, opacity in exits.items():
            x, y = project(nearest(place.lon, self.center_lon), place.lat)
            if not (0 <= x <= width and 0 <= y <= height):
                continue
            self.dot(cr, x, y, palette.vpn, 4.5, home=True, opacity=opacity)
            name = f'VPN exit · {place.short_label}' if place.short_label else 'VPN exit'
            bounds = self.label(cr, pin_text, x, y, name, palette.vpn, width, height, occupied, opacity=opacity)
            if bounds:
                occupied.append(bounds)
            occupied.append((x - 6, y - 6, x + 6, y + 6))

        marker_groups = defaultdict(list)
        if not self.map_only:
            for row in self.marker_rows:
                if row.place:
                    marker_groups[(round(row.place.lat, 2), round(row.place.lon, 2))].append(row)
        for coordinate, group in destinations.items():
            if coordinate not in marker_groups:
                marker_groups[coordinate] = group
        visible_markers = []
        for coordinate, group in sorted(marker_groups.items(), key=lambda item: (
            focused_row not in destinations.get(item[0], ()), -len(item[1]),
        )):
            routes = destinations.get(coordinate, ())
            selected = focused_row in routes
            row = focused_row if selected else (routes or group)[0]
            place = row.place
            x, y = project(nearest(place.lon, self.center_lon), place.lat)
            if not (0 <= x <= width and 0 <= y <= height):
                continue
            visible_markers.append((x, y, row, group, routes, selected))
            occupied.append((x - 6, y - 6, x + 6, y + 6))

        for x, y, row, group, routes, selected in visible_markers:
            locations = frozenset((entry.place.city, entry.place.country) for entry in group
                                  if entry.place.city or entry.place.country)
            filtered = not self.map_only and bool(locations & self.map_locations)
            highlighted = selected or filtered
            color, _ = self.route_style((row,) if selected else routes or group)
            opacity = 1 if highlighted else UNFOCUSED_OPACITY if focused_group is not None or not routes else 1
            self.dot(cr, x, y, color, 5 if highlighted else 3.6, home=highlighted, opacity=opacity)
            bounds = self.label(cr, pin_text, x, y, row.place.short_label, color if highlighted else palette.ink,
                                width, height, occupied, opacity=opacity)
            if bounds:
                occupied.append(bounds)
            self.points.append(DestinationPin(x, y, bounds, row, locations, bool(routes)))

        self.animation.set_routes(pulse_routes, width, height, tuple(occupied), palette)
        labels = [] if gpu_drawn else None
        self.basemap.draw_labels(
            cr, project, lambda lon: nearest(lon, self.center_lon), width, height, label_zoom, occupied,
            texture_nodes=labels, scale=self.get_scale_factor(),
        )
        if routes_surface is not None:
            x, y, ink_width, ink_height = routes_surface.ink_extents()
            if ink_width > 0 and ink_height > 0:
                ctx = snapshot.append_cairo(Graphene.Rect().init(x, y, ink_width, ink_height))
                ctx.set_source_surface(routes_surface)
                ctx.paint()
        if labels is not None:
            for texture, rectangle in labels:
                snapshot.append_texture(texture, rectangle)
        self.update_hover(defer_redraw=True)

    def draw_route(self, cr, group, legs, home_lon, device_point, project, nearest, pulses, *,
                   selected, dimmed, hovered, globe, tunnel=False, draw_tunnel=True, inline_pulses=None):
        color, denied = self.route_style(group)
        confirmed = group[0].observed_blocked
        opacity = UNFOCUSED_OPACITY if dimmed and not hovered else 1
        animate = (self.capture_available and not self.show_archived
                   and any(is_open(row) and not row.blocked for row in group))
        activity = [self.activity.get(row.key, (0, 0)) for row in group if not row.blocked] or [(0, 0)]
        up_until = max(up for up, _ in activity)
        down_until = max(down for _, down in activity)

        def stroke(gap, vpn_leg, *, preserve=False):
            self.stroke_route(cr, self.route_palette.vpn if vpn_leg else color, denied, confirmed, gap,
                              selected, hovered, opacity, vpn=vpn_leg, preserve=preserve)

        def register(path, gap, vpn_leg):
            if not self.map_only:
                self.route_targets.append((path, group[0]))
            if animate and not gap and not vpn_leg:
                pulses.append(path)

        if globe is not None:
            start = self.origin
            for index, (place, _, gap) in enumerate(legs):
                vpn_leg = tunnel and index == 0
                if start is not None and (not vpn_leg or draw_tunnel):
                    route = raised_route(start.lon, start.lat, place.lon, place.lat, confirmed)
                    for points in globe.visible_route(route):
                        path = GlobeRoutePath(points, up_until, down_until, selected, dimmed)
                        if path.visible_span(2 * globe.x, 2 * globe.y) is None:
                            continue
                        cr.move_to(*points[0])
                        for point in points[1:]:
                            cr.line_to(*point)
                        inline = inline_pulses is not None and animate and not gap and not vpn_leg
                        stroke(gap, vpn_leg, preserve=inline)
                        if inline:
                            draw_globe_stripes(cr, path, self.route_palette.route_highlight, inline_pulses)
                        else:
                            register(path, gap, vpn_leg)
                start = place
            return

        for lap in (-360, 0, 360) if home_lon is not None else (0,):
            previous_lon = home_lon if home_lon is not None else self.center_lon
            x, y = project(home_lon + lap, self.origin.lat) if self.origin else device_point
            for index, (place, _, gap) in enumerate(legs):
                vpn_leg = tunnel and index == 0
                lon = nearest(place.lon, previous_lon)
                px, py = project(lon + lap, place.lat)
                if vpn_leg and (not draw_tunnel or (x, y) == (px, py)):
                    x, y, previous_lon = px, py, lon
                    continue
                lift = route_lift(px - x, py - y)
                if confirmed:
                    # Keep a denied route visible beside a live route to the same city.
                    lift -= min(15, lift * .8)
                dx, dy = (px - x) / 3, (py - y) / 3
                cr.move_to(x, y)
                cr.curve_to(x + dx, y + dy - lift, px - dx, py - dy - lift, px, py)
                stroke(gap, vpn_leg)
                if not self.map_only or (animate and not gap and not vpn_leg):
                    register(RoutePath(x, y, px, py, lift, up_until, down_until, selected, dimmed), gap, vpn_leg)
                x, y, previous_lon = px, py, lon

    def stroke_route(self, cr, color, denied, confirmed, gap, selected, hovered, opacity, *, vpn=False, preserve=False):
        emphasized = hovered or selected
        cr.set_dash([8, 4, 2, 4] if vpn else [3, 3] if confirmed else [5, 4] if denied or gap else [])
        if hovered:
            cr.set_source_rgba(*color, .32)
            cr.set_line_width(8)
            cr.stroke_preserve()
        cr.set_source_rgba(*self.route_palette.paper, (.92 if emphasized else .58) * opacity)
        cr.set_line_width(5.4 if hovered else 4.0 if selected else 2.8)
        cr.stroke_preserve()
        cr.set_source_rgba(*color, (.75 if gap and not hovered else 1 if emphasized or confirmed else .70) * opacity)
        cr.set_line_width(3.3 if hovered else 2.4 if selected or confirmed else 1.5)
        if preserve:
            cr.stroke_preserve()
        else:
            cr.stroke()

    def route_style(self, group):
        palette = self.route_palette
        if all(row.blocked for row in group):
            return palette.blocked, True
        if all(row.action == 'deny' for row in group):
            return palette.denied, True
        if all(row.last_seen for row in group):
            return palette.ink, True
        return palette.allowed, False

    def dot(self, cr, x, y, color, radius, home=False, *, opacity=1):
        cr.set_source_rgba(*color, (0.22 if home else 0.12) * opacity)
        cr.arc(x, y, radius + (11 if home else 5), 0, math.tau)
        cr.fill()
        cr.set_source_rgba(*self.route_palette.paper, opacity)
        cr.arc(x, y, radius + 1.7, 0, math.tau)
        cr.fill()
        cr.set_source_rgba(*color, opacity)
        cr.arc(x, y, radius, 0, math.tau)
        cr.fill()

    def label(self, cr, layout, x, y, text, color, width, height, occupied, *, opacity=1):
        if not text or not (11 < y < height - 11):
            return None
        layout.set_text(text, -1)
        text_width, text_height = layout.get_pixel_size()
        length, pin_height = text_width + 10, max(18, text_height + 4)
        for left, top in ((x + 9, y - pin_height / 2), (x - length - 9, y - pin_height / 2),
                          (x - length / 2, y + 9), (x - length / 2, y - pin_height - 9)):
            bounds = (left, top, left + length, top + pin_height)
            if left < 0 or bounds[2] > width or top < 0 or bounds[3] > height:
                continue
            if overlaps(bounds, occupied):
                continue
            cr.set_source_rgba(0.0, 0.0, 0.0, 0.23 * opacity)
            cr.rectangle(left, top + 1.5, length, pin_height)
            cr.fill()
            cr.set_source_rgba(*self.route_palette.paper, 0.97 * opacity)
            cr.rectangle(left, top, length, pin_height)
            cr.fill()
            cr.set_source_rgba(*color, opacity)
            cr.move_to(left + 5, top + (pin_height - text_height) / 2)
            PangoCairo.show_layout(cr, layout)
            return bounds
