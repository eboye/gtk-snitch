from dataclasses import dataclass
from functools import cached_property
import math

import cairo
import gi

gi.require_version('Adw', '1')
gi.require_version('Gsk', '4.0')
from gi.repository import Adw, Gdk, GLib, Graphene, Gsk, Gtk

from .connections import UDP_PEER_STATE
from .live import traffic_deltas


ACTIVITY_WINDOW_US = 2_800_000
FRAME_INTERVAL_US = 32_000
UNFOCUSED_OPACITY = .62
MAX_ROUTE_LIFT = 85
IDLE_STRIPE_ALPHA = .52
ACTIVE_STRIPE_ALPHA = .76


def stripe_phases(route, now, seconds):
    upload, download = route.up_until > now, route.down_until > now
    if upload:
        yield 90 * seconds, True
    if download:
        yield -90 * seconds - 28, True
    if not (upload or download):
        yield 32 * seconds, False


def stripe_opacities(alpha):
    return (0, 0), (.09, alpha), (.35, alpha), (.50, 0), (1, 0)


def stripe_geometry(route, length, start, direction, phase, active):
    period = min(length, 62 if active else 76)
    width = (1.55 if route.selected else 1.15) if active else .9
    end_x, end_y = route.point(1)
    offset = (phase - end_x * .31 - end_y * .19) % period
    x, y = start
    dx, dy = direction
    first = (x + dx * offset, y + dy * offset)
    return first, (first[0] + dx * period, first[1] + dy * period), width


def draw_globe_stripes(cr, route, color, now):
    """Paint into the current route layer so fullscreen rotation needs no mask pass."""
    length = sum(math.dist(start, end) for start, end in zip(route.points, route.points[1:]))
    start, end = route.points[0], route.points[-1]
    chord = math.dist(start, end)
    if length >= 12 and chord:
        direction = ((end[0] - start[0]) / chord, (end[1] - start[1]) / chord)
        cr.save()
        cr.set_dash([])
        cr.set_line_cap(cairo.LINE_CAP_ROUND)
        for phase, active in stripe_phases(route, now, now / GLib.USEC_PER_SEC):
            first, second, width = stripe_geometry(route, length, start, direction, phase, active)
            gradient = cairo.LinearGradient(*first, *second)
            gradient.set_extend(cairo.EXTEND_REPEAT)
            alpha = (ACTIVE_STRIPE_ALPHA if active else IDLE_STRIPE_ALPHA) * (UNFOCUSED_OPACITY if route.dimmed else 1)
            for offset, opacity in stripe_opacities(alpha):
                gradient.add_color_stop_rgba(offset, *color, opacity)
            cr.set_source(gradient)
            cr.set_line_width(width)
            cr.stroke_preserve()
        cr.restore()
    cr.new_path()


def route_lift(dx, dy):
    return min(MAX_ROUTE_LIFT, math.hypot(dx, dy) * .23)


def route_top(start_y, end_y, lift):
    curvature = 3 * lift
    dy = end_y - start_y
    if abs(dy) >= curvature:
        return min(start_y, end_y)
    progress = (curvature - dy) / (2 * curvature)
    return start_y + dy * progress - curvature * progress * (1 - progress)


def motion_enabled(settings):
    return settings.get_property('gtk-enable-animations') and not (
        settings.find_property('gtk-interface-reduced-motion') is not None
        and settings.get_property('gtk-interface-reduced-motion') == Gtk.ReducedMotion.REDUCE
    )


def is_open(row):
    return not row.last_seen and (row.state in ('Connected', UDP_PEER_STATE) or row.action == 'allow')


def track_activity(previous, current, activity, now):
    deltas = traffic_deltas(previous, current)
    recent = {}
    for row in current:
        if not is_open(row):
            continue
        up, down = activity.get(row.key, (0, 0))
        sent, received = deltas.get(row.key, (0, 0))
        if sent:
            up = now + ACTIVITY_WINDOW_US
        if received:
            down = now + ACTIVITY_WINDOW_US
        if max(up, down) > now:
            recent[row.key] = up, down
    return recent


@dataclass(frozen=True)
class RoutePath:
    x: float
    y: float
    end_x: float
    end_y: float
    lift: float
    up_until: int
    down_until: int
    selected: bool
    dimmed: bool = False

    def visible_span(self, width, height):
        # The curve is linear in x and bows upward by at most three quarters of its lift.
        start, end = 0.0, 1.0
        for origin, step, low, high in (
            (self.x, self.end_x - self.x, -8, width + 8),
            (self.y, self.end_y - self.y, -8, height + 8 + self.lift * .75),
        ):
            if not step:
                if not low <= origin <= high:
                    return None
                continue
            a, b = sorted(((low - origin) / step, (high - origin) / step))
            start, end = max(start, a), min(end, b)
        return (start, end) if start <= end else None

    def point(self, progress):
        # The control points divide the chord in thirds and lift both interior points equally.
        x = self.x + (self.end_x - self.x) * progress
        y = self.y + (self.end_y - self.y) * progress - 3 * self.lift * progress * (1 - progress)
        return x, y

    def distance_squared(self, x, y, radius):
        if not (min(self.x, self.end_x) - radius <= x <= max(self.x, self.end_x) + radius
                and min(self.y, self.end_y) - self.lift * .75 - radius <= y <= max(self.y, self.end_y) + radius):
            return math.inf
        # Twelve segments approximate the curve within half a pixel at the maximum lift of 85 pixels.
        best = math.inf
        start_x, start_y = self.x, self.y
        for step in range(1, 13):
            end_x, end_y = self.point(step / 12)
            dx, dy = end_x - start_x, end_y - start_y
            length_squared = dx * dx + dy * dy
            if length_squared:
                offset_x, offset_y = x - start_x, y - start_y
                along = min(1, max(0, (offset_x * dx + offset_y * dy) / length_squared))
                best = min(best, (offset_x - along * dx) ** 2 + (offset_y - along * dy) ** 2)
            start_x, start_y = end_x, end_y
        return best

    def gtk_path(self, start, end):
        x, y = self.point(start)
        end_x, end_y = self.point(end)
        third = (end - start) / 3
        dx = (self.end_x - self.x) * third
        dy = self.end_y - self.y
        first_dy = (dy + 3 * self.lift * (2 * start - 1)) * third
        last_dy = (dy + 3 * self.lift * (2 * end - 1)) * third
        builder = Gsk.PathBuilder.new()
        builder.move_to(x, y)
        builder.cubic_to(x + dx, y + first_dy, end_x - dx, end_y - last_dy, end_x, end_y)
        return builder.to_path()


@dataclass(frozen=True)
class GlobeRoutePath:
    points: tuple[tuple[float, float], ...]
    up_until: int
    down_until: int
    selected: bool
    dimmed: bool

    @cached_property
    def bounds(self):
        xs, ys = zip(*self.points)
        return min(xs), min(ys), max(xs), max(ys)

    def visible_span(self, width, height):
        left, top, right, bottom = self.bounds
        if right >= -8 and left <= width + 8 and bottom >= -8 and top <= height + 8:
            return 0, 1

    def point(self, progress):
        if progress >= 1:
            return self.points[-1]
        step = max(0, progress) * (len(self.points) - 1)
        index = int(step)
        start, end = self.points[index:index + 2]
        return tuple(a + (b - a) * (step - index) for a, b in zip(start, end))

    def gtk_path(self, _start, _end):
        builder = Gsk.PathBuilder.new()
        builder.move_to(*self.points[0])
        for point in self.points[1:]:
            builder.line_to(*point)
        return builder.to_path()

    def distance_squared(self, x, y, radius):
        left, top, right, bottom = self.bounds
        if not (left - radius <= x <= right + radius and top - radius <= y <= bottom + radius):
            return math.inf
        best = radius * radius
        for (sx, sy), (ex, ey) in zip(self.points, self.points[1:]):
            dx, dy = ex - sx, ey - sy
            length = dx * dx + dy * dy
            if length:
                along = min(1, max(0, ((x - sx) * dx + (y - sy) * dy) / length))
                best = min(best, (x - sx - along * dx) ** 2 + (y - sy - along * dy) ** 2)
        return best


class RouteAnimation(Gtk.Widget):
    def __init__(self):
        super().__init__(can_target=False, hexpand=True, vexpand=True)
        self.connect('map', self.watch_settings)
        self.connect('unmap', self.stop_watching)
        self.paths = []
        self.mask = None
        self.palette = None
        self.strokes = {width: Gsk.Stroke.new(width) for width in (.9, 1.15, 1.55)}
        for stroke in self.strokes.values():
            stroke.set_line_cap(Gsk.LineCap.ROUND)
        self.settings_signals = []
        self.progress = 0.0
        self.cycles = 0
        self.last_frame = 0
        target = Adw.CallbackAnimationTarget.new(self.advance)
        self.motion = Adw.TimedAnimation.new(self, 0, 1, 1000, target)
        self.motion.set_easing(Adw.Easing.LINEAR)
        self.motion.set_repeat_count(0)

    def set_routes(self, routes, width, height, obstacles, palette):
        if not routes and not self.paths:
            return
        self.paths = []
        for route in routes:
            span = route.visible_span(width, height)
            if not span:
                continue
            path = route.gtk_path(*span)
            length = Gsk.PathMeasure.new(path).get_length()
            if length >= 12:
                start_x, start_y = route.point(span[0])
                end_x, end_y = route.point(span[1])
                chord = math.hypot(end_x - start_x, end_y - start_y)
                if chord:
                    direction = (end_x - start_x) / chord, (end_y - start_y) / chord
                    self.paths.append((route, path, length, (start_x, start_y), direction))
        self.mask = self.label_mask(obstacles, width, height) if self.paths else None
        if self.palette != palette:
            self.palette = palette
            self.stops = {
                (active, dimmed): self.stripe_stops(palette.route_highlight, alpha * opacity)
                for active, alpha in ((False, IDLE_STRIPE_ALPHA), (True, ACTIVE_STRIPE_ALPHA))
                for dimmed, opacity in ((False, 1), (True, UNFOCUSED_OPACITY))
            }
        self.sync_animation()

    @staticmethod
    def label_mask(obstacles, width, height):
        if not obstacles:
            return None
        snapshot = Gtk.Snapshot.new()
        opaque = Gdk.RGBA()
        opaque.alpha = 1
        for left, top, right, bottom in obstacles:
            bounds = Graphene.Rect().init(left - 1, top - 1, right - left + 2, bottom - top + 2)
            snapshot.append_color(opaque, bounds)
        return snapshot.to_paintable(Graphene.Size().init(width, height))

    def watch_settings(self, _widget):
        settings = self.get_settings()
        self.settings_signals = [settings.connect('notify::gtk-enable-animations', self.sync_animation)]
        if settings.find_property('gtk-interface-reduced-motion') is not None:
            self.settings_signals.append(settings.connect('notify::gtk-interface-reduced-motion',
                                                          self.sync_animation))
        self.sync_animation()

    def stop_watching(self, _widget):
        settings = self.get_settings()
        for signal in self.settings_signals:
            settings.disconnect(signal)
        self.settings_signals.clear()
        self.stop_animation()

    def stop_animation(self):
        if self.motion.get_state() != Adw.AnimationState.IDLE:
            self.motion.reset()
        self.progress = 0.0
        self.cycles = 0

    def sync_animation(self, *_args):
        if self.paths and self.get_mapped() and motion_enabled(self.get_settings()):
            if self.motion.get_state() != Adw.AnimationState.PLAYING:
                self.motion.play()
        else:
            self.stop_animation()
        self.queue_draw()

    def advance(self, progress, *_args):
        if progress < self.progress:
            self.cycles += 1
        self.progress = progress
        now = GLib.get_monotonic_time()
        if now - self.last_frame >= FRAME_INTERVAL_US:
            self.last_frame = now
            self.queue_draw()

    def do_snapshot(self, snapshot):
        if self.motion.get_state() != Adw.AnimationState.PLAYING:
            return
        now = GLib.get_monotonic_time()
        seconds = self.cycles + self.progress
        bounds = Graphene.Rect().init(0, 0, self.get_width(), self.get_height())
        if self.mask is not None:
            snapshot.push_mask(Gsk.MaskMode.INVERTED_ALPHA)
            self.mask.snapshot(snapshot, self.get_width(), self.get_height())
            snapshot.pop()
        for route, *stroke_path in self.paths:
            for phase, active in stripe_phases(route, now, seconds):
                self.draw_stream(snapshot, bounds, route, *stroke_path, phase=phase, active=active)
        if self.mask is not None:
            snapshot.pop()

    @staticmethod
    def stripe_stops(color, alpha):
        stops = []
        for offset, opacity in stripe_opacities(alpha):
            rgba = Gdk.RGBA()
            rgba.red, rgba.green, rgba.blue = color
            rgba.alpha = opacity
            stop = Gsk.ColorStop()
            stop.offset, stop.color = offset, rgba
            stops.append(stop)
        return stops

    def draw_stream(self, snapshot, bounds, route, path, length, start, direction, *, phase, active):
        origin, end, width = stripe_geometry(route, length, start, direction, phase, active)
        first = Graphene.Point().init(*origin)
        second = Graphene.Point().init(*end)
        # The stroke stays fixed so GSK can reuse its mask while only the fill moves.
        snapshot.push_stroke(path, self.strokes[width])
        snapshot.append_repeating_linear_gradient(bounds, first, second, self.stops[active, route.dimmed])
        snapshot.pop()
