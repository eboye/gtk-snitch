from functools import lru_cache
import math

import cairo
import numpy as np


GLOBE_MAX_ZOOM = 4


def vector(lon, lat):
    lon, lat = math.radians(lon), math.radians(lat)
    latitude = math.cos(lat)
    return latitude * math.cos(lon), latitude * math.sin(lon), math.sin(lat)


def coordinates(x, y, z):
    return math.degrees(math.atan2(y, x)), math.degrees(math.atan2(z, math.hypot(x, y)))


def dot(a, b):
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def unit(value):
    length = math.hypot(*value)
    return tuple(item / length for item in value)


def route_basis(start, end):
    agreement = max(-1, min(1, dot(start, end)))
    tangent = tuple(b - a * agreement for a, b in zip(start, end))
    if math.hypot(*tangent) < 1e-9:
        axis = min(range(3), key=lambda index: abs(start[index]))
        tangent = tuple((index == axis) - a * start[axis] for index, a in enumerate(start))
    return math.acos(agreement), unit(tangent)


def midpoint(origin, destination):
    start, end = vector(origin.lon, origin.lat), vector(destination.lon, destination.lat)
    angle, tangent = route_basis(start, end)
    return coordinates(*(a * math.cos(angle / 2) + b * math.sin(angle / 2) for a, b in zip(start, tangent)))


@lru_cache(maxsize=2048)
def raised_route(start_lon, start_lat, end_lon, end_lat, low=False):
    start, end = vector(start_lon, start_lat), vector(end_lon, end_lat)
    angle, tangent = route_basis(start, end)
    if angle < 1e-7:
        return ()
    count = max(12, math.ceil(angle * 28))
    altitude = min(.26, angle * .21) * (.48 if low else 1)
    points = [start]
    for index in range(1, count):
        portion = index / count
        a, b = math.cos(portion * angle), math.sin(portion * angle)
        radius = 1 + altitude * math.sin(math.pi * portion)
        points.append(tuple((u * a + v * b) * radius for u, v in zip(start, tangent)))
    points.append(end)
    return tuple(points)


class GlobeProjection:
    def __init__(self, lon, lat, x, y, radius):
        self.x, self.y, self.radius = x, y, radius
        lon, lat = math.radians(lon), math.radians(lat)
        sin_lon, cos_lon = math.sin(lon), math.cos(lon)
        sin_lat, cos_lat = math.sin(lat), math.cos(lat)
        self.forward = cos_lat * cos_lon, cos_lat * sin_lon, sin_lat
        self.east = -sin_lon, cos_lon, 0
        self.north = -sin_lat * cos_lon, -sin_lat * sin_lon, cos_lat

    def camera(self, point):
        return dot(point, self.east), dot(point, self.north), dot(point, self.forward)

    def screen(self, point):
        return self.x + point[0] * self.radius, self.y - point[1] * self.radius

    def surface(self, lon, lat):
        point = self.camera(vector(lon, lat))
        return self.screen(point) if point[2] >= 0 else None

    def location(self, px, py):
        x, y = (px - self.x) / self.radius, (self.y - py) / self.radius
        depth = 1 - x * x - y * y
        if depth < 0:
            return None
        z = math.sqrt(depth)
        return coordinates(*(x * east + y * north + z * forward
                             for east, north, forward in zip(self.east, self.north, self.forward)))

    @staticmethod
    def visible(point):
        x, y, z = point
        return z >= 0 or x * x + y * y >= 1

    def edge(self, front, back):
        for _ in range(8):
            mid = tuple((a + b) / 2 for a, b in zip(front, back))
            if self.visible(mid):
                front = mid
            else:
                back = mid
        return self.screen(front)

    def visible_route(self, points):
        spans = []
        span = []
        previous = None
        for point in points:
            current = self.camera(point)
            if self.visible(current):
                if previous is not None and not span:
                    span.append(self.edge(current, previous))
                span.append(self.screen(current))
            elif span:
                span.append(self.edge(previous, current))
                spans.append(tuple(span))
                span = []
            previous = current
        if len(span) > 1:
            spans.append(tuple(span))
        return spans


def blend_pixels(left, right, weight):
    # Cairo RGB24 stores the channels in the low 24 bits of each native uint32.
    # Blend red and blue independently in the two 16-bit lanes.
    rb = ((left & 0xFF00FF) * (256 - weight) + (right & 0xFF00FF) * weight + 0x800080) >> 8
    green = ((left & 0x00FF00) * (256 - weight) + (right & 0x00FF00) * weight + 0x008000) >> 8
    return (rb & 0xFF00FF) | (green & 0x00FF00)


class GlobeMap:
    def __init__(self):
        self.palette = None
        self.source = None
        self.key = None
        self.image = None
        self.uv_key = None
        self.uv = None

    def update_source(self, basemap):
        if basemap.palette == self.palette:
            return
        width, height = 4096, 2048
        self.source = cairo.ImageSurface(cairo.FORMAT_RGB24, width, height)
        scale = width / 360
        basemap.draw(cairo.Context(self.source), lambda lon, lat: ((lon + 180) * scale, (90 - lat) * scale),
                     width, height, scale, 1.25)
        self.source.flush()
        self.palette = basemap.palette
        self.key = None
        self.uv_key = None

    def texture_coordinates(self, projection, width, height, extent_x, extent_y):
        sin_lat, cos_lat = projection.forward[2], projection.north[2]
        span_x, span_y = extent_x / projection.radius, extent_y / projection.radius
        key = (width, height, span_x, span_y, sin_lat, cos_lat)
        if key != self.uv_key:
            x = ((np.arange(width, dtype=np.float32) + .5) * (2 * span_x / width) - span_x)[None, :]
            y = (span_y - (np.arange(height, dtype=np.float32) + .5) * (2 * span_y / height))[:, None]
            depth = 1 - x * x - y * y
            z = np.sqrt(np.maximum(depth, 0))
            source_width, source_height = self.source.get_width(), self.source.get_height()
            source_stride = self.source.get_stride() // 4
            longitude = np.arctan2(x, z * cos_lat - y * sin_lat)
            latitude = np.arcsin(np.clip(y * cos_lat + z * sin_lat, -1, 1))
            # Subtract half a pixel because the source's texels are centered on half-integers.
            u = np.rint((source_width / 2 - .5 + longitude * (source_width / math.tau)) * 256).astype(np.int32)
            v = np.rint((source_height / 2 - .5 - latitude * (source_height / math.pi)) * 256)
            v = np.clip(v, 0, (source_height - 1) * 256).astype(np.int32)
            self.uv = (u, (v >> 8) * source_stride, np.minimum((v >> 8) + 1, source_height - 1) * source_stride,
                       (v & 255).astype(np.uint32), depth < 0)
            self.uv_key = key
        return self.uv

    def render(self, basemap, projection, width, height, extent_x, extent_y):
        self.update_source(basemap)
        key = (projection.forward, width, height, extent_x / projection.radius, extent_y / projection.radius)
        if key == self.key:
            return self.image

        source_width = self.source.get_width()
        original = np.frombuffer(self.source.get_data(), dtype=np.uint32)
        u, top, bottom, weight_y, outside = self.texture_coordinates(projection, width, height, extent_x, extent_y)
        # Longitude rotation only shifts U, so automatic rotation can reuse the projection.
        offset = round(math.atan2(projection.forward[1], projection.forward[0]) * source_width * 256 / math.tau)
        u = u + offset
        # The equirectangular atlas uses a power-of-two width, including at the seam.
        mask = source_width - 1
        left = (u >> 8) & mask
        right = (left + 1) & mask
        weight_x = (u & 255).astype(np.uint32)
        upper = blend_pixels(original[top + left], original[top + right], weight_x)
        lower = blend_pixels(original[bottom + left], original[bottom + right], weight_x)
        pixels = blend_pixels(upper, lower, weight_y)
        red, green, blue = (round(channel * 255) for channel in basemap.palette.water)
        pixels[outside] = (red << 16) | (green << 8) | blue
        self.image = cairo.ImageSurface.create_for_data(pixels, cairo.FORMAT_RGB24, width, height, pixels.strides[0])
        self.key = key
        return self.image

    def draw(self, cr, basemap, projection, width, height, *, scale_factor=1, moving=False):
        cr.set_source_rgb(*basemap.palette.paper)
        cr.paint()
        x, y, radius = projection.x, projection.y, projection.radius
        cr.arc(x, y, radius + 4, 0, math.tau)
        cr.set_source_rgba(*basemap.palette.river, .24)
        cr.fill()
        cr.save()
        cr.arc(x, y, radius, 0, math.tau)
        cr.clip()
        # At high zoom the viewport may show only a small part of the sphere.
        extent_x, extent_y = min(radius, width / 2), min(radius, height / 2)
        budget = 640 if moving else 2048
        density = min(scale_factor, budget / (2 * max(extent_x, extent_y)))
        raster_width, raster_height = math.ceil(extent_x * 2 * density), math.ceil(extent_y * 2 * density)
        image = self.render(basemap, projection, raster_width, raster_height, extent_x, extent_y)
        cr.save()
        cr.translate(x - extent_x, y - extent_y)
        cr.scale(2 * extent_x / raster_width, 2 * extent_y / raster_height)
        cr.set_source_surface(image)
        cr.get_source().set_extend(cairo.EXTEND_PAD)
        cr.get_source().set_filter(cairo.FILTER_BILINEAR)
        cr.paint()
        cr.restore()
        shade = cairo.RadialGradient(x - radius * .24, y - radius * .29, radius * .15, x, y, radius)
        shade.add_color_stop_rgba(0, 1, 1, 1, .07)
        shade.add_color_stop_rgba(.66, 0, 0, 0, .02)
        shade.add_color_stop_rgba(1, 0, .07, .13, .44)
        cr.set_source(shade)
        cr.paint()
        cr.restore()
