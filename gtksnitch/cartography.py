from dataclasses import dataclass
from collections import defaultdict
from functools import lru_cache
import gzip
import json
import math
from pathlib import Path
import sys

import cairo
import gi

gi.require_version('Rsvg', '2.0')
gi.require_version('PangoCairo', '1.0')
gi.require_version('Gdk', '4.0')
gi.require_version('Graphene', '1.0')
from gi.repository import Gdk, GLib, Graphene, Pango, PangoCairo, Rsvg

from .map_detail import MapDetail


ROAD_ZOOM = 6
TOWN_ZOOM = 9


@dataclass(frozen=True)
class MapPalette:
    water: tuple
    land: str
    coast: str
    river: tuple
    border: tuple
    road: tuple
    highway: tuple
    paper: tuple
    ink: tuple
    country: tuple


LIGHT = MapPalette(
    water=(0.79, 0.90, 0.93), land='#e9efdc', coast='#96b4a6',
    river=(0.33, 0.60, 0.69), border=(0.46, 0.54, 0.45),
    road=(0.56, 0.45, 0.32), highway=(0.76, 0.51, 0.25),
    paper=(0.99, 1.0, 0.97), ink=(0.10, 0.22, 0.28), country=(0.30, 0.36, 0.28),
)
DARK = MapPalette(
    water=(0.061, 0.116, 0.160), land='#293d3e', coast='#57736d',
    river=(0.25, 0.52, 0.62), border=(0.46, 0.56, 0.50),
    road=(0.64, 0.57, 0.44), highway=(0.80, 0.64, 0.39),
    paper=(0.083, 0.132, 0.153), ink=(0.87, 0.94, 0.95), country=(0.68, 0.78, 0.69),
)


def overlaps(bounds, occupied):
    left, top, right, bottom = bounds
    return any(left < x2 and right > x1 and top < y2 and bottom > y1
               for x1, y1, x2, y2 in occupied)


def surface_texture(surface):
    surface.flush()
    # PyGObject copies bytes in one block, but converts a memoryview one byte at a time.
    pixel_format = (Gdk.MemoryFormat.B8G8R8A8_PREMULTIPLIED if sys.byteorder == 'little'
                    else Gdk.MemoryFormat.A8R8G8B8_PREMULTIPLIED)
    return Gdk.MemoryTexture.new(surface.get_width(), surface.get_height(), pixel_format,
                                 GLib.Bytes.new(bytes(surface.get_data())), surface.get_stride())


def paint_label(cr, text, palette, country):
    PangoCairo.layout_path(cr, text)
    cr.set_line_width(1.5 if country else 1.0)
    cr.set_source_rgba(*palette.paper, 0.65 if country else 0.5)
    cr.stroke_preserve()
    cr.set_source_rgba(*(palette.country if country else palette.ink), 0.78 if country else 0.65)
    cr.fill()


@lru_cache(maxsize=1024)
def label_texture(name, font_size, country, palette, scale):
    # Geographic names keep the same glyphs as the globe rotates. Only their screen
    # positions and collision bounds change, so GTK can reuse each small texture.
    text = PangoCairo.create_layout(cairo.Context(cairo.ImageSurface(cairo.FORMAT_ARGB32, 1, 1)))
    font = Pango.FontDescription.from_string('Sans')
    font.set_absolute_size(font_size * Pango.SCALE)
    font.set_weight(Pango.Weight.SEMIBOLD if country else Pango.Weight.NORMAL)
    text.set_font_description(font)
    text.set_text(name, -1)
    ink, logical = text.get_pixel_extents()
    padding = 2
    surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, (ink.width + 2 * padding) * scale,
                                 (ink.height + 2 * padding) * scale)
    cr = cairo.Context(surface)
    cr.scale(scale, scale)
    cr.move_to(padding - ink.x, padding - ink.y)
    paint_label(cr, text, palette, country)
    baseline = text.get_baseline() / Pango.SCALE
    return surface_texture(surface), logical.width, ink.x - padding, ink.y - padding - baseline


class Basemap:
    def __init__(self):
        assets = Path(__file__).parent / 'assets'
        with gzip.open(assets / 'geography.json.gz', 'rt', encoding='utf-8') as source:
            self.features = json.load(source)
        self.coastlines = Rsvg.Handle.new_from_file(str(assets / 'coastlines.svg'))
        self.detail = None
        self.local_towns = []
        self.close_coast = False
        self.set_palette(LIGHT)

    def set_palette(self, palette):
        self.palette = palette
        stroke = 'none' if self.close_coast else palette.coast
        css = f'path {{ fill: {palette.land}; stroke: {stroke}; stroke-width: 1.8; }}'
        self.coastlines.set_stylesheet(css.encode('ascii'))

    @staticmethod
    def trace(cr, points, project, offset):
        longitude, latitude = points[0]
        cr.move_to(*project(longitude + offset, latitude))
        for longitude, latitude in points[1:]:
            cr.line_to(*project(longitude + offset, latitude))

    @staticmethod
    def visible(bounds, project, offset, width, height):
        west, south, east, north = bounds
        x1, y1 = project(west + offset, north)
        x2, y2 = project(east + offset, south)
        return x1 <= width and x2 >= 0 and y1 <= height and y2 >= 0

    def draw(self, cr, project, width, height, scale, zoom):
        close_coast = zoom >= 14
        if close_coast != self.close_coast:
            self.close_coast = close_coast
            self.set_palette(self.palette)

        cr.set_source_rgb(*self.palette.water)
        cr.paint()
        offsets = [offset for offset in (-360, 0, 360)
                   if self.visible((-180, -90, 180, 90), project, offset, width, height)]
        viewport = Rsvg.Rectangle()
        viewport.width = 360 * scale
        viewport.height = 180 * scale
        for offset in offsets:
            viewport.x, viewport.y = project(-180 + offset, 90)
            self.coastlines.render_document(cr, viewport)

        cr.set_line_join(cairo.LINE_JOIN_ROUND)
        cr.set_fill_rule(cairo.FILL_RULE_EVEN_ODD)
        cr.set_source_rgb(*self.palette.water)
        lake_rank = 2 if zoom < 2 else 6 if zoom < 4 else 9
        for offset in offsets:
            for rank, bounds, rings in self.features['lakes']:
                if rank > lake_rank or not self.visible(bounds, project, offset, width, height):
                    continue
                for ring in rings:
                    self.trace(cr, ring, project, offset)
                    cr.close_path()
                cr.fill()

        river_rank = 3 if zoom < 2 else 5 if zoom < 4 else 9
        cr.set_line_width(0.6 if zoom < 2 else 0.95)
        cr.set_source_rgba(*self.palette.river, 0.75)
        for offset in offsets:
            for rank, bounds, points in self.features['rivers']:
                if rank <= river_rank and self.visible(bounds, project, offset, width, height):
                    self.trace(cr, points, project, offset)
        cr.stroke()

        cr.set_line_width(0.55 if zoom < 2 else 0.8)
        cr.set_source_rgba(*self.palette.border, 0.4)
        for offset in offsets:
            for _, bounds, points in self.features['borders']:
                if self.visible(bounds, project, offset, width, height):
                    self.trace(cr, points, project, offset)
        cr.stroke()

        self.local_towns = []
        if zoom >= ROAD_ZOOM:
            self.draw_detail(cr, project, width, height, scale, zoom, offsets)

    def draw_detail(self, cr, project, width, height, scale, zoom, offsets):
        if self.detail is None:
            self.detail = MapDetail()
        road_rank = 4 if zoom < 12 else 6 if zoom < 24 else 8 if zoom < 45 else 10
        min_population = 50_000 if zoom < 16 else 15_000 if zoom < 28 else 5_000 if zoom < 48 else 1_000

        road_groups = defaultdict(list)
        for offset in offsets:
            x, y = project(offset, 0)
            bounds = (-x / scale, (y - height) / scale, (width - x) / scale, y / scale)
            for rank, points in self.detail.roads(bounds, road_rank):
                road_groups[rank <= 5].append((offset, points))
            if zoom >= TOWN_ZOOM:
                self.local_towns.extend(self.detail.towns(bounds, min_population))

        cr.set_line_cap(cairo.LINE_CAP_ROUND)
        for major, color in ((False, self.palette.road), (True, self.palette.highway)):
            for offset, points in road_groups[major]:
                self.trace(cr, points, project, offset)
            line_width = (1.45 if major else 0.85) if zoom >= 16 else (1.0 if major else 0.7)
            if major and zoom >= 12:
                cr.set_line_width(line_width + 1.15)
                cr.set_source_rgba(*self.palette.paper, 0.7)
                cr.stroke_preserve()
            cr.set_line_width(line_width)
            cr.set_source_rgba(*color, 0.87 if major else 0.68)
            cr.stroke()

    def draw_labels(self, cr, project, nearest, width, height, zoom, occupied, *, texture_nodes=None, scale=1):
        cr.set_dash([])
        country_rank = 2 if zoom < 2 else 4 if zoom < 4 else 7
        city_rank = 1 if zoom < 2 else 5 if zoom < 4 else 10
        countries = [(name, lon, lat) for rank, name, lon, lat in self.features['countries']
                     if rank <= country_rank]
        if zoom >= TOWN_ZOOM:
            cities = [(name, lon, lat) for _, name, lon, lat in
                      sorted(self.local_towns, key=lambda town: town[0], reverse=True)]
        else:
            cities = [(name, lon, lat) for rank, name, lon, lat in self.features['cities']
                      if rank <= city_rank]

        if texture_nodes is None:
            text = PangoCairo.create_layout(cr)
            font = Pango.FontDescription.from_string('Sans')
        for country, places in ((True, countries), (False, cities)):
            font_size = (9 if zoom < 2 else 10.5) if country else (9 if zoom < 4 else 10)
            if texture_nodes is None:
                font.set_absolute_size(font_size * Pango.SCALE)
                font.set_weight(Pango.Weight.SEMIBOLD if country else Pango.Weight.NORMAL)
                text.set_font_description(font)
            for name, lon, lat in places:
                x, y = project(nearest(lon), lat)
                if not (12 <= x <= width - 12 and 13 <= y <= height - 13):
                    continue
                name = name.upper() if country else name
                if texture_nodes is None:
                    text.set_text(name, -1)
                    text_width, _ = text.get_pixel_size()
                else:
                    texture, text_width, inset_x, inset_y = label_texture(name, font_size, country, self.palette, scale)
                left = x - text_width / 2 if country else x + 4
                bounds = (left - 5, y - 9, left + text_width + 5, y + 8)
                if bounds[0] < 0 or bounds[2] > width or overlaps(bounds, occupied):
                    continue
                occupied.append(bounds)
                if texture_nodes is None:
                    cr.move_to(left, y + 3 - text.get_baseline() / Pango.SCALE)
                    paint_label(cr, text, self.palette, country)
                else:
                    rect = Graphene.Rect().init(left + inset_x, y + 3 + inset_y,
                                                texture.get_width() / scale, texture.get_height() / scale)
                    texture_nodes.append((texture, rect))
                if not country:
                    cr.set_source_rgba(*self.palette.ink, 0.65)
                    cr.arc(x, y, 1.2, 0, math.tau)
                    cr.fill()
