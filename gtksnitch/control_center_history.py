from dataclasses import dataclass
from math import ceil

from gi.repository import Gdk, Gtk

from .connections import Connection
from .live import TrafficBucket, sum_traffic
from .theme import ThemeColors
from .traffic_chart import draw_traffic_columns

INTERVAL_SECONDS = 10
INTERVAL_COUNT = 30
CHART_HEIGHT = {'compact': 48, 'standard': 66, 'expanded': 92}
SCRUB_HINT = 'Move across the chart to inspect activity. Click or use the arrow keys to hold an interval. Esc returns to live traffic.'


@dataclass(frozen=True)
class RecentInterval:
    start: int
    end: int
    samples: tuple[TrafficBucket, ...]
    blocks: tuple[Connection, ...]
    totals: tuple[int, int] | None


def recent_intervals(samples, *, now):
    end = ceil(now / INTERVAL_SECONDS) * INTERVAL_SECONDS
    start = end - INTERVAL_COUNT * INTERVAL_SECONDS
    captures = [[] for _ in range(INTERVAL_COUNT)]
    blocks = [{} for _ in range(INTERVAL_COUNT)]

    def slot(timestamp):
        return ceil((timestamp - start) / INTERVAL_SECONDS) - 1

    for sample in reversed(samples):
        if sample.ended_at <= start:
            break
        if not 0 <= (index := slot(sample.ended_at)) < INTERVAL_COUNT:
            continue
        captures[index].append(sample)
        for row in sample.events:
            if row.observed_blocked and 0 <= (index := slot(row.last_seen)) < INTERVAL_COUNT:
                group = blocks[index]
                if row.key not in group or row.last_seen > group[row.key].last_seen:
                    group[row.key] = row

    return tuple(RecentInterval(
        start + index * INTERVAL_SECONDS, start + (index + 1) * INTERVAL_SECONDS,
        tuple(reversed(captures[index])), tuple(sorted(blocks[index].values(), key=lambda row: -row.last_seen)),
        sum_traffic(counts for sample in captures[index] for counts in sample.deltas.values()),
    ) for index in range(INTERVAL_COUNT))


class HistoryScrubber(Gtk.DrawingArea):
    def __init__(self, changed):
        super().__init__(hexpand=True, focusable=True)
        self.changed = changed
        self.intervals = ()
        self.available = False
        self.hovered = self.pinned = None
        self.pointer_x = None
        self.theme = ThemeColors(self.queue_draw)
        self.set_draw_func(self.draw)
        self.set_tooltip_text(SCRUB_HINT)
        self.update_property([Gtk.AccessibleProperty.LABEL, Gtk.AccessibleProperty.DESCRIPTION],
                             ['Traffic over the past five minutes', SCRUB_HINT])

        motion = Gtk.EventControllerMotion()
        motion.connect('enter', self.preview)
        motion.connect('motion', self.preview)
        motion.connect('leave', self.leave)
        self.add_controller(motion)
        click = Gtk.GestureClick(button=Gdk.BUTTON_PRIMARY)
        click.connect('released', self.pin)
        self.add_controller(click)
        keys = Gtk.EventControllerKey()
        keys.connect('key-pressed', self.key_pressed)
        self.add_controller(keys)

    def set_samples(self, samples, *, now):
        self.intervals = recent_intervals(samples, now=now)
        self.available = any(interval.samples or interval.blocks for interval in self.intervals)
        if not self.available or self.pinned is not None and not (
            self.intervals[0].start <= self.pinned <= self.intervals[-1].start
        ):
            self.pinned = self.hovered = self.pointer_x = None
        elif self.pointer_x is not None and self.pinned is None:
            self.hovered = self.interval_at(self.pointer_x).start
        self.set_cursor_from_name('crosshair' if self.available else None)
        self.queue_draw()

    @property
    def selection(self):
        selected = self.pinned if self.pinned is not None else self.hovered
        return next((interval for interval in self.intervals if interval.start == selected), None)

    def interval_at(self, x):
        index = int(x * INTERVAL_COUNT / max(1, self.get_width()))
        return self.intervals[max(0, min(index, INTERVAL_COUNT - 1))]

    def preview(self, _motion, x, _y):
        if self.available and self.pinned is None:
            self.pointer_x = x
            start = self.interval_at(x).start
            if start != self.hovered:
                self.hovered = start
                self.selection_changed()

    def leave(self, _motion):
        self.pointer_x = None
        if self.hovered is not None:
            self.hovered = None
            if self.pinned is None:
                self.selection_changed()

    def pin(self, _click, _count, x, _y):
        if self.available:
            self.grab_focus()
            self.pinned = self.interval_at(x).start
            self.selection_changed()

    def key_pressed(self, _keys, key, _code, modifiers):
        if key == Gdk.KEY_Escape and self.selection is not None:
            self.clear()
            return True
        if not self.available or key not in (Gdk.KEY_Left, Gdk.KEY_Right) or modifiers & (
            Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.ALT_MASK | Gdk.ModifierType.SUPER_MASK
        ):
            return False
        if selection := self.selection:
            offset = -INTERVAL_SECONDS if key == Gdk.KEY_Left else INTERVAL_SECONDS
            self.pinned = max(self.intervals[0].start, min(selection.start + offset, self.intervals[-1].start))
        else:
            self.pinned = self.intervals[-1].start
        self.selection_changed()
        return True

    def clear(self):
        self.pinned = self.hovered = self.pointer_x = None
        self.selection_changed()

    def selection_changed(self):
        self.queue_draw()
        self.changed()

    def draw(self, _widget, cr, width, height):
        totals = tuple(interval.totals for interval in self.intervals)
        highest = max((max(counts) for counts in totals if counts is not None), default=1) or 1
        index = self.intervals.index(selection) if (selection := self.selection) is not None else None
        bounds = (index, index) if index is not None else None
        draw_traffic_columns(cr, width, height, totals, INTERVAL_COUNT, highest, self.theme, bounds)
