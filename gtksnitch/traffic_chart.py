from bisect import bisect_left, bisect_right
from collections import deque
from datetime import datetime
from itertools import chain, groupby
from math import ceil, floor, tau
from operator import attrgetter, itemgetter

from gi.repository import Gdk, GLib, Gtk

from .filters import ConnectionFilters
from .live import TrafficBucket, sum_traffic
from .preferences import DEFAULT_TRAFFIC_HISTORY_SECONDS
from .traffic_history import TrafficHistory, column_start
from .traffic_range import TrafficRange

TRAFFIC_SCALES = (
    (1, '48 s'), (5, '4 min'), (15, '12 min'), (75, '1 h'), (450, '6 h'), (1800, '24 h'),
    (12600, '7 d'), (54000, '30 d'), (657000, '1 y'),
)
CHART_HINT = ('Drag to select a time range. Use arrow keys to select a sample, Shift to extend, or Esc to clear. '
              'Click a peak or press U or D to see its contributors.')
PEAK_HOVER_RADIUS = 7


def format_transfer(value, *, rate=False):
    text = f'{round(value, 1):g} B' if value < 1000 else GLib.format_size(round(value))
    if rate:
        return '<0.1 B/s' if 0 < value < 0.1 else f'{text}/s'
    return text


def format_sample_interval(start, end):
    return f'{start:%x %X %Z} – {end:%x %X %Z}'


def draw_traffic_columns(cr, width, height, buckets, capacity, maximum, theme, bounds=None):
    gap = width / capacity
    middle = height * .41
    upload, download = theme.rgb('success'), theme.rgb('accent')
    cr.set_source_rgba(*theme.rgb('foreground'), .24)
    cr.rectangle(0, middle, width, 1)
    cr.fill()
    start = capacity - len(buckets)
    if bounds is not None:
        first, last = bounds
        x = (start + first) * gap
        extent = (last - first + 1) * gap
        cr.set_source_rgba(*download, .18)
        cr.rectangle(x, 0, extent, height)
        cr.fill()
        cr.set_source_rgba(*download, .77)
        cr.rectangle(x, 0, 1, height)
        cr.rectangle(x + extent - 1, 0, 1, height)
        cr.fill()
    bar_width = max(1, gap - 3)
    for column, sample in enumerate(buckets):
        if sample is None:
            continue
        sent, received = sample
        x = (start + column) * gap + 1
        send_height = (middle - 3) * sent / maximum
        receive_height = (height - middle - 3) * received / maximum
        cr.set_source_rgb(*upload)
        cr.rectangle(x, middle - send_height - 2, bar_width, send_height)
        cr.fill()
        cr.set_source_rgb(*download)
        cr.rectangle(x, middle + 3, bar_width, receive_height)
        cr.fill()


class TrafficChart(Gtk.DrawingArea):
    sent = (3, 5, 4, 7, 5, 14, 19, 10, 6, 5, 7, 12, 9, 3, 6, 16, 21, 12, 6, 3, 5, 8, 5, 7)
    received = (5, 8, 6, 12, 14, 20, 31, 20, 12, 9, 13, 25, 18, 7, 14, 26, 33, 24, 19, 8, 12, 18, 12, 15)

    def __init__(self, demo, theme_colors, on_range_changed, on_page_changed, on_peak_clicked, *,
                 retention_seconds=DEFAULT_TRAFFIC_HISTORY_SECONDS):
        super().__init__(hexpand=True)
        self.theme_colors = theme_colors
        self.demo = demo
        self.filters = ConnectionFilters()
        self.from_now = None
        self.traced_keys = frozenset()
        self.review_keys = frozenset()
        self.on_range_changed = on_range_changed
        self.on_page_changed = on_page_changed
        self.on_peak_clicked = on_peak_clicked
        self.selection = None
        self.peaks = None
        self.frozen_history = None
        self.bounds = None
        self.drag_origin = None
        self.pressed_peak = None
        self.anchor = self.cursor = 0
        self.buckets = deque(zip(self.sent, self.received) if demo else (), maxlen=len(self.sent))
        self.history = TrafficHistory(retention_seconds=retention_seconds)
        self.group_size = TRAFFIC_SCALES[0][0]
        self.page_end = None
        self.displayed = ()
        self.columns = ()
        self.display_bin_us = 0
        self.cached_totals = {}
        self.latest_sample = None
        self.sampled_at = None
        self.captured_at = None
        self.sample_interval = 0
        self.set_content_height(68)
        self.set_draw_func(self.draw_chart)
        description = 'Illustrative upload and download history' if demo else 'Recent measured upload and download'
        self.update_property([Gtk.AccessibleProperty.LABEL], [description])
        if not demo:
            self.set_has_tooltip(True)
            self.connect('query-tooltip', self.query_peak_tooltip)
            self.update_property([Gtk.AccessibleProperty.DESCRIPTION], [CHART_HINT])
            self.set_cursor_from_name('crosshair')
            self.set_focusable(True)
            drag = Gtk.GestureDrag(button=Gdk.BUTTON_PRIMARY)
            drag.connect('drag-begin', self.drag_begin)
            drag.connect('drag-update', self.drag_update)
            drag.connect('drag-end', self.drag_end)
            drag.connect('cancel', self.cancel_drag)
            self.add_controller(drag)
            motion = Gtk.EventControllerMotion()
            motion.connect('motion', self.update_cursor)
            self.add_controller(motion)
            keys = Gtk.EventControllerKey()
            keys.connect('key-pressed', self.on_key_pressed)
            self.add_controller(keys)

    def add_capture(self, previous, current, activity, sampled_at, captured_at, *, hidden_keys=()):
        previous_at = self.sampled_at
        started_at = self.captured_at
        self.sampled_at = sampled_at
        self.captured_at = captured_at
        if previous_at is None:
            started_at = captured_at
        else:
            self.sample_interval = (sampled_at - previous_at) / GLib.USEC_PER_SEC
        bucket = TrafficBucket.capture(previous, current, activity, sampled_at,
                                       started_at=started_at, ended_at=captured_at, measure=previous_at is not None)
        bucket = bucket.with_hidden(hidden_keys)
        self.latest_sample = bucket
        saved = self.history.append(bucket)
        self.refresh_page()
        return saved

    def restore_steps(self, samples):
        restored = TrafficHistory(retention_seconds=self.history.retention_seconds)
        pending = deque(sorted(samples, key=attrgetter('sampled_at')))
        while pending and not (self.history.samples and pending[0].sampled_at >= self.history.samples[0].sampled_at):
            restored.append(pending.popleft())
            yield
        # Live capture kept adding samples, and the retention can have changed.
        merged = {sample.sampled_at: sample for sample in chain(pending, self.history.samples)}
        for tick in sorted(merged):
            restored.append(merged[tick])
        restored.set_retention(self.history.retention_seconds, now=GLib.get_monotonic_time())
        self.history = restored
        self.cached_totals.clear()
        self.refresh_page()

    def delete_history(self, request):
        self.history.delete(request)
        if self.frozen_history is not None:
            self.frozen_history = tuple(map(request.apply, self.frozen_history))
        if self.selection is not None:
            samples = tuple(map(request.apply, self.selection.samples))
            self.selection = TrafficRange.capture(samples, 0, len(samples) - 1,
                                                  reports=chain(samples, self.history.samples))
        self.cached_totals.clear()
        self.refresh_page()

    def set_retention(self, seconds):
        previous = self.history.retention_seconds
        self.history.set_retention(seconds, now=GLib.get_monotonic_time())
        if seconds < previous:
            self.show_page(None)
        else:
            self.refresh_page()

    def pause_capture(self):
        self.sampled_at = None
        self.sample_interval = 0
        self.history.prune(GLib.get_monotonic_time())
        self.refresh_page()

    def current_rates(self, rows):
        if self.sample_interval <= 0:
            return None
        if not rows:
            return 0, 0
        deltas = self.latest_sample.deltas
        totals = sum_traffic(deltas[row.key] for row in rows if row.key in deltas)
        if totals is None:
            return None
        sent, received = totals
        return sent / self.sample_interval, received / self.sample_interval

    def set_peaks(self, peaks):
        if self.peaks != peaks:
            self.peaks = peaks
            self.queue_draw()
            if self.get_mapped():
                self.trigger_tooltip_query()

    def peak_column(self, sampled_at):
        if sampled_at is None:
            return None
        index = bisect_left(self.displayed, sampled_at, key=attrgetter('sampled_at'))
        if index == len(self.displayed) or self.displayed[index].sampled_at != sampled_at:
            return None
        return bisect_right(self.columns, index, key=itemgetter(1))

    def bar_maximum(self):
        return max((max(pair) for pair in self.buckets if pair is not None), default=1) or 1

    def peak_markers(self, width, height, maximum):
        if (self.selection is None or self.peaks is None
                or (self.drag_origin is not None and self.pressed_peak is None)):
            return
        gap = width / self.buckets.maxlen
        first = self.buckets.maxlen - len(self.buckets)
        middle = height * .41
        for direction, peak in enumerate(self.peaks):
            if peak.rate <= 0:
                continue
            column = self.peak_column(peak.sampled_at)
            if column is None:
                continue
            sent, received = self.buckets[column] or (0, 0)
            x = (first + column) * gap + 1 + max(1, gap - 3) / 2
            if direction == 0:
                bar = (middle - 3) * sent / maximum
                y = max(5, middle - max(6, bar + 2))
            else:
                bar = (height - middle - 3) * received / maximum
                y = min(height - 5, middle + max(6, bar + 3))
            yield direction, peak, x, y

    def peak_at(self, x, y):
        radius = PEAK_HOVER_RADIUS
        width, height = self.get_width(), self.get_height()
        middle = ceil(height * .41)
        for direction, peak, px, py in self.peak_markers(width, height, self.bar_maximum()):
            # Restrict the hover to the appropriate half even when both peaks use one bar.
            left, right = ceil(px - radius), floor(px + radius) + 1
            top, bottom = ceil(py - radius), floor(py + radius) + 1
            if direction == 0:
                bottom = min(bottom, middle)
            else:
                top = max(top, middle)
            if left <= x < right and top <= y < bottom:
                area = Gdk.Rectangle()
                area.x, area.y = left, top
                area.width, area.height = right - left, bottom - top
                return direction, peak, area

    def update_cursor(self, _controller, x, y):
        name = 'pointer' if self.peak_at(x, y) else 'crosshair'
        if self.get_cursor().get_name() != name:
            self.set_cursor_from_name(name)

    def query_peak_tooltip(self, _widget, x, y, keyboard_mode, tooltip):
        if keyboard_mode or self.selection is None:
            tooltip.set_text(CHART_HINT)
            return True
        hit = self.peak_at(x, y)
        if hit:
            direction, peak, area = hit
            name = ('Upload', 'Download')[direction]
            start = datetime.fromtimestamp(peak.started_at).astimezone()
            end = datetime.fromtimestamp(peak.ended_at).astimezone()
            label = 'Archived interval' if peak.archived else 'Sample interval'
            tooltip.set_text(f'{name} peak · {format_transfer(peak.rate, rate=True)}\n'
                             f'{label} · {format_sample_interval(start, end)}\n'
                             'Click to see contributing apps')
            tooltip.set_tip_area(area)
            return True
        return False

    def set_filters(self, filters, from_now=None, *, traced_keys=frozenset(), review_keys=frozenset()):
        if (filters, from_now, traced_keys, review_keys) != (self.filters, self.from_now, self.traced_keys, self.review_keys):
            self.cached_totals.clear()
        if from_now != self.from_now:
            self.page_end = None
        self.filters = filters
        self.from_now = from_now
        self.traced_keys = traced_keys
        self.review_keys = review_keys
        if self.demo:
            self.buckets.clear()
            if filters == ConnectionFilters():
                self.buckets.extend(zip(self.sent, self.received))
            self.queue_draw()
            return
        self.refresh_page()

    def navigation(self):
        end = self.frozen_history[-1].sampled_at if self.frozen_history else self.page_end
        after = self.from_now.sampled_after if self.from_now is not None else None
        return self.history.page(self.buckets.maxlen * self.group_size, end=end, after=after,
                                 bin_us=self.group_size * 2 * GLib.USEC_PER_SEC)

    def refresh_page(self):
        page = self.navigation()
        history = self.frozen_history if self.frozen_history is not None else page.samples
        bin_us = self.display_bin_us if self.frozen_history is not None else page.bin_us
        if history != self.displayed or bin_us != self.display_bin_us or not self.cached_totals:
            previous = self.cached_totals
            self.cached_totals = {
                sample.sampled_at: (sample, previous[sample.sampled_at][1]
                                   if sample.sampled_at in previous and previous[sample.sampled_at][0] is sample
                                   else sample.totals(self.filters, self.from_now, traced_keys=self.traced_keys,
                                                      review_keys=self.review_keys))
                for sample in history
            }
            totals = tuple(total for _, total in self.cached_totals.values())
            if history and bin_us:
                newest = history[-1].sampled_at
                ranges = []
                for _, group in groupby(enumerate(history), key=lambda item: (newest - item[1].sampled_at) // bin_us):
                    first, _ = next(group)
                    last = first
                    for last, _ in group:
                        pass
                    ranges.append((first, last + 1))
                self.columns = tuple(ranges)
            else:
                columns = (len(totals) + self.group_size - 1) // self.group_size
                boundaries = [column_start(len(totals), self.group_size, col) for col in range(columns + 1)]
                self.columns = tuple(zip(boundaries, boundaries[1:]))
            self.buckets.clear()
            for first, stop in self.columns:
                self.buckets.append(sum_traffic(value for value in totals[first:stop] if value is not None))
            self.displayed = history
            self.display_bin_us = bin_us
            self.queue_draw()
        self.on_page_changed(page)

    def show_page(self, end):
        self.page_end = end
        self.displayed = ()
        if not self.clear_range():
            self.refresh_page()

    def move_page(self, direction):
        page = self.navigation()
        if direction < 0 and page.older is not None:
            self.show_page(page.older)
        elif direction > 0 and page.can_go_newer:
            self.show_page(page.newer)

    def change_scale(self, group_size):
        end = self.page_end
        if self.selection is not None:
            _, stop = self.columns[max(self.committed_positions)]
            end = self.frozen_history[stop - 1].sampled_at
        self.group_size = group_size
        self.show_page(end)

    def freeze_history(self):
        if self.frozen_history is None:
            self.frozen_history = self.displayed or None
        return self.frozen_history

    def sample_at(self, x):
        count = len(self.buckets)
        slot = int(x * self.buckets.maxlen / max(1, self.get_width()))
        return max(0, min(count - 1, slot - (self.buckets.maxlen - count)))

    def drag_begin(self, gesture, x, y):
        if not self.freeze_history():
            gesture.set_state(Gtk.EventSequenceState.DENIED)
            return
        self.grab_focus()
        self.pressed_peak = self.peak_at(x, y)
        self.drag_origin = x
        if self.pressed_peak is not None:
            return
        self.anchor = self.cursor = self.sample_at(x)
        self.bounds = self.anchor, self.cursor
        self.queue_draw()

    def drag_update(self, _gesture, x, y):
        if self.drag_origin is not None:
            if self.pressed_peak is not None:
                if max(abs(x), abs(y)) < 6:
                    return
                self.pressed_peak = None
                self.anchor = self.sample_at(self.drag_origin)
            self.cursor = self.sample_at(self.drag_origin + x)
            self.bounds = min(self.anchor, self.cursor), max(self.anchor, self.cursor)
            self.queue_draw()

    def drag_end(self, gesture, x, y):
        if self.drag_origin is not None:
            self.drag_update(gesture, x, y)
            self.drag_origin = None
            if self.pressed_peak is not None:
                direction, peak, _area = self.pressed_peak
                self.pressed_peak = None
                self.on_peak_clicked(direction, peak)
                return
            self.commit_range()

    def cancel_drag(self, *_args):
        if self.drag_origin is None:
            return
        self.drag_origin = None
        self.pressed_peak = None
        if self.selection is None:
            self.clear_range()
        else:
            self.anchor, self.cursor = self.committed_positions
            self.bounds = min(self.anchor, self.cursor), max(self.anchor, self.cursor)
            self.queue_draw()

    def commit_range(self):
        self.committed_positions = self.anchor, self.cursor
        self.bounds = min(self.anchor, self.cursor), max(self.anchor, self.cursor)
        first, _ = self.columns[self.bounds[0]]
        _, stop = self.columns[self.bounds[1]]
        self.selection = TrafficRange.capture(self.frozen_history, first, stop - 1,
                                              reports=chain(self.frozen_history, self.history.samples))
        self.queue_draw()
        self.on_range_changed()

    def clear_range(self):
        if self.frozen_history is None:
            return False
        was_selected = self.selection is not None
        self.selection = self.frozen_history = self.bounds = self.drag_origin = self.pressed_peak = None
        self.queue_draw()
        if was_selected:
            self.on_range_changed()
        else:
            self.set_filters(self.filters, self.from_now, traced_keys=self.traced_keys, review_keys=self.review_keys)
        return was_selected

    def on_key_pressed(self, _controller, key, _keycode, modifiers):
        if (key in (Gdk.KEY_u, Gdk.KEY_d) and self.selection is not None and self.peaks is not None
                and self.drag_origin is None and not modifiers & (Gdk.ModifierType.CONTROL_MASK
                                                                  | Gdk.ModifierType.ALT_MASK)):
            direction = 0 if key == Gdk.KEY_u else 1
            peak = self.peaks[direction]
            if peak.rate > 0:
                self.on_peak_clicked(direction, peak)
                return True
        if key == Gdk.KEY_Escape and (self.selection is not None or self.drag_origin is not None):
            self.clear_range()
            return True
        if key not in (Gdk.KEY_Left, Gdk.KEY_Right) or self.drag_origin is not None or not self.freeze_history():
            return False
        if self.selection is None:
            self.anchor = self.cursor = len(self.buckets) - 1
        else:
            step = -1 if key == Gdk.KEY_Left else 1
            self.cursor = max(0, min(len(self.buckets) - 1, self.cursor + step))
            if not modifiers & Gdk.ModifierType.SHIFT_MASK:
                self.anchor = self.cursor
        self.commit_range()
        return True

    def draw_chart(self, _widget, cr, width, height):
        peak = self.bar_maximum()
        draw_traffic_columns(cr, width, height, self.buckets, self.buckets.maxlen, peak,
                             self.theme_colors, self.bounds)
        for direction, _peak, x, y in self.peak_markers(width, height, peak):
            self.draw_peak(cr, x, y, self.theme_colors.rgb(('success', 'accent')[direction]))

    def draw_peak(self, cr, x, y, color):
        cr.arc(x, y, 4, 0, tau)
        cr.set_source_rgb(*color)
        cr.fill_preserve()
        cr.set_source_rgb(*self.theme_colors.rgb('surface'))
        cr.set_line_width(1.5)
        cr.stroke()
