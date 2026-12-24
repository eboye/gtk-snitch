from time import monotonic

from gi.repository import Gdk, GLib

SLICE_SECONDS = .008


class IdleWork:
    """Run a generator in short slices on the main loop, then pass its return value to a callback."""

    def __init__(self, steps, finished, *, immediate=False):
        self.steps = steps
        self.finished = finished
        self.source = 0
        self.running = True
        if not immediate or self.advance():
            # Share the redraw priority. A lower one could wait forever behind a continuous animation.
            self.source = GLib.idle_add(self.advance, priority=Gdk.PRIORITY_REDRAW)

    def advance(self):
        deadline = monotonic() + SLICE_SECONDS
        try:
            while True:
                next(self.steps)
                if monotonic() >= deadline:
                    return GLib.SOURCE_CONTINUE
        except StopIteration as result:
            self.running = False
            self.source = 0
            self.finished(result.value)
        except BaseException:
            self.running = False
            self.source = 0
            raise
        return GLib.SOURCE_REMOVE

    def cancel(self):
        if self.running:
            self.running = False
            if self.source:
                GLib.source_remove(self.source)
                self.source = 0
            self.steps.close()
