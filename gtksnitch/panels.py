import gi

gi.require_version('Adw', '1')
gi.require_version('Gdk', '4.0')
gi.require_version('Graphene', '1.0')
gi.require_version('Gsk', '4.0')
gi.require_version('Gtk', '4.0')
from gi.repository import Adw, Gdk, Graphene, Gsk, Gtk

from .route_animation import motion_enabled


def panel_slide_spring():
    # Match the spring used by Adw.OverlaySplitView for the side panes.
    return Adw.SpringParams.new(1, 0.5, 500)


class PanelSlideLayout(Gtk.LayoutManager):
    def __init__(self, progress):
        super().__init__()
        self.progress = progress

    def do_get_request_mode(self, widget):
        child = widget.get_child()
        return child.get_request_mode() if child is not None else Gtk.SizeRequestMode.CONSTANT_SIZE

    def do_measure(self, widget, orientation, for_size):
        child = widget.get_child()
        if child is None or not child.should_layout():
            return 0, 0, -1, -1
        minimum, natural, _, _ = child.measure(orientation, for_size)
        if orientation == Gtk.Orientation.VERTICAL:
            minimum, natural = round(minimum * self.progress), round(natural * self.progress)
        return minimum, natural, -1, -1

    def do_allocate(self, widget, width, height, _baseline):
        child = widget.get_child()
        if child is not None and child.should_layout():
            # Keep the controls at their full height as they slide behind the title.
            natural = child.measure(Gtk.Orientation.VERTICAL, width).natural
            body_height = max(height, natural)
            transform = Gsk.Transform.new().translate(Graphene.Point().init(0, height - body_height))
            child.allocate(width, body_height, -1, transform)


class PanelSlide(Adw.Bin):
    def __init__(self, child, *, expanded=True):
        super().__init__(child=child, overflow=Gtk.Overflow.HIDDEN)
        self.expanded = expanded
        self.slide_layout = PanelSlideLayout(float(expanded))
        self.set_layout_manager(self.slide_layout)
        child.set_visible(expanded)
        target = Adw.CallbackAnimationTarget.new(self.set_progress)
        self.animation = Adw.SpringAnimation.new(self, float(expanded), float(expanded), panel_slide_spring(), target)
        self.animation.connect('done', self.finish_slide)

    def get_expanded(self):
        return self.expanded

    def set_expanded(self, expanded, *, animate=True):
        if expanded == self.expanded:
            if not animate and self.animation.get_state() in (Adw.AnimationState.PLAYING, Adw.AnimationState.PAUSED):
                self.animation.skip()
            return
        self.expanded = expanded
        start = self.slide_layout.progress
        self.animation.reset()
        self.animation.set_value_from(start)
        self.animation.set_value_to(float(expanded))
        self.animation.set_clamp(not expanded)
        self.set_progress(start)
        self.get_child().set_visible(True)
        if animate and self.get_mapped() and motion_enabled(self.get_settings()):
            self.animation.play()
        else:
            self.animation.skip()

    def set_progress(self, progress):
        self.slide_layout.progress = max(0., progress)
        self.slide_layout.layout_changed()

    def finish_slide(self, *_args):
        self.get_child().set_visible(self.expanded)


def resizable_sidebar(content, sidebar, position, width, minimum, title, reserve_width=None, *,
                      docked_width=None, drawer_width=None, on_resize=None, docked_open=True,
                      drawer_open=False, on_visibility=None):
    edge = Gtk.Align.END if position == Gtk.PackType.START else Gtk.Align.START
    handle = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, width_request=10, halign=edge,
                     focusable=True, accessible_role=Gtk.AccessibleRole.SEPARATOR)
    handle.add_css_class('panel-resize-handle')
    handle.set_cursor_from_name('col-resize')
    handle.set_tooltip_text(f'Resize {title}')
    handle.update_property([Gtk.AccessibleProperty.LABEL], [f'Resize {title} with Left and Right arrows'])
    grip = Gtk.Separator(orientation=Gtk.Orientation.VERTICAL, halign=Gtk.Align.CENTER,
                         valign=Gtk.Align.CENTER, vexpand=True, width_request=2, height_request=30)
    grip.add_css_class('panel-resize-grip')
    handle.append(grip)

    # Clip the sidebar during breakpoint transitions while keeping its header at a valid size.
    viewport = Gtk.Viewport(child=sidebar, scroll_to_focus=False)
    panel = Gtk.Overlay(child=viewport)
    panel.add_overlay(handle)
    preferred = {False: max(minimum, min(500, docked_width or width)),
                 True: max(minimum, min(360, drawer_width or width))}
    preferred_open = {False: docked_open, True: drawer_open}
    split = Adw.OverlaySplitView(
        content=content, sidebar=panel, sidebar_position=position, pin_sidebar=True, show_sidebar=docked_open,
        min_sidebar_width=minimum, max_sidebar_width=preferred[False], sidebar_width_unit=Adw.LengthUnit.PX,
        sidebar_width_fraction=.75,
    )
    drag_origin = None
    switching_mode = False

    def on_mode_change(view, _property):
        nonlocal drag_origin, switching_mode
        collapsed = view.get_collapsed()
        drag_origin = None
        switching_mode = True
        view.set_max_sidebar_width(preferred[collapsed])
        view.set_show_sidebar(preferred_open[collapsed])
        switching_mode = False

    def on_open_change(view, _property):
        if switching_mode:
            return
        collapsed = view.get_collapsed()
        shown = view.get_show_sidebar()
        if shown == preferred_open[collapsed]:
            return
        preferred_open[collapsed] = shown
        if on_visibility is not None:
            on_visibility(collapsed, shown)

    def resize(width):
        collapsed = split.get_collapsed()
        min_width = max(minimum, panel.measure(Gtk.Orientation.HORIZONTAL, -1).minimum)
        if collapsed:
            max_width = min(360, split.get_width() - 48)
        else:
            reserve = reserve_width() if reserve_width else content.measure(Gtk.Orientation.HORIZONTAL, -1).minimum
            max_width = min(500, split.get_width() - reserve)
        preferred[collapsed] = max(min_width, min(max_width, round(width)))
        split.set_max_sidebar_width(preferred[collapsed])
        if on_resize is not None:
            on_resize(collapsed, preferred[collapsed])

    def width_delta(dx):
        on_left = (position == Gtk.PackType.START) != (split.get_direction() == Gtk.TextDirection.RTL)
        return dx if on_left else -dx

    def surface_x(gesture):
        # The handle moves during a drag. Measure movement in window coordinates.
        event = gesture.get_last_event(gesture.get_last_updated_sequence())
        if event is not None:
            valid, x, _ = event.get_position()
            if valid:
                return x
        return None

    def drag_begin(gesture, _x, _y):
        nonlocal drag_origin
        x = surface_x(gesture)
        if x is not None:
            drag_origin = x, panel.get_width()
            gesture.set_state(Gtk.EventSequenceState.CLAIMED)
            handle.grab_focus()

    def drag_update(gesture, _dx, _dy):
        x = surface_x(gesture)
        if drag_origin is not None and x is not None:
            start_x, start_width = drag_origin
            resize(start_width + width_delta(x - start_x))

    def drag_end(_gesture, _dx, _dy):
        nonlocal drag_origin
        drag_origin = None

    def key_pressed(_controller, key, _code, _modifiers):
        if key not in (Gdk.KEY_Left, Gdk.KEY_Right):
            return False
        resize(panel.get_width() + width_delta(16 if key == Gdk.KEY_Right else -16))
        return True

    drag = Gtk.GestureDrag(button=Gdk.BUTTON_PRIMARY, propagation_phase=Gtk.PropagationPhase.CAPTURE)
    drag.connect('drag-begin', drag_begin)
    drag.connect('drag-update', drag_update)
    drag.connect('drag-end', drag_end)
    handle.add_controller(drag)
    keyboard = Gtk.EventControllerKey.new()
    keyboard.connect('key-pressed', key_pressed)
    handle.add_controller(keyboard)
    split.connect('notify::collapsed', on_mode_change)
    split.connect('notify::show-sidebar', on_open_change)
    return split
