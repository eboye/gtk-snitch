"""GTK confirmation, progress, and save dialogs for a connection capture."""

from base64 import b64decode
from datetime import datetime
from threading import Event
from time import sleep

from gi.repository import Adw, Gio, GLib, Gtk

from .firewall_ui import run_job
from .packet_capture import (
    CAPTURE_SECONDS,
    PACKET_LIMIT,
    CaptureTuple,
    PacketCaptureError,
    PacketCaptures,
)

native_captures = PacketCaptures()


def can_capture_packets(connection):
    try:
        CaptureTuple.from_connection(connection)
    except PacketCaptureError:
        return False
    return True


def show_packet_capture(window, connection):
    window.dismiss_connection_menu()
    try:
        flow = CaptureTuple.from_connection(connection)
    except PacketCaptureError as error:
        toast(window, str(error))
        return
    dialog = Adw.AlertDialog(
        heading='Capture packets?',
        body=(f'{connection.app} · {connection.protocol}\n'
              f'{connection.local_endpoint} ↔ {connection.endpoint}\n\n'
              f'Record packets in both directions for up to {CAPTURE_SECONDS} seconds or {PACKET_LIMIT} packets. '
              'The capture may contain private data, and starting it may require administrator authorization.'),
    )
    dialog.add_response('cancel', 'Cancel')
    dialog.add_response('capture', 'Start Capture')
    dialog.set_default_response('cancel')
    dialog.set_close_response('cancel')
    dialog.set_response_appearance('capture', Adw.ResponseAppearance.SUGGESTED)
    dialog.connect('response::capture', lambda *_: start_packet_capture(window, connection.key, flow))
    dialog.present(window)


def start_packet_capture(window, key, flow):
    try:
        connection = next((row for row in window.rows if row.key == key), None)
        if connection is None or CaptureTuple.from_connection(connection) != flow:
            raise PacketCaptureError('This connection is no longer active.')
    except PacketCaptureError as error:
        toast(window, str(error))
        return

    progress = Adw.AlertDialog(heading='Capturing packets',
                               body='Approve the system prompt if asked. You can cancel the capture at any time.')
    progress.set_extra_child(Gtk.Spinner(spinning=True, halign=Gtk.Align.CENTER))
    progress.add_response('cancel', 'Cancel Capture')
    progress.set_close_response('cancel')
    cancelled = Event()
    closed_handler = progress.connect('closed', lambda *_: cancelled.set())

    def window_closing(_window):
        cancelled.set()
        return False

    close_request = window.connect('close-request', window_closing)
    if window.host is None:
        start, poll, cancel = native_captures.start, native_captures.poll, native_captures.cancel
    else:
        start, poll, cancel = (window.host.start_packet_capture, window.host.poll_packet_capture,
                               window.host.cancel_packet_capture)

    def work():
        if cancelled.is_set():
            return {'cancelled': True}
        identifier = start(*flow.arguments)
        cancellation_sent = False
        while True:
            if cancelled.is_set() and not cancellation_sent:
                cancel(identifier)
                cancellation_sent = True
            if (result := poll(identifier)) is not None:
                return result
            if cancellation_sent:
                sleep(.2)
            else:
                cancelled.wait(.2)

    def finished(result, error):
        window.disconnect(close_request)
        if window.get_application() is None:
            return
        if cancelled.is_set():
            toast(window, 'Packet capture cancelled.')
            return
        progress.disconnect(closed_handler)
        progress.force_close()
        if error:
            toast(window, error)
        elif result.get('cancelled'):
            toast(window, 'Packet capture cancelled.')
        elif not result['packets']:
            toast(window, 'No packets matched this connection during the capture.')
        else:
            save_packet_capture(window, result)

    progress.present(window)
    run_job(window, work, finished)


def save_packet_capture(window, result):
    count = result['packets']
    timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    chooser = Gtk.FileDialog(title='Save packet capture', initial_name=f'gtksnitch-{timestamp}.pcap')
    contents = GLib.Bytes.new(b64decode(result['data'], validate=True))

    def saved(file, outcome, *_args):
        try:
            file.replace_contents_finish(outcome)
        except GLib.Error as error:
            toast(window, f'Could not save the packet capture. {error.message}')
        else:
            toast(window, 'Saved 1 packet.' if count == 1 else f'Saved {count} packets.')

    def chosen(dialog, outcome, *_args):
        try:
            file = dialog.save_finish(outcome)
        except GLib.Error as error:
            if not any(error.matches(Gtk.DialogError.quark(), code)
                       for code in (Gtk.DialogError.DISMISSED, Gtk.DialogError.CANCELLED)):
                toast(window, f'Could not save the packet capture. {error.message}')
            return
        file.replace_contents_bytes_async(
            contents, None, False,
            Gio.FileCreateFlags.PRIVATE | Gio.FileCreateFlags.REPLACE_DESTINATION, None, saved,
        )

    chooser.save(window, None, chosen)


def toast(window, message):
    window.toasts.add_toast(Adw.Toast.new(GLib.markup_escape_text(message)))
