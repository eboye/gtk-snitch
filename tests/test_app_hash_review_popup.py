from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from gtksnitch.__main__ import Application, Gdk, Gio, GLib, Gtk
from gtksnitch.firewall import FirewallError


FIREFOX = 'org.mozilla.firefox'
EXECUTABLE = '/opt/firefox/firefox-bin'
DIGEST = 'a' * 64


def find_button(widget, label):
    if isinstance(widget, Gtk.Button) and widget.get_label() == label:
        return widget
    child = widget.get_first_child()
    while child is not None:
        if button := find_button(child, label):
            return button
        child = child.get_next_sibling()
    return None


@skipUnless(Gdk.Display.get_default(), 'Requires a GTK display')
class AppHashReviewPopupTests(TestCase):
    def setUp(self):
        self.app = Application(demo=True)
        self.app.set_application_id(f'io.github.gtksnitch.Test.{self._testMethodName}')
        self.app.set_flags(Gio.ApplicationFlags.NON_UNIQUE)
        self.app.register(None)
        self.app.firewall = Mock()
        self.app.firewall.review_watched_app_hash.return_value = {
            'executable': EXECUTABLE, 'sha256': DIGEST, 'approved': False, 'authorization_error': '',
        }
        self.app.firewall.approve_app_hash.return_value = True
        self.addCleanup(self.close_windows)

    def close_windows(self):
        for window in self.app.get_windows():
            window.close()

    def wait_for(self, ready):
        loop = GLib.MainLoop()
        deadline = GLib.get_monotonic_time() + 3_000_000

        def check():
            if ready() or GLib.get_monotonic_time() >= deadline:
                loop.quit()
                return GLib.SOURCE_REMOVE
            return GLib.SOURCE_CONTINUE

        GLib.timeout_add(10, check)
        loop.run()
        self.assertTrue(ready(), 'Hash approval popup did not reach the expected state')

    def popup(self):
        window, = self.app.get_windows()
        return window.get_child()

    def test_review_and_approval_work_without_presenting_the_dashboard(self):
        with patch.object(self.app, 'present_window') as present_dashboard:
            self.app.open_watched_hash_review(FIREFOX)
            review = self.popup()
            self.app.open_watched_hash_review(FIREFOX)
            self.assertIs(self.popup(), review)
            self.wait_for(lambda: review.has_response('approve'))
            self.app.firewall.review_watched_app_hash.assert_called_once_with(FIREFOX)

            approve = find_button(review, 'Approve Hash…')
            self.assertIsNotNone(approve)
            approve.emit('clicked')
            self.wait_for(lambda: any(window.get_title() == 'Executable hash approved'
                                      for window in self.app.get_windows()))
            self.assertEqual(self.popup().get_heading(), 'Executable hash approved')
            self.app.firewall.approve_app_hash.assert_called_once_with(FIREFOX, EXECUTABLE, DIGEST, '')
            present_dashboard.assert_not_called()

    def test_stale_notification_shows_an_error_in_the_popup(self):
        self.app.firewall.review_watched_app_hash.side_effect = FirewallError('The watch was removed.')
        with patch.object(self.app, 'present_window') as present_dashboard:
            self.app.open_watched_hash_review(FIREFOX)
            dialog = self.popup()
            self.wait_for(lambda: dialog.get_body() == 'The watch was removed.')
            self.assertFalse(dialog.has_response('approve'))
            dialog.close()
            self.assertEqual(self.app.get_windows(), [])
            present_dashboard.assert_not_called()
