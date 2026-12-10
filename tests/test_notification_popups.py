from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from gtksnitch.__main__ import Application, Gdk, Gio, GLib, Gtk
from gtksnitch.connections import Connection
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
class NotificationPopupTestCase(TestCase):
    def setUp(self):
        self.app = Application(demo=True)
        self.app.set_application_id(f'io.github.gtksnitch.Test.{self._testMethodName}')
        self.app.set_flags(Gio.ApplicationFlags.NON_UNIQUE)
        self.app.register(None)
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


class AppHashReviewPopupTests(NotificationPopupTestCase):
    def setUp(self):
        super().setUp()
        self.app.firewall = Mock()
        self.app.firewall.review_watched_app_hash.return_value = {
            'executable': EXECUTABLE, 'sha256': DIGEST, 'approved': False, 'authorization_error': '',
        }
        self.app.firewall.approve_app_hash.return_value = True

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


class RuleNotificationPopupTests(NotificationPopupTestCase):
    def setUp(self):
        super().setUp()
        self.target = GLib.Variant('s', 'rule-notification/notify-rule/connection')
        self.connection = Connection('connection', 'Firefox', 'example.com', '203.0.113.10', 443, 'TCP',
                                     None, 'deny', '', observed_verdict='deny', last_seen=1000)
        self.app.rule_notification_details = {self.target.get_string(): self.connection}

    def test_notify_rule_opens_details_and_can_jump_to_dashboard(self):
        dashboard = Mock(map_only=True)
        with (patch.object(self.app, 'present_window') as present_dashboard,
              patch.object(self.app, 'dashboard_window', return_value=dashboard)):
            self.app.open_rule_notification(None, self.target)
            present_dashboard.assert_not_called()
            dialog = self.popup()
            details = dialog.get_extra_child().get_label()
            self.assertIn('Firefox · Denied by OpenSnitch', details)
            self.assertIn('example.com', details)
            self.assertIn('203.0.113.10:443', details)

            open_dashboard = find_button(dialog, 'Open in Dashboard')
            self.assertIsNotNone(open_dashboard)
            open_dashboard.emit('clicked')
            present_dashboard.assert_called_once_with()
            dashboard.set_map_fullscreen.assert_called_once_with(False)
            entry, = dashboard.show_log_entry.call_args.args
            self.assertEqual(entry.connection, self.connection)
            self.assertEqual(self.app.get_windows(), [])

    def test_old_notification_opens_a_message_without_the_dashboard(self):
        self.app.rule_notification_details.clear()
        with patch.object(self.app, 'present_window') as present_dashboard:
            self.app.open_rule_notification(None, self.target)
            present_dashboard.assert_not_called()
            dialog = self.popup()
            self.assertIn('no longer available', dialog.get_body())
            self.assertIsNone(find_button(dialog, 'Open in Dashboard'))
