from unittest import TestCase
from unittest.mock import Mock, patch

from gi.repository import GLib

from gtksnitch.app_hash_notifications import HashAlertNotifications

FIREFOX = 'org.mozilla.firefox'
SERVER = ':1.17'


class HashAlertNotificationsTests(TestCase):
    def setUp(self):
        self.bus = Mock()
        self.bus.call_sync.return_value = GLib.Variant('(s)', (SERVER,))
        self.launcher = Mock()
        self.alerts = HashAlertNotifications(self.bus, self.launcher)

    def signal(self, name, values, *, sender=SERVER):
        signature = '(uu)' if name == 'NotificationClosed' else '(us)'
        self.alerts.handle_signal(self.bus, sender, None, None, name, GLib.Variant(signature, values))

    @patch('gtksnitch.app_hash_notifications.post_desktop_notification', return_value=42)
    def test_click_opens_only_the_matching_review_with_its_activation_token(self, post):
        self.assertTrue(self.alerts.post(FIREFOX, '/opt/firefox/firefox-bin', 'a' * 64))
        self.assertEqual(post.call_args.kwargs['actions'], ('default', 'Review Hash'))
        self.signal('ActionInvoked', (42, 'default'), sender=':1.28')
        self.signal('ActionInvoked', (42, 'other'))
        self.signal('ActionInvoked', (43, 'default'))
        self.launcher.assert_not_called()
        self.signal('ActivationToken', (42, 'wayland-token'))
        self.signal('ActionInvoked', (42, 'default'))
        self.signal('ActionInvoked', (42, 'default'))
        self.launcher.assert_called_once_with(FIREFOX, 'wayland-token')

    @patch('gtksnitch.app_hash_notifications.post_desktop_notification', return_value=42)
    def test_closed_notifications_do_not_launch_anything(self, _post):
        self.alerts.post(FIREFOX, '/opt/firefox/firefox-bin', 'a' * 64)
        self.signal('NotificationClosed', (42, 2))
        self.signal('ActionInvoked', (42, 'default'))
        self.launcher.assert_not_called()
