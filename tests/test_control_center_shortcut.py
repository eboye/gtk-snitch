from unittest import TestCase
from unittest.mock import Mock

import gi

gi.require_version('Adw', '1')
gi.require_version('Gtk', '4.0')

from gi.repository import Gio, GLib

from gtksnitch.control_center_shortcut import SHORTCUT_ID, ControlCenterShortcut


class ControlCenterShortcutTests(TestCase):
    def setUp(self):
        self.bus = Mock()
        self.bus.get_unique_name.return_value = ':1.8'
        self.activate = Mock()
        self.shortcut = ControlCenterShortcut(self.activate, Mock(), bus=self.bus)
        self.addCleanup(self.shortcut.close)

    def assigned(self, trigger='Ctrl+Alt+M'):
        return SHORTCUT_ID, {'trigger_description': trigger}

    def create_session(self):
        self.session = self.shortcut.session
        self.shortcut.request.complete({'session_handle': self.session}, '')

    def bind(self, assignments):
        self.shortcut.request.complete({'shortcuts': assignments}, '')

    def test_activation_requires_a_current_assignment_and_passes_the_activation_token(self):
        self.shortcut.start()
        self.create_session()
        self.bind([self.assigned()])
        self.assertTrue(self.shortcut.enabled and self.shortcut.active)
        activation = {'activation_token': 'desktop-token'}
        self.shortcut.activated('/other', SHORTCUT_ID, 7, activation)
        self.shortcut.activated(self.session, 'unrelated', 7, activation)
        self.shortcut.activated(self.session, SHORTCUT_ID, 7, activation)
        self.activate.assert_called_once_with('desktop-token')
        self.shortcut.disable()
        self.shortcut.activated(self.session, SHORTCUT_ID, 7, activation)
        self.assertEqual(self.activate.call_count, 1)
        self.assertFalse(self.shortcut.enabled or self.shortcut.active)

    def test_unassigned_shortcut_can_be_configured_without_keeping_the_app_open(self):
        self.shortcut.start()
        self.create_session()
        self.bind([self.assigned('')])
        self.assertTrue(self.shortcut.enabled and self.shortcut.registered)
        self.assertFalse(self.shortcut.active)
        self.shortcut.shortcuts_changed(self.session, [self.assigned('Super+M')])
        self.assertTrue(self.shortcut.active)
        self.assertEqual(self.shortcut.trigger, 'Super+M')

    def test_disabling_during_session_creation_cancels_the_request_and_ignores_its_reply(self):
        self.shortcut.start()
        request = self.shortcut.request
        session = self.shortcut.session
        self.shortcut.disable()
        request.complete({'session_handle': session}, '')
        self.assertEqual([call.args[3] for call in self.bus.call.call_args_list], ['CreateSession', 'Close', 'Close'])
        self.assertFalse(self.shortcut.enabled or self.shortcut.connecting)

    def test_flatpak_denial_does_not_bind_or_save_a_shortcut(self):
        self.shortcut.flatpak = True
        self.shortcut.start(interactive=True)
        self.shortcut.request.complete({'background': False}, '')
        self.assertEqual([call.args[3] for call in self.bus.call.call_args_list], ['RequestBackground'])
        self.assertFalse(self.shortcut.enabled or self.shortcut.active)
        self.assertIn('background', self.shortcut.error.lower())

    def test_saved_choice_survives_an_unavailable_portal(self):
        error = GLib.Error.new_literal(Gio.io_error_quark(), 'Portal unavailable', Gio.IOErrorEnum.NOT_SUPPORTED)
        self.bus.call_finish.side_effect = error
        self.shortcut.restore(True)
        self.shortcut.request.method_finished(self.bus, None)
        self.assertTrue(self.shortcut.enabled)
        self.assertFalse(self.shortcut.active or self.shortcut.registered)
        self.assertIn('Portal unavailable', self.shortcut.error)

    def test_portal_shutdown_releases_an_active_assignment_without_forgetting_the_preference(self):
        self.shortcut.start()
        self.create_session()
        self.bind([self.assigned()])
        changed = GLib.Variant('(sss)', ('org.freedesktop.portal.Desktop', ':1.4', ''))
        self.shortcut.portal_owner_changed(self.bus, None, None, None, None, changed)
        self.assertTrue(self.shortcut.enabled)
        self.assertFalse(self.shortcut.active or self.shortcut.registered)
        self.assertIsNone(self.shortcut.session)
