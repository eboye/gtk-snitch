import os
from time import monotonic, sleep
from unittest import TestCase, skipUnless

import gi

gi.require_version('Adw', '1')
gi.require_version('Gtk', '4.0')
from gi.repository import Adw, GLib

from gtksnitch.connection_modes import PromptDefaults
from gtksnitch.connection_prompt_ui import ConnectionPromptDialog


def request(name):
    return {'identifier': name, 'executable': f'/usr/bin/{name}', 'address': '192.0.2.1', 'hostname': '',
            'protocol': 'tcp', 'port': 443, 'pid': 5, 'seconds_left': 9,
            'scopes': {'endpoint': '192.0.2.1', 'application': f'/usr/bin/{name}'}}


@skipUnless(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'), 'GTK display required')
class PromptMisclickTests(TestCase):
    def setUp(self):
        Adw.init()
        self.answers = []
        self.dialog = ConnectionPromptDialog(lambda identifier, action, *_choice: self.answers.append((identifier, action)),
                                             {}, None, None, PromptDefaults)

    def show(self, *names, answering=()):
        self.dialog.update_requests([request(name) for name in names], set(answering))

    def click_allow(self):
        button = self.dialog.actions.get_last_child()
        if button.is_sensitive():
            button.emit('clicked')

    def wait_until_ready(self):
        deadline = monotonic() + 3
        while not self.dialog.actions.get_sensitive() and monotonic() < deadline:
            GLib.MainContext.default().iteration(False)
            sleep(.005)
        self.assertTrue(self.dialog.actions.get_sensitive())

    def test_a_new_prompt_ignores_a_click_already_in_progress(self):
        self.show('trusted')
        self.click_allow()
        self.assertEqual(self.answers, [])
        self.wait_until_ready()
        self.click_allow()
        self.assertEqual(self.answers, [('trusted', 'allow')])

    def test_the_next_request_cannot_receive_a_click_meant_for_the_last_one(self):
        self.show('trusted', 'other')
        self.wait_until_ready()
        self.show('other')
        self.click_allow()
        self.dialog.answer('default')
        self.assertEqual(self.answers, [])
        self.wait_until_ready()
        self.click_allow()
        self.assertEqual(self.answers, [('other', 'allow')])

    def test_countdown_updates_and_a_chosen_row_keep_the_buttons_ready(self):
        self.show('trusted', 'other')
        self.wait_until_ready()
        self.show('trusted', 'other')
        self.assertTrue(self.dialog.actions.get_sensitive())
        self.dialog.select('other')
        self.click_allow()
        self.assertEqual(self.answers, [('other', 'allow')])
