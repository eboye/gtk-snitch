import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.connection_prompts import ConnectionPrompt
from gtksnitch.firewall import FirewallError, FirewallRules, Rule


class RuleLifetimeTests(TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.backend = Mock()
        self.firewall = FirewallRules(self.backend, Path(root.name) / 'rules.json')
        self.prompt = ConnectionPrompt('request', '/usr/bin/browser', '192.0.2.1', 'example.org', 'tcp', 443, 42)
        self.process = '42:1000:5:10'
        self.session = '_34:123456'

    def test_app_exit_rule_only_applies_to_the_same_live_instance(self):
        prompt = replace(self.prompt, app_anchor=self.process)
        draft = prompt.rule('deny', 'app-exit')
        with patch('gtksnitch.firewall.process_anchor', return_value=self.process) as verify:
            saved = self.firewall.change(draft)
            self.assertTrue(saved.handled_locally)
            self.backend.change.assert_not_called()
            self.assertEqual(self.firewall.match_lifetime(prompt), saved)
            self.assertIsNone(self.firewall.match_lifetime(replace(prompt, pid=43)))
            verify.return_value = '42:1200:5:10'
            self.assertIsNone(self.firewall.match_lifetime(prompt))
            self.assertEqual(self.firewall.list_rules(), [])

    def test_logout_rule_expires_when_its_session_disappears(self):
        prompt = replace(self.prompt, logout_anchor=self.session)
        with patch('gtksnitch.firewall.session_anchor', return_value=self.session) as verify:
            saved = self.firewall.change(prompt.rule('allow', 'logout'))
            self.assertEqual(self.firewall.match_lifetime(prompt), saved)
            self.assertNotIn(saved.id, self.firewall.export_backup())
            with self.assertRaises(FirewallError):
                self.firewall.export_selected_rules([saved.id])
            verify.return_value = '_34:555555'
            self.assertIsNone(self.firewall.match_lifetime(prompt))

    def test_cannot_save_a_lifetime_after_its_owner_exits(self):
        draft = replace(self.prompt, app_anchor=self.process).rule('allow', 'app-exit')
        with patch('gtksnitch.firewall.process_anchor', return_value=''):
            with self.assertRaises(FirewallError):
                self.firewall.change(draft)
        self.assertEqual(self.firewall.list_rules(), [])

    def test_lifetime_requires_an_executable_and_a_supported_backend(self):
        with self.assertRaises(ValueError):
            Rule('nftables', 'deny', 'logout', address='192.0.2.1', lifetime_anchor=self.session)
        with self.assertRaises(ValueError):
            Rule('opensnitch', 'allow', 'app-exit', address='192.0.2.1', lifetime_anchor=self.process)
        with self.assertRaises(ValueError):
            self.prompt.rule('allow', 'logout')

    def test_process_anchor_changes_when_pid_is_reused_or_executable_changes(self):
        from gtksnitch.rule_lifetime import process_anchor

        with TemporaryDirectory() as directory:
            root = Path(directory)
            process = root / '42'
            process.mkdir()
            binary = root / 'browser'
            binary.touch()
            (process / 'exe').symlink_to(binary)
            stat = process / 'stat'
            stat.write_text('42 (name with ) parens) S ' + '0 ' * 18 + '42')
            first = process_anchor(42, str(binary), os.getuid(), proc=root)
            self.assertTrue(first)
            stat.write_text('42 (browser) S ' + '0 ' * 18 + '43')
            self.assertNotEqual(process_anchor(42, str(binary), os.getuid(), proc=root), first)
            stat.write_text('42 (browser) Z ' + '0 ' * 18 + '43')
            self.assertFalse(process_anchor(42, str(binary), os.getuid(), proc=root))

    def test_bridge_returns_single_request_verdict_ahead_of_ask_and_silent_mode(self):
        from gtksnitch.opensnitch import OpenSnitch, protocol_messages
        from gtksnitch.service_attribution import RecentHostnameReports

        try:
            messages = protocol_messages()
        except ImportError:
            self.skipTest('OpenSnitch protobuf dependency is unavailable.')
        bridge = OpenSnitch.__new__(OpenSnitch)
        bridge.messages = messages
        bridge.available = lambda: True
        bridge.default_action = 'deny'
        bridge.match_ask = Mock()
        bridge.match_identity = Mock(return_value=None)
        bridge.prompts = Mock()
        bridge.hostname_reports = RecentHostnameReports(os.getuid())
        bridge.match_lifetime = self.firewall.match_lifetime
        prompt = replace(self.prompt, app_anchor=self.process)
        report = messages['SocketReport'](user_id=os.getuid(), process_id=prompt.pid, process_path=prompt.executable,
                                         dst_ip=prompt.address, dst_port=prompt.port, protocol=prompt.protocol)
        with patch('gtksnitch.firewall.process_anchor', return_value=self.process):
            saved = self.firewall.change(prompt.rule('allow', 'app-exit'))
            response = messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), Mock()))
        self.assertEqual((response.name, response.action, response.duration),
                         (f'gtksnitch-lifetime-{saved.id}', 'allow', 'once'))
        bridge.match_ask.assert_not_called()
        bridge.prompts.silent_action.assert_not_called()

    def test_temporary_endpoint_exception_takes_precedence_over_app_wide_scope(self):
        prompt = replace(self.prompt, app_anchor=self.process)
        with patch('gtksnitch.firewall.process_anchor', return_value=self.process):
            self.firewall.change(prompt.rule('allow', 'app-exit', scope='application'))
            block = self.firewall.change(prompt.rule('deny', 'app-exit'))
            self.assertEqual(self.firewall.match_lifetime(prompt), block)


    def test_endpoint_block_until_logout_beats_app_wide_allow_until_exit(self):
        prompt = replace(self.prompt, app_anchor=self.process, logout_anchor=self.session)
        with (patch('gtksnitch.firewall.process_anchor', return_value=self.process),
              patch('gtksnitch.firewall.session_anchor', return_value=self.session)):
            block = self.firewall.change(prompt.rule('deny', 'logout'))
            allow = self.firewall.change(prompt.rule('allow', 'app-exit', scope='application'))
            self.assertEqual(self.firewall.match_lifetime(prompt), block)
            self.assertEqual(self.firewall.match_lifetime(replace(prompt, port=80)), allow)

    def test_logind_closing_session_cannot_keep_a_rule_active(self):
        from gi.repository import Gio

        from gtksnitch.rule_lifetime import session_anchor

        session = {
            'User': (1000, '/org/freedesktop/login1/user/_1000'),
            'Type': 'wayland',
            'State': 'online',
            'TimestampMonotonic': 123456,
        }
        bus = Mock()
        bus.call_sync.return_value.unpack.return_value = (session,)
        with patch.object(Gio, 'bus_get_sync', return_value=bus):
            self.assertEqual(session_anchor(1000, '_34'), self.session)
            self.assertEqual(session_anchor(1001, '_34'), '')
            session['State'] = 'closing'
            self.assertEqual(session_anchor(1000, '_34'), '')

    def test_unanswered_login_check_keeps_the_rule_without_granting_access(self):
        from gtksnitch.rule_lifetime import SessionCheckError

        prompt = replace(self.prompt, logout_anchor=self.session)
        other = replace(prompt, port=80)
        with patch('gtksnitch.firewall.session_anchor', return_value=self.session) as verify:
            allow = self.firewall.change(prompt.rule('allow', 'logout'))
            block = self.firewall.change(other.rule('deny', 'logout'))
            verify.side_effect = SessionCheckError('timed out')
            # Saving anything used to write the rules back without the ones it could not check.
            self.firewall.create_profile('Home')
            policy = self.firewall.read_policy()
            self.assertEqual((policy.rules, policy.expired_rules), ((allow, block), ()))
            self.assertIsNone(self.firewall.match_lifetime(prompt))
            self.assertEqual(self.firewall.match_lifetime(other), block)
            with self.assertRaisesRegex(FirewallError, 'could not be checked'):
                self.firewall.change(replace(prompt, port=81).rule('allow', 'logout'))
            verify.side_effect = None
            self.assertEqual(self.firewall.match_lifetime(prompt), allow)
            verify.return_value = ''
            self.assertEqual(self.firewall.list_rules(), [])

    def test_only_a_missing_session_counts_as_logged_out(self):
        from gi.repository import Gio, GLib

        from gtksnitch.rule_lifetime import SessionCheckError, session_anchor

        bus = Mock()
        with patch.object(Gio, 'bus_get_sync', return_value=bus) as connect:
            bus.call_sync.side_effect = GLib.Error.new_literal(Gio.DBusError.quark(), 'gone', Gio.DBusError.UNKNOWN_OBJECT)
            self.assertEqual(session_anchor(1000, '_34'), '')
            for domain, code in ((Gio.io_error_quark(), Gio.IOErrorEnum.TIMED_OUT),
                                 (Gio.DBusError.quark(), Gio.DBusError.SERVICE_UNKNOWN)):
                bus.call_sync.side_effect = GLib.Error.new_literal(domain, 'unavailable', code)
                with self.assertRaises(SessionCheckError):
                    session_anchor(1000, '_34')
            connect.side_effect = GLib.Error.new_literal(Gio.io_error_quark(), 'closed', Gio.IOErrorEnum.CLOSED)
            with self.assertRaises(SessionCheckError):
                session_anchor(1000, '_34')
