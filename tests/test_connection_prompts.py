import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.connection_modes import PromptDefaults, prompt_durations
from gtksnitch.connection_prompts import ConnectionPrompt, ConnectionPrompts
from gtksnitch.firewall import FirewallRules
from gtksnitch.managed_controls import ManagedControls
from gtksnitch.opensnitch import protocol_messages
from gtksnitch.service_attribution import RecentHostnameReports


class ConnectionPromptTests(TestCase):
    def setUp(self):
        self.prompts = ConnectionPrompts()
        self.request = ConnectionPrompt('test-id', '/usr/bin/example', '192.0.2.1', 'example.org', 'tcp', 443, 123)

    def start_request(self, request=None, *, timeout=2, active=lambda: True):
        self.prompts.poll()
        answer = []
        ready = Event()
        request = request or self.request

        def ask():
            answer.append(self.prompts.ask(request, lambda: ready.set() or active(), timeout))

        thread = Thread(target=ask)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.prompts.stop)
        self.assertTrue(ready.wait(1))
        return answer, thread

    def test_requires_a_live_ui_and_stops_waiting_on_disconnect(self):
        self.assertIsNone(self.prompts.ask(self.request, lambda: True, 2))
        answer, thread = self.start_request()
        self.assertEqual(self.prompts.poll()['identifier'], 'test-id')
        self.prompts.stop()
        thread.join(1)
        self.assertEqual(answer, [None])

    def test_answer_scope_and_reject_second_answer(self):
        answer, thread = self.start_request()
        saved = []
        self.assertEqual(self.prompts.answer('test-id', 'deny', 'always', saved.append), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['deny'])
        rule, = saved
        self.assertEqual((rule.executable, rule.address, rule.protocol, rule.port, rule.duration),
                         ('/usr/bin/example', '192.0.2.1', 'tcp', 443, 'always'))
        self.assertEqual(self.prompts.answer('test-id', 'allow', 'always', saved.append), 'expired')
        self.assertEqual(len(saved), 1)

    def test_one_time_answer_does_not_save_a_rule(self):
        answer, thread = self.start_request()
        saved = []
        self.assertEqual(self.prompts.answer('test-id', 'allow', 'once', saved.append), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['allow'])
        self.assertEqual(saved, [])

    def test_a_late_conflicting_hostname_prevents_saving_a_stale_host_scope(self):
        try:
            messages = protocol_messages()
        except ImportError:
            self.skipTest('OpenSnitch protobuf dependency is unavailable.')
        reports = RecentHostnameReports(os.getuid())
        self.prompts = ConnectionPrompts(hostname_reports=reports)
        answer, thread = self.start_request()
        self.assertIn('hostname', self.prompts.poll()['scopes'])
        report = messages['SocketReport'](user_id=os.getuid(), protocol='TCP', dst_ip='::ffff:192.0.2.1',
                                          dst_port=443, dst_host='other.example.org')
        reports.record(report)
        saved = []
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            self.prompts.answer('test-id', 'allow', 'always', saved.append, scope='hostname')
        self.assertEqual(saved, [])
        polled = self.prompts.poll()
        self.assertNotIn('hostname', polled['scopes'])
        self.assertEqual(polled['hostname_candidates'], ('example.org', 'other.example.org'))
        self.assertEqual(self.prompts.answer('test-id', 'allow', 'once', saved.append), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['allow'])

    def test_hostname_candidates_ignore_other_accounts_dns_queries_and_expired_reports(self):
        try:
            messages = protocol_messages()
        except ImportError:
            self.skipTest('OpenSnitch protobuf dependency is unavailable.')
        uid = os.getuid()
        reports = RecentHostnameReports(uid)
        report = messages['SocketReport'](user_id=uid + 1, protocol='UDP', dst_ip=self.request.address,
                                          dst_port=443, dst_host='other.example.org')
        with patch('gtksnitch.service_attribution.time', return_value=200) as clock:
            reports.record(report)
            report.user_id, report.dst_port = uid, 53
            reports.record(report)
            report.dst_port = 443
            reports.record(report, timestamp=139)
            self.assertFalse(reports.assess(self.request).hostname_candidates)
            reports.record(report)
            self.assertEqual(reports.assess(self.request).hostname_candidates, ('example.org', 'other.example.org'))
            clock.return_value = 261
            self.assertFalse(reports.assess(self.request).hostname_candidates)

    def test_prompt_choice_can_save_in_a_named_profile(self):
        profile = 'a' * 32
        answer, thread = self.start_request()
        saved = []
        self.assertEqual(self.prompts.answer('test-id', 'allow', 'hour', saved.append, profile=profile), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['allow'])
        self.assertEqual(saved[0].profile, profile)

    def test_a_rule_saved_from_a_prompt_waits_for_its_target_profile(self):
        bridge = Mock(prompts=self.prompts)
        bridge.available.return_value = True
        with TemporaryDirectory() as directory, patch(
            'gtksnitch.managed_controls.read_managed_controls', return_value=ManagedControls(),
        ):
            firewall = FirewallRules(bridge, Path(directory) / 'rules.json')
            profile = firewall.create_profile('Work')
            answer, thread = self.start_request()
            status = firewall.poll_connection_mode('alert')
            self.assertEqual((status['profiles'], status['active_profile']), ({profile: 'Work'}, ''))
            self.assertEqual(firewall.answer_connection_prompt('test-id', 'deny', 'hour', 'endpoint', profile),
                             'answered')
            thread.join(1)
            self.assertEqual(answer, ['deny'])
            self.assertEqual(firewall.read_policy().rules[0].profile, profile)
            self.assertEqual(firewall.read_policy().profile_rules, ())
            bridge.change.assert_not_called()

    def test_profile_override_cannot_change_an_ask_rule_answer(self):
        request = replace(self.request, ask_rule_target=' example ', ask_rule_id='a' * 32)
        answers, thread = self.start_request(request)
        with self.assertRaisesRegex(ValueError, 'Ask rule'):
            self.prompts.answer(request.identifier, 'deny', 'hour', self.fail, profile='b' * 32,
                                save_ask_answer=self.fail)
        self.assertEqual(self.prompts.answer(request.identifier, 'deny', 'once', self.fail), 'answered')
        thread.join(1)
        self.assertEqual(answers, ['deny'])

    def test_unavailable_prompt_capabilities_cannot_prefill_broader_decisions(self):
        self.assertEqual(prompt_durations({'executable': '', 'lifetimes': ['app-exit']}), ('once',))
        self.assertEqual(prompt_durations({'executable': '/bin/app', 'managed_once': True}), ('once',))
        self.assertEqual(prompt_durations({'executable': '/bin/app', 'identity_warning': 'Changed'}), ('once',))
        ask = prompt_durations({'executable': '/bin/app', 'ask_rule_target': 'target', 'lifetimes': ['logout']})
        self.assertIn('logout', ask)
        self.assertNotIn('app-exit', ask)
        self.assertNotIn('five-minutes', ask)

    def test_default_profiles_distinguish_shared_active_named_and_unavailable(self):
        first, second = 'a' * 32, 'b' * 32
        profiles = {first: 'Home', second: 'Work'}
        self.assertEqual(PromptDefaults().resolve_profile(None, ''), '')
        self.assertEqual(PromptDefaults(profile='active').resolve_profile(profiles, second), second)
        self.assertEqual(PromptDefaults(profile=first).resolve_profile(profiles, second), first)
        self.assertIsNone(PromptDefaults(profile=first).resolve_profile({}, ''))
        self.assertIsNone(PromptDefaults(profile='active').resolve_profile(None, ''))

    def test_timed_decisions_save_the_app_endpoint_and_duration(self):
        for action in ('allow', 'deny'):
            for duration in ('hour', 'day'):
                with self.subTest(action=action, duration=duration):
                    self.prompts = ConnectionPrompts()
                    answer, thread = self.start_request()
                    saved = []
                    self.assertEqual(self.prompts.answer('test-id', action, duration, saved.append), 'answered')
                    thread.join(1)
                    self.assertEqual(answer, [action])
                    rule, = saved
                    self.assertEqual(
                        (rule.action, rule.duration, rule.executable, rule.address, rule.protocol, rule.port),
                        (action, duration, '/usr/bin/example', '192.0.2.1', 'tcp', 443),
                    )

    def test_unknown_executable_can_only_be_answered_once(self):
        self.request = replace(self.request, executable='')
        answer, thread = self.start_request()
        for duration in ('hour', 'day', 'always'):
            with self.subTest(duration=duration), self.assertRaisesRegex(ValueError, 'executable path'):
                self.prompts.answer('test-id', 'allow', duration, self.fail)
        self.assertEqual(self.prompts.answer('test-id', 'deny', 'once', self.fail), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['deny'])

    def test_timeout_returns_default_and_discards_late_answer(self):
        self.prompts.poll()
        self.assertIsNone(self.prompts.ask(self.request, lambda: True, .01))
        self.assertEqual(self.prompts.answer('test-id', 'allow', 'always', self.fail), 'expired')

    def test_silent_modes_use_a_live_lease_without_opening_an_alert(self):
        self.assertIsNone(self.prompts.silent_action())
        for mode, action in (('silent-allow', 'allow'), ('silent-deny', 'deny')):
            self.assertIsNone(self.prompts.poll(mode))
            self.assertEqual(self.prompts.silent_action(), action)
            self.assertIsNone(self.prompts.ask(self.request, self.fail, 2))
        with patch('gtksnitch.connection_prompts.monotonic', return_value=self.prompts.lease_until):
            self.assertIsNone(self.prompts.silent_action())
        self.prompts.poll('default')
        self.assertIsNone(self.prompts.silent_action())
        self.assertIsNone(self.prompts.ask(self.request, self.fail, 2))

    def test_prompt_scopes_are_derived_from_the_observed_hostname(self):
        request = replace(self.request, hostname='Api.Example.Co.Uk.')
        self.assertEqual(request.available_scopes(), {
            'endpoint': self.request.address, 'hostname': 'api.example.co.uk',
            'domain': 'example.co.uk', 'application': self.request.executable,
        })
        self.assertEqual(replace(request, hostname='api.team.github.io').available_scopes()['domain'],
                         'team.github.io')
        for name in ('github.io', 'office.example.invalid'):
            self.assertNotIn('domain', replace(request, hostname=name).available_scopes())
        for name in ('', '192.0.2.1', '*.example.org'):
            self.assertEqual(set(replace(request, hostname=name).available_scopes()), {'endpoint', 'application'})
        self.assertEqual(set(replace(request, executable='').available_scopes()), {'endpoint'})

    def test_scoped_decision_saves_only_the_selected_target(self):
        self.request = replace(self.request, hostname='api.example.org')
        for scope, hostname, domain in (
            ('hostname', 'api.example.org', ''), ('domain', '', 'example.org'), ('application', '', ''),
        ):
            with self.subTest(scope=scope):
                self.prompts = ConnectionPrompts()
                answer, thread = self.start_request()
                saved = []
                try:
                    self.assertEqual(self.prompts.answer('test-id', 'allow', 'hour', saved.append, scope=scope),
                                     'answered')
                finally:
                    self.prompts.stop()
                    thread.join(1)
                self.assertEqual(answer, ['allow'])
                rule, = saved
                self.assertEqual((rule.executable, rule.hostname, rule.domain, rule.address, rule.protocol, rule.port),
                                 (self.request.executable, hostname, domain, '', '', 0))

    def test_scope_cannot_broaden_a_one_time_decision_or_invent_a_name(self):
        self.request = replace(self.request, hostname='')
        answer, thread = self.start_request()
        for duration, scope in (('once', 'application'), ('hour', 'domain'), ('day', 'hostname')):
            with self.subTest(duration=duration, scope=scope), self.assertRaises(ValueError):
                self.prompts.answer('test-id', 'deny', duration, self.fail, scope=scope)
        self.assertEqual(self.prompts.answer('test-id', 'deny', 'once', self.fail), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['deny'])

    def test_process_context_captures_parent_and_desktop_id_with_verified_child_path(self):
        with TemporaryDirectory() as root:
            proc = Path(root)
            for pid, ppid, command, executable in (
                (123, 17, 'child) helper', '/usr/bin/example'),
                (17, 1, 'launcher', '/usr/bin/launcher'),
            ):
                folder = proc / str(pid)
                folder.mkdir()
                (folder / 'exe').symlink_to(executable)
                (folder / 'stat').write_text(f'{pid} ({command}) S {ppid} ' + '0 ' * 17 + str(pid))
            (proc / '123/cgroup').write_text('0::/user.slice/app-flatpak-org.example.Example-123.scope\n')

            details = self.request.with_process_context(os.getuid(), proc)
            self.assertEqual((details.desktop_id, details.parent_pid, details.parent_name, details.parent_executable),
                             ('org.example.Example', 17, 'launcher', '/usr/bin/launcher'))
            stale = replace(self.request, executable='/usr/bin/old')
            self.assertEqual(stale.with_process_context(os.getuid(), proc), stale)
            self.assertEqual(self.request.with_process_context(os.getuid() + 1, proc), self.request)

    def test_requests_are_listed_in_arrival_order_but_can_be_answered_in_any_order(self):
        answer, thread = self.start_request()
        other, other_thread = self.start_request(replace(self.request, identifier='other', port=80))
        self.assertEqual([(entry['identifier'], entry['port']) for entry in self.prompts.poll_all()],
                         [('test-id', 443), ('other', 80)])
        self.assertEqual(self.prompts.poll()['identifier'], 'test-id')
        self.assertEqual(self.prompts.answer('other', 'allow', 'once', self.fail), 'answered')
        other_thread.join(1)
        self.assertEqual(other, ['allow'])
        self.assertEqual([entry['identifier'] for entry in self.prompts.poll_all()], ['test-id'])
        with self.assertRaises(ValueError):
            self.prompts.answer('test-id', 'default', 'hour', self.fail)
        self.assertEqual(self.prompts.answer('test-id', 'default', 'once', self.fail), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['default'])

    def test_each_request_keeps_its_own_timeout(self):
        answer, thread = self.start_request()
        other, other_thread = self.start_request(replace(self.request, identifier='other'), timeout=.1)
        other_thread.join(1)
        self.assertEqual(other, [None])
        self.assertEqual([entry['identifier'] for entry in self.prompts.poll_all()], ['test-id'])
        self.assertEqual(self.prompts.answer('other', 'allow', 'once', self.fail), 'expired')
        self.assertEqual(self.prompts.answer('test-id', 'deny', 'once', self.fail), 'answered')
        thread.join(1)
        self.assertEqual(answer, ['deny'])

    def test_a_choice_still_being_saved_decides_the_request_at_its_deadline(self):
        for action in ('allow', 'deny'):
            with self.subTest(action=action):
                self.prompts = ConnectionPrompts()
                answer, thread = self.start_request(timeout=.3)

                def slow_save(_rule, worker=thread):
                    worker.join(2)

                self.assertEqual(self.prompts.answer('test-id', action, 'hour', slow_save), 'answered')
                self.assertEqual(answer, [action])

    def test_a_failed_save_leaves_the_request_undecided(self):
        answer, thread = self.start_request(timeout=.3)
        with self.assertRaises(OSError):
            self.prompts.answer('test-id', 'allow', 'hour', Mock(side_effect=OSError('disk full')))
        thread.join(1)
        self.assertEqual(answer, [None])

    def test_a_saved_rule_answers_only_the_queued_requests_it_covers(self):
        for scope, expected in (('endpoint', ['same']), ('application', ['same', 'port'])):
            with self.subTest(scope=scope), TemporaryDirectory() as directory, patch(
                'gtksnitch.managed_controls.read_managed_controls', return_value=ManagedControls(),
            ):
                self.prompts = ConnectionPrompts(capacity=8)
                bridge = Mock(prompts=self.prompts)
                bridge.available.return_value = True
                firewall = FirewallRules(bridge, Path(directory) / 'rules.json')
                self.start_request()
                others = {}
                for name, changes in (('same', {}), ('port', {'port': 80}), ('app', {'executable': '/usr/bin/other'}),
                                      ('warning', {'identity_warning': 'Changed'})):
                    others[name] = self.start_request(replace(self.request, identifier=name, **changes))
                self.assertEqual(firewall.answer_connection_prompt('test-id', 'deny', 'always', scope), 'answered')
                for name in expected:
                    others[name][1].join(1)
                    self.assertEqual(others[name][0], ['deny'])
                self.assertEqual([entry['identifier'] for entry in self.prompts.poll_all()],
                                 [name for name in others if name not in expected])
                self.prompts.stop()

    def test_a_rule_saved_for_an_inactive_profile_leaves_queued_requests_waiting(self):
        bridge = Mock(prompts=self.prompts)
        bridge.available.return_value = True
        with TemporaryDirectory() as directory, patch(
            'gtksnitch.managed_controls.read_managed_controls', return_value=ManagedControls(),
        ):
            firewall = FirewallRules(bridge, Path(directory) / 'rules.json')
            profile = firewall.create_profile('Work')
            self.start_request()
            self.start_request(replace(self.request, identifier='same'))
            firewall.answer_connection_prompt('test-id', 'deny', 'always', 'endpoint', profile)
            self.assertEqual([entry['identifier'] for entry in self.prompts.poll_all()], ['same'])

    def test_one_application_leaves_a_queue_slot_for_others(self):
        self.prompts = ConnectionPrompts(capacity=3)
        for name in ('first', 'second'):
            self.start_request(replace(self.request, identifier=name))
        self.assertIsNone(self.prompts.ask(replace(self.request, identifier='third'), self.fail, 2))
        self.start_request(replace(self.request, identifier='other', executable='/usr/bin/other'))
        self.assertEqual([entry['identifier'] for entry in self.prompts.poll_all()], ['first', 'second', 'other'])

    def test_full_queue_defaults_new_requests_and_reuses_cancelled_slots(self):
        self.prompts = ConnectionPrompts(capacity=2)
        cancel = Event()
        first, first_thread = self.start_request(active=lambda: not cancel.is_set())
        second, second_thread = self.start_request(
            replace(self.request, identifier='other', executable='/usr/bin/other'))
        overflow = replace(self.request, identifier='overflow')
        self.assertIsNone(self.prompts.ask(overflow, self.fail, 2))
        cancel.set()
        third, third_thread = self.start_request(overflow)
        self.assertEqual([entry['identifier'] for entry in self.prompts.poll_all()], ['other', 'overflow'])
        self.assertEqual(self.prompts.poll_all('silent-deny'), [])
        for answer, thread in ((first, first_thread), (second, second_thread), (third, third_thread)):
            thread.join(1)
            self.assertEqual(answer, [None])
