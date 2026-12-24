import json
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, suppress
from dataclasses import replace
from pathlib import Path
from queue import Queue
from shutil import copy2
from subprocess import CompletedProcess, Popen, TimeoutExpired
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from time import monotonic, sleep, time
from unittest import TestCase
from unittest.mock import ANY, Mock, patch

from gtksnitch import live
from gtksnitch.connection_prompts import ConnectionPrompt, ConnectionPrompts
from gtksnitch.connection_review import ConnectionReview, review_key
from gtksnitch.executable_identity import executable_digest, matches_running_executable
from gtksnitch.filters import ConnectionFilters
from gtksnitch.firewall import FirewallError, FirewallRules, Rule
from gtksnitch.host_client import HostClient, UnsupportedHostMethod
from gtksnitch.opensnitch import OpenSnitch, protocol_messages, rule_message
from gtksnitch.rule_evidence import RuleUsage
from gtksnitch.stable_app_identity import read_app_identities


class OpenSnitchEventsTests(TestCase):
    def setUp(self):
        try:
            self.messages = protocol_messages()
        except ImportError:
            self.skipTest('OpenSnitch protobuf dependency is not installed')
        self.bridge = OpenSnitch.__new__(OpenSnitch)
        self.bridge.messages = self.messages
        self.bridge.match_ask = None
        self.bridge.lock = Lock()
        self.bridge.hostname_dismissals = {}
        from gtksnitch.service_attribution import RecentHostnameReports
        self.bridge.hostname_reports = RecentHostnameReports(os.getuid())
        self.bridge.prompts = ConnectionPrompts(hostname_reports=self.bridge.hostname_reports)
        from gtksnitch.opensnitch_events import BlockedAttempts, RecentConnectionEvents, silently_allowed_connection
        from gtksnitch.service_attribution import ObservedDestinations
        self.bridge.blocked_attempts = BlockedAttempts()
        self.bridge.allowed_reviews = RecentConnectionEvents(silently_allowed_connection)
        self.bridge.rule_usage = RuleUsage()
        self.bridge.destinations = ObservedDestinations()
        self.ping = self.messages['Ping'](id=72)

    def add_event(self, action, *, timestamp=1000, address='1.1.1.1', source_port=43210,
                  name='example-rule', uid=None):
        event = self.ping.stats.events.add(unixnano=timestamp * 1_000_000_000)
        event.rule.action = action
        event.rule.name = name
        event.connection.protocol = 'TCP'
        event.connection.src_ip = '192.168.1.2'
        event.connection.src_port = source_port
        event.connection.dst_ip = address
        event.connection.dst_port = 443
        event.connection.dst_host = 'Test.Example.org.'
        event.connection.process_id = 42
        event.connection.process_path = '/usr/bin/firefox'
        event.connection.user_id = os.getuid() if uid is None else uid

    def test_unlisted_gtksnitch_rules_are_removed_from_the_daemon_by_name(self):
        kept, lost = Rule('opensnitch', 'deny', 'always', address='192.0.2.1', id='1' * 32), 'gtksnitch-' + '2' * 32
        self.bridge.daemon_rules = frozenset({'user-rule', lost})
        sent = []

        def reply(raw):
            notification = self.messages['Notification'].FromString(raw)
            sent.append((notification.type, notification.rules[0].name))
            response, ready = self.bridge.pending[notification.id]
            response.append(self.messages['Reply'](id=notification.id))
            ready.set()

        self.bridge.running, self.bridge.ids, self.bridge.pending = True, iter(range(9)), {}
        self.bridge.channel = Mock(put=reply)
        self.bridge.change(kept)
        self.assertIn('gtksnitch-' + kept.id, self.bridge.daemon_rules)
        self.bridge.remove_unlisted({'gtksnitch-' + kept.id})
        self.assertEqual(sent, [(10, 'gtksnitch-' + kept.id), (9, lost)])
        self.assertEqual(self.bridge.daemon_rules, {'user-rule', 'gtksnitch-' + kept.id})

    def test_helper_tcp_socket_requires_the_reported_tuple_uid_and_live_descriptor(self):
        uid = os.getuid()
        local = ('192.0.2.1', 50001)
        remote = ('192.0.2.2', 443)
        row = (f'SYN-SENT 0 1 [::ffff:192.0.2.1]:50001 [::ffff:192.0.2.2]:443 '
               f'users:(("worker",pid=101,fd=7)) timer:(on,993ms,0) uid:{uid} ino:555 sk:90')
        with (patch.object(live.subprocess, 'run') as command,
              patch.object(live, 'read_link', return_value='socket:[555]') as link):
            for listing, descriptor, matches in (
                (row, 'socket:[555]', True),
                (row, 'socket:[556]', False),
                (row.replace('50001', '50002'), 'socket:[555]', False),
                (row.replace('192.0.2.1]', '192.0.2.3]'), 'socket:[555]', False),
                (row.replace('192.0.2.2]', '192.0.2.3]'), 'socket:[555]', False),
                (row.replace(f'uid:{uid}', f'uid:{uid + 1}'), 'socket:[555]', False),
                (row.replace('pid=101', 'pid=102'), 'socket:[555]', False),
                (row + '\n' + row.replace('sk:90', 'sk:91'), 'socket:[555]', False),
            ):
                command.return_value = CompletedProcess([], 0, stdout=listing.encode())
                link.return_value = descriptor
                with self.subTest(listing=listing, descriptor=descriptor):
                    self.assertEqual(live.inet_socket_identity('tcp', local, remote, 101, uid),
                                     (555, '90') if matches else None)
            self.assertEqual(command.call_args.args[0],
                             ['ss', '-HntpeO', '( sport = :50001 and dport = :443 )'])
            self.assertEqual(link.call_args.args[0], Path('/proc/101/fd/7'))
            command.reset_mock()
            self.assertIsNone(live.inet_socket_identity('tcp', ('', 50001), remote, 101, uid))
            command.assert_not_called()

    def test_helper_udp_socket_requires_a_unique_local_socket_with_the_relevant_peer(self):
        uid = os.getuid()
        local, remote = ('192.0.2.1', 50001), ('192.0.2.2', 443)
        connected = (f'ESTAB 0 0 192.0.2.1:50001 192.0.2.2:443 '
                     f'users:(("worker",pid=101,fd=7)) uid:{uid} ino:555 sk:90')
        unconnected = (f'UNCONN 0 0 0.0.0.0:50001 0.0.0.0:* '
                       f'users:(("worker",pid=101,fd=8)) uid:{uid} ino:556 sk:91')
        with (patch.object(live.subprocess, 'run') as command,
              patch.object(live, 'read_link', return_value='socket:[555]')):
            for listing, matches in (
                (connected, True),
                (connected.replace('192.0.2.2:443', '192.0.2.3:443'), False),
                (unconnected, False),
                (connected + '\n' + unconnected, False),
                (connected + '\n' + connected.replace('192.0.2.2:443', '192.0.2.3:443'), False),
                (connected + '\n' + unconnected.replace('0.0.0.0:50001', '192.0.2.5:50001'), True),
            ):
                with self.subTest(listing=listing):
                    command.return_value = CompletedProcess([], 0, stdout=listing.encode())
                    self.assertEqual(live.inet_socket_identity('udp', local, remote, 101, uid),
                                     (555, '90') if matches else None)
            self.assertEqual(command.call_args.args[0], ['ss', '-HnaupeO', 'sport = :50001'])

    def test_helper_socket_requires_one_visible_process_even_with_duplicate_descriptors(self):
        uid = os.getuid()
        local, remote = ('192.0.2.1', 50001), ('192.0.2.2', 443)
        for protocol in ('tcp', 'udp'):
            for second_pid, expected in ((101, True), (102, False)):
                with self.subTest(protocol=protocol, second_pid=second_pid):
                    listing = (
                        'ESTAB 0 0 192.0.2.1:50001 192.0.2.2:443 '
                        f'users:(("worker",pid=101,fd=7),("worker",pid={second_pid},fd=8)) '
                        f'uid:{uid} ino:555 sk:90'
                    )
                    with (patch.object(live.subprocess, 'run', return_value=CompletedProcess(
                        [], 0, stdout=listing.encode(),
                    )), patch.object(live, 'read_link', return_value='socket:[555]') as link):
                        self.assertEqual(live.inet_socket_identity(protocol, local, remote, 101, uid),
                                         (555, '90') if expected else None)
                        self.assertEqual(link.call_count, int(expected))

    def test_unverified_registered_udp_helper_gets_only_a_one_time_choice(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        rule = Rule('opensnitch', 'allow', 'always', app_identity='org.example.Client',
                    executable='/app/bin/client', flatpak_publisher=True, flatpak_helpers=True, id='a' * 32)
        bridge.match_identity = Mock(return_value=rule)
        report = self.messages['SocketReport'](
            user_id=os.getuid(), process_id=101, process_path='/app/libexec/worker',
            protocol='UDP6', dst_ip='2001:db8::2', dst_port=443, src_ip='2001:db8::1', src_port=50001,
        )
        context = Mock()
        context.time_remaining.return_value = 1
        with (patch('gtksnitch.opensnitch.approved_running_flatpak', return_value=True),
              patch('gtksnitch.opensnitch.watch_process', return_value=nullcontext(lambda: True)),
              patch('gtksnitch.opensnitch.process_anchor', return_value='101:10:1:2'),
              patch('gtksnitch.opensnitch.inet_socket_identity', side_effect=((555, '90'), (555, '90'), None, None)) as check,
              patch.object(bridge.prompts, 'ask', side_effect=(None, 'allow')) as ask):
            for name, action in (('identity', 'allow'), ('identity-socket-mismatch', 'deny'),
                                 ('identity-override', 'allow')):
                with self.subTest(name=name):
                    reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                    self.assertEqual((reply.name, reply.action, reply.duration), (f'gtksnitch-{name}-{rule.id}', action, 'once'))
            self.assertEqual(ask.call_count, 2)
            self.assertLess(ask.call_args.args[2], 1)
            self.assertIn('UDP', ask.call_args.args[0].identity_warning)
            check.assert_called_with('udp', ('2001:db8::1', 50001), ('2001:db8::2', 443), 101, os.getuid(),
                                     timeout=.75)

    def test_registered_helper_checks_cover_the_same_running_executable(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        rule = Rule('opensnitch', 'allow', 'always', app_identity='org.example.Client',
                    executable='/app/bin/client', flatpak_publisher=True, flatpak_helpers=True, id='a' * 32)
        bridge.match_identity = Mock(return_value=rule)
        report = self.messages['SocketReport'](
            user_id=os.getuid(), process_id=101, process_path='/app/libexec/worker',
            protocol='TCP', dst_ip='192.0.2.2', dst_port=443, src_ip='192.0.2.1', src_port=50001,
        )
        context = Mock()
        context.time_remaining.return_value = 1
        stable = '101:10:1:2'
        for snapshots, events, expected in (
            ((stable, stable), ['anchor', 'socket', 'executable', 'socket', 'anchor'], 'allow'),
            ((stable, '101:11:1:2'), ['anchor', 'socket', 'executable', 'socket', 'anchor'], 'deny'),
            ((stable, '101:10:1:3'), ['anchor', 'socket', 'executable', 'socket', 'anchor'], 'deny'),
            ((stable, ''), ['anchor', 'socket', 'executable', 'socket', 'anchor'], 'deny'),
            (('',), ['anchor'], 'deny'),
        ):
            with self.subTest(snapshots=snapshots):
                checks = Mock()
                checks.anchor.side_effect = snapshots
                checks.executable.return_value = True
                checks.socket.return_value = (555, '90')
                with (patch('gtksnitch.opensnitch.watch_process', return_value=nullcontext(lambda: True)),
                      patch('gtksnitch.opensnitch.process_anchor', checks.anchor),
                      patch('gtksnitch.opensnitch.approved_running_flatpak', checks.executable),
                      patch('gtksnitch.opensnitch.inet_socket_identity', checks.socket),
                      patch.object(bridge.prompts, 'ask', return_value=None) as ask):
                    reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual(reply.action, expected)
                self.assertEqual([entry[0] for entry in checks.mock_calls], events)
                if expected == 'deny':
                    self.assertIn('helper', ask.call_args.args[0].identity_warning)
                    self.assertEqual(reply.name, f'gtksnitch-identity-mismatch-{rule.id}')
                else:
                    ask.assert_not_called()

    def test_registered_helper_needs_the_same_live_socket_across_package_verification(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'allow'
        uid = os.getuid()
        rule = Rule('opensnitch', 'allow', 'always', app_identity='org.example.Client',
                    executable='/app/bin/client', flatpak_publisher=True, flatpak_helpers=True, id='a' * 32)
        self.bridge.match_identity = Mock(return_value=rule)
        context = Mock()
        context.time_remaining.return_value = 1
        for protocol in ('TCP', 'UDP'):
            report = self.messages['SocketReport'](
                user_id=uid, process_id=101, process_path='/app/libexec/worker', protocol=protocol,
                src_ip='192.0.2.1', src_port=50001, dst_ip='192.0.2.2', dst_port=443,
            )
            original = ('ESTAB 0 0 192.0.2.1:50001 192.0.2.2:443 '
                        f'users:(("worker",pid=101,fd=7)) uid:{uid} ino:555 sk:90')
            for initial, final, verdict in (
                (original, original, 'allow'), (original, original.replace('sk:90', 'sk:91'), 'deny'),
                (original, '', 'deny'), ('', original, 'deny'),
            ):
                with self.subTest(protocol=protocol, initial=initial[-5:], final=final[-5:]):
                    def snapshot(*args, **kwargs):
                        listing = final if verify.called else initial
                        return CompletedProcess(args, 0, stdout=listing.encode())

                    with (patch('gtksnitch.opensnitch.watch_process', return_value=nullcontext(lambda: True)),
                          patch('gtksnitch.opensnitch.process_anchor', return_value='101:10:1:2'),
                          patch('gtksnitch.opensnitch.approved_running_flatpak', return_value=True) as verify,
                          patch.object(live.subprocess, 'run', side_effect=snapshot),
                          patch.object(live, 'read_link', return_value='socket:[555]'),
                          patch.object(self.bridge.prompts, 'ask', return_value=None) as ask):
                        reply = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                    label = 'identity' if verdict == 'allow' else 'identity-socket-mismatch'
                    self.assertEqual((reply.name, reply.action), (f'gtksnitch-{label}-{rule.id}', verdict))
                    self.assertEqual(ask.call_count, int(verdict == 'deny'))

    def test_registered_helper_socket_checks_share_the_request_reply_budget(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        rule = Rule('opensnitch', 'allow', 'always', app_identity='org.example.Client',
                    executable='/app/bin/client', flatpak_publisher=True, flatpak_helpers=True, id='a' * 32)
        bridge.match_identity = Mock(return_value=rule)
        report = self.messages['SocketReport'](
            user_id=os.getuid(), process_id=101, process_path='/app/libexec/worker', protocol='TCP',
            src_ip='192.0.2.1', src_port=50001, dst_ip='192.0.2.2', dst_port=443,
        )
        for label, remaining, lookup_delays, package_delay, timeouts, action in (
            ('both checks fit', .65, (.17, .03), .16, (.4, .07), 'allow'),
            ('first check returns late', .65, (.42,), 0, (.4,), 'deny'),
            ('package check runs long', .65, (.17,), .28, (.4,), 'deny'),
            ('last check returns late', .65, (.17, .1), .16, (.4, .07), 'deny'),
            ('no verification budget', .25, (), 0, (), 'deny'),
        ):
            with self.subTest(label=label):
                delays = iter(lookup_delays)

                def socket_check(*_args, **_kwargs):
                    nonlocal remaining
                    remaining -= next(delays, 0)
                    return 555, '90'

                def package_check(*_args, **_kwargs):
                    nonlocal remaining
                    remaining -= package_delay
                    return True

                context = Mock()
                context.time_remaining.side_effect = lambda: remaining
                with (patch('gtksnitch.opensnitch.watch_process', return_value=nullcontext(lambda: True)),
                      patch('gtksnitch.opensnitch.process_anchor', return_value='101:10:1:2'),
                      patch('gtksnitch.opensnitch.approved_running_flatpak', side_effect=package_check) as verify,
                      patch('gtksnitch.opensnitch.inet_socket_identity', side_effect=socket_check) as sockets,
                      patch.object(bridge.prompts, 'ask', return_value='default') as ask):
                    reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((reply.action, reply.duration), (action, 'once'))
                self.assertEqual(sockets.call_count, len(timeouts))
                for lookup, limit in zip(sockets.call_args_list, timeouts, strict=True):
                    self.assertAlmostEqual(lookup.kwargs['timeout'], limit)
                self.assertEqual(verify.call_count, int(bool(package_delay)))
                if action == 'deny':
                    self.assertIn('reply deadline', ask.call_args.args[0].identity_warning)
                    self.assertEqual(ask.call_args.args[2], 0)
                else:
                    ask.assert_not_called()

    def test_registered_helper_requires_a_live_process_throughout_verification(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        rule = Rule('opensnitch', 'allow', 'always', app_identity='org.example.Client',
                    executable='/app/bin/client', flatpak_publisher=True, flatpak_helpers=True, id='a' * 32)
        bridge.match_identity = Mock(return_value=rule)
        report = self.messages['SocketReport'](
            user_id=os.getuid(), process_id=101, process_path='/app/libexec/worker',
            protocol='TCP', dst_ip='192.0.2.2', dst_port=443, src_ip='192.0.2.1', src_port=50001,
        )
        context = Mock()
        context.time_remaining.return_value = 1
        for scenario in ('unavailable', 'already exited', 'exits during verification', 'still running'):
            with self.subTest(scenario=scenario):
                # A pipe lets this test control when the descriptor becomes readable.
                descriptor, writer = os.pipe()

                def socket_check(*_, scenario=scenario, writer=writer, **_kwargs):
                    if scenario == 'exits during verification':
                        os.write(writer, b'exit')
                    return 555, '90'

                try:
                    if scenario == 'already exited':
                        os.write(writer, b'exit')
                    with (patch('os.pidfd_open', return_value=descriptor, create=True,
                                side_effect=ProcessLookupError if scenario == 'unavailable' else None) as open_pidfd,
                          patch('gtksnitch.opensnitch.process_anchor', return_value='101:10:1:2'),
                          patch('gtksnitch.opensnitch.approved_running_flatpak', return_value=True) as verify,
                          patch('gtksnitch.opensnitch.inet_socket_identity', side_effect=socket_check),
                          patch.object(bridge.prompts, 'ask', return_value=None) as ask):
                        reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                    if scenario == 'still running':
                        self.assertEqual((reply.name, reply.action), (f'gtksnitch-identity-{rule.id}', 'allow'))
                        ask.assert_not_called()
                    else:
                        self.assertEqual((reply.name, reply.action), (f'gtksnitch-identity-mismatch-{rule.id}', 'deny'))
                        self.assertIn('process instance', ask.call_args.args[0].identity_warning)
                    open_pidfd.assert_called_once_with(101)
                    self.assertEqual(verify.call_count, int(scenario in ('exits during verification', 'still running')))
                    if scenario != 'unavailable':
                        with self.assertRaises(OSError):
                            os.fstat(descriptor)
                finally:
                    os.close(writer)
                    with suppress(OSError):
                        os.close(descriptor)

    def test_silent_verdicts_take_effect_for_this_user_without_creating_rules(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'allow'
        for mode, action in (('silent-allow', 'allow'), ('silent-deny', 'deny')):
            self.bridge.prompts.poll(mode)
            report = self.messages['SocketReport'](user_id=os.getuid(), protocol='TCP', dst_ip='1.1.1.1', dst_port=443)
            response = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), Mock()))
            self.assertEqual((response.name, response.action, response.duration), (f'gtksnitch-{mode}', action, 'once'))
            report.user_id += 1
            response = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), Mock()))
            self.assertEqual((response.name, response.action), ('gtksnitch-daemon-default', 'allow'))

    def test_competing_names_are_reported_without_publishing_a_hostname_scoped_allow(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'deny'
        saved = Rule('opensnitch', 'allow', 'always', hostname='other.example.org', id='a' * 32)
        bridge.match_lifetime = Mock(return_value=saved)
        self.add_event('allow', timestamp=int(time()))
        bridge.on_ping(self.ping.SerializeToString(), None)
        report = self.messages['SocketReport'](user_id=os.getuid(), protocol='TCP', dst_ip='1.1.1.1',
                                               dst_port=443, dst_host='other.example.org',
                                               process_path='/usr/bin/firefox')
        context = Mock()
        context.time_remaining.return_value = 2
        with patch.object(bridge.prompts, 'ask', return_value=None) as ask:
            response = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
        self.assertEqual(response.action, 'deny')
        prompt = ask.call_args.args[0]
        self.assertEqual(prompt.hostname_candidates, ('other.example.org', 'test.example.org'))
        self.assertTrue(prompt.hostname_review)
        self.assertEqual(set(prompt.available_scopes()), {'endpoint', 'application'})
        with self.assertRaisesRegex(ValueError, 'unavailable'):
            prompt.rule('allow', 'always', 'hostname')

        bridge.default_action = 'allow'
        for mode, answer in (('silent-allow', None), ('silent-deny', None), ('default', None), ('alert', 'default')):
            with self.subTest(mode=mode, answer=answer):
                bridge.prompts.poll(mode)
                with patch.object(bridge.prompts, 'ask', return_value=answer) as ask:
                    response = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((response.name, response.action, response.duration),
                                 (f'gtksnitch-hostname-review-{saved.id}', 'deny', 'once'))
                self.assertLess(ask.call_args.args[2], 2)

        with patch.object(bridge.prompts, 'ask', return_value='allow'):
            response = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
        self.assertEqual((response.name, response.action, response.duration), ('gtksnitch-connection-prompt', 'allow', 'once'))
        self.assertEqual({operator.operand for operator in response.operator.list},
                         {'process.path', 'dest.ip', 'dest.port', 'protocol'})

        bridge.match_lifetime.return_value = Rule('opensnitch', 'deny', 'always', hostname='other.example.org')
        with patch.object(bridge.prompts, 'ask') as ask:
            response = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), Mock()))
        self.assertEqual(response.action, 'deny')
        ask.assert_not_called()

    def test_temporary_block_overrides_a_verified_allow(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        verified = Rule('opensnitch', 'allow', 'always', executable='/usr/bin/firefox', verify_executable=True,
                        executable_sha256='b' * 64, id='a' * 32)
        bridge.match_identity = Mock(return_value=verified)
        report = self.messages['SocketReport'](user_id=os.getuid(), protocol='TCP', dst_ip='1.1.1.1',
                                               dst_port=443, process_path='/usr/bin/firefox')
        context = Mock()
        context.time_remaining.return_value = 2
        block = Rule('opensnitch', 'deny', 'always', address='1.1.1.1', id='c' * 32)
        for lifetime, identity, expected in (
            (block, verified, f'gtksnitch-lifetime-{block.id}'),
            (replace(block, action='allow'), verified, f'gtksnitch-identity-{verified.id}'),
            (block, replace(verified, priority=1), f'gtksnitch-identity-{verified.id}'),
        ):
            bridge.match_identity.return_value = identity
            bridge.match_lifetime = Mock(return_value=lifetime)
            with self.subTest(expected=expected), patch('gtksnitch.opensnitch.verify_identity', return_value=(True, '')):
                reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual(reply.name, expected)

    def test_reconnecting_daemon_receives_active_timed_rules_it_no_longer_has(self):
        class Daemon:
            def __init__(self, bridge, messages, rules=()):
                self.bridge, self.messages, self.received, self.replies = bridge, messages, [], Queue()
                self.context = Mock()
                self.context.is_active.return_value = True
                self.replies.put(messages['Reply'](id=0).SerializeToString())
                bridge.subscribe(messages['ClientConfig'](running=True, config='{}', rules=rules).SerializeToString(),
                                 self.context)
                self.thread = Thread(target=self.run)
                self.thread.start()

            def run(self):
                for raw in self.bridge.notifications(iter(self.replies.get, None), self.context):
                    notification = self.messages['Notification'].FromString(raw)
                    self.received.extend(notification.rules)
                    self.replies.put(self.messages['Reply'](id=notification.id).SerializeToString())

            def stop(self):
                self.replies.put(None)
                self.thread.join(3)

        def wait_for(condition):
            deadline = monotonic() + 2
            while not condition() and monotonic() < deadline:
                sleep(.005)
            self.assertTrue(condition())

        with TemporaryDirectory() as directory, patch.dict(
            os.environ, {'XDG_RUNTIME_DIR': directory, 'XDG_STATE_HOME': directory},
        ):
            os.chmod(directory, 0o700)
            bridge = OpenSnitch()
            self.addCleanup(bridge.close)
            firewall = FirewallRules(bridge)
            daemon = Daemon(bridge, self.messages)
            self.addCleanup(daemon.stop)
            wait_for(bridge.available)
            timed = firewall.change(Rule('opensnitch', 'deny', 'day', address='192.0.2.1'))
            held = firewall.change(Rule('opensnitch', 'deny', 'hour', address='192.0.2.2'))
            firewall.change(Rule('opensnitch', 'deny', 'always', address='192.0.2.3'))
            daemon.stop()

            with patch('gtksnitch.firewall.time', return_value=timed.created + 600):
                daemon = Daemon(bridge, self.messages, [rule_message(held, self.messages)])
                self.addCleanup(daemon.stop)
                wait_for(lambda: daemon.received)
                sleep(.05)
            restored, = daemon.received
            self.assertEqual((restored.name, restored.action, restored.duration),
                             (f'gtksnitch-{timed.id}', 'deny', '85800s'))

    def test_hostname_review_blocks_after_a_verified_identity_match(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        rule = Rule('opensnitch', 'allow', 'always', hostname='other.example.org', id='a' * 32,
                    executable='/usr/bin/firefox', verify_executable=True, executable_sha256='a' * 64)
        bridge.match_identity = Mock(return_value=rule)
        self.add_event('allow', timestamp=int(time()))
        bridge.on_ping(self.ping.SerializeToString(), None)
        report = self.messages['SocketReport'](user_id=os.getuid(), protocol='TCP', dst_ip='1.1.1.1',
                                               dst_port=443, dst_host=rule.hostname, process_path=rule.executable)
        context = Mock()
        context.time_remaining.return_value = 1

        def verify(*_args, **_kwargs):
            context.time_remaining.return_value = .05
            return True

        with (patch('gtksnitch.opensnitch.matches_running_executable', side_effect=verify),
              patch.object(bridge.prompts, 'ask', return_value=None) as ask):
            reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
        self.assertEqual((reply.name, reply.action), (f'gtksnitch-hostname-review-{rule.id}', 'deny'))
        self.assertEqual(ask.call_args.args[2], 0)

    def test_single_reported_name_requires_review_for_helper_managed_allow_rules(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        bridge.prompts.poll('silent-allow')
        context = Mock()
        context.time_remaining.return_value = 2
        report = self.messages['SocketReport'](
            user_id=os.getuid(), protocol='TCP', dst_ip='192.0.2.10', dst_port=443, dst_host='api.example.org',
            process_path='/usr/bin/client', process_id=101,
        )
        for identity in (True, False):
            for scope, target in (('hostname', 'api.example.org'), ('domain', 'example.org')):
                with self.subTest(identity=identity, scope=scope):
                    duration = 'always' if identity else 'app-exit'
                    rule = Rule('opensnitch', 'allow', duration, executable=report.process_path, id='a' * 32,
                                verify_executable=identity, lifetime_anchor='' if identity else '101:1:1:1',
                                **{scope: target})
                    bridge.match_identity = Mock(return_value=rule if identity else None)
                    bridge.match_lifetime = Mock(return_value=None if identity else rule)
                    with (patch('gtksnitch.opensnitch.matches_running_executable', return_value=True),
                          patch.object(bridge.prompts, 'ask', side_effect=(None, 'allow')) as ask):
                        verdict = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                        self.assertEqual((verdict.name, verdict.action, verdict.duration),
                                         (f'gtksnitch-unverified-hostname-review-{rule.id}', 'deny', 'once'))
                        prompt, _active, timeout = ask.call_args.args
                        self.assertTrue(prompt.hostname_review)
                        self.assertFalse(prompt.hostname_candidates)
                        self.assertLess(timeout, 2)
                        self.assertEqual(set(prompt.available_scopes()), {'endpoint', 'application'})
                        answer = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                        self.assertEqual((answer.action, answer.duration), ('allow', 'once'))
                        self.assertEqual({item.operand for item in answer.operator.list},
                                         {'process.path', 'dest.ip', 'dest.port', 'protocol'})

    def test_dismissed_hostname_reviews_cover_only_short_retries_on_the_same_tcp_socket(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        saved = Rule('opensnitch', 'allow', 'always', hostname='api.example.org', id='a' * 32)
        bridge.match_lifetime = Mock(return_value=saved)
        report = self.messages['SocketReport'](
            user_id=os.getuid(), protocol='TCP', dst_ip='192.0.2.10', dst_port=443, dst_host=saved.hostname,
            src_ip='192.0.2.1', src_port=48000, process_path='/usr/bin/client', process_id=101,
        )
        context = Mock()
        context.time_remaining.return_value = 2

        def verdict():
            return self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))

        with (patch('gtksnitch.opensnitch.inet_socket_identity', return_value=(555, '90')) as identity,
              patch('gtksnitch.opensnitch.monotonic', return_value=10) as clock,
              patch.object(bridge.prompts, 'ask', return_value='default') as ask):
            first = verdict()
            self.assertEqual(first.action, 'deny')
            self.assertEqual(verdict(), first)
            ask.assert_called_once()

            identity.return_value = (555, '91')
            self.assertEqual(verdict(), first)
            self.assertEqual(ask.call_count, 2)

            bridge.match_lifetime.return_value = replace(saved, modified_at=1)
            self.assertEqual(verdict(), first)
            self.assertEqual(ask.call_count, 3)
            clock.return_value = 60
            self.assertEqual(verdict(), first)
            self.assertEqual(ask.call_count, 4)

            identity.return_value = None
            self.assertEqual(verdict(), first)
            self.assertEqual(verdict(), first)
            self.assertEqual(ask.call_count, 6)

            report.protocol = 'UDP'
            identity.reset_mock()
            self.assertEqual(verdict(), first)
            self.assertEqual(verdict(), first)
            self.assertEqual(ask.call_count, 8)
            identity.assert_not_called()

            report.protocol = 'TCP'
            identity.return_value = (555, '92')
            ask.return_value = None
            self.assertEqual(verdict(), first)
            self.assertEqual(verdict(), first)
            self.assertEqual(ask.call_count, 10)

    def test_hostname_retry_lookup_reserves_time_for_the_daemon_reply(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        saved = Rule('opensnitch', 'allow', 'always', hostname='api.example.org', id='a' * 32)
        bridge.match_lifetime = Mock(return_value=saved)
        report = self.messages['SocketReport'](
            user_id=os.getuid(), protocol='TCP', dst_ip='192.0.2.10', dst_port=443, dst_host=saved.hostname,
            src_ip='192.0.2.1', src_port=48000, process_path='/usr/bin/client', process_id=101,
        )

        def lookup(args, *, timeout, **_kwargs):
            raise TimeoutExpired(args, timeout)

        for remaining, lookup_timeout in ((.4, .15), (.25, None), (2, .5), (None, .5)):
            with (self.subTest(remaining=remaining),
                  patch.object(live.subprocess, 'run', side_effect=lookup) as command,
                  patch.object(bridge.prompts, 'ask', return_value='default') as ask):
                context = Mock()
                context.time_remaining.side_effect = (remaining, .25 if remaining == .4 else remaining)
                reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((reply.name, reply.action), (f'gtksnitch-unverified-hostname-review-{saved.id}', 'deny'))
                if lookup_timeout is None:
                    command.assert_not_called()
                else:
                    command.assert_called_once()
                    self.assertAlmostEqual(command.call_args.kwargs['timeout'], lookup_timeout)
                if remaining in (.4, .25):
                    self.assertEqual(ask.call_args.args[2], 0)
                self.assertFalse(bridge.hostname_dismissals)

    def test_hostname_allowance_rechecks_a_conflict_reported_during_rule_lookup(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        rule = Rule('opensnitch', 'allow', 'always', hostname='other.example.org', id='a' * 32)
        report = self.messages['SocketReport'](user_id=os.getuid(), protocol='TCP', dst_ip='1.1.1.1',
                                               dst_port=443, dst_host=rule.hostname)

        def match(_prompt):
            self.add_event('allow', timestamp=int(time()))
            bridge.on_ping(self.ping.SerializeToString(), None)
            return rule

        bridge.match_lifetime = match
        context = Mock()
        context.time_remaining.return_value = 1
        with patch.object(bridge.prompts, 'ask', return_value=None):
            reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
        self.assertEqual((reply.name, reply.action), (f'gtksnitch-hostname-review-{rule.id}', 'deny'))

    def test_new_broad_daemon_allowance_excludes_dns_questions(self):
        bridge = Mock()
        with TemporaryDirectory() as directory:
            rules = FirewallRules(opensnitch=bridge, path=Path(directory) / 'rules.json')
            draft = Rule('opensnitch', 'allow', 'always', hostname='api.example.org')
            saved = rules.change(draft)
            self.assertTrue(saved.exclude_dns_questions)
            self.assertFalse(saved.matches_port(53, 'udp'))
            self.assertTrue(saved.matches_port(443, 'tcp'))
            self.assertIn('Excludes port 53', saved.target)
            self.assertEqual(rules.read_policy().rules, (saved,))
            published = bridge.change.call_args.args[0]
            self.assertTrue(published.exclude_dns_questions)
            with self.subTest('broad scope'):
                wire = rule_message(saved, self.messages)
                ports = next(op for op in wire.operator.list if op.operand == 'dest.port')
                self.assertEqual(ports.type, 'regexp')
                for port in (0, 1, 52, 54, 443, 65535):
                    self.assertRegex(str(port), ports.data)
                self.assertNotRegex('53', ports.data)
            with self.subTest('range combined with DNS guard'):
                ranged = replace(saved, protocol='tcp', port=52, port_end=54)
                wire = rule_message(ranged, self.messages)
                ports, = (op.data for op in wire.operator.list if op.operand == 'dest.port')
                self.assertNotRegex('51', ports)
                self.assertRegex('52', ports)
                self.assertNotRegex('53', ports)
                self.assertRegex('54', ports)
                self.assertNotRegex('55', ports)
            with self.subTest('exact DNS and deny'):
                dns = replace(draft, protocol='udp', port=53)
                explicit = rules.update_rule(saved, dns)
                self.assertFalse(explicit.exclude_dns_questions)
                self.assertTrue(explicit.matches_port(53, 'udp'))
                self.assertFalse(rules.update_rule(explicit, replace(draft, action='deny')).exclude_dns_questions)

    def test_resaving_legacy_daemon_allowance_publishes_the_guard(self):
        bridge = Mock()
        with TemporaryDirectory() as directory:
            rules = FirewallRules(opensnitch=bridge, path=Path(directory) / 'rules.json')
            draft = Rule('opensnitch', 'allow', 'always', domain='example.org')
            saved = rules.change(draft)
            records = json.loads(rules.path.read_text())
            records['rules'][0].pop('exclude_dns_questions')
            rules.path.write_text(json.dumps(records))
            legacy, = rules.read_policy().rules
            self.assertTrue(legacy.matches_port(53, 'udp'))
            bridge.change.reset_mock()
            upgraded = rules.update_rule(legacy, legacy)
            self.assertEqual(upgraded.id, saved.id)
            self.assertTrue(upgraded.exclude_dns_questions)
            self.assertTrue(bridge.change.call_args.args[0].exclude_dns_questions)

    def test_dns_question_cannot_trigger_a_broad_helper_allowance(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        context = Mock()
        context.time_remaining.return_value = 2
        report = self.messages['SocketReport'](
            user_id=os.getuid(), protocol='UDP', dst_ip='192.0.2.53', dst_port=53,
            dst_host='api.example.org', process_path='/usr/bin/firefox',
        )
        for identity in (False, True):
            for scope, name in (('hostname', 'api.example.org'), ('domain', 'example.org')):
                for ports, needs_review in (({}, True), ({'port': 52, 'port_end': 54}, True),
                                            ({'port': 53}, False)):
                    with self.subTest(identity=identity, scope=scope, ports=ports):
                        rule = Rule('opensnitch', 'allow', 'always', id='b' * 32,
                                    executable=report.process_path, protocol='udp' if ports else '',
                                    **ports, **{scope: name})
                        bridge.match_identity = Mock(return_value=rule if identity else None)
                        bridge.match_lifetime = Mock(return_value=None if identity else rule)
                        with (patch('gtksnitch.opensnitch.matches_running_executable', return_value=True),
                              patch.object(bridge.prompts, 'ask', return_value=None) as ask):
                            response = self.messages['Rule'].FromString(
                                bridge.ask_rule(report.SerializeToString(), context))
                        if needs_review:
                            self.assertEqual((response.name, response.action, response.duration),
                                             (f'gtksnitch-dns-question-review-{rule.id}', 'deny', 'once'))
                            request = ask.call_args.args[0]
                            self.assertTrue(request.hostname_review)
                            self.assertFalse(request.hostname_candidates)
                            self.assertEqual(set(request.available_scopes()), {'endpoint', 'application'})
                        else:
                            self.assertEqual((response.action, response.duration), ('allow', 'once'))
                            ask.assert_not_called()

    def test_dns_prompt_hostname_and_domain_answers_keep_the_dns_transport_and_port(self):
        for protocol in ('TCP', 'UDP6'):
            report = self.messages['SocketReport'](user_id=os.getuid(), protocol=protocol,
                                                   dst_ip='192.0.2.53', dst_port=53,
                                                   dst_host='api.example.org', process_path='/usr/bin/firefox')
            prompt = ConnectionPrompt.from_report(report, os.getuid())
            transport = protocol.lower().removesuffix('6')
            for scope, expected in (('hostname', 'api.example.org'), ('domain', 'example.org')):
                with self.subTest(protocol=protocol, scope=scope):
                    saved = prompt.rule('allow', 'hour', scope)
                    self.assertEqual(getattr(saved, scope), expected)
                    self.assertEqual((saved.protocol, saved.port), (transport, 53))
                    self.assertFalse(saved.matches_port(443, transport))
                    operators = {item.operand: item.data for item in rule_message(saved, self.messages).operator.list}
                    self.assertEqual(operators['dest.port'], '53')
                    self.assertRegex(transport, operators['protocol'])
                    self.assertIn('dest.host', operators)
            self.assertEqual(prompt.rule('allow', 'hour', 'application').port, 0)

    def test_reported_blocklist_is_distinguished_from_a_named_deny_rule(self):
        self.add_event('deny', name='ordinary-deny', timestamp=int(time()))
        self.add_event('reject', name='domain-list', address='192.0.2.8', timestamp=int(time()))
        self.ping.stats.events[1].rule.operator.type = 'lists'
        self.ping.stats.events[1].rule.operator.operand = 'lists.domains'
        self.bridge.on_ping(self.ping.SerializeToString(), None)
        flags = {row.observed_rule: row.observed_blocklist for row in self.bridge.blocked_attempts.snapshot()}
        self.assertEqual(flags, {'ordinary-deny': False, 'domain-list': True})

    def test_direct_identity_approval_reserves_time_to_reply(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        bridge.prompts.poll('silent-allow')
        app = 'org.example.Client'
        for verifier, fields in (
            ('matches_running_executable', {'executable': '/usr/bin/client', 'verify_executable': True}),
            ('approved_running_app', {'executable': '/usr/bin/client', 'app_identity': app}),
            ('approved_running_arch', {'executable': '/usr/bin/client', 'app_identity': app, 'arch_package': True}),
            ('approved_running_flatpak',
             {'executable': '/app/bin/client', 'app_identity': app, 'flatpak_publisher': True}),
        ):
            rule = Rule('opensnitch', 'allow', 'always', id='a' * 32, **fields)
            bridge.match_identity = Mock(return_value=rule)
            report = self.messages['SocketReport'](
                user_id=os.getuid(), process_id=123, process_path=rule.executable,
                protocol='TCP', dst_ip='192.0.2.10', dst_port=443,
            ).SerializeToString()

            for remaining, elapsed, action in ((1, .2, 'allow'), (1, .8, 'deny'), (.25, 0, 'deny'),
                                               (None, 0, 'allow')):
                with self.subTest(verifier=verifier, remaining=remaining, elapsed=elapsed):
                    context = Mock()
                    context.time_remaining.return_value = remaining

                    def verify(*_args, verification_budget, **_kwargs):
                        self.assertEqual(verification_budget(), None if remaining is None else remaining - .25)
                        if remaining is not None:
                            context.time_remaining.return_value = remaining - elapsed
                        return True

                    with patch(f'gtksnitch.opensnitch.{verifier}', side_effect=verify) as check:
                        reply = self.messages['Rule'].FromString(bridge.ask_rule(report, context))
                    self.assertEqual((reply.action, reply.duration), (action, 'once'))
                    self.assertEqual(check.call_count, int(remaining != .25))

    def test_moved_app_lookup_timeout_does_not_fall_through_to_silent_allow(self):
        bridge = self.bridge
        bridge.available = lambda: True
        bridge.default_action = 'allow'
        context = Mock()
        context.time_remaining.return_value = 1
        context.is_active.return_value = False
        app = 'org.example.Client'
        with TemporaryDirectory() as directory:
            firewall = FirewallRules(bridge, Path(directory) / 'rules.json')
            with patch('gtksnitch.stable_app_identity.approved_reference_app', return_value=True):
                firewall.change(Rule('opensnitch', 'allow', 'always', executable='/usr/bin/client',
                                     address='192.0.2.10', protocol='tcp', port=443, app_identity=app))
            firewall.poll_connection_mode('silent-allow')
            report = self.messages['SocketReport'](
                user_id=os.getuid(), process_id=123, process_path='/opt/client',
                protocol='TCP', dst_ip='192.0.2.10', dst_port=443,
            )

            def exhausted(*_args, **_kwargs):
                context.time_remaining.return_value = .2
                return set()

            with patch('gtksnitch.stable_app_identity.running_app_ids', side_effect=exhausted) as lookup:
                reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((reply.name, reply.action, reply.duration),
                                 ('gtksnitch-app-identity-lookup-timeout', 'deny', 'once'))
                self.assertAlmostEqual(lookup.call_args.kwargs['verification_budget'](), 0)
                retry = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((retry.name, retry.action), (reply.name, reply.action))
                report.dst_port = 8443
                reply = self.messages['Rule'].FromString(bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((reply.name, reply.action), ('gtksnitch-silent-allow', 'allow'))
                lookup.assert_called_once()

    def test_pinned_executable_declines_changed_fingerprint_even_in_silent_allow(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'allow'
        self.bridge.change = Mock(side_effect=AssertionError('Pinned rules must stay at the verified prompt boundary'))
        with TemporaryDirectory() as directory:
            firewall = FirewallRules(self.bridge, Path(directory) / 'rules.json')
            program = os.readlink('/proc/self/exe')
            rule = firewall.change(Rule('opensnitch', 'allow', 'always', executable=program,
                                        verify_executable=True))
            report = self.messages['SocketReport'](user_id=os.getuid(), process_id=os.getpid(), process_path=program,
                                                   protocol='TCP', dst_ip='192.0.2.10', dst_port=443)
            context = Mock()
            context.time_remaining.return_value = 1
            context.is_active.return_value = False
            encoded = report.SerializeToString()
            firewall.poll_connection_mode('silent-allow')
            allowed = self.messages['Rule'].FromString(self.bridge.ask_rule(encoded, context))
            self.assertEqual((allowed.name, allowed.action), (f'gtksnitch-identity-{rule.id}', 'allow'))
            with patch('gtksnitch.opensnitch.matches_running_executable', return_value=False):
                blocked = self.messages['Rule'].FromString(self.bridge.ask_rule(encoded, context))
                self.assertEqual((blocked.name, blocked.action),
                                 (f'gtksnitch-identity-mismatch-{rule.id}', 'deny'))
                context.time_remaining.return_value = 2
                context.is_active.return_value = True
                with ThreadPoolExecutor(max_workers=1) as workers:
                    reply = workers.submit(self.bridge.ask_rule, encoded, context)
                    deadline = monotonic() + 1
                    while not (requests := firewall.poll_connection_mode('silent-allow')['prompts']) and monotonic() < deadline:
                        sleep(.005)
                    request, = requests
                    self.assertTrue(request['identity_warning'])
                    with self.assertRaisesRegex(ValueError, 'Choose Once'):
                        firewall.answer_connection_prompt(request['identifier'], 'allow', 'hour')
                    self.assertEqual(firewall.answer_connection_prompt(request['identifier'], 'allow', 'once'), 'answered')
                    response = self.messages['Rule'].FromString(reply.result(timeout=2))
                self.assertEqual((response.name, response.action),
                                 (f'gtksnitch-identity-override-{rule.id}', 'allow'))
            self.assertEqual(firewall.list_rules(), [rule])

    def test_managed_identity_allows_updated_executable_after_approval_and_honors_revocation(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'deny'
        self.bridge.change = Mock(side_effect=AssertionError('Managed identities must stay at the verified prompt boundary'))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            firewall = FirewallRules(self.bridge, root / 'rules.json')
            catalogue = root / 'app-identities.json'
            app = 'org.example.Sleep'
            original = root / 'original-client'
            updated = root / 'moved-client'
            copy2('/bin/sleep', original)
            copy2(original, updated)
            with updated.open('ab') as executable:
                executable.write(b'updated release')

            def approve(*paths):
                catalogue.write_text(json.dumps({'apps': {app: [executable_digest(path) for path in paths]}}))

            def read_catalogue():
                return read_app_identities(catalogue, owner=os.getuid())

            with patch('gtksnitch.stable_app_identity.read_app_identities', side_effect=read_catalogue):
                approve(original)
                rule = firewall.change(Rule('opensnitch', 'allow', 'always', executable=str(original), app_identity=app,
                                            address='192.0.2.10', protocol='tcp', port=443))
                report = self.messages['SocketReport'](
                    user_id=os.getuid(), protocol='TCP', dst_ip='192.0.2.10', dst_port=443,
                )
                context = Mock()
                context.time_remaining.return_value = 1
                context.is_active.return_value = False

                def reply():
                    result = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                    return result.name, result.action, result.duration

                with Popen([original, '30']) as old_process, Popen([updated, '30']) as new_process:
                    try:
                        for process, executable in ((old_process, original), (new_process, updated)):
                            digest = executable_digest(executable)
                            deadline = monotonic() + 2
                            while not matches_running_executable(str(executable), digest, process.pid, os.getuid()):
                                self.assertLess(monotonic(), deadline, f'{executable.name} did not finish starting')
                                sleep(.005)
                        report.process_id = new_process.pid
                        report.process_path = str(updated)
                        self.assertEqual(reply(), ('gtksnitch-daemon-default', 'deny', 'once'))
                        approve(original, updated)
                        allowed = f'gtksnitch-identity-{rule.id}', 'allow', 'once'
                        self.assertEqual(reply(), allowed)
                        report.dst_port = 8443
                        self.assertEqual(reply(), ('gtksnitch-daemon-default', 'deny', 'once'))
                        report.dst_port = 443
                        approve(updated)
                        report.process_id = old_process.pid
                        report.process_path = str(original)
                        self.assertEqual(reply(), (f'gtksnitch-identity-mismatch-{rule.id}', 'deny', 'once'))
                        report.process_id = new_process.pid
                        report.process_path = str(updated)
                        self.assertEqual(reply(), allowed)
                    finally:
                        old_process.terminate()
                        new_process.terminate()
                self.assertEqual(firewall.list_rules(), [rule])

    def test_flatpak_publisher_verification_applies_at_the_open_snitch_decision_boundary(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'allow'
        self.bridge.change = Mock(side_effect=AssertionError('Publisher rules must stay in the GTKSnitch helper'))
        app = 'org.example.Flatpak'
        executable = '/app/bin/client'
        with TemporaryDirectory() as folder:
            firewall = FirewallRules(self.bridge, Path(folder) / 'rules.json')
            with patch('gtksnitch.flatpak_publisher.approved_flatpak_reference', return_value=True):
                rule = firewall.change(Rule('opensnitch', 'allow', 'always', executable=executable,
                                            app_identity=app, flatpak_publisher=True))
            report = self.messages['SocketReport'](user_id=os.getuid(), process_id=123, process_path=executable,
                                                   protocol='TCP', dst_ip='192.0.2.10', dst_port=443)
            context = Mock()
            context.time_remaining.return_value = 1
            context.is_active.return_value = False
            firewall.poll_connection_mode('silent-allow')
            with (patch('gtksnitch.flatpak_publisher.claimed_app_id', return_value=app),
                  patch('gtksnitch.opensnitch.approved_running_flatpak', side_effect=(True, False)) as verify):
                for label, verdict in (('identity', 'allow'), ('identity-mismatch', 'deny')):
                    reply = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                    self.assertEqual((reply.name, reply.action, reply.duration), (f'gtksnitch-{label}-{rule.id}', verdict, 'once'))
                verify.assert_called_with(app, executable, 123, os.getuid(), allow_helpers=False, reference=executable,
                                          verification_budget=ANY)
            self.bridge.change.assert_not_called()

    def test_registered_flatpak_helper_gets_the_scoped_rule_only_after_runtime_verification(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'deny'
        app, executable, helper = 'org.example.Flatpak', '/app/bin/client', '/app/libexec/client-worker'
        with TemporaryDirectory() as folder:
            firewall = FirewallRules(self.bridge, Path(folder) / 'rules.json')
            with (patch('gtksnitch.flatpak_publisher.approved_flatpak_reference', return_value=True),
                  patch('gtksnitch.flatpak_publisher.registered_helpers', return_value=(helper,)),
                  patch('gtksnitch.flatpak_publisher.claimed_app_id', return_value=app),
                  patch('gtksnitch.opensnitch.approved_running_flatpak', side_effect=(True, True, False)) as verify,
                  patch('gtksnitch.opensnitch.watch_process', return_value=nullcontext(lambda: True)),
                  patch('gtksnitch.opensnitch.process_anchor', return_value='123:10:1:2'),
                  patch('gtksnitch.opensnitch.inet_socket_identity',
                        side_effect=((555, '90'), (555, '90'), None, (555, '90'))) as socket_check):
                rule = firewall.change(Rule('opensnitch', 'allow', 'always', executable=executable,
                                            address='192.0.2.10', protocol='tcp', port=443,
                                            app_identity=app, flatpak_publisher=True, flatpak_helpers=True))
                report = self.messages['SocketReport'](user_id=os.getuid(), process_id=123, process_path=helper,
                                                       protocol='TCP', dst_ip=rule.address, dst_port=rule.port,
                                                       src_ip='192.0.2.1', src_port=50001)
                context = Mock()
                context.time_remaining.return_value = 1
                context.is_active.return_value = False

                for label, verdict in (('identity', 'allow'), ('identity-socket-mismatch', 'deny'),
                                       ('identity-mismatch', 'deny')):
                    reply = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                    self.assertEqual((reply.name, reply.action, reply.duration), (f'gtksnitch-{label}-{rule.id}', verdict, 'once'))
                    self.assertEqual(verify.call_args.args, (app, helper, 123, os.getuid()))
                    self.assertEqual(verify.call_args.kwargs['reference'], executable)
                    self.assertTrue(verify.call_args.kwargs['allow_helpers'])
                    self.assertAlmostEqual(verify.call_args.kwargs['verification_budget'](), .75)

                report.dst_port = 8443
                reply = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual((reply.name, reply.action), ('gtksnitch-daemon-default', 'deny'))
                self.assertEqual(verify.call_count, 3)
                self.assertEqual(socket_check.call_count, 4)
                socket_check.assert_called_with('tcp', ('192.0.2.1', 50001), (rule.address, rule.port), 123, os.getuid(),
                                                timeout=.75)

    def test_arch_package_rule_checks_runtime_identity_and_does_not_fall_back_to_hash_catalogue(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'allow'
        app, executable = 'org.example.Client', '/usr/bin/client'
        with TemporaryDirectory() as folder:
            firewall = FirewallRules(self.bridge, Path(folder) / 'rules.json')
            with patch('gtksnitch.arch_package.approved_arch_reference', return_value=True):
                rule = firewall.change(Rule('opensnitch', 'allow', 'always', executable=executable,
                                            app_identity=app, arch_package=True))
            report = self.messages['SocketReport'](user_id=os.getuid(), process_id=123, process_path=executable,
                                                   protocol='TCP', dst_ip='192.0.2.10', dst_port=443)
            context = Mock()
            context.time_remaining.return_value = 1
            with (patch('gtksnitch.opensnitch.approved_running_arch', side_effect=(True, False)) as verify,
                  patch('gtksnitch.firewall.stable_app_identity.running_app_ids', return_value={app}) as hashes):
                for label, verdict in (('identity', 'allow'), ('identity-mismatch', 'deny')):
                    reply = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                    self.assertEqual((reply.name, reply.action), (f'gtksnitch-{label}-{rule.id}', verdict))
                verify.assert_called_with(app, executable, 123, os.getuid(), verification_budget=ANY)
                report.process_path = '/usr/bin/helper'
                reply = self.messages['Rule'].FromString(self.bridge.ask_rule(report.SerializeToString(), context))
                self.assertEqual(reply.name, 'gtksnitch-daemon-default')
                hashes.assert_not_called()

    def test_arch_helper_rule_preserves_endpoint_scope_and_checks_the_running_service(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'deny'
        app, executable, helper = 'org.example.Client', '/usr/bin/client', '/usr/lib/client/worker'
        uid = os.getuid()
        with (TemporaryDirectory() as folder,
              patch('gtksnitch.arch_package.approved_arch_reference', return_value=True),
              patch('gtksnitch.arch_package.registered_helpers', return_value=(helper,)),
              patch('gtksnitch.arch_package.helper_candidate', return_value=True) as candidate,
              patch('gtksnitch.opensnitch.approved_running_arch_helper', side_effect=(True, True, False)) as verify,
              patch('gtksnitch.opensnitch.watch_process', return_value=nullcontext(lambda: True)),
              patch('gtksnitch.opensnitch.process_anchor', return_value='123:10:1:2'),
              patch('gtksnitch.opensnitch.inet_socket_identity',
                    side_effect=((555, '90'), (555, '90'), None, (555, '90'))) as socket_check):
            firewall = FirewallRules(self.bridge, Path(folder) / 'rules.json')
            draft = Rule('opensnitch', 'allow', 'always', executable=executable, arch_package=True, app_identity=app,
                         address='192.0.2.10', protocol='tcp', port=443)
            saved = firewall.change(draft)
            report = self.messages['SocketReport'](user_id=uid, process_id=123, process_path=helper,
                                                   protocol='TCP', dst_ip=draft.address, dst_port=draft.port,
                                                   src_ip='192.0.2.1', src_port=50001)
            context = Mock()
            context.time_remaining.return_value = 1
            context.is_active.return_value = False

            def ask():
                response = self.bridge.ask_rule(report.SerializeToString(), context)
                return self.messages['Rule'].FromString(response)

            self.assertEqual(ask().name, 'gtksnitch-daemon-default')
            candidate.assert_not_called()
            saved = firewall.update_rule(saved, replace(saved, arch_helpers=True))
            self.assertEqual(firewall.list_rules(), [saved])
            for label, verdict in (('identity', 'allow'), ('identity-socket-mismatch', 'deny'),
                                   ('identity-mismatch', 'deny')):
                rule = ask()
                self.assertEqual((rule.name, rule.action, rule.duration), (f'gtksnitch-{label}-{saved.id}', verdict, 'once'))
                self.assertEqual(verify.call_args.args, (app, executable, helper, 123, uid))
                self.assertAlmostEqual(verify.call_args.kwargs['verification_budget'](), .75)
            report.dst_port = 8443
            self.assertEqual(ask().name, 'gtksnitch-daemon-default')
            report.dst_port = 443
            candidate.return_value = False
            self.assertEqual(ask().name, 'gtksnitch-daemon-default')
            self.assertEqual(verify.call_count, 3)
            self.assertEqual(socket_check.call_count, 4)

    def test_saved_ask_prompts_in_both_silent_modes_and_keeps_the_rule(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'deny'
        self.bridge.change = Mock(side_effect=AssertionError('Ask is handled by GTKSnitch'))
        with TemporaryDirectory() as directory:
            firewall = FirewallRules(self.bridge, Path(directory) / 'rules.json')
            rule = firewall.change(Rule('opensnitch', 'ask', 'always', executable='/usr/bin/firefox',
                                        domain='example.org'))
            report = self.messages['SocketReport'](user_id=os.getuid(), process_path='/usr/bin/firefox',
                                                  protocol='TCP', dst_ip='192.0.2.10', dst_port=443,
                                                  dst_host='API.Example.org.')
            context = Mock()
            context.time_remaining.return_value = 2
            for mode, automatic, choice in (('silent-allow', 'allow', 'deny'), ('silent-deny', 'deny', 'allow')):
                with self.subTest(mode=mode):
                    firewall.poll_connection_mode(mode)
                    unrelated = self.messages['SocketReport']()
                    unrelated.CopyFrom(report)
                    unrelated.dst_host = 'notexample.org'
                    response = self.bridge.ask_rule(unrelated.SerializeToString(), context)
                    self.assertEqual(self.messages['Rule'].FromString(response).action, automatic)

                    active, replies = Event(), []
                    active.set()
                    context.is_active.side_effect = active.is_set
                    worker = Thread(target=lambda replies=replies: replies.append(
                        self.bridge.ask_rule(report.SerializeToString(), context),
                    ))
                    worker.start()
                    try:
                        deadline = monotonic() + 1
                        while not (requests := firewall.poll_connection_mode(mode)['prompts']) and monotonic() < deadline:
                            sleep(.005)
                        request, = requests
                        self.assertEqual(request['ask_rule_target'], '/usr/bin/firefox → example.org and subdomains')
                        with self.assertRaises(ValueError):
                            firewall.answer_connection_prompt(request['identifier'], 'allow', 'five-minutes')
                        self.assertEqual(firewall.answer_connection_prompt(request['identifier'], choice, 'once'),
                                         'answered')
                    finally:
                        active.clear()
                        worker.join(3)
                    reply, = replies
                    response = self.messages['Rule'].FromString(reply)
                    self.assertEqual((response.name, response.action, response.duration),
                                     (f'gtksnitch-ask-{rule.id}', choice, 'once'))
                    self.assertEqual(firewall.list_rules(), [rule])

            firewall.set_enabled(False)
            self.assertEqual(firewall.poll_connection_mode('silent-allow')['prompts'], [])
            firewall.change(rule, remove=True)
            self.assertEqual(firewall.list_rules(), [])

    def test_saved_ask_answers_use_selected_scope_and_keep_the_original_rule(self):
        self.bridge.available = lambda: True
        self.bridge.default_action = 'deny'
        self.bridge.change = Mock()
        targets = {
            'endpoint': ('192.0.2.10', 443, 'tcp', '', ''),
            'hostname': ('', 0, '', 'api.example.org', ''),
            'domain': ('', 0, '', '', 'example.org'),
            'application': ('', 0, '', '', ''),
        }
        cases = (
            ('endpoint', 'hour', '3600s', 3600), ('endpoint', 'day', '86400s', 86400),
            ('endpoint', 'always', 'always', None), ('hostname', 'hour', '3600s', 3600),
            ('domain', 'day', '86400s', 86400), ('application', 'always', 'always', None),
        )
        for scope, duration, wire_duration, seconds in cases:
            for action in ('allow', 'deny'):
                with self.subTest(scope=scope, duration=duration, action=action), TemporaryDirectory() as directory:
                    self.bridge.change.reset_mock()
                    firewall = FirewallRules(self.bridge, Path(directory) / 'rules.json')
                    profile = firewall.create_profile('Home')
                    group = firewall.configure_rule_group('', 'Browser', True)
                    firewall.set_active_profile(profile)
                    rule = firewall.change(Rule('opensnitch', 'ask', 'always', executable='/usr/bin/firefox',
                                                address='192.0.2.10', protocol='tcp', port=443,
                                                profile=profile, group=group))
                    mode = 'silent-deny' if action == 'allow' else 'silent-allow'
                    firewall.poll_connection_mode(mode)
                    report = self.messages['SocketReport'](user_id=os.getuid(), process_path='/usr/bin/firefox',
                                                          protocol='TCP', dst_ip='192.0.2.10', dst_port=443,
                                                          dst_host='api.example.org')
                    context = Mock()
                    context.time_remaining.return_value = 2
                    with ThreadPoolExecutor(max_workers=1) as workers:
                        reply = workers.submit(self.bridge.ask_rule, report.SerializeToString(), context)
                        deadline = monotonic() + 1
                        while not (requests := firewall.poll_connection_mode(mode)['prompts']) and monotonic() < deadline:
                            sleep(.005)
                        request, = requests
                        try:
                            with patch('gtksnitch.firewall.time', return_value=time()):
                                self.assertEqual(firewall.answer_connection_prompt(request['identifier'], action,
                                                                                  duration, scope), 'answered')
                            response = self.messages['Rule'].FromString(reply.result(timeout=2))
                        finally:
                            self.bridge.prompts.stop()
                    self.assertEqual((response.action, response.duration), (action, 'once'))
                    original, decision = firewall.list_rules()
                    self.assertEqual(original, rule)
                    self.assertEqual(decision.executable, '/usr/bin/firefox')
                    self.assertEqual((decision.address, decision.port, decision.protocol, decision.hostname,
                                      decision.domain), targets[scope])
                    self.assertEqual((decision.profile, decision.group), (profile, group))
                    self.bridge.change.assert_called_once_with(decision, False)
                    self.assertEqual(rule_message(decision, self.messages).duration, wire_duration)
                    exported, skipped = firewall.decode_backup(firewall.export_backup())
                    self.assertEqual((exported.rules, skipped), ((rule, decision), 0))
                    later = time() + (seconds if seconds is not None else 86400) + 1
                    with patch('gtksnitch.firewall.time', return_value=later):
                        if seconds is None:
                            self.assertIsNone(decision.expires_at)
                            self.assertEqual(firewall.list_rules(), [rule, decision])
                            firewall.change(decision, remove=True)
                            self.bridge.change.assert_called_with(decision, True)
                        self.assertEqual(firewall.list_rules(), [rule])
                        self.assertEqual(firewall.match_ask(ConnectionPrompt.from_report(report, os.getuid())), rule)

    def test_needs_review_includes_only_confirmed_silent_decisions(self):
        self.add_event('allow', name='gtksnitch-silent-allow')
        self.add_event('deny', name='gtksnitch-silent-deny', address='1.1.1.2')
        self.add_event('allow', address='1.1.1.3')
        self.add_event('allow', name='gtksnitch-silent-allow', address='1.1.1.4', uid=os.getuid() + 1)
        self.add_event('allow', name='gtksnitch-silent-deny', address='1.1.1.5')
        with patch('gtksnitch.opensnitch_events.time', return_value=1000):
            self.bridge.on_ping(self.ping.SerializeToString(), None)
            rows = self.bridge.allowed_reviews.snapshot() + self.bridge.blocked_attempts.snapshot()
        self.assertEqual([(row.status, row.blocked, row.review_mode) for row in rows],
                         [('Allowed', False, 'silent-allow'), ('Denied', True, 'silent-deny')])
        inbox = ConnectionReview()
        inbox.observe(rows, 1001)
        self.assertEqual(set(inbox.items), {review_key(row) for row in rows})
        self.assertEqual(ConnectionFilters(review='pending').apply(rows, review_keys=inbox.items), rows)
        self.assertEqual(ConnectionFilters(firewall='allow').apply(rows), rows[:1])

    def test_ask_matching_respects_endpoint_profile_and_rule_switch(self):
        self.bridge.change = Mock(side_effect=AssertionError('Ask is handled by GTKSnitch'))
        with TemporaryDirectory() as directory:
            firewall = FirewallRules(self.bridge, Path(directory) / 'rules.json')
            profile = firewall.create_profile('Home')
            rule = firewall.change(Rule('opensnitch', 'ask', 'always', address='2001:db8::1',
                                        protocol='udp', port=53, profile=profile))
            report = self.messages['SocketReport'](user_id=os.getuid(), protocol='UDP6', dst_ip='2001:db8::1', dst_port=53)
            request = ConnectionPrompt.from_report(report, os.getuid())
            self.assertIsNone(firewall.match_ask(request))
            firewall.set_active_profile(profile)
            self.assertEqual(firewall.match_ask(request), rule)
            report.protocol = 'TCP6'
            self.assertIsNone(firewall.match_ask(ConnectionPrompt.from_report(report, os.getuid())))
            firewall.set_enabled(False)
            self.assertIsNone(firewall.match_ask(request))

    def test_only_daemon_verdicts_create_blocked_rows_and_pass_the_filters(self):
        self.add_event('allow', address='8.8.8.8')
        self.add_event('', address='9.9.9.9')
        self.add_event('reject')
        self.add_event('deny', address='not-an-ip')
        with patch('gtksnitch.opensnitch_events.time', return_value=1000):
            reply = self.bridge.on_ping(self.ping.SerializeToString(), None)
            rows = self.bridge.blocked_attempts.snapshot()
        self.assertEqual(self.messages['Ping'].FromString(reply).id, 72)
        row, = rows
        self.assertEqual((row.app, row.ip, row.observed_host), ('firefox', '1.1.1.1', 'test.example.org'))
        self.assertEqual((row.observed_verdict, row.observed_rule), ('reject', 'example-rule'))
        self.assertTrue(row.blocked)
        self.assertIsNone(row.firewall_rule)
        self.assertIsNone(row.sent)
        self.assertEqual(row.last_seen, 1000)
        self.assertEqual(ConnectionFilters(firewall='deny', query='firewall:blocked').apply(rows), rows)
        self.assertEqual(ConnectionFilters(firewall='observed-deny').apply(rows), rows)
        self.assertEqual(ConnectionFilters(firewall='allow').apply(rows), [])

    def test_retries_update_one_route_and_old_events_expire(self):
        self.add_event('deny')
        self.add_event('reject', timestamp=1001, source_port=43211)
        with patch('gtksnitch.opensnitch_events.time', return_value=1001):
            self.bridge.on_ping(self.ping.SerializeToString(), None)
            row, = self.bridge.blocked_attempts.snapshot()
            self.assertEqual((row.observed_verdict, row.last_seen), ('reject', 1001))
        with patch('gtksnitch.opensnitch_events.time', return_value=1400):
            self.assertFalse(self.bridge.blocked_attempts.snapshot())


class HostSnapshotTests(TestCase):
    def test_prompt_with_named_profile_never_falls_back_to_a_shared_rule_on_old_helpers(self):
        host = HostClient()
        profile = 'a' * 32
        with patch.object(host, 'call', side_effect=UnsupportedHostMethod()) as call:
            with self.assertRaisesRegex(FirewallError, 'Update the GTKSnitch host helper'):
                host.answer_connection_prompt('request', 'allow', 'hour', 'domain', profile)
        call.assert_called_once_with('AnswerConnectionPromptWithProfile', '(sssss)',
                                     ('request', 'allow', 'hour', 'domain', profile), timeout=15000)

    def test_old_helper_still_provides_live_sockets(self):
        host = HostClient()
        with patch.object(host, 'call', side_effect=(*[UnsupportedHostMethod()] * 9, [])) as call:
            self.assertEqual(host.snapshot(), [])
        self.assertEqual([entry.args[0] for entry in call.call_args_list],
                         ['SnapshotWithProcessTreeArguments', 'SnapshotWithProcessTreeExecutables',
                          'SnapshotWithProcessTrees',
                          'SnapshotWithParentExecutables', 'SnapshotWithProcessParents',
                          'SnapshotWithTrafficEvents',
                          'SnapshotWithReviewDecisions',
                          'SnapshotWithBlockedAttempts',
                          'SnapshotWithDestinations', 'Snapshot'])
