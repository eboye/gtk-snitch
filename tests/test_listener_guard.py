import unittest
from contextlib import contextmanager
from ipaddress import ip_address
from unittest.mock import patch

from gtksnitch.listener_guard import (
    guard_listener,
    listener_snapshot_token,
    verify_user_listeners,
)
from gtksnitch.listener_identity import Listener, ListenerIdentityError


class ListenerGuardTests(unittest.TestCase):
    def test_saved_snapshot_rejects_new_cookie_before_attaching_even_with_same_invocation(self):
        invocation = 'a' * 32
        wanted = Listener(17, ip_address('127.0.0.1'), 0, '/init.scope', None)
        current = Listener(18, wanted.address, wanted.uid, wanted.cgroup, wanted.ipv6_only)
        token = listener_snapshot_token(invocation, (wanted,))
        with (patch('gtksnitch.listener_guard.inspect_listeners', return_value=(invocation, (current,))),
              patch('gtksnitch.listener_guard.hold_link') as attach):
            with (self.assertRaisesRegex(ListenerIdentityError, 'saved listener identity changed'),
                  guard_listener('sample.socket', 'tcp', 443, expected_snapshot=token)):
                self.fail('An old identity must never activate for new cookies.')
            attach.assert_not_called()

    def test_snapshot_token_is_stable_when_the_same_listeners_are_reordered(self):
        first = Listener(17, ip_address('127.0.0.1'), 0, '/init.scope', None)
        second = Listener(18, ip_address('::1'), 0, '/init.scope', True)
        self.assertEqual(listener_snapshot_token('a' * 32, (first, second)),
                         listener_snapshot_token('a' * 32, (second, first)))
        self.assertNotEqual(listener_snapshot_token('a' * 32, (first, second)),
                            listener_snapshot_token('b' * 32, (first, second)))

    def test_user_proof_is_limited_to_the_authorized_accounts_live_cgroup(self):
        own = Listener(17, ip_address('127.0.0.1'), 1000, '/user.slice/user-1000.slice/user@1000.service/init.scope', None)
        other = Listener(17, own.address, 1001, '/user.slice/user-1001.slice/user@1001.service/init.scope', None)
        misplaced = Listener(17, own.address, 1000, '/init.scope', None)
        report = {'invocation': 'a' * 32, 'listeners': [
            {'cookie': 17, 'address': str(own.address), 'uid': 1000, 'cgroup': own.cgroup, 'ipv6_only': None},
        ]}
        self.assertEqual(verify_user_listeners(report, (own,), 1000), ('a' * 32, (own,)))
        for row in other, misplaced:
            with self.subTest(row=row), self.assertRaises(ListenerIdentityError):
                verify_user_listeners(report, (row,), 1000)

    def test_attaches_each_verified_cgroup_and_releases_all_links(self):
        first = Listener(17, ip_address('127.0.0.1'), 0, '/init.scope', None)
        second = Listener(34, ip_address('::1'), 0, '/system.slice/sample.socket', True)
        active = {}

        @contextmanager
        def link(cgroup, cookies):
            active[cgroup] = cookies
            try:
                yield cgroup
            finally:
                del active[cgroup]

        with (patch('gtksnitch.listener_guard.inspect_listeners',
                    side_effect=[('a' * 32, (first, second)), ('a' * 32, (second, first))]) as inspect,
              patch('gtksnitch.listener_guard.hold_link', side_effect=link),
              guard_listener('sample.socket', 'tcp', 443) as (invocation, processes)):
            self.assertEqual(invocation, 'a' * 32)
            self.assertEqual(set(processes), {'/init.scope', '/system.slice/sample.socket'})
            self.assertEqual(active, {'/init.scope': (17,), '/system.slice/sample.socket': (34,)})
        self.assertEqual(inspect.call_count, 2)
        self.assertFalse(active)

    def test_releases_attached_links_if_listener_instance_changes(self):
        before = Listener(17, ip_address('127.0.0.1'), 0, '/init.scope', None)
        after = Listener(18, ip_address('127.0.0.1'), 0, '/init.scope', None)
        active = []

        @contextmanager
        def link(cgroup, cookies):
            active.extend(cookies)
            try:
                yield cgroup
            finally:
                active.clear()

        with (patch('gtksnitch.listener_guard.inspect_listeners',
                    side_effect=[('a' * 32, (before,)), ('b' * 32, (after,))]),
              patch('gtksnitch.listener_guard.hold_link', side_effect=link),
              self.assertRaisesRegex(ListenerIdentityError, 'changed while attaching'),
              guard_listener('sample.socket', 'udp', 443)):
            self.fail('A different invocation must not be reported as protected.')
        self.assertFalse(active)
