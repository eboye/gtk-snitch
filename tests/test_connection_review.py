from dataclasses import replace
from unittest import TestCase

from gtksnitch.connection_review import ConnectionReview, review_groups, review_key
from gtksnitch.connections import ProcessOwner
from gtksnitch.firewall import Rule
from gtksnitch.firewall_activity import RuleMatcher
from gtksnitch.live import TrafficBucket, parse_sockets


class ConnectionReviewTests(TestCase):
    def setUp(self):
        row, = parse_sockets('tcp ESTAB 0 0 10.0.0.2:5000 1.1.1.1:443 users:(("browser",pid=7,fd=3))')
        self.row = replace(row, host='api.example.com')

    def test_groups_repeated_observations_with_first_and_last_times(self):
        inbox = ConnectionReview()
        inbox.observe((self.row,), 110)
        newer = replace(self.row, key='different socket', host='edge.example.com')
        inbox.observe((newer,), 120)
        inbox.restore((TrafficBucket((), {}, {}, 10, 90, 100, (self.row,)),))
        item, = inbox.pending(0, lambda row: None)
        self.assertEqual(item.connection, newer)
        self.assertEqual(item.path, (newer.app, 'example.com', 'edge.example.com'))
        self.assertEqual((item.first_seen, item.last_seen), (100, 120))

    def test_dismissals_coverage_and_retention(self):
        inbox = ConnectionReview()
        blocked = replace(self.row, ip='1.1.1.2', observed_verdict='deny')
        other = replace(self.row, port=80)
        inbox.observe((self.row, blocked, other), 110)
        self.assertEqual(len(inbox.pending(0, lambda row: None)), 2)
        self.assertEqual(inbox.pending(0, lambda row: row.port == 443), (inbox.items[review_key(other)],))
        self.assertEqual(len(inbox.pending(0, lambda row: None, {review_key(other)})), 1)
        self.assertEqual(inbox.pending(111, lambda row: None), ())

    def test_confirmed_silent_decision_survives_later_socket_observations(self):
        inbox = ConnectionReview()
        allowed = replace(self.row, observed_verdict='allow', review_mode='silent-allow', last_seen=110)
        denied = replace(allowed, observed_verdict='deny', review_mode='silent-deny', last_seen=120)
        inbox.observe((allowed, denied), 121)
        inbox.observe((self.row,), 130)
        item, = inbox.pending(0, lambda row: None)
        self.assertEqual(item.connection, denied)
        self.assertEqual((item.first_seen, item.last_seen), (110, 120))
        self.assertEqual(inbox.pending(121, lambda row: None), ())

    def test_process_groups_use_verified_executables_not_display_names(self):
        inbox = ConnectionReview()
        verified = replace(self.row, owner_source='ss',
                           owners=(ProcessOwner('7', self.row.app, executable='/opt/browser'),))
        other = replace(verified, owners=(ProcessOwner('8', self.row.app, executable='/usr/bin/browser'),))
        ambiguous = replace(verified, owners=(*verified.owners, *other.owners), port=8443)
        unknown = replace(verified, owner_source='previous', port=53)
        incoming = replace(verified, direction='incoming')
        inbox.observe((verified, replace(verified, ip='1.1.1.2'), other, ambiguous, unknown, incoming), 100)

        groups = review_groups(inbox.pending(0, lambda row: None), 'process')
        targets = {group.target: group for group in groups if group.scope}
        self.assertEqual(set(targets), {'/opt/browser', '/usr/bin/browser'})
        self.assertEqual(len(targets['/opt/browser'].items), 2)
        self.assertEqual(sum(len(group.items) for group in groups if not group.scope), 3)

    def test_destination_groups_use_observed_domains_and_exact_ips(self):
        inbox = ConnectionReview()
        api = replace(self.row, observed_host='API.example.com.')
        cdn = replace(api, ip='1.1.1.2', port=80, app='client', observed_host='cdn.example.com')
        tenant = replace(api, observed_host='alice.github.io')
        another_tenant = replace(api, observed_host='bob.github.io')
        internal = replace(api, observed_host='service.office.lan')
        inbox.observe((api, cdn, tenant, another_tenant, internal, self.row), 100)

        groups = review_groups(inbox.pending(0, lambda row: None), 'destination')
        self.assertEqual({(group.scope, group.target): len(group.items) for group in groups},
                         {('domain', 'example.com'): 2, ('domain', 'alice.github.io'): 1,
                          ('domain', 'bob.github.io'): 1, ('hostname', 'service.office.lan'): 1,
                          ('address', '1.1.1.1'): 1})
        domain_group = next(group for group in groups if group.target == 'example.com')
        matcher = RuleMatcher((Rule('opensnitch', 'deny', 'hour', domain=domain_group.target),))
        self.assertTrue(all(matcher.match(item.connection) for item in domain_group.items))
        self.assertIsNone(matcher.match(tenant))

    def test_destination_dismissals_distinguish_hosts_and_honor_legacy_keys(self):
        inbox = ConnectionReview()
        first = replace(self.row, observed_host='one.example.com')
        second = replace(self.row, observed_host='two.example.com')
        inbox.observe((first, second), 100, dismissed={review_key(first)})
        remaining, = inbox.pending(0, lambda row: None)
        self.assertEqual(remaining.connection, second)
        self.assertEqual(inbox.pending(0, lambda row: None, {review_key(self.row)}), (remaining,))
        self.assertEqual(inbox.pending(0, lambda row: None, {review_key(self.row, legacy=True)}), ())

    def test_withdrawn_socket_hostname_migrates_to_the_ip_and_keeps_first_seen(self):
        inbox = ConnectionReview()
        named = replace(self.row, key='identified-socket', cookie='aa', uid=1000, observed_host='old.example.com')
        other = replace(named, key='other-socket', cookie='bb', observed_host='independent.example.net')
        bare = replace(named, observed_host='')
        inbox.observe((named, other), 100)
        inbox.observe((bare,), 110)

        items = inbox.pending(0, lambda row: None)
        groups = review_groups(items, 'destination')
        self.assertEqual({(group.scope, group.target) for group in groups},
                         {('address', bare.ip), ('domain', 'example.net')})
        item = next(item for item in items if item.connection == bare)
        self.assertEqual((item.first_seen, item.last_seen), (100, 110))

    def test_restore_does_not_revive_a_hostname_withdrawn_in_a_later_snapshot(self):
        inbox = ConnectionReview()
        named = replace(self.row, key='identified-socket', cookie='aa', uid=1000, observed_host='old.example.com')
        bare = replace(named, observed_host='')
        inbox.restore((TrafficBucket((), {}, {}, 10, 90, 100, (named,)),
                       TrafficBucket((), {}, {}, 20, 100, 110, (bare,))))

        item, = inbox.pending(0, lambda row: None)
        self.assertEqual(item.connection, bare)
        self.assertEqual((item.first_seen, item.last_seen), (100, 110))

    def test_an_ip_dismissal_does_not_leave_a_stale_hostname_suggestion(self):
        inbox = ConnectionReview()
        named = replace(self.row, key='identified-socket', cookie='aa', uid=1000, observed_host='old.example.com')
        bare = replace(named, observed_host='')
        inbox.observe((named,), 100)
        inbox.observe((bare,), 110, dismissed={review_key(bare)})
        self.assertEqual(inbox.pending(0, lambda row: None), ())

    def test_withdrawn_socket_hostname_preserves_the_recorded_silent_verdict(self):
        inbox = ConnectionReview()
        named = replace(self.row, key='identified-socket', cookie='aa', uid=1000, observed_host='old.example.com')
        recorded = replace(named, observed_verdict='allow', review_mode='silent-allow', last_seen=105)
        bare = replace(named, observed_host='')
        inbox.observe((named,), 100)
        inbox.observe((recorded,), 105)
        inbox.observe((bare,), 110)
        self.assertEqual({item.connection for item in inbox.pending(0, lambda row: None)}, {recorded, bare})

    def test_live_snapshot_during_restore_withdraws_an_older_hostname(self):
        named = replace(self.row, uid=1000, cookie='a1', observed_host='old.example')
        samples = [TrafficBucket((), {}, {}, tick, 0, 100 + tick, (row,)) for tick, row in (
            (1, named), (2, replace(self.row, key='other', cookie='b2', uid=1000, ip='192.0.2.77')))]
        inbox = ConnectionReview()
        steps = inbox.restore_steps(samples)
        next(steps)
        inbox.observe((replace(named, observed_host=''),), 200)
        for _ in steps:
            pass
        self.assertEqual([item.connection.observed_host for item in inbox.items.values()], ['', ''])
