import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from gtksnitch.firewall import (
    FirewallError,
    FirewallRules,
    FirewallState,
    Rule,
    RuleRemoval,
)
from gtksnitch.rule_evidence import RuleUsage
from gtksnitch.rule_insights import (
    STALE_AFTER,
    RuleCoverage,
    inspect_rules,
    redundancy_signature,
    stale_signature,
)


class RuleInsightsTests(TestCase):
    def setUp(self):
        self.broad = Rule('opensnitch', 'deny', 'always', id='1' * 32, domain='example.org')
        self.narrow = Rule('opensnitch', 'deny', 'always', id='2' * 32, hostname='api.example.org')

    def test_domain_and_earlier_deny_cover_a_matching_hostname(self):
        coverage, _ = inspect_rules((self.broad, self.narrow), {}, now=100)
        self.assertEqual([(entry.rule, entry.covering_rule) for entry in coverage], [(self.narrow, self.broad)])
        self.assertFalse(coverage[0].overridden)
        entry, = inspect_rules((self.broad, replace(self.narrow, action='allow')), {}, now=100)[0]
        self.assertTrue(entry.overridden)

    def test_deny_order_unrelated_domains_and_ip_vs_domain_are_distinct(self):
        broad = replace(self.broad, id='3' * 32)
        similar = replace(self.narrow, id='4' * 32, hostname='notexample.org')
        ip = replace(self.narrow, id='5' * 32, hostname='', address='192.0.2.1')
        self.assertEqual(inspect_rules((broad, self.narrow, similar, ip), {}, now=100)[0], ())

    def test_port_53_exclusion_preserves_rules_that_can_match_dns(self):
        broad = replace(self.broad, action='allow', priority=1, exclude_dns_questions=True)
        narrower = replace(self.narrow, action='allow')
        for action in ('allow', 'deny'):
            for protocol, port in (('', 0), ('tcp', 53), ('udp', 53)):
                with self.subTest(action=action, protocol=protocol, port=port):
                    rule = replace(narrower, action=action, protocol=protocol, port=port)
                    self.assertEqual(inspect_rules((broad, rule), {}, now=100)[0], ())

        for rule in (replace(narrower, protocol='tcp', port=443),
                     replace(narrower, exclude_dns_questions=True)):
            with self.subTest(rule=rule.target):
                self.assertEqual(inspect_rules((broad, rule), {}, now=100)[0], (RuleCoverage(rule, broad),))

    def test_redundant_cleanup_rejects_an_old_review_for_an_explicit_dns_rule(self):
        broad = replace(self.broad, action='allow', priority=1, exclude_dns_questions=True)
        dns = replace(self.narrow, action='allow', protocol='udp', port=53)
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=(broad, dns))):
                pass
            with self.assertRaisesRegex(FirewallError, 'no longer confirmed redundant'):
                firewall.remove_redundant_rule(dns, broad)
            old_review = redundancy_signature((RuleCoverage(dns, broad),))
            with self.assertRaisesRegex(FirewallError, 'redundant rules changed'):
                firewall.remove_all_redundant_rules(old_review)
            self.assertEqual(firewall.list_rules(), [broad, dns])
            bridge.change.assert_not_called()

    def test_last_allow_wins_only_when_profile_and_lifetime_cover_the_whole_rule(self):
        broad = replace(self.broad, id='3' * 32, action='allow', profile='a' * 32)
        narrow = replace(self.narrow, action='allow', profile=broad.profile)
        self.assertEqual(len(inspect_rules((broad, narrow), {}, now=100)[0]), 1)
        for narrower in (replace(narrow, profile=''), replace(narrow, profile='b' * 32)):
            self.assertEqual(inspect_rules((broad, narrower), {}, now=100)[0], ())
        self.assertEqual(inspect_rules((replace(broad, duration='hour', created=100), narrow), {}, now=100)[0], ())

    def test_nft_exact_allow_precedes_deny_but_broad_address_deny_does_not_precede_endpoint(self):
        endpoint = Rule('nftables', 'deny', 'boot', id='2' * 32, address='192.0.2.1', protocol='tcp', port=443)
        address = replace(endpoint, id='1' * 32, protocol='', port=0)
        self.assertEqual(inspect_rules((address, endpoint), {}, now=100)[0], ())
        allow = replace(endpoint, id='3' * 32, action='allow')
        self.assertTrue(inspect_rules((endpoint, allow), {}, now=100)[0][0].overridden)

    def test_stale_uses_reported_history_only_and_keeps_temporary_and_other_backends_out(self):
        temporary = replace(self.broad, id='3' * 32, duration='hour')
        nft = Rule('nftables', 'deny', 'boot', id='4' * 32, address='192.0.2.1')
        recent = replace(self.narrow, id='5' * 32)
        usage = {rule.id: 100 for rule in (self.broad, temporary, nft)}
        usage[recent.id] = STALE_AFTER + 50
        _, stale = inspect_rules((self.broad, self.narrow, temporary, nft, recent), usage, now=STALE_AFTER + 100)
        self.assertEqual([(entry.rule, entry.last_match) for entry in stale], [(self.broad, 100)])

    def test_observed_match_survives_restart_and_clear_removes_it(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'usage.json'
            usage = RuleUsage(path=path)
            rule = SimpleNamespace(name=f'gtksnitch-{self.broad.id}', action='deny')
            usage.record([SimpleNamespace(rule=rule, unixnano=80 * 10**9)], now=100)
            usage.flush()
            reopened = RuleUsage(path=path)
            self.assertEqual(reopened.snapshot(), ({self.broad.id: 80}, {self.broad.id: 1}))
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            reopened.clear()
            self.assertEqual(RuleUsage(path=path).snapshot(), ({}, {}))

    def test_legacy_last_match_stays_visible_and_only_new_reports_are_counted(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'usage.json'
            path.write_text(json.dumps({self.broad.id: 80}), encoding='utf-8')
            usage = RuleUsage(path=path)
            self.assertEqual(usage.snapshot(), ({self.broad.id: 80}, {}))
            rule = SimpleNamespace(name=f'gtksnitch-{self.broad.id}', action='deny')
            usage.record([SimpleNamespace(rule=rule, unixnano=stamp) for stamp in (
                80 * 10**9, 90 * 10**9 + 1, 90 * 10**9 + 2,
            )], now=100)
            usage.flush()
            reopened = RuleUsage(path=path)
            self.assertEqual(reopened.snapshot(), ({self.broad.id: 90.000000002}, {self.broad.id: 2}))
            reopened.record([SimpleNamespace(rule=rule, unixnano=90 * 10**9 + 2)], now=100)
            self.assertEqual(reopened.snapshot(), usage.snapshot())

    def test_redundant_removal_deletes_only_the_narrower_rule(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow))):
                pass
            firewall.remove_redundant_rule(self.narrow, self.broad)
            bridge.change.assert_called_once_with(self.narrow, remove=True)
            self.assertEqual(firewall.list_rules(), [self.broad])

    def test_redundant_removal_refuses_missing_or_changed_coverage_and_overrides(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            overridden = replace(self.narrow, action='allow')
            for rules, removing in (
                ((self.narrow,), self.narrow),
                ((self.narrow, replace(self.broad, domain='another.org')), self.narrow),
                ((self.broad, overridden), overridden),
            ):
                with firewall.stage_state(FirewallState(rules=rules)):
                    pass
                with self.assertRaises(FirewallError):
                    firewall.remove_redundant_rule(removing, self.broad)
                self.assertEqual(firewall.list_rules(), list(rules))
            bridge.change.assert_not_called()

    def test_bulk_removes_nested_redundant_rules_and_keeps_the_root_and_overrides(self):
        middle = replace(self.broad, id='2' * 32, domain='api.example.org')
        leaf = replace(self.narrow, id='3' * 32, hostname='v1.api.example.org')
        overridden = replace(leaf, id='4' * 32, action='allow', hostname='cdn.example.org')
        rules = (self.broad, middle, leaf, overridden)
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=rules)):
                pass
            findings = tuple(entry for entry in inspect_rules(rules, {})[0] if not entry.overridden)
            self.assertEqual(findings[1].covering_rule, middle)
            firewall.remove_all_redundant_rules(redundancy_signature(findings))
            self.assertEqual(firewall.list_rules(), [self.broad, overridden])
            self.assertEqual([call.args[0] for call in bridge.change.call_args_list], [middle, leaf])

    def test_bulk_rejects_a_changed_preview_and_rolls_back_a_backend_failure(self):
        other = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
        rules = (self.broad, self.narrow, other)
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=rules)):
                pass
            findings = inspect_rules(rules, {})[0]
            with self.assertRaisesRegex(FirewallError, 'changed'):
                firewall.remove_all_redundant_rules(redundancy_signature(findings[:1]))
            bridge.change.assert_not_called()
            bridge.change.side_effect = (None, FirewallError('OpenSnitch denied the removal'), None)
            with self.assertRaisesRegex(FirewallError, 'denied the removal'):
                firewall.remove_all_redundant_rules(redundancy_signature(findings))
            self.assertEqual(firewall.list_rules(), list(rules))
            bridge.change.assert_called_with(self.narrow, enabled=True, seconds=None)

    def test_remove_stale_rule_rechecks_evidence_and_leaves_other_rules_intact(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            bridge.rule_usage.snapshot.return_value = ({self.broad.id: 100}, {})
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow))):
                pass
            firewall.remove_stale_rule(self.broad, 100)
            self.assertEqual(firewall.list_rules(), [self.narrow])
            bridge.change.assert_called_once_with(self.broad, remove=True)

    def test_remove_stale_rule_refuses_newer_history_or_changed_rules(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            bridge.rule_usage.snapshot.return_value = ({self.broad.id: 200}, {})
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=(self.broad,))):
                pass
            for rule, last_match in ((self.broad, 100), (replace(self.broad, action='allow'), 200)):
                with self.assertRaisesRegex(FirewallError, 'no longer matches'):
                    firewall.remove_stale_rule(rule, last_match)
            bridge.change.assert_not_called()
            self.assertEqual(firewall.list_rules(), [self.broad])

    def test_bulk_removes_only_rules_confirmed_stale(self):
        keep = replace(self.narrow, id='3' * 32, hostname='other.example.org')
        rules = (self.broad, self.narrow, keep)
        usage = {self.broad.id: 100, self.narrow.id: 110}
        with TemporaryDirectory() as folder:
            bridge = Mock()
            bridge.rule_usage.snapshot.return_value = (usage, {})
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=rules)):
                pass
            signature = stale_signature(inspect_rules(rules, usage)[1])
            usage[self.narrow.id] = 120  # Still stale, but no longer the finding that was confirmed.
            with self.assertRaisesRegex(FirewallError, 'stale rules changed'):
                firewall.remove_all_stale_rules(signature)
            bridge.change.assert_not_called()
            firewall.remove_all_stale_rules(stale_signature(inspect_rules(rules, usage)[1]))
            self.assertEqual(firewall.list_rules(), [keep])
            self.assertEqual([call.args[0] for call in bridge.change.call_args_list], [self.broad, self.narrow])

    def test_bulk_rolls_back_if_rule_matches_during_removal(self):
        rules = (self.broad, self.narrow)
        usage = {rule.id: 100 for rule in rules}
        with TemporaryDirectory() as folder:
            bridge = Mock()
            bridge.rule_usage.snapshot.return_value = (usage, {})
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=rules)):
                pass
            signature = stale_signature(inspect_rules(rules, usage)[1])

            def change(rule, *, remove=False, **_):
                if remove and rule == self.broad:
                    usage[self.narrow.id] = 101

            bridge.change.side_effect = change
            with self.assertRaisesRegex(FirewallError, 'stale rules changed'):
                firewall.remove_all_stale_rules(signature)
            self.assertEqual(firewall.list_rules(), list(rules))
            bridge.change.assert_any_call(self.broad, enabled=True, seconds=None)
            bridge.change.assert_any_call(self.narrow, enabled=True, seconds=None)

    def test_undo_removal_survives_restart_and_preserves_later_rules(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            path = Path(folder) / 'rules.json'
            firewall = FirewallRules(bridge, path)
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow))):
                pass
            firewall.remove_redundant_rule(self.narrow, self.broad)
            later = firewall.change(Rule('opensnitch', 'allow', 'always', address='192.0.2.1'))
            reopened = FirewallRules(bridge, path)
            pending = reopened.insights_undo_info()
            self.assertEqual(pending['count'], 1)
            reopened.undo_insights_removal(pending['token'])
            self.assertEqual(reopened.list_rules(), [self.broad, later, self.narrow])
            self.assertEqual(reopened.insights_undo_info()['count'], 0)
            bridge.change.assert_called_with(self.narrow, enabled=True, seconds=None)

    def test_undo_legacy_hostname_allow_restores_with_the_dns_guard(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            legacy = Rule('opensnitch', 'allow', 'always', hostname='api.example.org', id='a' * 32)
            batch = RuleRemoval('b' * 32, time(), (legacy,))
            with firewall.stage_state(FirewallState(insights_undo_history=(batch,))):
                pass
            pending = firewall.insights_undo_info()
            firewall.undo_insights_removal(pending['token'])
            restored, = firewall.read_policy().rules
            self.assertEqual(restored, replace(legacy, exclude_dns_questions=True))
            bridge.change.assert_called_once_with(restored, enabled=True, seconds=None)

    def test_undo_bulk_removal_refuses_a_conflict_and_keeps_the_undo_available(self):
        third = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow, third))):
                pass
            entries = inspect_rules(firewall.list_rules(), {})[0]
            firewall.remove_all_redundant_rules(redundancy_signature(entries))
            pending = firewall.insights_undo_info()
            self.assertEqual(pending['count'], 2)
            conflict = firewall.change(replace(self.narrow, action='allow'))
            bridge.reset_mock()
            with self.assertRaisesRegex(FirewallError, 'duplicate a rule'):
                firewall.undo_insights_removal(pending['token'])
            self.assertEqual(firewall.list_rules(), [self.broad, conflict])
            self.assertEqual(firewall.insights_undo_info(), pending)
            bridge.change.assert_not_called()

    def test_undo_does_not_revive_an_expired_temporary_rule(self):
        with TemporaryDirectory() as folder:
            firewall = FirewallRules(Mock(), Path(folder) / 'rules.json')
            now = time()
            temporary = replace(self.narrow, duration='hour', created=now - 3500, boot=firewall.boot_id)
            permanent = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
            rules = (self.broad, temporary, permanent)
            with firewall.stage_state(FirewallState(rules=rules)):
                pass
            firewall.remove_all_redundant_rules(redundancy_signature(inspect_rules(rules, {})[0]))
            original = firewall.insights_undo_info()
            with patch('gtksnitch.firewall.time', return_value=now + 200):
                with self.assertRaisesRegex(FirewallError, 'available to undo changed'):
                    firewall.undo_insights_removal(original['token'])
                pending = firewall.insights_undo_info()
                self.assertEqual(pending['count'], 1)
                firewall.undo_insights_removal(pending['token'])
            self.assertEqual(firewall.list_rules(), [self.broad, permanent])

    def test_undo_keeps_multiple_steps_and_restores_them_newest_first(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'rules.json'
            bridge = Mock()
            firewall = FirewallRules(bridge, path)
            other = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow, other))):
                pass
            firewall.remove_redundant_rule(self.narrow, self.broad)
            earlier = firewall.insights_undo_info()
            firewall.remove_redundant_rule(other, self.broad)
            reopened = FirewallRules(bridge, path)
            latest = reopened.insights_undo_info()
            self.assertEqual(latest['batches'], 2)
            with self.assertRaisesRegex(FirewallError, 'available to undo changed'):
                reopened.undo_insights_removal(earlier['token'])
            reopened.undo_insights_removal(latest['token'])
            self.assertEqual(reopened.list_rules(), [self.broad, other])
            reopened.undo_insights_removal(reopened.insights_undo_info()['token'])
            self.assertEqual(reopened.list_rules(), [self.broad, other, self.narrow])
            self.assertEqual(reopened.insights_undo_info()['batches'], 0)

    def test_undo_history_keeps_the_previous_version_snapshot(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'rules.json'
            legacy = FirewallState(rules=(self.broad,)).to_record()
            legacy['insights_undo'] = [self.narrow.to_record()]
            path.write_text(json.dumps(legacy))
            firewall = FirewallRules(Mock(), path)
            pending = firewall.insights_undo_info()
            self.assertEqual((pending['batches'], pending['count']), (1, 1))
            firewall.undo_insights_removal(pending['token'])
            self.assertEqual(firewall.list_rules(), [self.broad, self.narrow])

    def test_selective_undo_restores_older_removal_and_preserves_newer_entry(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / 'rules.json'
            bridge = Mock()
            firewall = FirewallRules(bridge, path)
            other = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow, other))):
                pass
            firewall.remove_redundant_rule(self.narrow, self.broad)
            firewall.remove_redundant_rule(other, self.broad)
            reopened = FirewallRules(bridge, path)
            newer, older = reopened.insights_undo_info()['history']
            self.assertEqual(older['rules'][0]['target'], self.narrow.target)
            self.assertIsNotNone(older['removed_at'])
            with self.assertRaises(FirewallError):
                reopened.undo_insights_removal(newer['token'], older['id'])
            reopened.undo_insights_removal(older['token'], older['id'])
            self.assertEqual(reopened.list_rules(), [self.broad, self.narrow])
            self.assertEqual(reopened.insights_undo_info()['history'], [newer])

    def test_restoring_one_rule_keeps_the_rest_of_the_batch_and_checks_its_token(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            other = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow, other))):
                pass
            coverage, _ = inspect_rules(firewall.list_rules(), {})
            firewall.remove_all_redundant_rules(redundancy_signature(coverage))
            batch, = firewall.insights_undo_info()['history']
            conflict = firewall.change(replace(other, action='allow'))
            bridge.reset_mock()
            firewall.undo_insights_removal(batch['token'], batch['id'], self.narrow.id)
            self.assertEqual(firewall.list_rules(), [self.broad, conflict, self.narrow])
            bridge.change.assert_called_once_with(self.narrow, enabled=True, seconds=None)
            remaining, = firewall.insights_undo_info()['history']
            self.assertEqual(remaining['id'], batch['id'])
            self.assertEqual(remaining['removed_at'], batch['removed_at'])
            self.assertEqual([(rule['id'], rule['target']) for rule in remaining['rules']], [(other.id, other.target)])
            with self.assertRaisesRegex(FirewallError, 'available to undo changed'):
                firewall.undo_insights_removal(batch['token'], batch['id'], other.id)

    def test_restore_selection_keeps_unselected_rules_and_rejects_unknown_ids(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            second = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
            third = replace(self.narrow, id='4' * 32, hostname='media.example.org')
            with firewall.stage_state(FirewallState(rules=(self.broad, self.narrow, second, third))):
                pass
            coverage, _ = inspect_rules(firewall.list_rules(), {})
            firewall.remove_all_redundant_rules(redundancy_signature(coverage))
            batch, = firewall.insights_undo_info()['history']
            bridge.reset_mock()
            for invalid in ([], [self.narrow.id, 'f' * 32]):
                with self.assertRaisesRegex(FirewallError, 'no longer available'):
                    firewall.restore_insights_selection(batch['token'], batch['id'], invalid)
            bridge.change.assert_not_called()
            firewall.restore_insights_selection(batch['token'], batch['id'], [self.narrow.id, third.id])
            self.assertEqual(firewall.list_rules(), [self.broad, self.narrow, third])
            remaining, = firewall.insights_undo_info()['history']
            self.assertEqual(remaining['id'], batch['id'])
            self.assertEqual([rule['id'] for rule in remaining['rules']], [second.id])

    def test_restore_across_batches_leaves_unselected_rules_and_rejects_changed_batches(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            second = replace(self.narrow, id='3' * 32, hostname='cdn.example.org')
            third = replace(self.narrow, id='4' * 32, hostname='media.example.org')
            state = FirewallState(rules=(self.broad, self.narrow, second, third))
            with firewall.stage_state(state):
                pass
            firewall.remove_redundant_rule(self.narrow, self.broad)
            coverage, _ = inspect_rules(firewall.list_rules(), {})
            firewall.remove_all_redundant_rules(redundancy_signature(coverage))
            newer, older = firewall.insights_undo_info()['history']
            bridge.reset_mock()
            older_selection = (older['token'], older['id'], [self.narrow.id])
            newer_selection = (newer['token'], newer['id'], [third.id])
            for invalid in ((older_selection, ('wrong', newer['id'], [third.id])), (newer_selection, newer_selection)):
                with self.assertRaises(FirewallError):
                    firewall.restore_insights_selections(invalid)
            self.assertEqual(firewall.list_rules(), [self.broad])
            bridge.change.assert_not_called()
            firewall.restore_insights_selections((older_selection, newer_selection))
            self.assertEqual(firewall.list_rules(), [self.broad, self.narrow, third])
            remaining, = firewall.insights_undo_info()['history']
            self.assertEqual(remaining['id'], newer['id'])
            self.assertEqual([rule['id'] for rule in remaining['rules']], [second.id])

    def test_restore_across_batches_refuses_conflicts_between_selected_rules(self):
        with TemporaryDirectory() as folder:
            bridge = Mock()
            firewall = FirewallRules(bridge, Path(folder) / 'rules.json')
            same_scope = replace(self.narrow, id='3' * 32, action='allow')
            state = FirewallState(insights_undo_history=(
                RuleRemoval('a' * 32, None, (self.narrow,)),
                RuleRemoval('b' * 32, None, (same_scope,)),
            ))
            with firewall.stage_state(state):
                pass
            history = firewall.insights_undo_info()['history']
            selections = tuple((entry['token'], entry['id'], [entry['rules'][0]['id']]) for entry in history)
            with self.assertRaisesRegex(FirewallError, 'duplicate a rule'):
                firewall.restore_insights_selections(selections)
            bridge.change.assert_not_called()
            self.assertEqual(firewall.read_policy(), state)
