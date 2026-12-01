import json
import unittest
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from gtksnitch.connection_log import LogScrollPosition
from gtksnitch.connection_modes import PromptDefaults
from gtksnitch.filters import ConnectionFilters
from gtksnitch.preferences import (
    RemovalHistoryFilters,
    WorkspacePreferences,
    clear_app_hash_replacement_choices,
    clear_ask_prompt_choices,
    clear_workspace,
    load_app_hash_replacement_choices,
    load_app_hash_replacement_state,
    load_ask_prompt_state,
    load_workspace,
    parse_favicon_cache_limit,
    parse_traffic_history_retention,
    redo_app_hash_replacement_choices_reset,
    remember_app_hash_replacement_choice,
    reset_all_app_hash_replacement_choices,
    save_ask_prompt_state,
    save_workspace,
    undo_app_hash_replacement_choices_reset,
)


class FaviconCacheLimitTests(unittest.TestCase):
    def test_kb_and_mb_convert_to_the_same_byte_limit(self):
        for text, unit in (('1251', 'kB'), ('1.251', 'MB'), ('1,251', 'MB')):
            with self.subTest(text=text, unit=unit):
                self.assertEqual(parse_favicon_cache_limit(text, unit), 1_251_000)

    def test_mb_input_respects_the_existing_range_and_precision(self):
        self.assertEqual(parse_favicon_cache_limit('0.001', 'MB'), 1_000)
        self.assertEqual(parse_favicon_cache_limit('16', 'MB'), 16_000_000)
        for text, unit in (('0', 'MB'), ('0.0001', 'MB'), ('16.001', 'MB'), ('1.5', 'kB'), ('1e1', 'MB')):
            with self.subTest(text=text, unit=unit):
                self.assertIsNone(parse_favicon_cache_limit(text, unit))


class AskPromptChoicesTests(unittest.TestCase):
    def test_redo_snapshot_round_trips_with_restored_choices(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            restored = {'a' * 32: ('day', 'domain')}
            choices = restored | {'b' * 32: ('hour', 'endpoint')}
            save_ask_prompt_state(choices, {}, restored)
            self.assertEqual(load_ask_prompt_state(), (choices, {}, restored))

    def test_undo_snapshot_round_trips_alongside_newer_choices(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            before_reset = {'a' * 32: ('day', 'domain'), 'b' * 32: ('once', 'application')}
            choices = {'a' * 32: ('always', 'hostname')}
            save_ask_prompt_state(choices, before_reset, {})
            self.assertEqual(load_ask_prompt_state(), (choices, before_reset, {}))
            clear_ask_prompt_choices()
            self.assertEqual(load_ask_prompt_state(), ({}, {}, {}))

    def test_choices_round_trip_by_rule_and_reset(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            choices = {'a' * 32: ('day', 'domain'), 'b' * 32: ('once', 'application')}
            save_ask_prompt_state(choices, {}, {})
            self.assertEqual(load_ask_prompt_state(), (choices, {}, {}))
            clear_ask_prompt_choices()
            self.assertEqual(load_ask_prompt_state(), ({}, {}, {}))

    def test_legacy_choices_ignore_malformed_entries_and_load_without_undo(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            choices = {'a' * 32: ('always', 'hostname'), 'b' * 32: ('five-minutes', 'endpoint'),
                       'c' * 32: ('hour', 'all-apps'), 'd' * 32: ('day', {}), 'missing-id': ('day', 'domain')}
            (Path(directory) / 'ask-prompts.json').write_text(json.dumps(choices), encoding='utf-8')
            self.assertEqual(load_ask_prompt_state(), ({'a' * 32: ('always', 'hostname')}, {}, {}))


class AppHashReplacementChoicesTests(unittest.TestCase):
    def test_remembering_one_app_leaves_the_other_choice_independent(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            self.assertEqual(load_app_hash_replacement_choices(), set())
            firefox, other = 'org.mozilla.firefox', 'org.example.Client'
            remember_app_hash_replacement_choice(firefox, True)
            self.assertEqual(load_app_hash_replacement_choices(), {firefox})
            remember_app_hash_replacement_choice(other, True)
            remember_app_hash_replacement_choice(firefox, False)
            self.assertEqual(load_app_hash_replacement_choices(), {other})
            clear_app_hash_replacement_choices()
            self.assertEqual(load_app_hash_replacement_choices(), set())

    def test_bulk_reset_and_undo_round_trip_existing_saved_choices(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            firefox, other = 'org.mozilla.firefox', 'org.example.Client'
            (Path(directory) / 'app-hash-replacement-choices.json').write_text(json.dumps([firefox, other]))
            self.assertEqual(load_app_hash_replacement_choices(), {firefox, other})
            reset_all_app_hash_replacement_choices()
            self.assertEqual(load_app_hash_replacement_state(), (set(), {firefox, other}, set()))
            reset_all_app_hash_replacement_choices()
            undo_app_hash_replacement_choices_reset()
            self.assertEqual(load_app_hash_replacement_state(), ({firefox, other}, set(), {firefox, other}))

    def test_undo_respects_explicitly_unchecked_and_newly_checked_choices(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            firefox, other, added = 'org.mozilla.firefox', 'org.example.Client', 'org.example.New'
            remember_app_hash_replacement_choice(firefox, True)
            remember_app_hash_replacement_choice(other, True)
            reset_all_app_hash_replacement_choices()
            remember_app_hash_replacement_choice(firefox, False)
            remember_app_hash_replacement_choice(added, True)
            undo_app_hash_replacement_choices_reset()
            self.assertEqual(load_app_hash_replacement_state(), ({other, added}, set(), {other}))
            reset_all_app_hash_replacement_choices()
            clear_app_hash_replacement_choices()
            undo_app_hash_replacement_choices_reset()
            self.assertEqual(load_app_hash_replacement_state(), (set(), set(), set()))

    def test_redo_only_clears_unchanged_choices_restored_by_undo(self):
        with TemporaryDirectory() as directory, patch('gtksnitch.preferences.settings_path',
                                                     return_value=Path(directory) / 'location.json'):
            firefox, other, added = 'org.mozilla.firefox', 'org.example.Client', 'org.example.New'
            remember_app_hash_replacement_choice(firefox, True)
            remember_app_hash_replacement_choice(other, True)
            reset_all_app_hash_replacement_choices()
            undo_app_hash_replacement_choices_reset()
            remember_app_hash_replacement_choice(firefox, True)
            remember_app_hash_replacement_choice(added, True)
            redo_app_hash_replacement_choices_reset()
            self.assertEqual(load_app_hash_replacement_state(), ({firefox, added}, {other}, set()))
            undo_app_hash_replacement_choices_reset()
            self.assertEqual(load_app_hash_replacement_state(), ({firefox, other, added}, set(), {other}))
            reset_all_app_hash_replacement_choices()
            redo_app_hash_replacement_choices_reset()
            self.assertEqual(load_app_hash_replacement_state(), (set(), {firefox, other, added}, set()))


class WorkspacePreferencesTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'workspace.json'
        mock = patch('gtksnitch.preferences.workspace_path', return_value=self.path)
        self.addCleanup(mock.stop)
        mock.start()

    def test_connection_prompt_defaults_round_trip_and_reject_invalid_values(self):
        defaults = PromptDefaults(detail='compact', scope='domain', duration='day', profile='a' * 32)
        save_workspace(WorkspacePreferences(prompt_defaults=defaults))
        self.assertEqual(load_workspace().prompt_defaults, defaults)
        self.path.write_text(json.dumps({'prompt_defaults': {
            'detail': [], 'scope': 'all-processes', 'duration': 'always', 'profile': {},
        }}))
        self.assertEqual(load_workspace().prompt_defaults, PromptDefaults())

    def test_filter_and_size_round_trip_and_reset(self):
        preferences = WorkspacePreferences(
            ConnectionFilters(query='port:443', scope='public', process='Firefox', hidden=frozenset({'Code'}),
                              trace='traced', map_locations=frozenset({('New York', 'US'), ('', 'DE')})),
            {'processes-docked': 280, 'processes-drawer': 225, 'details-docked': 312, 'connections': 194},
            panel_visibility={'processes-docked': False, 'details-drawer': True, 'connections': False},
            window_size=(1180, 760),
            maximized=True,
            map_view=(-122.4, 37.7, 5.0),
            globe_view=(20.5, 44.8, 1.5),
            use_globe=True,
            process_search='Fire',
            appearance='dark',
            fetch_favicons=True,
            connection_mode='silent-deny',
            favicon_cache_bytes=185_000,
            favicon_cache_unit='MB',
            traffic_history_seconds=9_000,
            connection_sort='download-speed',
            connection_sort_ascending=True,
            connection_grouping='country',
            firewall_rule_sort='priority',
            firewall_rule_priority_filter='high',
            show_connection_log=True,
            connection_log_search='process:Firefox port:443',
            connection_log_position=LogScrollPosition(120, 6, (110, 'observed', 'a-socket')),
            map_hint_dismissed=True,
            removal_history_filters=RemovalHistoryFilters('Allow', date(2026, 11, 1), date(2026, 11, 30)),
            removal_history_expanded=('a' * 32, 'b' * 32),
            removal_history_selected_collapsed=('b' * 32,),
            removal_history_selected={'a' * 32: ('c' * 32, 'd' * 32)},
            removal_history_selected_only=True,
            removal_history_all_scroll=248.5,
            removal_history_selected_scroll=37.5,
            removal_history_all_sort='oldest',
            removal_history_selected_sort='fewest-rules',
        )
        save_workspace(preferences)
        self.assertEqual(load_workspace(), preferences)
        preferences.firewall_rule_sort = 'priority-ascending'
        save_workspace(preferences)
        self.assertEqual(load_workspace(), preferences)
        clear_workspace()
        self.assertEqual(load_workspace(), WorkspacePreferences())

    def test_saved_log_search_defaults_for_legacy_and_invalid_values(self):
        for record in ({'show_connection_log': True}, {'connection_log_search': ['port:443']},
                       {'connection_log_search': 'invalid\x00search'}):
            with self.subTest(record=record):
                self.path.write_text(json.dumps(record), encoding='utf-8')
                self.assertEqual(load_workspace().connection_log_search, '')

    def test_saved_log_position_ignores_legacy_and_invalid_records(self):
        for position in (None, {'through': -1, 'offset': 20}, {'through': 120, 'offset': '20'},
                         {'through': 120, 'offset': 0, 'anchor': [124, 'observed', 'a-socket']}):
            with self.subTest(position=position):
                self.path.write_text(json.dumps({'connection_log_position': position}), encoding='utf-8')
                self.assertIsNone(load_workspace().connection_log_position)

    def test_removal_history_filters_ignore_invalid_values_and_keep_valid_dates(self):
        self.path.write_text('{"removal_history_filters":{"query":7,"start":"2026-02-30","end":"2026-11-30"}}')
        self.assertEqual(load_workspace().removal_history_filters,
                         RemovalHistoryFilters(end=date(2026, 11, 30)))

    def test_removal_history_expansion_ignores_invalid_and_duplicate_ids(self):
        identifier = 'a' * 32
        values = f'["invalid","{identifier}",3,"{identifier}"]'
        self.path.write_text(f'{{"removal_history_expanded":{values},"removal_history_selected_collapsed":{values}}}')
        workspace = load_workspace()
        self.assertEqual(workspace.removal_history_expanded, (identifier,))
        self.assertEqual(workspace.removal_history_selected_collapsed, (identifier,))

    def test_removal_history_selection_validates_batch_and_rule_ids(self):
        batch, rule = 'a' * 32, 'b' * 32
        self.path.write_text(f'{{"removal_history_selected":{{"{batch}":["{rule}","{rule}",3],'
                             f'"bad":["{rule}"],"{rule}":[]}}}}')
        self.assertEqual(load_workspace().removal_history_selected, {batch: (rule,)})

    def test_removal_history_reset_undo_survives_reload_and_can_be_consumed(self):
        snapshot = {
            'removal_history_filters': RemovalHistoryFilters('example.org', date(2026, 11, 1), date(2026, 11, 30)),
            'removal_history_selected_only': True,
            'removal_history_all_sort': 'oldest',
            'removal_history_selected_sort': 'fewest-rules',
            'removal_history_expanded': ('a' * 32,),
            'removal_history_selected_collapsed': ('b' * 32,),
            'removal_history_all_scroll': 50.25,
            'removal_history_selected_scroll': 100.5,
        }
        save_workspace(WorkspacePreferences(removal_history_view_undo=snapshot))
        workspace = load_workspace()
        self.assertEqual(workspace.removal_history_view_undo, snapshot)
        self.assertEqual(workspace.removal_history_filters, RemovalHistoryFilters())
        workspace.removal_history_view_undo = None
        workspace.removal_history_view_redo = True
        save_workspace(workspace)
        restored = load_workspace()
        self.assertIsNone(restored.removal_history_view_undo)
        self.assertTrue(restored.removal_history_view_redo)

    def test_invalid_fields_are_ignored(self):
        self.path.write_text('{"filters":{"scope":"public","query":1,"hidden":["Code",9]},'
                             '"panel_sizes":{"connections":-8,"details-docked":true},'
                             '"panel_visibility":{"details-docked":0},"window_size":[400,true],'
                             '"maximized":"true","map_view":[30,NaN,2],"process_search":7,'
                             '"appearance":"unknown","favicon_cache_bytes":-1,"favicon_cache_unit":["MB"],'
                             '"connection_prompts":"true",'
                             '"traffic_history_seconds":31536060,'
                             '"connection_sort":[],"connection_sort_ascending":"true",'
                             '"firewall_rule_sort":[],'
                             '"firewall_rule_priority_filter":"unsupported",'
                             '"removal_history_selected_only":"true","removal_history_all_scroll":-1,'
                             '"removal_history_selected_scroll":true,"removal_history_all_sort":[],'
                             '"removal_history_selected_sort":"unsupported","removal_history_view_undo":[],'
                             '"removal_history_view_redo":"true"}',
                             encoding='utf-8')
        self.assertEqual(load_workspace(), WorkspacePreferences(
            ConnectionFilters(scope='public', hidden=frozenset({'Code'})), setup_completed=True,
        ))

    def test_legacy_history_scroll_is_kept_for_the_last_open_view(self):
        for mode, expected in (('false', (120.5, 0.0)), ('true', (0.0, 120.5))):
            with self.subTest(mode=mode):
                self.path.write_text(f'{{"removal_history_selected_only":{mode},"removal_history_scroll":120.5}}')
                workspace = load_workspace()
                self.assertEqual((workspace.removal_history_all_scroll, workspace.removal_history_selected_scroll),
                                 expected)

    def test_legacy_history_sort_is_kept_for_the_last_open_view(self):
        for mode, expected in (('false', ('oldest', 'newest')), ('true', ('newest', 'oldest'))):
            with self.subTest(mode=mode):
                self.path.write_text(f'{{"removal_history_selected_only":{mode},"removal_history_sort":"oldest"}}')
                workspace = load_workspace()
                self.assertEqual((workspace.removal_history_all_sort, workspace.removal_history_selected_sort),
                                 expected)

    def test_workspace_without_saved_unit_uses_the_limit_to_choose_one(self):
        self.path.write_text('{"favicon_cache_bytes":185000}', encoding='utf-8')
        self.assertEqual(load_workspace().favicon_cache_display_unit, 'kB')
        self.path.write_text('{"favicon_cache_bytes":1500000}', encoding='utf-8')
        self.assertEqual(load_workspace().favicon_cache_display_unit, 'MB')

    def test_old_prompt_toggle_migrates_to_alert_mode(self):
        self.path.write_text('{"connection_prompts":true}', encoding='utf-8')
        self.assertEqual(load_workspace().connection_mode, 'alert')

    def test_wide_route_view_can_be_saved_after_panning(self):
        view = WorkspacePreferences(map_view=(20.5, 44.8, .6))
        save_workspace(view)
        self.assertEqual(load_workspace().map_view, view.map_view)
        self.assertFalse(load_workspace().map_hint_dismissed)

    def test_existing_saved_view_dismisses_map_hint(self):
        self.path.write_text('{"map_view":[20.5,44.8,3]}', encoding='utf-8')
        self.assertTrue(load_workspace().map_hint_dismissed)


class TrafficRetentionInputTests(unittest.TestCase):
    def test_accepts_hours_and_minutes_and_supports_the_range_endpoints(self):
        self.assertEqual(parse_traffic_history_retention('2', '30'), 9_000)
        self.assertEqual(parse_traffic_history_retention('', '1'), 60)
        self.assertEqual(parse_traffic_history_retention('', '', days='7'), 604_800)
        self.assertEqual(parse_traffic_history_retention('', '', days='365'), 31_536_000)
        self.assertEqual(parse_traffic_history_retention('2', '30', days='2'), 181_800)

    def test_rejects_ambiguous_and_out_of_range_values(self):
        for hours, minutes in (('', ''), ('0', '0'), ('24', '1'), ('25', '0'), ('0', '60'), ('1.5', '0'), ('-1', '2')):
            with self.subTest(hours=hours, minutes=minutes):
                self.assertIsNone(parse_traffic_history_retention(hours, minutes))
        self.assertIsNone(parse_traffic_history_retention('', '1', days='365'))
