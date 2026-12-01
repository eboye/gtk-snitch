import json
import os
import re
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, fields
from datetime import date
from fcntl import LOCK_EX, flock
from pathlib import Path
from tempfile import TemporaryDirectory

from .app_identity_admin import valid_app_identity
from .connection_log import LogScrollPosition
from .connection_modes import (
    ASK_ANSWER_DURATIONS,
    CONNECTION_MODES,
    PROMPT_SCOPE_LABELS,
    PromptDefaults,
)
from .connections import CONNECTION_GROUPINGS, CONNECTION_SORTS, Place
from .filters import ConnectionFilters

FAVICON_CACHE_SIZES = (64_000, 256_000, 1_000_000, 3_000_000)
DEFAULT_FAVICON_CACHE_BYTES = FAVICON_CACHE_SIZES[-1]
FAVICON_CACHE_MIN_BYTES = 1_000
FAVICON_CACHE_MAX_BYTES = 16_000_000
FAVICON_CACHE_UNITS = ('kB', 'MB')
TRAFFIC_HISTORY_RETENTION = {
    900: '15 minutes', 3600: '1 hour', 21_600: '6 hours', 86_400: '24 hours',
    259_200: '3 days', 604_800: '7 days',
    2_592_000: '30 days', 7_776_000: '90 days', 31_536_000: '1 year',
}
DEFAULT_TRAFFIC_HISTORY_SECONDS = 3600
MAX_TRAFFIC_HISTORY_SECONDS = max(TRAFFIC_HISTORY_RETENTION)
FIREWALL_RULE_SORTS = {
    'default': 'Default order',
    'priority': 'Priority (highest first)',
    'priority-ascending': 'Priority (lowest first)',
}
FIREWALL_RULE_PRIORITY_FILTERS = {
    'all': 'All priorities',
    'high': 'High priority',
    'normal': 'Normal priority',
    'low': 'Low priority',
    'fixed': 'Fixed order',
}
REMOVAL_HISTORY_SORTS = {
    'newest': 'Newest First',
    'oldest': 'Oldest First',
    'most-rules': 'Most Rules First',
    'fewest-rules': 'Fewest Rules First',
}


def valid_traffic_history_retention(seconds):
    return type(seconds) is int and 60 <= seconds <= MAX_TRAFFIC_HISTORY_SECONDS and seconds % 60 == 0


def parse_traffic_history_retention(hours, minutes, *, days=''):
    parts = days.strip(), hours.strip(), minutes.strip()
    if not all(re.fullmatch(pattern, part) for pattern, part in zip(
        (r'[0-9]{0,3}', r'[0-9]{0,2}', r'[0-9]{0,2}'), parts,
    )):
        return None
    days, hours, minutes = (int(part or '0') for part in parts)
    seconds = days * 86_400 + hours * 3600 + minutes * 60
    return seconds if hours < 24 and minutes < 60 and valid_traffic_history_retention(seconds) else None


def valid_favicon_cache_limit(size):
    return (type(size) is int and FAVICON_CACHE_MIN_BYTES <= size <= FAVICON_CACHE_MAX_BYTES
            and size % 1_000 == 0)


def parse_favicon_cache_limit(text, unit):
    match = re.fullmatch(r'([0-9]{0,5})(?:[.,]([0-9]{1,3}))?', text.strip())
    if not match:
        return None
    whole, fraction = match.groups()
    kilobytes = int(whole or '0')
    if unit == 'MB':
        kilobytes = kilobytes * 1_000 + int((fraction or '').ljust(3, '0'))
    elif unit != 'kB' or fraction is not None:
        return None
    size = kilobytes * 1_000
    return size if valid_favicon_cache_limit(size) else None


def format_favicon_cache_limit(size, unit):
    kilobytes = size // 1_000
    if unit == 'MB':
        whole, fraction = divmod(kilobytes, 1_000)
        return f'{whole}.{fraction:03d}'.rstrip('0').rstrip('.')
    return str(kilobytes)


@dataclass
class RemovalHistoryFilters:
    query: str = ''
    start: date | None = None
    end: date | None = None

    @classmethod
    def from_record(cls, record):
        if not isinstance(record, dict):
            return cls()
        query = record.get('query', '')

        def read_date(name):
            try:
                return date.fromisoformat(record.get(name))
            except (ValueError, TypeError):
                return None

        return cls(query if isinstance(query, str) and '\x00' not in query else '',
                   read_date('start'), read_date('end'))

    def to_record(self):
        return {'query': self.query, 'start': self.start.isoformat() if self.start else None,
                'end': self.end.isoformat() if self.end else None}


@dataclass
class WorkspacePreferences:
    filters: ConnectionFilters = field(default_factory=ConnectionFilters)
    panel_sizes: dict[str, int] = field(default_factory=dict)
    panel_visibility: dict[str, bool] = field(default_factory=dict)
    window_size: tuple[int, int] | None = None
    maximized: bool = False
    map_view: tuple[float, float, float] | None = None
    globe_view: tuple[float, float, float] | None = None
    use_globe: bool = False
    process_search: str = ''
    appearance: str = 'system'
    setup_completed: bool = False
    fetch_favicons: bool = False
    tray_traffic: bool = False
    control_center_shortcut: bool = False
    connection_mode: str = 'default'
    prompt_defaults: PromptDefaults = field(default_factory=PromptDefaults)
    favicon_cache_bytes: int = DEFAULT_FAVICON_CACHE_BYTES
    favicon_cache_unit: str | None = None
    traffic_history_seconds: int = DEFAULT_TRAFFIC_HISTORY_SECONDS
    include_shared_connections: bool = False
    connection_sort: str = 'default'
    connection_sort_ascending: bool = False
    connection_grouping: str = 'flat'
    firewall_rule_sort: str = 'default'
    firewall_rule_priority_filter: str = 'all'
    show_connection_log: bool = False
    connection_log_search: str = ''
    connection_log_position: LogScrollPosition | None = None
    map_hint_dismissed: bool = False
    dismissed_reviews: tuple[str, ...] = ()
    removal_history_filters: RemovalHistoryFilters = field(default_factory=RemovalHistoryFilters)
    removal_history_expanded: tuple[str, ...] = ()
    removal_history_selected_collapsed: tuple[str, ...] = ()
    removal_history_selected: dict[str, tuple[str, ...]] = field(default_factory=dict)
    removal_history_selected_only: bool = False
    removal_history_all_scroll: float = 0.0
    removal_history_selected_scroll: float = 0.0
    removal_history_all_sort: str = 'newest'
    removal_history_selected_sort: str = 'newest'
    removal_history_view_undo: dict[str, object] | None = None
    removal_history_view_redo: bool = False

    @property
    def favicon_cache_display_unit(self):
        if self.favicon_cache_unit is not None:
            return self.favicon_cache_unit
        return 'MB' if self.favicon_cache_bytes >= 1_000_000 else 'kB'


def settings_path():
    root = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    return root / 'gtksnitch' / 'location.json'


def load_origin():
    try:
        data = json.loads(settings_path().read_text(encoding='utf-8'))
        lat, lon = float(data['latitude']), float(data['longitude'])
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            return Place('Your location', '', lat, lon)
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


def save_origin(origin):
    write_settings(settings_path(), {'latitude': origin.lat, 'longitude': origin.lon})


def write_settings(target, data):
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=target.parent) as directory:
        saved = Path(directory) / target.name
        saved.write_text(json.dumps(data), encoding='utf-8')
        saved.chmod(0o600)
        os.replace(saved, target)


def clear_origin():
    settings_path().unlink(missing_ok=True)


def workspace_path():
    return settings_path().with_name('workspace.json')


def ask_prompt_choices_path():
    return settings_path().with_name('ask-prompts.json')


def load_ask_prompt_state():
    try:
        data = json.loads(ask_prompt_choices_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}, {}, {}
    if not isinstance(data, dict):
        return {}, {}, {}
    if 'choices' in data or 'before_reset' in data or 'redo' in data:
        return (
            parse_ask_prompt_choices(data.get('choices')),
            parse_ask_prompt_choices(data.get('before_reset')),
            parse_ask_prompt_choices(data.get('redo')),
        )
    # Older versions stored the choices directly by rule ID.
    return parse_ask_prompt_choices(data), {}, {}


def parse_ask_prompt_choices(choices):
    if not isinstance(choices, dict):
        return {}
    return {
        rule_id: tuple(choice) for rule_id, choice in choices.items()
        if re.fullmatch(r'[0-9a-f]{32}', rule_id) and isinstance(choice, list) and len(choice) == 2
        and choice[0] in ('once', *ASK_ANSWER_DURATIONS)
        and isinstance(choice[1], str) and choice[1] in PROMPT_SCOPE_LABELS
    }


def save_ask_prompt_state(choices, before_reset, redo):
    write_settings(ask_prompt_choices_path(), {'choices': choices, 'before_reset': before_reset, 'redo': redo})


def clear_ask_prompt_choices():
    ask_prompt_choices_path().unlink(missing_ok=True)


def app_hash_replacement_choices_path():
    return settings_path().with_name('app-hash-replacement-choices.json')


def load_app_hash_replacement_choices():
    return load_app_hash_replacement_state()[0]


def load_app_hash_replacement_state():
    try:
        data = json.loads(app_hash_replacement_choices_path().read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError):
        return set(), set(), set()
    if isinstance(data, dict):
        return tuple(parse_app_hash_choices(data.get(key)) for key in ('choices', 'before_reset', 'redo'))
    return parse_app_hash_choices(data), set(), set()


def parse_app_hash_choices(values):
    if not isinstance(values, list):
        return set()
    return {identifier for identifier in values if isinstance(identifier, str) and valid_app_identity(identifier)}


def write_app_hash_replacement_state(target, choices, before_reset, redo):
    write_settings(target, {'choices': sorted(choices), 'before_reset': sorted(before_reset), 'redo': sorted(redo)})


@contextmanager
def app_hash_choice_transaction():
    target = app_hash_replacement_choices_path()
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with target.with_suffix('.lock').open('a') as lock:
        flock(lock, LOCK_EX)
        yield target


def remember_app_hash_replacement_choice(identifier, revoke):
    with app_hash_choice_transaction() as target:
        choices, before_reset, redo = load_app_hash_replacement_state()
        if (identifier in choices) == revoke and identifier not in before_reset and identifier not in redo:
            return
        if revoke:
            choices.add(identifier)
        else:
            choices.discard(identifier)
        before_reset.discard(identifier)
        redo.discard(identifier)
        write_app_hash_replacement_state(target, choices, before_reset, redo)


def reset_all_app_hash_replacement_choices():
    with app_hash_choice_transaction() as target:
        choices, _before_reset, _redo = load_app_hash_replacement_state()
        if choices:
            write_app_hash_replacement_state(target, set(), choices, set())


def undo_app_hash_replacement_choices_reset():
    with app_hash_choice_transaction() as target:
        choices, before_reset, _redo = load_app_hash_replacement_state()
        if before_reset:
            write_app_hash_replacement_state(target, choices | before_reset, set(), before_reset - choices)


def redo_app_hash_replacement_choices_reset():
    with app_hash_choice_transaction() as target:
        choices, _before_reset, redo = load_app_hash_replacement_state()
        if redo:
            removed = choices & redo
            write_app_hash_replacement_state(target, choices - removed, removed, set())


def clear_app_hash_replacement_choices():
    if app_hash_replacement_choices_path().exists():
        with app_hash_choice_transaction() as target:
            target.unlink(missing_ok=True)


def read_map_view(view):
    if isinstance(view, list) and len(view) == 3 and all(type(value) in (int, float) for value in view):
        lon, lat, zoom = view
        if -180 <= lon <= 180 and -90 <= lat <= 90 and .05 <= zoom <= 96:
            return float(lon), float(lat), float(zoom)


def read_removal_ids(values):
    if not isinstance(values, list):
        return ()
    return tuple(sorted({key for key in values if isinstance(key, str) and re.fullmatch(r'[0-9a-f]{32}', key)}))


def read_removal_history_view(data):
    selected_only = data.get('removal_history_selected_only') is True
    legacy_scroll_key = 'removal_history_selected_scroll' if selected_only else 'removal_history_all_scroll'
    legacy_sort_key = 'removal_history_selected_sort' if selected_only else 'removal_history_all_sort'

    def read_scroll(key):
        value = data.get(key, data.get('removal_history_scroll') if key == legacy_scroll_key else 0.0)
        return value if type(value) in (int, float) and 0 <= value < 2**31 else 0.0

    def read_sort(key):
        value = data.get(key, data.get('removal_history_sort') if key == legacy_sort_key else None)
        return value if isinstance(value, str) and value in REMOVAL_HISTORY_SORTS else 'newest'

    return dict(
        removal_history_filters=RemovalHistoryFilters.from_record(data.get('removal_history_filters')),
        removal_history_expanded=read_removal_ids(data.get('removal_history_expanded')),
        removal_history_selected_collapsed=read_removal_ids(data.get('removal_history_selected_collapsed')),
        removal_history_selected_only=selected_only,
        removal_history_all_scroll=read_scroll('removal_history_all_scroll'),
        removal_history_selected_scroll=read_scroll('removal_history_selected_scroll'),
        removal_history_all_sort=read_sort('removal_history_all_sort'),
        removal_history_selected_sort=read_sort('removal_history_selected_sort'),
    )


def load_workspace():
    try:
        data = json.loads(workspace_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return WorkspacePreferences()
    if not isinstance(data, dict):
        return WorkspacePreferences()
    stored_filters = data.get('filters')
    filters = ConnectionFilters()
    if isinstance(stored_filters, dict):
        values = {}
        for item in fields(ConnectionFilters):
            value = stored_filters.get(item.name)
            if item.name not in ('hidden', 'map_locations') and isinstance(value, str) and '\x00' not in value:
                values[item.name] = value
        hidden = stored_filters.get('hidden')
        if isinstance(hidden, list):
            values['hidden'] = frozenset(value for value in hidden if isinstance(value, str))
        locations = stored_filters.get('map_locations')
        if isinstance(locations, list):
            values['map_locations'] = frozenset(
                tuple(value) for value in locations
                if isinstance(value, list) and len(value) == 2
                and all(isinstance(part, str) and '\x00' not in part for part in value) and any(value)
            )
        filters = ConnectionFilters(**values)
    sizes = data.get('panel_sizes')
    panel_sizes = {name: size for name, size in sizes.items() if type(size) is int and size > 0
                   } if isinstance(sizes, dict) else {}
    visibility = data.get('panel_visibility')
    panel_visibility = {name: value for name, value in visibility.items() if type(value) is bool
                        } if isinstance(visibility, dict) else {}
    size = data.get('window_size')
    window_size = None
    if isinstance(size, list) and len(size) == 2 and all(type(value) is int and 0 < value < 2**31 for value in size):
        window_size = size[0], size[1]
    map_view = read_map_view(data.get('map_view'))
    process_search = data.get('process_search')
    if not isinstance(process_search, str) or '\x00' in process_search:
        process_search = ''
    connection_log_search = data.get('connection_log_search')
    if not isinstance(connection_log_search, str) or '\x00' in connection_log_search:
        connection_log_search = ''
    appearance = data.get('appearance')
    favicon_cache_bytes = data.get('favicon_cache_bytes')
    if not valid_favicon_cache_limit(favicon_cache_bytes):
        favicon_cache_bytes = DEFAULT_FAVICON_CACHE_BYTES
    favicon_cache_unit = data.get('favicon_cache_unit')
    traffic_history_seconds = data.get('traffic_history_seconds')
    if not valid_traffic_history_retention(traffic_history_seconds):
        traffic_history_seconds = DEFAULT_TRAFFIC_HISTORY_SECONDS
    connection_sort = data.get('connection_sort')
    if not isinstance(connection_sort, str) or connection_sort not in CONNECTION_SORTS:
        connection_sort = 'default'
    firewall_rule_sort = data.get('firewall_rule_sort')
    if not isinstance(firewall_rule_sort, str) or firewall_rule_sort not in FIREWALL_RULE_SORTS:
        firewall_rule_sort = 'default'
    priority_filter = data.get('firewall_rule_priority_filter')
    if not isinstance(priority_filter, str) or priority_filter not in FIREWALL_RULE_PRIORITY_FILTERS:
        priority_filter = 'all'
    grouping = data.get('connection_grouping')
    if not isinstance(grouping, str) or grouping not in CONNECTION_GROUPINGS:
        grouping = 'flat'
    dismissed = data.get('dismissed_reviews')
    selections = data.get('removal_history_selected')
    selected_removals = {
        batch: identifiers for batch, values in selections.items()
        if re.fullmatch(r'[0-9a-f]{32}', batch) and (identifiers := read_removal_ids(values))
    } if isinstance(selections, dict) else {}
    saved_undo = data.get('removal_history_view_undo')
    view_undo = read_removal_history_view(saved_undo) if isinstance(saved_undo, dict) else None
    if view_undo == read_removal_history_view({}):
        view_undo = None

    mode = data.get('connection_mode', 'alert' if data.get('connection_prompts') is True else 'default')
    if not isinstance(mode, str) or mode not in CONNECTION_MODES:
        mode = 'default'
    return WorkspacePreferences(
        filters=filters, panel_sizes=panel_sizes, panel_visibility=panel_visibility,
        window_size=window_size, maximized=data.get('maximized') is True,
        map_view=map_view, globe_view=read_map_view(data.get('globe_view')),
        use_globe=data.get('use_globe') is True, process_search=process_search,
        appearance=appearance if appearance in ('system', 'light', 'dark') else 'system',
        setup_completed=data.get('setup_completed', bool(data)) is True,
        fetch_favicons=data.get('fetch_favicons') is True,
        tray_traffic=data.get('tray_traffic') is True,
        control_center_shortcut=data.get('control_center_shortcut') is True,
        connection_mode=mode,
        prompt_defaults=PromptDefaults.from_record(data.get('prompt_defaults')),
        favicon_cache_bytes=favicon_cache_bytes,
        favicon_cache_unit=favicon_cache_unit if favicon_cache_unit in FAVICON_CACHE_UNITS else None,
        traffic_history_seconds=traffic_history_seconds,
        include_shared_connections=data.get('include_shared_connections') is True,
        connection_sort=connection_sort, connection_sort_ascending=data.get('connection_sort_ascending') is True,
        connection_grouping=grouping,
        firewall_rule_sort=firewall_rule_sort,
        firewall_rule_priority_filter=priority_filter,
        show_connection_log=data.get('show_connection_log') is True, connection_log_search=connection_log_search,
        connection_log_position=LogScrollPosition.from_record(data.get('connection_log_position')),
        map_hint_dismissed=data.get('map_hint_dismissed', map_view is not None) is True,
        dismissed_reviews=tuple(key for key in dismissed if isinstance(key, str)) if isinstance(dismissed, list) else (),
        removal_history_selected=selected_removals,
        removal_history_view_undo=view_undo,
        removal_history_view_redo=view_undo is None and data.get('removal_history_view_redo') is True,
        **read_removal_history_view(data),
    )


def save_workspace(workspace):
    data = asdict(workspace)
    data['filters']['hidden'] = sorted(workspace.filters.hidden)
    data['filters']['map_locations'] = sorted(workspace.filters.map_locations)
    data['removal_history_filters'] = workspace.removal_history_filters.to_record()
    if workspace.removal_history_view_undo is not None:
        undo_filters = workspace.removal_history_view_undo['removal_history_filters']
        data['removal_history_view_undo']['removal_history_filters'] = undo_filters.to_record()
    write_settings(workspace_path(), data)


def clear_workspace():
    workspace_path().unlink(missing_ok=True)
