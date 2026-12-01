import re
from dataclasses import dataclass

CONNECTION_MODES = {
    'default': 'OpenSnitch Default',
    'alert': 'Alert',
    'silent-allow': 'Silent Allow',
    'silent-deny': 'Silent Deny',
}
SILENT_ACTIONS = {'silent-allow': 'allow', 'silent-deny': 'deny'}
SILENT_RULE_MODES = {(f'gtksnitch-{mode}', action): mode for mode, action in SILENT_ACTIONS.items()}

BOUND_RULE_DURATIONS = ('app-exit', 'logout')
ASK_ANSWER_DURATIONS = ('hour', 'day', 'always', *BOUND_RULE_DURATIONS)
PROMPT_DURATIONS = ('once', 'hour', 'day', 'always', 'five-minutes', *BOUND_RULE_DURATIONS)
PROMPT_DETAIL_LEVELS = {'compact': 'Compact', 'detailed': 'Detailed'}
PROMPT_SCOPE_LABELS = {
    'endpoint': 'This IP and port',
    'hostname': 'This hostname',
    'domain': 'This domain',
    'application': 'Any destination for this app',
}

MONITOR_RULE_ACTIONS = frozenset(('notify', 'hide'))
LOCAL_RULE_ACTIONS = ('ask', 'notify', 'hide')


@dataclass(frozen=True)
class PromptDefaults:
    detail: str = 'detailed'
    scope: str = 'endpoint'
    duration: str = 'once'
    profile: str = ''

    @classmethod
    def from_record(cls, record):
        if not isinstance(record, dict):
            return cls()
        detail, scope = record.get('detail'), record.get('scope')
        duration, profile = record.get('duration'), record.get('profile', '')
        valid_profile = isinstance(profile, str) and (profile in ('', 'active')
                                                      or re.fullmatch(r'[0-9a-f]{32}', profile))
        return cls(
            detail if isinstance(detail, str) and detail in PROMPT_DETAIL_LEVELS else 'detailed',
            scope if isinstance(scope, str) and scope in PROMPT_SCOPE_LABELS else 'endpoint',
            duration if valid_profile and duration in PROMPT_DURATIONS else 'once',
            profile if valid_profile else '',
        )

    @property
    def choice(self):
        return self.duration, self.scope

    def resolve_profile(self, profiles, active_profile):
        if not self.profile:
            return ''
        if profiles is None:
            return None
        selected = active_profile if self.profile == 'active' else self.profile
        return selected if not selected or selected in profiles else None


def prompt_durations(request):
    if (not request['executable'] or request.get('identity_warning')
            or request.get('hostname_review') or request.get('managed_once')):
        return ('once',)
    valid = ('once', *ASK_ANSWER_DURATIONS) if request.get('ask_rule_target') else PROMPT_DURATIONS
    return tuple(duration for duration in valid
                 if duration not in BOUND_RULE_DURATIONS or duration in request.get('lifetimes', ()))
