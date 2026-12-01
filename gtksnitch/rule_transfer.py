"""Portable selections of firewall rules for review and disabled import."""

import json
from collections import defaultdict
from dataclasses import asdict, replace
from time import time
from uuid import uuid4

TRANSFER_FORMAT = 'gtksnitch-selected-rules'
TRANSFER_VERSION = 1
TRANSFER_KEYS = {'format', 'version', 'profiles', 'rule_groups', 'rules'}


class RuleTransfer:
    def export_selected_rules(self, identifiers):
        from .firewall import FirewallError

        selection = _selected_rule_ids(identifiers)
        state = self.read_policy()
        selected = [rule for rule in state.rules
                    if not (rule.blocklist or rule.lifetime_anchor or rule.listener_unit) and rule.id in selection]
        if len(selected) != len(selection):
            raise FirewallError('One or more selected rules are no longer available to export.')
        return encode_selected_rules(state, selected, {rule.group for rule in selected if rule.group})

    def _decode_selected_rules(self, payload, *, allow_empty=False):
        from .firewall import MAX_BACKUP_BYTES

        if not isinstance(payload, str):
            raise TypeError('Choose a GTKSnitch selected rules file.')
        if len(payload.encode('utf-8')) > MAX_BACKUP_BYTES:
            raise ValueError('The selected rules file exceeds 16 MiB.')
        try:
            record = json.loads(payload)
        except (ValueError, RecursionError) as error:
            raise ValueError('Choose a valid GTKSnitch selected rules file.') from error
        if (not isinstance(record, dict) or record.keys() != TRANSFER_KEYS or record['format'] != TRANSFER_FORMAT
                or type(record['version']) is not int or record['version'] != TRANSFER_VERSION):
            raise ValueError('Choose a supported GTKSnitch selected rules file.')
        try:
            state = self.decode_policy({'enabled': True, 'rules': record['rules'], 'profiles': record['profiles'],
                                        'rule_groups': record['rule_groups']})
        except (TypeError, ValueError) as error:
            raise ValueError(f'The file contains invalid firewall rules or scope settings. {error}') from error
        if ((not allow_empty and not state.rules)
                or any(rule.blocklist or rule.lifetime_anchor or rule.listener_unit
                       or (rule.asn is not None and not rule.prefixes) for rule in state.rules)
                or len({group.name.casefold() for group in state.rule_groups.values()}) != len(state.rule_groups)):
            raise ValueError('The file contains no importable firewall rules or has invalid rule groups.')
        return state

    def preview_rule_import(self, payload):
        source = self._decode_selected_rules(payload)
        review, _ = _plan_rule_import(self.read_policy(), source, self.boot_id)
        return review

    def import_selected_rules(self, payload, identifiers):
        from .firewall import FirewallError

        source = self._decode_selected_rules(payload)
        identifiers = _selected_rule_ids(identifiers)
        selected = tuple(rule for rule in source.rules if rule.id in identifiers)
        if len(selected) != len(identifiers):
            raise ValueError('The file does not contain all selected rules.')
        with self.transaction():
            before = self.read_policy()
            review, after = _plan_rule_import(before, replace(source, rules=selected), self.boot_id)
            if any(not row['available'] for row in review):
                raise FirewallError('A selected rule expired or conflicts with the current policy. Please review the file again.')
            # Every new rule is disabled, so the active backend policy is unchanged.
            with self.stage_state(after):
                pass
        return len(selected)


def encode_selected_rules(state, rules, group_ids):
    from .firewall import MAX_BACKUP_BYTES, FirewallError

    if any(rule.verify_executable and not rule.executable_sha256 for rule in rules):
        raise FirewallError('A selected verified rule is missing its executable SHA-256.')
    profiles = {rule.profile: state.profiles[rule.profile] for rule in rules if rule.profile}
    groups = {key: asdict(state.rule_groups[key]) for key in sorted(group_ids)}
    payload = json.dumps({'format': TRANSFER_FORMAT, 'version': TRANSFER_VERSION, 'profiles': profiles,
                          'rule_groups': groups, 'rules': [rule.to_record() for rule in rules]}, indent=2) + '\n'
    if len(payload.encode('utf-8')) > MAX_BACKUP_BYTES:
        raise FirewallError('The selected rules file exceeds 16 MiB.')
    return payload


def _selected_rule_ids(identifiers):
    from .firewall import PROFILE_ID

    if (not isinstance(identifiers, (list, tuple)) or not identifiers
            or any(not isinstance(item, str) or not PROFILE_ID.fullmatch(item) for item in identifiers)):
        raise ValueError('Select at least one valid firewall rule.')
    selected = set(identifiers)
    if len(selected) != len(identifiers):
        raise ValueError('A selected firewall rule appears more than once.')
    return selected


def _scope_mapping(current, imported, name):
    by_name = {name(value).casefold(): identifier for identifier, value in current.items()}
    identifiers = {}
    additions = {}
    for identifier, value in imported.items():
        target = by_name.get(name(value).casefold())
        if target is None:
            target = uuid4().hex
            additions[target] = value
        identifiers[identifier] = target
    return identifiers, additions


def _plan_rule_import(before, source, boot):
    from .firewall import SHARED_RULE_LABEL, overlapping_scope

    profiles, new_profiles = _scope_mapping(before.profiles, source.profiles, lambda name: name)
    groups, new_groups = _scope_mapping(before.rule_groups, source.rule_groups, lambda group: group.name)
    profile_names = {**before.profiles, **new_profiles}
    group_settings = {**before.rule_groups, **new_groups}
    by_scope = defaultdict(list)
    for rule in before.rules:
        by_scope[rule.signature].append(rule)
    now = time()
    rows, additions = [], []
    for rule in source.rules:
        rule = rule.with_dns_question_guard()
        profile, group = profiles.get(rule.profile, ''), groups.get(rule.group, '')
        staged = replace(rule, profile=profile, group=group, disabled=True, boot=boot)
        reason = ''
        if rule.expires_at is not None and rule.expires_at <= now:
            reason = 'Expired'
        elif rule.duration == 'boot' and rule.boot != boot:
            reason = 'Belongs to a previous boot'
        elif any(overlapping_scope(staged, existing)
                 and (staged.backend != 'nftables' or staged.profile != existing.profile or staged.action == existing.action)
                 for existing in by_scope[staged.signature]):
            reason = 'Conflicts with another rule for this scope'
        else:
            saved = replace(staged, id=uuid4().hex)
            additions.append(saved)
            by_scope[saved.signature].append(saved)
        group_settings_row = group_settings.get(group)
        rows.append({'rule': rule.to_record(), 'profile': profile_names.get(profile, SHARED_RULE_LABEL),
                     'group': group_settings_row.name if group_settings_row else '',
                     'group_enabled': group_settings_row.enabled if group_settings_row else True,
                     'new_profile': profile in new_profiles, 'new_group': group in new_groups,
                     'available': not reason, 'reason': reason})
    included_profiles = {rule.profile: new_profiles[rule.profile] for rule in additions if rule.profile in new_profiles}
    included_groups = {rule.group: new_groups[rule.group] for rule in additions if rule.group in new_groups}
    return rows, replace(before, rules=(*before.rules, *additions), profiles={**before.profiles, **included_profiles},
                         rule_groups={**before.rule_groups, **included_groups})
