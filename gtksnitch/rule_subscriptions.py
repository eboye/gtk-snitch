import json
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from hashlib import sha256
from http.client import HTTPException
from time import time
from uuid import uuid4

from .reference_data import check_list_url, open_download
from .rule_transfer import _scope_mapping, _selected_rule_ids, encode_selected_rules

MAX_FEED_BYTES = 1024 * 1024
MAX_FEED_RULES = 256
MAX_TRACKED_RULES = 1024
RULE_ID = re.compile(r'[0-9a-f]{32}')
DIGEST = re.compile(r'[0-9a-f]{64}')


def subscription_url(url):
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError('Enter a valid HTTPS subscription URL.')
    return check_list_url(url)


def download_rule_group(url):
    try:
        with open_download(subscription_url(url)) as response:
            data = response.read(MAX_FEED_BYTES + 1)
    except HTTPException as error:
        raise OSError(f'Could not download the rule group. {error}') from error
    if len(data) > MAX_FEED_BYTES:
        raise ValueError('The rule group exceeds 1 MiB.')
    return data.decode('utf-8-sig')


@dataclass(frozen=True)
class RuleSubscription:
    url: str
    # Publisher rule ID maps to the local rule ID and approved source revision.
    approved: dict[str, tuple[str, str]] = field(default_factory=dict)


def decode_rule_subscriptions(records, groups):
    if not isinstance(records, dict):
        raise ValueError('Invalid rule subscriptions.')
    result = {}
    for group, record in records.items():
        if group not in groups or not isinstance(record, dict) or record.keys() != {'url', 'approved'}:
            raise ValueError('Invalid rule subscription.')
        approved = record['approved']
        if not isinstance(approved, dict) or len(approved) > MAX_TRACKED_RULES:
            raise ValueError('Invalid rule subscription history.')
        for identifier, entry in approved.items():
            if (not isinstance(identifier, str) or not RULE_ID.fullmatch(identifier)
                    or not isinstance(entry, (tuple, list)) or len(entry) != 2
                    or not isinstance(entry[0], str) or not RULE_ID.fullmatch(entry[0])
                    or not isinstance(entry[1], str) or not DIGEST.fullmatch(entry[1])):
                raise ValueError('Invalid rule subscription history.')
        if len({entry[0] for entry in approved.values()}) != len(approved):
            raise ValueError('Invalid rule subscription history.')
        result[group] = RuleSubscription(subscription_url(record['url']),
                                         {key: tuple(entry) for key, entry in approved.items()})
    return result


def fingerprint(record):
    return sha256(json.dumps(record, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()


def scope_conflict(rule, other):
    from .firewall import overlapping_scope

    return (overlapping_scope(rule, other)
            and (rule.backend != 'nftables' or rule.profile != other.profile or rule.action == other.action))


def revision_for(rule, profiles):
    record = rule.to_record()
    for key in ('id', 'group', 'disabled', 'modified_at'):
        record.pop(key, None)
    if rule.duration != 'boot':
        record.pop('boot')
    if rule.duration == 'always':
        record.pop('created')
    record['profile'] = profiles.get(rule.profile, '')
    return fingerprint(record)


class RuleSubscriptions:
    def export_rule_group(self, identifier):
        state = self.read_policy()
        if identifier not in state.rule_groups:
            raise ValueError('This rule group is unavailable.')
        rules = [rule for rule in state.rules if rule.group == identifier and not rule.lifetime_anchor]
        payload = encode_selected_rules(state, rules, (identifier,))
        if len(rules) > MAX_FEED_RULES or len(payload.encode('utf-8')) > MAX_FEED_BYTES:
            raise ValueError('A subscription feed can contain up to 256 rules and 1 MiB.')
        return payload

    def preview_rule_subscription(self, identifier, url, name, payload):
        review, _, _, _ = self._plan_subscription(self.read_policy(), identifier, url, name, payload)
        return review

    def apply_rule_subscription(self, identifier, url, name, payload, approvals, revision):
        from .firewall import FirewallError, RuleGroup

        if not isinstance(approvals, (list, tuple)):
            raise ValueError('Choose valid subscription changes.')
        selected = _selected_rule_ids(approvals) if approvals else set()
        with self.transaction():
            before = self.read_policy()
            review, operations, new_profiles, approved = self._plan_subscription(before, identifier, url, name, payload)
            if review['revision'] != revision:
                raise FirewallError('The feed or firewall policy changed. Check the subscription and review it again.')
            if not selected <= {row['id'] for row in review['changes'] if row['available']}:
                raise FirewallError('A selected change is no longer available. Check the subscription and review it again.')
            group = identifier or uuid4().hex
            groups = dict(before.rule_groups)
            groups.setdefault(group, RuleGroup(review['name']))
            rules = {rule.id: rule for rule in before.rules}
            updated = []
            for remote_id in sorted(selected):
                current, incoming, digest = operations[remote_id]
                if current is not None:
                    del rules[current.id]
                if incoming is None:
                    approved.pop(remote_id, None)
                    continue
                saved = replace(incoming, id=current.id if current else uuid4().hex, group=group)
                if current is not None:
                    saved = replace(saved, modified_at=time())
                updated.append(saved)
                approved[remote_id] = saved.id, digest
            if len(approved) > MAX_TRACKED_RULES:
                raise FirewallError('Review removed rules before accepting more rules from this subscription.')
            by_scope = defaultdict(list)
            for rule in rules.values():
                by_scope[rule.signature].append(rule)
            for rule in updated:
                if any(scope_conflict(rule, other) for other in by_scope[rule.signature]):
                    raise FirewallError('Selected subscription changes conflict with one another.')
                rules[rule.id] = rule
                by_scope[rule.signature].append(rule)
            profiles = {**before.profiles, **{rule.profile: new_profiles[rule.profile] for rule in updated
                                             if rule.profile in new_profiles}}
            after = replace(before, rules=tuple(rules.values()), rule_groups=groups, profiles=profiles,
                            rule_subscriptions={**before.rule_subscriptions, group: RuleSubscription(url, approved)})
            self.restore_policy(before, after)
        return group

    def stop_rule_subscription(self, identifier):
        with self.transaction():
            state = self.read_policy()
            if identifier not in state.rule_subscriptions:
                raise ValueError('This rule subscription is unavailable.')
            retained = {key: value for key, value in state.rule_subscriptions.items() if key != identifier}
            with self.stage_state(replace(state, rule_subscriptions=retained)):
                pass

    def _plan_subscription(self, before, identifier, url, name, payload):
        from .firewall import SHARED_RULE_LABEL, profile_name

        subscription_url(url)
        if not isinstance(identifier, str) or (identifier and identifier not in before.rule_subscriptions):
            raise ValueError('This rule subscription is unavailable.')
        if not isinstance(payload, str) or len(payload.encode('utf-8')) > MAX_FEED_BYTES:
            raise ValueError('Choose a valid rule group feed up to 1 MiB.')
        source = self._decode_selected_rules(payload, allow_empty=True)
        if len(source.rule_groups) != 1 or len(source.rules) > MAX_FEED_RULES:
            raise ValueError('A subscription feed must contain one group and up to 256 rules.')
        source_group, info = next(iter(source.rule_groups.items()))
        if any(rule.group != source_group for rule in source.rules):
            raise ValueError('Every rule in the feed must belong to the exported group.')
        if identifier:
            subscription = before.rule_subscriptions[identifier]
            if subscription.url != url:
                raise ValueError('The subscription URL changed. Open the group again.')
            name = before.rule_groups[identifier].name
        else:
            subscription = RuleSubscription(url)
            name = profile_name(name or info.name)
            if any(group.name.casefold() == name.casefold() for group in before.rule_groups.values()):
                raise ValueError('A rule group already has this name. Choose another local name.')
        approved = dict(subscription.approved)
        existing = {rule.id: rule for rule in before.rules if identifier and rule.group == identifier}
        by_scope = defaultdict(list)
        for rule in before.rules:
            by_scope[rule.signature].append(rule)
        profiles, new_profiles = _scope_mapping(before.profiles, source.profiles, lambda value: value)
        profile_names = {**before.profiles, **new_profiles}
        operations, changes = {}, []
        now = time()

        def add_change(remote_id, current, incoming, digest, change, reason=''):
            operations[remote_id] = current, incoming, digest
            changes.append({'id': remote_id, 'change': change, 'available': not reason, 'reason': reason,
                            'before': current.to_record() if current else None,
                            'after': incoming.to_record() if incoming else None,
                            'before_profile': profile_names.get(current.profile, SHARED_RULE_LABEL) if current else '',
                            'after_profile': profile_names.get(incoming.profile, SHARED_RULE_LABEL) if incoming else ''})

        for rule in source.rules:
            local_id, previous_digest = approved.get(rule.id, ('', ''))
            digest = revision_for(rule, source.profiles)
            if digest == previous_digest:
                continue
            current = existing.get(local_id)
            incoming = replace(rule.with_dns_question_guard(), profile=profiles.get(rule.profile, ''), group=identifier,
                               disabled=current.disabled if current else True, boot=self.boot_id)
            reason = ''
            if rule.expires_at is not None and rule.expires_at <= now:
                reason = 'Expired'
            elif rule.duration == 'boot' and rule.boot != self.boot_id:
                reason = 'Belongs to a different boot'
            elif any((current is None or other.id != current.id) and scope_conflict(incoming, other)
                     for other in by_scope[incoming.signature]):
                reason = 'Conflicts with an existing rule for this scope'
            add_change(rule.id, current, incoming, digest, 'updated' if current else 'new', reason)

        for remote_id in sorted(approved.keys() - {rule.id for rule in source.rules}):
            local_id, _ = approved[remote_id]
            add_change(remote_id, existing.get(local_id), None, '', 'removed')

        revision = fingerprint([before.to_record(), identifier, url, name, payload])
        return {'name': name, 'revision': revision, 'changes': changes}, operations, new_profiles, approved
