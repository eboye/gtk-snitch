from collections import OrderedDict, deque
from dataclasses import asdict
import os
from threading import Lock
from time import time

from .firewall_activity import RuleMatcher
from .opensnitch_events import BLOCKING_ACTIONS, event_connection


class RuleNotifications:
    """Queue recent OpenSnitch verdicts that matched a local Notify rule."""

    def __init__(self):
        self.lock = Lock()
        self.pending = deque(maxlen=64)
        self.reported = OrderedDict()

    def record(self, events, rules):
        now = time()
        matcher = RuleMatcher(rules)
        uid = os.getuid()
        with self.lock:
            for event in events:
                if event.connection.user_id != uid or event.rule.action not in ('allow', *BLOCKING_ACTIONS):
                    continue
                row = event_connection(event, now)
                if row is None or row.last_seen < now - 30:
                    continue
                verdict = 'allowed' if event.rule.action == 'allow' else 'blocked'
                rule = max((rule for rule in matcher.matches(row, include_reported=True)
                            if rule.notify_on in ('both', verdict) and row.last_seen >= rule.created),
                           key=lambda rule: rule.notify_sound, default=None)
                if rule is None:
                    continue
                key = row.key, row.local_endpoint, event.unixnano, event.rule.action
                if key not in self.reported:
                    self.reported[key] = None
                    notice = {'rule_id': rule.id, 'connection': asdict(row)}
                    if rule.notify_sound:
                        notice['sound'] = True
                    self.pending.append(notice)
            while len(self.reported) > 4096:
                self.reported.popitem(last=False)

    def take(self):
        cutoff = time() - 30
        with self.lock:
            result = [notice for notice in self.pending if notice['connection']['last_seen'] >= cutoff]
            self.pending.clear()
        return result
