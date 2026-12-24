import os
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from ipaddress import ip_address
from math import ceil
from pathlib import Path
from threading import Event, Lock
from time import monotonic
from uuid import uuid4

from .connection_modes import (
    ASK_ANSWER_DURATIONS,
    BOUND_RULE_DURATIONS,
    CONNECTION_MODES,
    PROMPT_DURATIONS,
    SILENT_ACTIONS,
)
from .firewall import Rule
from .hostnames import normalized_host
from .processes import read_link, socket_unit
from .rule_lifetime import SessionCheckError, process_anchor, session_anchor

PROMPT_SECONDS = 20
UI_LEASE_SECONDS = 3
MAX_PENDING_PROMPTS = 4


def process_stat(folder, uid):
    if folder.stat().st_uid != uid:
        raise PermissionError
    # comm is parenthesized and can contain closing parentheses.
    comm, fields = (folder / 'stat').read_text(errors='replace').rsplit(')', 1)
    name = comm.partition('(')[2]
    fields = fields.split()
    return name if name.isprintable() else '', int(fields[1]), int(fields[19])


@dataclass(frozen=True)
class ConnectionPrompt:
    identifier: str
    executable: str
    address: str
    hostname: str
    protocol: str
    port: int
    pid: int
    desktop_id: str = ''
    parent_pid: int = 0
    parent_name: str = ''
    parent_executable: str = ''
    ask_rule_target: str = ''
    ask_rule_id: str = ''
    identity_warning: str = ''
    app_anchor: str = ''
    logout_anchor: str = ''
    hostname_candidates: tuple[str, ...] = ()
    hostname_review: bool = False

    @classmethod
    def from_report(cls, report, uid):
        if report.user_id != uid or not 1 <= report.dst_port <= 65535:
            return None
        protocol = report.protocol.lower().removesuffix('6')
        if protocol not in ('tcp', 'udp'):
            return None
        try:
            address = ip_address(report.dst_ip)
        except ValueError:
            return None
        if address.is_unspecified or getattr(address, 'scope_id', None):
            return None
        path = report.process_path
        if not path.startswith('/') or len(path) > 4096 or not path.isprintable() or path.endswith(' (deleted)'):
            path = ''
        host = report.dst_host if len(report.dst_host) <= 253 and report.dst_host.isprintable() else ''
        return cls(uuid4().hex, path, str(address), host, protocol, report.dst_port, report.process_id)

    def with_process_context(self, uid, proc=Path('/proc')):
        if not self.pid or not self.executable:
            return self
        process = proc / str(self.pid)
        try:
            _, ppid, started = process_stat(process, uid)
            if read_link(process / 'exe') != self.executable:
                return self
        except (OSError, ValueError, IndexError):
            return self
        desktop_id = ''
        try:
            cgroups = (process / 'cgroup').read_text(errors='replace').splitlines()
            desktop_id = next((unit for line in cgroups if (unit := socket_unit(line.split(':', 2)[-1]))
                               and len(unit) <= 255 and unit.isprintable()), '')
        except OSError:
            pass
        details = replace(self, desktop_id=desktop_id)
        try:
            if ppid > 1 and ppid != self.pid:
                parent = proc / str(ppid)
                name, _, parent_started = process_stat(parent, uid)
                executable = read_link(parent / 'exe')
                if not executable.startswith('/') or not executable.isprintable():
                    executable = ''
                if (name or executable) and process_stat(parent, uid)[2] == parent_started:
                    details = replace(details, parent_pid=ppid, parent_name=name, parent_executable=executable)
        except (OSError, ValueError, IndexError):
            pass
        try:
            if process_stat(process, uid)[1:] == (ppid, started) and read_link(process / 'exe') == self.executable:
                return details
        except (OSError, ValueError, IndexError):
            pass
        return self

    def available_scopes(self):
        scopes = {'endpoint': self.address}
        if self.executable:
            if not (self.hostname_candidates or self.hostname_review) and (hostname := normalized_host(self.hostname)):
                scopes['hostname'] = hostname
                try:
                    from .connection_groups import registrable_domain
                except (ImportError, ValueError):
                    # The host helper may run without the optional Soup introspection library.
                    pass
                else:
                    if domain := registrable_domain(hostname):
                        scopes['domain'] = domain
            scopes['application'] = self.executable
        return scopes

    def needs_hostname_review(self, rule):
        if rule.action != 'allow' or not (rule.hostname or rule.domain):
            return False
        if self.port == 53:
            # The daemon can report the question name. Only a DNS-specific allowance should match it.
            return rule.port != 53 or bool(rule.port_end)
        # OpenSnitch supplies a name without evidence that this connection used it.
        return True

    def rule(self, action, duration='always', scope='endpoint'):
        anchor = {'app-exit': self.app_anchor, 'logout': self.logout_anchor}.get(duration, '')
        if scope == 'endpoint':
            return Rule('opensnitch', action, duration, executable=self.executable, address=self.address,
                        protocol=self.protocol, port=self.port, lifetime_anchor=anchor)
        target = self.available_scopes().get(scope)
        if not target:
            raise ValueError('That scope is unavailable for this connection.')
        fields = {scope: target} if scope in ('hostname', 'domain') else {}
        # OpenSnitch can put the DNS question in dst_host for port-53 traffic.
        if fields and self.port == 53:
            fields.update(protocol=self.protocol, port=self.port)
        return Rule('opensnitch', action, duration, executable=self.executable, lifetime_anchor=anchor, **fields)


@dataclass
class PendingPrompt:
    request: ConnectionPrompt
    deadline: float
    active: Callable[[], bool]
    ready: Event = field(default_factory=Event)
    action: str | None = None
    choice: str | None = None
    answering: bool = False

    def is_live(self, now):
        return not self.ready.is_set() and now < self.deadline and self.active()

    def finish(self):
        # Saving a rule can wait for another firewall change. Its outcome must not replace the user's choice.
        if self.action is None and self.choice is not None and self.active():
            self.action = self.choice
        self.ready.set()


class ConnectionPrompts:
    """Bounded live decisions while the desktop app is polling."""

    def __init__(self, *, capacity=MAX_PENDING_PROMPTS, hostname_reports=None):
        self.lock = Lock()
        self.capacity = capacity
        self.pending = {}
        self.lease_until = 0
        self.mode = 'default'
        self.hostname_reports = hostname_reports

    def assess_hostname(self, prompt):
        return self.hostname_reports.assess(prompt) if self.hostname_reports is not None else prompt

    def poll(self, mode='alert'):
        requests = self.poll_all(mode)
        return requests[0] if requests else None

    def poll_all(self, mode='alert'):
        if mode not in CONNECTION_MODES:
            raise ValueError('Choose an OpenSnitch mode.')
        with self.lock:
            now = monotonic()
            if mode != self.mode or now >= self.lease_until:
                for prompt in self.pending.values():
                    prompt.finish()
                self.pending.clear()
            else:
                self.remove_inactive(now)
            self.mode = mode
            self.lease_until = now + UI_LEASE_SECONDS if mode != 'default' else 0
            requests = []
            for prompt in self.pending.values():
                prompt.request = self.assess_hostname(prompt.request)
                requests.append((prompt.request, ceil(prompt.deadline - now)))
        result = []
        for request, seconds in requests:
            details = asdict(request)
            lifetimes = [duration for duration, field in zip(BOUND_RULE_DURATIONS, ('app_anchor', 'logout_anchor'))
                         if details.pop(field)]
            result.append({**details, 'seconds_left': seconds, 'scopes': request.available_scopes(),
                           'lifetimes': lifetimes})
        return result

    def remove_inactive(self, now):
        for identifier, prompt in tuple(self.pending.items()):
            if not prompt.is_live(now):
                self.pending.pop(identifier)
                prompt.finish()

    def stop(self):
        self.poll_all('default')

    def has_capacity(self, request):
        if len(self.pending) >= self.capacity:
            return False
        # One busy application must leave a slot for the others.
        held = sum(prompt.request.executable == request.executable for prompt in self.pending.values())
        return held < max(1, self.capacity - 1)

    def answer_covered(self, matches, action):
        """Apply a newly saved rule to the waiting requests it already covers."""
        with self.lock:
            now = monotonic()
            for prompt in self.pending.values():
                request = prompt.request = self.assess_hostname(prompt.request)
                if (prompt.answering or not prompt.is_live(now) or request.identity_warning or request.hostname_review
                        or not matches(request)):
                    continue
                prompt.action = action
                prompt.ready.set()

    def silent_action(self):
        with self.lock:
            if monotonic() < self.lease_until:
                return SILENT_ACTIONS.get(self.mode)

    def accepts_ask(self):
        with self.lock:
            return monotonic() < self.lease_until

    def ask(self, request, active, timeout):
        deadline = monotonic() + min(timeout, PROMPT_SECONDS)
        with self.lock:
            now = monotonic()
            forced_prompt = bool(request.ask_rule_target or request.identity_warning or request.hostname_review)
            if (self.mode != 'alert' and not forced_prompt) or now >= min(self.lease_until, deadline):
                return None
            self.remove_inactive(now)
            identifier = request.identifier
            if not self.has_capacity(request) or identifier in self.pending:
                return None
        uid = os.getuid()
        request = request.with_process_context(uid)
        if request.executable and not (request.identity_warning or request.hostname_review):
            try:
                logout_anchor = session_anchor(uid)
            except SessionCheckError:
                logout_anchor = ''
            request = replace(request, app_anchor=process_anchor(request.pid, request.executable, uid),
                              logout_anchor=logout_anchor)
        with self.lock:
            now = monotonic()
            self.remove_inactive(now)
            if (now >= min(self.lease_until, deadline) or not self.has_capacity(request)
                    or identifier in self.pending or self.mode != 'alert' and not forced_prompt):
                return None
            prompt = PendingPrompt(request, deadline, active)
            self.pending[identifier] = prompt
        try:
            while active() and not prompt.ready.is_set():
                with self.lock:
                    remaining = min(prompt.deadline, self.lease_until) - monotonic()
                if remaining <= 0:
                    break
                prompt.ready.wait(min(remaining, .25))
        finally:
            with self.lock:
                if self.pending.get(identifier) is prompt:
                    self.pending.pop(identifier)
                prompt.finish()
                action = prompt.action
        return action

    def answer(self, identifier, action, duration, save_rule, *, scope='endpoint', profile='', save_ask_answer=None):
        if (action not in ('allow', 'deny', 'default') or duration not in PROMPT_DURATIONS
                or (action == 'default' and duration != 'once')):
            raise ValueError('Choose a connection decision.')
        save = duration != 'once'
        if not save and scope != 'endpoint':
            raise ValueError('A one-time decision applies to the current connection.')
        if not save and profile:
            raise ValueError('A one-time decision is not saved in a profile.')
        with self.lock:
            now = monotonic()
            prompt = self.pending.get(identifier)
            if prompt is None or prompt.answering or now >= self.lease_until or not prompt.is_live(now):
                return 'expired'
            prompt.request = self.assess_hostname(prompt.request)
            request = prompt.request
            from_ask = bool(request.ask_rule_target)
            if save and prompt.request.identity_warning:
                raise ValueError('Choose Once when the application needs verification.')
            if save and request.hostname_review:
                raise ValueError('Choose Once when the reported name needs review.')
            if save and from_ask and (duration not in ASK_ANSWER_DURATIONS or save_ask_answer is None):
                raise ValueError('Choose an available duration for this Ask prompt.')
            if from_ask and profile:
                raise ValueError('A saved answer uses the matched Ask rule’s profile.')
            if save and not prompt.request.executable:
                raise ValueError('A timed or permanent decision needs an executable path.')
            prompt.answering = True
            prompt.choice = action
        try:
            if save:
                rule = request.rule(action, duration, scope)
                if from_ask:
                    save_ask_answer(request, rule)
                else:
                    save_rule(replace(rule, profile=profile) if profile else rule)
            with self.lock:
                now = monotonic()
                if prompt.action == action:
                    return 'answered'
                if (self.pending.get(identifier) is not prompt or now >= self.lease_until or not prompt.is_live(now)):
                    return 'saved' if save else 'expired'
                prompt.action = action
                prompt.ready.set()
                return 'answered'
        finally:
            with self.lock:
                prompt.answering = False
                prompt.choice = None
