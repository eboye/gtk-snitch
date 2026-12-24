"""Local OpenSnitch rule-control endpoint, compatible with protocol.UI."""

import json
import os
import re
import socket
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from itertools import count
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Lock, Thread
from time import monotonic

from .arch_package import approved_running_arch, approved_running_arch_helper
from .blocklist_entries import BlocklistUsage
from .connection_prompts import (
    MAX_PENDING_PROMPTS,
    PROMPT_SECONDS,
    ConnectionPrompt,
    ConnectionPrompts,
)
from .executable_identity import matches_running_executable
from .firewall import SECONDS, FirewallError, blocklist_directory, opensnitch_rule_name
from .flatpak_publisher import approved_running_flatpak
from .live import inet_socket_identity
from .opensnitch_events import (
    BLOCKING_ACTIONS,
    BlockedAttempts,
    RecentConnectionEvents,
    silently_allowed_connection,
)
from .rule_evidence import RuleUsage
from .rule_lifetime import process_anchor, watch_process
from .service_attribution import ObservedDestinations, RecentHostnameReports
from .stable_app_identity import approved_running_app

GUARDED_REVIEW_REPLY_MARGIN = 0.25
HOSTNAME_DISMISSAL_SECONDS = 8
MAX_HOSTNAME_DISMISSALS = 256


def verify_identity(identity, prompt, uid, *, delegated=False, verification_budget=None):
    if identity.flatpak_publisher:
        verified = approved_running_flatpak(identity.app_identity, prompt.executable, prompt.pid, uid,
                                           allow_helpers=identity.flatpak_helpers, reference=identity.executable,
                                           verification_budget=verification_budget)
        warning = f'The running executable could not be verified against the trusted Flatpak publisher for {identity.app_identity}.'
    elif identity.arch_package:
        if delegated and identity.arch_helpers:
            verified = approved_running_arch_helper(identity.app_identity, identity.executable,
                                                   prompt.executable, prompt.pid, uid,
                                                   verification_budget=verification_budget)
            warning = f'The helper or its registered systemd unit could not be verified for {identity.app_identity}.'
        else:
            verified = approved_running_arch(identity.app_identity, prompt.executable, prompt.pid, uid,
                                             verification_budget=verification_budget)
            warning = f'The running executable could not be verified against the installed Arch package for {identity.app_identity}.'
    elif identity.app_identity:
        verified = approved_running_app(identity.app_identity, prompt.executable, prompt.pid, uid,
                                        verification_budget=verification_budget)
        warning = f'The running executable could not be verified for managed app {identity.app_identity}.'
    else:
        verified = matches_running_executable(identity.executable, identity.executable_sha256, prompt.pid, uid,
                                              verification_budget=verification_budget)
        warning = 'The running executable could not be verified against the saved SHA-256 fingerprint.'
    return verified, warning


def guarded_review_budget(remaining):
    return None if remaining is None else max(0, remaining - GUARDED_REVIEW_REPLY_MARGIN)


def verify_registered_helper(identity, prompt, report, uid, *, time_remaining):
    process_warning = 'The registered helper’s process instance could not be confirmed throughout verification.'
    timeout_warning = 'The registered helper could not be verified before OpenSnitch’s reply deadline.'
    def budget():
        return guarded_review_budget(time_remaining())

    if budget() == 0:
        return False, timeout_warning, False
    with watch_process(prompt.pid) as alive:
        if alive is None or not alive():
            return False, process_warning, False
        anchor = process_anchor(prompt.pid, prompt.executable, uid)
        if not anchor:
            return False, process_warning, False

        endpoints = (prompt.protocol, (report.src_ip, report.src_port), (report.dst_ip, report.dst_port))
        timeout = budget()
        if timeout == 0:
            return False, timeout_warning, False
        before = inet_socket_identity(*endpoints, prompt.pid, uid, timeout=timeout)
        if budget() == 0:
            return False, timeout_warning, False
        verified, warning = verify_identity(identity, prompt, uid, delegated=True, verification_budget=budget)
        timeout = budget()
        if timeout == 0:
            return False, timeout_warning, False
        if not verified:
            return False, warning, False
        after = inet_socket_identity(*endpoints, prompt.pid, uid, timeout=timeout) if before is not None else None
        if process_anchor(prompt.pid, prompt.executable, uid) != anchor or not alive():
            return False, process_warning, False
        if budget() == 0:
            return False, timeout_warning, False
        if before is None or after != before:
            return False, f'The same {prompt.protocol.upper()} socket could not be confirmed throughout helper verification.', True
        return True, '', False


def protocol_messages():
    from google.protobuf import descriptor_pb2 as pb
    from google.protobuf import descriptor_pool, message_factory

    # Wire fields used by GTKSnitch. Unknown daemon fields are ignored or echoed.
    schema = pb.FileDescriptorProto(name='gtksnitch_opensnitch.proto', package='protocol', syntax='proto3')
    types = {'s': pb.FieldDescriptorProto.TYPE_STRING, 'i': pb.FieldDescriptorProto.TYPE_UINT64,
             't': pb.FieldDescriptorProto.TYPE_INT64,
             'b': pb.FieldDescriptorProto.TYPE_BOOL, 'm': pb.FieldDescriptorProto.TYPE_MESSAGE}
    definitions = {
        'Ping': ((1, 'id', 'i'), (2, 'stats', 'Statistics')),
        'Statistics': ((17, 'events', 'ConnectionEvent'),),
        'ConnectionEvent': ((2, 'connection', 'SocketReport'), (3, 'rule', 'Rule'), (4, 'unixnano', 't')),
        'SocketReport': ((1, 'protocol', 's'), (2, 'src_ip', 's'), (3, 'src_port', 'i'),
                         (4, 'dst_ip', 's'), (5, 'dst_host', 's'), (6, 'dst_port', 'i'), (7, 'user_id', 'i'),
                         (8, 'process_id', 'i'), (9, 'process_path', 's')),
        'ClientConfig': ((4, 'running', 'b'), (5, 'config', 's'), (7, 'rules', 'Rule')),
        'Operator': ((1, 'type', 's'), (2, 'operand', 's'), (3, 'data', 's'), (4, 'sensitive', 'b'),
                     (5, 'list', 'Operator')),
        'Rule': ((1, 'created', 't'), (2, 'name', 's'), (3, 'description', 's'), (4, 'enabled', 'b'),
                 (5, 'precedence', 'b'), (7, 'action', 's'), (8, 'duration', 's'), (9, 'operator', 'Operator')),
        'Notification': ((1, 'id', 'i'), (4, 'type', 'i'), (6, 'rules', 'Rule')),
        'Reply': ((1, 'id', 'i'), (2, 'code', 'i'), (3, 'data', 's')),
    }
    for name, fields in definitions.items():
        message = schema.message_type.add(name=name)
        for number, field, kind in fields:
            repeated = field in ('list', 'rules', 'events')
            definition = message.field.add(name=field, number=number, type=types.get(kind, types['m']),
                                           label=3 if repeated else 1)
            if kind not in types:
                definition.type_name = f'.protocol.{kind}'
    pool = descriptor_pool.DescriptorPool()
    pool.Add(schema)
    get_message_class = getattr(message_factory, 'GetMessageClass', None)
    if get_message_class is None:
        get_message_class = message_factory.MessageFactory(pool).GetPrototype
    return {name: get_message_class(pool.FindMessageTypeByName(f'protocol.{name}')) for name in definitions}


def port_range_regex(start, stop):
    patterns = []
    while start <= stop:
        width = 1
        digits = 0
        # Match the largest aligned decimal block that fits in the range.
        while start % (width * 10) == 0 and start + width * 10 - 1 <= stop:
            width *= 10
            digits += 1
        wildcard = f'[0-9]{{{digits}}}' if digits else ''
        patterns.append(f'{start // width}{wildcard}')
        start += width
    return '^(?:' + '|'.join(patterns) + ')$'


def port_regex_without_dns(rule):
    if not rule.port:
        return '|'.join(('^0$', port_range_regex(1, 52), port_range_regex(54, 65535)))
    ranges = ((rule.port, 52), (54, rule.port_end))
    return '|'.join(port_range_regex(start, end) for start, end in ranges if start <= end)


def rule_message(rule, messages, *, enabled=True, seconds=None):
    if rule.handled_locally:
        raise ValueError('This rule is handled by GTKSnitch.')
    operator = messages['Operator']
    operands = []
    if rule.executable:
        operands.append(operator(type='simple', operand='process.path', data=rule.executable, sensitive=True))
    addresses = rule.addresses
    if len(addresses) == 1:
        operands.append(operator(type='simple', operand='dest.ip', data=addresses[0], sensitive=True))
    elif addresses:
        pattern = '|'.join(map(re.escape, addresses))
        operands.append(operator(type='regexp', operand='dest.ip', data=f'^(?:{pattern})$'))
    if rule.blocklist:
        operands.append(operator(type='lists', operand='lists.domains', data=str(blocklist_directory(rule.blocklist))))
    if rule.hostname or rule.domain:
        hosts = (rule.hostname or rule.domain).split(',')
        host = hosts[0].replace('.', r'\.') if len(hosts) == 1 else '(?:' + '|'.join(map(re.escape, hosts)) + ')'
        anchor = '^' if rule.hostname else r'(^|\.)'
        operands.append(operator(type='regexp', operand='dest.host', data=rf'{anchor}{host}\.?$'))
    if rule.exclude_dns_questions:
        operands.append(operator(type='regexp', operand='dest.port', data=port_regex_without_dns(rule)))
    elif rule.port:
        if rule.port_end:
            operands.append(operator(type='regexp', operand='dest.port', data=port_range_regex(rule.port, rule.port_end)))
        else:
            operands.append(operator(type='simple', operand='dest.port', data=str(rule.port)))
    if rule.port:
        families = {':' in address for address in addresses}
        if len(families) == 1:
            operands.append(operator(type='simple', operand='protocol',
                                     data=rule.protocol + ('6' if True in families else '')))
        else:
            operands.append(operator(type='regexp', operand='protocol', data=f'^{rule.protocol}6?$'))
    match = operands[0] if len(operands) == 1 else operator(type='list', operand='list', list=operands)
    duration = 'always' if rule.duration == 'always' else f'{seconds if seconds is not None else SECONDS[rule.duration]}s'
    return messages['Rule'](
        name=opensnitch_rule_name(rule), description='Created by GTKSnitch', enabled=enabled, precedence=bool(rule.priority),
        action=rule.action, duration=duration,
        created=int(rule.created), operator=match,
    )


class OpenSnitch:
    daemon_rules = None
    restore_rules = None

    def __init__(self):
        import grpc

        runtime = Path(os.environ.get('XDG_RUNTIME_DIR', '/run/user/' + str(os.getuid())))
        info = runtime.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or not stat.S_ISDIR(info.st_mode):
            raise FirewallError('OpenSnitch needs a private desktop runtime directory.')
        self.socket = runtime / 'gtksnitch-opensnitch.sock'
        self.remove_stale_socket()
        self.grpc = grpc
        self.messages = protocol_messages()
        self.lock = Lock()
        self.ids = count(1)
        self.channel = None
        self.running = False
        self.default_action = ''
        self.pending = {}
        self.hostname_dismissals = {}
        self.hostname_reports = RecentHostnameReports(os.getuid())
        self.prompts = ConnectionPrompts(hostname_reports=self.hostname_reports)
        self.match_ask = None
        self.match_identity = None
        self.match_lifetime = None
        self.destinations = ObservedDestinations()
        self.blocked_attempts = BlockedAttempts()
        self.allowed_reviews = RecentConnectionEvents(silently_allowed_connection)
        state = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state') / 'gtksnitch'
        self.rule_usage = RuleUsage(path=state / 'rule-usage.json')
        self.blocklist_usage = BlocklistUsage(state / 'blocklist-usage.json')
        # Keep workers free for the daemon's notification stream and short RPCs.
        self.server = grpc.server(ThreadPoolExecutor(max_workers=MAX_PENDING_PROMPTS + 2), options=(
            ('grpc.max_receive_message_length', 8 * 1024 * 1024), ('grpc.so_reuseport', 0),
        ))
        unary = grpc.unary_unary_rpc_method_handler
        self.server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler('protocol.UI', {
            'Ping': unary(self.on_ping),
            'PostAlert': unary(self.echo_id),
            'Subscribe': unary(self.subscribe),
            'AskRule': unary(self.ask_rule),
            'Notifications': grpc.stream_stream_rpc_method_handler(self.notifications),
        }),))
        self.server.add_insecure_port(f'unix:{self.socket}')
        self.server.start()
        try:
            self.socket.chmod(0o600)
        except OSError:
            self.server.stop(0)
            raise

    def echo_id(self, request, _context):
        return self.messages['Ping'](id=self.messages['Ping'].FromString(request).id).SerializeToString()

    def on_ping(self, request, _context):
        ping = self.messages['Ping'].FromString(request)
        for event in ping.stats.events:
            self.hostname_reports.record(event.connection, timestamp=event.unixnano / 1_000_000_000 or None)
        self.destinations.record(event for event in ping.stats.events if event.rule.action not in BLOCKING_ACTIONS)
        self.blocked_attempts.record(ping.stats.events)
        self.allowed_reviews.record(ping.stats.events)
        self.rule_usage.record(ping.stats.events)
        if ping.stats.events and (notify := getattr(self, 'record_rule_notifications', None)):
            notify(ping.stats.events)
        if usage := getattr(self, 'blocklist_usage', None):
            usage.record(ping.stats.events)
        return self.messages['Ping'](id=ping.id).SerializeToString()

    def remove_stale_socket(self):
        try:
            info = self.socket.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid():
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(.25)
                try:
                    probe.connect(str(self.socket))
                except ConnectionRefusedError:
                    self.socket.unlink(missing_ok=True)
                    return
                except FileNotFoundError:
                    return
                except OSError:
                    pass
        raise FirewallError(f'The OpenSnitch socket is already in use at {self.socket}.')

    def subscribe(self, request, context):
        configuration = self.messages['ClientConfig'].FromString(request)
        with self.lock:
            if self.channel is not None:
                context.abort(self.grpc.StatusCode.ALREADY_EXISTS, 'GTKSnitch is already connected to a daemon.')
            self.running = configuration.running
            self.daemon_rules = frozenset(rule.name for rule in configuration.rules)
            try:
                self.default_action = json.loads(configuration.config).get('DefaultAction', '')
            except (ValueError, AttributeError):
                self.default_action = ''
        return request

    def ask_rule(self, request, context):
        def verification_budget():
            return guarded_review_budget(context.time_remaining())

        default_action = self.default_action
        ask = identity = lifetime = hostname_review = None
        socket_mismatch = False
        if self.available():
            report = self.messages['SocketReport'].FromString(request)
            uid = os.getuid()
            prompt = ConnectionPrompt.from_report(report, uid)
            if prompt:
                self.hostname_reports.record(report)
                prompt = self.hostname_reports.assess(prompt)
            try:
                match_identity = getattr(self, 'match_identity', None)
                if prompt and match_identity is not None:
                    try:
                        identity = match_identity(prompt, verification_budget=verification_budget)
                    except TimeoutError:
                        return self.one_time_verdict('gtksnitch-app-identity-lookup-timeout', 'deny')
                match_lifetime = getattr(self, 'match_lifetime', None)
                if prompt and match_lifetime is not None:
                    lifetime = match_lifetime(prompt)
                    if identity is not None and lifetime is not None:
                        # A temporary block narrows what a verified app may do.
                        if lifetime.action == 'deny' and lifetime.priority >= identity.priority:
                            identity = None
                        else:
                            lifetime = None
                if prompt and identity is None and lifetime is None and self.match_ask is not None and self.prompts.accepts_ask():
                    ask = self.match_ask(prompt)
            except FirewallError:
                return self.default_verdict(context, default_action)
            if identity is not None:
                delegated = (prompt.executable != identity.executable
                             and (identity.flatpak_helpers or identity.arch_helpers))
                if delegated:
                    verified, warning, socket_mismatch = verify_registered_helper(
                        identity, prompt, report, uid, time_remaining=context.time_remaining)
                elif verification_budget() == 0:
                    verified = False
                    warning = 'The application could not be verified before OpenSnitch’s reply deadline.'
                else:
                    verified, warning = verify_identity(identity, prompt, uid, verification_budget=verification_budget)
                if verified:
                    prompt = self.hostname_reports.assess(prompt)
                    if prompt.needs_hostname_review(identity):
                        prompt = replace(prompt, hostname_review=True)
                        hostname_review, identity = identity, None
                    elif verification_budget() != 0:
                        return self.one_time_verdict(f'gtksnitch-identity-{identity.id}', 'allow')
                else:
                    prompt = replace(prompt, identity_warning=warning)
            elif lifetime is not None:
                hostname_allow = lifetime.action == 'allow' and bool(lifetime.hostname or lifetime.domain)
                if hostname_allow:
                    prompt = self.hostname_reports.assess(prompt)
                if not prompt.needs_hostname_review(lifetime):
                    return self.one_time_verdict(f'gtksnitch-lifetime-{lifetime.id}', lifetime.action)
                prompt = replace(prompt, hostname_review=True)
                hostname_review = lifetime
            elif ask is not None:
                prompt = replace(prompt, ask_rule_target=ask.target, ask_rule_id=ask.id)
            elif report.user_id == uid and (action := self.prompts.silent_action()):
                return self.one_time_verdict(f'gtksnitch-silent-{action}', action)
            if prompt:
                remaining = context.time_remaining()
                dismissal_key = None
                lookup_timeout = guarded_review_budget(remaining)
                if hostname_review is not None and prompt.protocol == 'tcp' and lookup_timeout != 0:
                    dismissal_key = self.hostname_dismissal_key(prompt, report, hostname_review, uid,
                                                               timeout=lookup_timeout)
                    if dismissal_key is not None and (reply := self.recent_hostname_dismissal(dismissal_key)):
                        return reply
                    remaining = context.time_remaining()
                timeout = PROMPT_SECONDS if remaining is None else remaining
                if remaining is not None and (hostname_review is not None or identity is not None):
                    # The helper needs time to reply before the daemon uses its own timeout fallback.
                    timeout = guarded_review_budget(remaining)
                answer = self.prompts.ask(prompt, context.is_active, timeout)
                if answer in ('allow', 'deny'):
                    reply = rule_message(prompt.rule(answer), self.messages)
                    if identity is not None:
                        reply.name = f'gtksnitch-identity-override-{identity.id}'
                    else:
                        reply.name = f'gtksnitch-ask-{ask.id}' if ask else 'gtksnitch-connection-prompt'
                    reply.duration = 'once'
                    return reply.SerializeToString()
                if hostname_review is not None:
                    reason = 'hostname' if prompt.hostname_candidates else 'unverified-hostname'
                    if prompt.port == 53:
                        reason = 'dns-question'
                    reply = self.one_time_verdict(f'gtksnitch-{reason}-review-{hostname_review.id}', 'deny')
                    if answer == 'default' and dismissal_key is not None:
                        self.remember_hostname_dismissal(dismissal_key, reply)
                    return reply
        if identity is not None:
            reason = 'socket-mismatch' if socket_mismatch else 'mismatch'
            return self.one_time_verdict(f'gtksnitch-identity-{reason}-{identity.id}', 'deny')
        return self.default_verdict(context, default_action, ask)

    @staticmethod
    def hostname_dismissal_key(prompt, report, rule, uid, *, timeout):
        local = report.src_ip, report.src_port
        peer = report.dst_ip, report.dst_port
        if identity := inet_socket_identity('tcp', local, peer, prompt.pid, uid, timeout=timeout):
            return uid, prompt.pid, prompt.executable, local, peer, identity, rule.id, rule.modified_at
        return None

    def recent_hostname_dismissal(self, key):
        with self.lock:
            if record := self.hostname_dismissals.get(key):
                deadline, reply = record
                if monotonic() < deadline:
                    return reply
                del self.hostname_dismissals[key]
        return None

    def remember_hostname_dismissal(self, key, reply):
        with self.lock:
            self.hostname_dismissals[key] = monotonic() + HOSTNAME_DISMISSAL_SECONDS, reply
            if len(self.hostname_dismissals) > MAX_HOSTNAME_DISMISSALS:
                del self.hostname_dismissals[next(iter(self.hostname_dismissals))]

    def default_verdict(self, context, default_action, ask=None):
        if default_action not in ('allow', 'deny', 'reject'):
            context.abort(self.grpc.StatusCode.UNAVAILABLE, 'Use the daemon default.')
        name = f'gtksnitch-ask-default-{ask.id}' if ask else 'gtksnitch-daemon-default'
        return self.one_time_verdict(name, default_action)

    def one_time_verdict(self, name, action):
        operator = self.messages['Operator'](type='simple', operand='true', data='true')
        return self.messages['Rule'](name=name, enabled=True, action=action,
                                     duration='once', operator=operator).SerializeToString()

    def notifications(self, replies, context):
        stream = Queue()
        first = next(replies, None)
        if first is None or self.messages['Reply'].FromString(first).id:
            context.abort(self.grpc.StatusCode.INVALID_ARGUMENT, 'Expected an OpenSnitch stream handshake.')
        with self.lock:
            if self.channel is not None:
                context.abort(self.grpc.StatusCode.ALREADY_EXISTS, 'Only one local daemon is supported.')
            self.channel = stream

        def read_replies():
            try:
                for raw in replies:
                    reply = self.messages['Reply'].FromString(raw)
                    with self.lock:
                        if (pending := self.pending.get(reply.id)) is not None:
                            response, ready = pending
                            response.append(reply)
                            ready.set()
            except self.grpc.RpcError:
                pass
            finally:
                stream.put(None)

        context.add_callback(lambda: stream.put(None))
        Thread(target=read_replies, name='opensnitch-replies', daemon=True).start()
        self.start_rule_restore()
        try:
            while context.is_active():
                try:
                    notification = stream.get(timeout=1)
                except Empty:
                    continue
                if notification is None:
                    break
                yield notification
        finally:
            self.prompts.stop()
            with self.lock:
                self.channel = None
                self.running = False
                for _response, ready in self.pending.values():
                    ready.set()

    def watch_connection(self, restore_rules):
        """Call restore_rules with the daemon's rule names whenever it connects."""
        self.restore_rules = restore_rules
        if self.daemon_rules is not None and self.available():
            self.start_rule_restore()

    def start_rule_restore(self):
        # Each change waits for a reply from the stream that is just opening.
        if self.restore_rules is not None:
            Thread(target=self.restore_rules, args=(self.daemon_rules,), name='opensnitch-timed-rules', daemon=True).start()

    def available(self):
        with self.lock:
            return self.channel is not None and self.running

    def change(self, rule, remove=False, *, enabled=True, seconds=None):
        self.send_rule(rule_message(rule, self.messages, enabled=enabled, seconds=seconds), remove)

    def remove_unlisted(self, listed):
        """Remove the daemon's GTKSnitch rules whose names are not listed."""
        with self.lock:
            unlisted = sorted(name for name in self.daemon_rules or ()
                              if name.startswith('gtksnitch-') and name not in listed)
        for name in unlisted:
            self.send_rule(self.messages['Rule'](name=name), True)

    def send_rule(self, native_rule, remove):
        with self.lock:
            if self.channel is None or not self.running:
                raise FirewallError('Connect the active OpenSnitch daemon to GTKSnitch first.')
            identifier = next(self.ids)
            ready = Event()
            response = []
            notification = self.messages['Notification'](id=identifier, type=9 if remove else 10, rules=[native_rule])
            self.pending[identifier] = response, ready
            self.channel.put(notification.SerializeToString())
        try:
            if not ready.wait(10) or not response:
                raise FirewallError('OpenSnitch did not acknowledge the change. Check its active rules.')
            if response[0].code:
                raise FirewallError(response[0].data or 'OpenSnitch rejected the rule.')
            with self.lock:
                names = self.daemon_rules or frozenset()
                self.daemon_rules = names - {native_rule.name} if remove else names | {native_rule.name}
        finally:
            with self.lock:
                self.pending.pop(identifier, None)

    def close(self):
        self.prompts.stop()
        self.server.stop(0).wait(2)
        self.rule_usage.flush()
        self.blocklist_usage.flush()
        self.socket.unlink(missing_ok=True)
