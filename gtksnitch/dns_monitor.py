"""Read-only access to systemd-resolved's local Varlink monitoring socket."""

import json
import socket
from collections import deque
from datetime import UTC, datetime
from threading import Lock, Thread
from time import monotonic

MONITOR_SOCKET = '/run/systemd/resolve/io.systemd.Resolve.Monitor'
MONITOR_LEASE_SECONDS = 10
MAX_RECENT_QUERIES = 100
MAX_FRAME_BYTES = 1024 * 1024
AUTHORIZATION_TIMEOUT = 60
INTERACTIVE_REQUIRED = 'io.systemd.InteractiveAuthenticationRequired'
RECORD_TYPES = {
    1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 13: 'HINFO', 15: 'MX',
    16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 39: 'DNAME', 43: 'DS',
    44: 'SSHFP', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 50: 'NSEC3', 52: 'TLSA',
    64: 'SVCB', 65: 'HTTPS', 255: 'ANY', 257: 'CAA',
}


class ResolverMonitorError(OSError):
    def __init__(self, name):
        self.name = name
        message = {
            INTERACTIVE_REQUIRED: 'Administrator authorization is required.',
            'io.systemd.PermissionDenied': 'Administrator authorization was denied.',
            'org.varlink.service.PermissionDenied': 'Administrator authorization was denied.',
            'org.varlink.service.MethodNotFound': 'This systemd-resolved version does not provide this information.',
            'org.varlink.service.InterfaceNotFound': 'This systemd-resolved version does not provide a monitoring interface.',
        }.get(name, f'systemd-resolved returned {name}.')
        super().__init__(message)


class ResolverMonitorConnection:
    def __init__(self, address):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.buffer = bytearray()
        self.socket.settimeout(1)
        try:
            self.socket.connect(address)
        except FileNotFoundError as error:
            self.socket.close()
            raise OSError('The systemd-resolved monitoring interface is unavailable.') from error
        except PermissionError as error:
            self.socket.close()
            raise OSError('The systemd-resolved monitoring socket does not allow access.') from error
        except OSError:
            self.socket.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.close()

    def close(self):
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()

    def send(self, method, *, subscribe=False, authenticated=False):
        parameters = {'allowInteractiveAuthentication': True} if authenticated else {}
        message = {'method': f'io.systemd.Resolve.Monitor.{method}', 'parameters': parameters}
        if subscribe:
            message['more'] = True
        self.socket.sendall(json.dumps(message).encode() + b'\0')

    def receive(self, timeout):
        deadline = monotonic() + timeout
        while (end := self.buffer.find(b'\0')) == -1:
            if len(self.buffer) > MAX_FRAME_BYTES:
                raise OSError('The DNS monitor returned an oversized message.')
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError
            self.socket.settimeout(remaining)
            data = self.socket.recv(65536)
            if not data:
                raise OSError('The systemd-resolved monitoring connection closed.')
            self.buffer.extend(data)
        if end > MAX_FRAME_BYTES:
            raise OSError('The DNS monitor returned an oversized message.')
        frame = self.buffer[:end]
        del self.buffer[:end + 1]
        try:
            reply = json.loads(frame)
        except (ValueError, RecursionError) as error:
            raise OSError('The DNS monitor returned an invalid message.') from error
        if isinstance(reply, dict):
            if isinstance(reply.get('error'), str):
                raise ResolverMonitorError(reply['error'])
            if isinstance(reply.get('parameters'), dict):
                return reply
        raise OSError('The DNS monitor returned an invalid reply.')


def read_resolver_monitor(address, method, *, authenticated=False):
    try:
        with ResolverMonitorConnection(address) as connection:
            connection.send(method)
            try:
                reply = connection.receive(2)
            except ResolverMonitorError as error:
                if not authenticated or error.name != INTERACTIVE_REQUIRED:
                    raise
                connection.send(method, authenticated=True)
                reply = connection.receive(AUTHORIZATION_TIMEOUT - 5)
            return reply['parameters']
    except TimeoutError as error:
        raise OSError('The systemd-resolved monitoring request timed out.') from error


def query_event(parameters):
    state = parameters.get('state')
    if not isinstance(state, str) or not state:
        return None
    answers = parameters.get('answer')
    if not isinstance(answers, list):
        answers = []
    questions = parameters.get('question') or parameters.get('collectedQuestions')
    if not isinstance(questions, list):
        questions = []
    if not questions:
        # A proxy monitor event may include the name on answer keys only.
        questions = [answer['rr'].get('key') for answer in answers[:8]
                     if isinstance(answer, dict) and isinstance(answer.get('rr'), dict)]
    name = ''
    types = []
    for question in questions[:8]:
        if not isinstance(question, dict):
            continue
        if not name and isinstance(question.get('name'), str):
            name = question['name'][:253]
        record = question.get('type')
        if type(record) is int and 0 <= record <= 65535:
            record_type = RECORD_TYPES.get(record, f'TYPE{record}')
            if record_type not in types:
                types.append(record_type)
    rcode = parameters.get('rcode')
    return {'time': datetime.now(UTC).isoformat(), 'name': name, 'types': types, 'state': state[:50],
            'rcode': rcode if type(rcode) is int and 0 <= rcode <= 65535 else None,
            'answer_count': len(answers)}


class DNSQueryMonitor:
    """One in-memory subscription with a lease renewed by the viewing client."""

    def __init__(self, address):
        self.lock = Lock()
        self.connection = None
        self.events = deque(maxlen=MAX_RECENT_QUERIES)
        self.expires = monotonic() + MONITOR_LEASE_SECONDS
        self.active = True
        self.ready = False
        self.error = ''
        Thread(target=self.run, args=(address,), name='gtksnitch-dns-monitor', daemon=True).start()

    def poll(self):
        with self.lock:
            if self.active and monotonic() < self.expires:
                self.expires = monotonic() + MONITOR_LEASE_SECONDS
            else:
                self.expire_if_needed()
            result = {'active': self.active, 'ready': self.ready, 'events': list(self.events), 'error': self.error}
            self.events.clear()
            return result

    def expire_if_needed(self):
        # The caller holds self.lock.
        if self.active and monotonic() >= self.expires:
            self.close_locked()

    def close_locked(self):
        self.active = False
        self.events.clear()
        if self.connection:
            self.connection.close()

    def close(self):
        with self.lock:
            self.close_locked()

    def run(self, address):
        try:
            with ResolverMonitorConnection(address) as connection:
                with self.lock:
                    if not self.active:
                        return
                    self.connection = connection
                self.read(connection)
        except OSError as error:
            with self.lock:
                if self.active:
                    self.error = str(error)
        finally:
            with self.lock:
                self.active = False
                self.connection = None

    def read(self, connection):
        method = 'SubscribeQueryResults'
        connection.send(method, subscribe=True)
        authorized = False
        deadline = monotonic() + AUTHORIZATION_TIMEOUT
        while True:
            with self.lock:
                self.expire_if_needed()
                if not self.active:
                    return
                ready = self.ready
            if not ready and monotonic() >= deadline:
                raise OSError('Timed out waiting for the DNS monitoring subscription.')
            try:
                reply = connection.receive(0.25)
            except TimeoutError:
                continue
            except ResolverMonitorError as error:
                if authorized or ready or error.name != INTERACTIVE_REQUIRED:
                    raise
                connection.send(method, subscribe=True, authenticated=True)
                authorized = True
                continue
            if reply.get('continues') is not True:
                raise OSError('The systemd-resolved monitoring subscription ended.')
            parameters = reply['parameters']
            with self.lock:
                if self.active:
                    if parameters.get('ready') is True:
                        self.ready = True
                    elif self.ready and (event := query_event(parameters)):
                        self.events.append(event)
