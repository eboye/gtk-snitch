"""Read the first cleartext TLS ClientHello without terminating TLS."""

from dataclasses import dataclass
from time import monotonic

from .hostnames import normalized_host

MAX_TLS_RECORD = 1 << 14
MAX_CLIENT_HELLO_WIRE = 1 << 16
HELLO_RECORD_VERSIONS = (b'\x03\x01', b'\x03\x02', b'\x03\x03')
SERVER_NAME = 0
ENCRYPTED_CLIENT_HELLO = 65037
ECH_OUTER_EXTENSIONS = 64768


@dataclass(frozen=True)
class ClientHello:
    status: str
    hostname: str = ''
    wire: bytes = b''


class MalformedClientHello(ValueError):
    pass


class ClientHelloFields:
    def __init__(self, data):
        self.data = memoryview(data)
        self.offset = 0

    def __bool__(self):
        return self.offset < len(self.data)

    def read(self, count):
        end = self.offset + count
        if end > len(self.data):
            raise MalformedClientHello()
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, width):
        return int.from_bytes(self.read(width), 'big')

    def vector(self, width):
        return self.read(self.number(width))


def hello_hostname(message):
    fields = ClientHelloFields(message)
    if fields.read(2) not in HELLO_RECORD_VERSIONS:
        raise MalformedClientHello()
    fields.read(32)
    session = fields.vector(1)
    ciphers = fields.vector(2)
    compression = fields.vector(1)
    if len(session) > 32 or not ciphers or len(ciphers) % 2 or not compression:
        raise MalformedClientHello()
    if not fields:
        return ClientHello('missing-name')
    extensions = ClientHelloFields(fields.vector(2))
    if fields:
        raise MalformedClientHello()
    seen = set()
    host = ''
    while extensions:
        kind = extensions.number(2)
        data = extensions.vector(2)
        if kind in seen:
            raise MalformedClientHello()
        seen.add(kind)
        if kind != SERVER_NAME:
            continue
        names = ClientHelloFields(data)
        entry = ClientHelloFields(names.vector(2))
        if names or entry.number(1) != 0:
            raise MalformedClientHello()
        name = bytes(entry.vector(2)).decode('ascii')
        host = normalized_host(name)
        if entry or not host or name.endswith('.'):
            raise MalformedClientHello()
    if ENCRYPTED_CLIENT_HELLO in seen or ECH_OUTER_EXTENSIONS in seen:
        return ClientHello('encrypted-name')
    return ClientHello('hostname', host) if host else ClientHello('missing-name')


def inspect_client_hello(client, *, deadline):
    """Consume and return the complete first ClientHello records if they expose a hostname.

    The caller owns the socket and supplies an absolute monotonic deadline. On any result
    except 'hostname', close the stream without opening an upstream connection.
    """
    previous_timeout = client.gettimeout()
    wire = bytearray()
    handshake = bytearray()

    def read(count):
        end = len(wire) + count
        if end > MAX_CLIENT_HELLO_WIRE:
            raise MalformedClientHello()
        offset = len(wire)
        while len(wire) < end:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError()
            client.settimeout(remaining)
            chunk = client.recv(end - len(wire))
            if not chunk:
                raise EOFError()
            wire.extend(chunk)
        return wire[offset:end]

    try:
        expected = None
        while expected is None or len(handshake) < expected:
            header = read(5)
            length = int.from_bytes(header[3:], 'big')
            if header[0] != 22 or header[1:3] not in HELLO_RECORD_VERSIONS or not 0 < length <= MAX_TLS_RECORD:
                raise MalformedClientHello()
            handshake.extend(read(length))
            if expected is None and len(handshake) >= 4:
                expected = 4 + int.from_bytes(handshake[1:4], 'big')
                if handshake[0] != 1 or expected > MAX_CLIENT_HELLO_WIRE:
                    raise MalformedClientHello()
        if len(handshake) != expected:
            raise MalformedClientHello()
        hello = hello_hostname(memoryview(handshake)[4:])
        if monotonic() >= deadline:
            return ClientHello('incomplete')
        return ClientHello(hello.status, hello.hostname, bytes(wire)) if hello.hostname else hello
    except (OSError, EOFError):
        return ClientHello('incomplete')
    except (MalformedClientHello, UnicodeDecodeError):
        return ClientHello('invalid')
    finally:
        client.settimeout(previous_timeout)


def open_verified_tls(client, hostname, verify_owner, connect_upstream, *, timeouts=(2, 4, 4)):
    """Open an authorized relay stream, returning its status and the owned upstream socket.

    The caller supplies the hostname from policy and trusted callbacks for live socket
    verification and routing. Each callback receives its own absolute monotonic deadline.
    The caller still owns the client socket and handles forwarding after this first write.
    """
    hello_timeout, proof_timeout, upstream_timeout = timeouts
    hello = inspect_client_hello(client, deadline=monotonic() + hello_timeout)
    if hello.status != 'hostname':
        return hello.status, None
    if hello.hostname != hostname:
        return 'different-name', None

    proof_deadline = monotonic() + proof_timeout
    try:
        verified = proof_timeout > 0 and verify_owner(client, proof_deadline)
    except OSError:
        verified = False
    if not verified or monotonic() >= proof_deadline:
        return 'owner-denied', None

    upstream_deadline = monotonic() + upstream_timeout
    if upstream_timeout <= 0:
        return 'upstream-failed', None
    upstream = None
    try:
        upstream = connect_upstream(upstream_deadline)
        remaining = upstream_deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError()
        previous_timeout = upstream.gettimeout()
        upstream.settimeout(remaining)
        upstream.sendall(hello.wire)
        upstream.settimeout(previous_timeout)
    except OSError:
        if upstream is not None:
            upstream.close()
        return 'upstream-failed', None
    return 'allowed', upstream
