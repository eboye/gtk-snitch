"""Linux connection tracking and the socket-activated UDP accounting relay.

The installed relay runs this standard-library module in isolated mode.
"""

import json
import os
import socket
import sys
from ctypes import (
    CDLL,
    byref,
    c_bool,
    c_char_p,
    c_int,
    c_long,
    c_uint32,
    c_uint64,
    c_void_p,
    create_string_buffer,
)
from errno import ENOENT
from ipaddress import ip_address
from pathlib import Path
from struct import Struct, pack, unpack_from
from time import monotonic, monotonic_ns
from typing import NamedTuple

NETLINK_NETFILTER = 12
CT_NEW, CT_GET = 0x100, 0x101
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLM_F_REQUEST, NLM_F_DUMP, NLM_F_DUMP_INTR = 1, 0x300, 0x10
NL_HEADER = Struct('=IHHII')
NL_ATTRIBUTE = Struct('=HH')
BUFFER_SIZE = 65_536
MAX_CONNTRACK_ROWS = 8192
PROTOCOLS = {socket.IPPROTO_TCP: 'TCP', socket.IPPROTO_UDP: 'UDP'}

RELAY_FRAME_LIMIT = 4 * 1024 * 1024
RELAY_CACHE_SECONDS = 0.5
# https://systemd.io/UIDS-GIDS/
SYSTEM_UID_MAX = 999
DYNAMIC_UID_MIN, DYNAMIC_UID_MAX = 61184, 65519
UDP_OBSERVER = b'/usr/local/libexec/gtksnitch-udp-observer-v4.bpf.o'
UDP_EXECUTABLE_OBSERVER = b'/usr/local/libexec/gtksnitch-udp-executable-v5.bpf.o'
UDP_COMMANDLINE_OBSERVER = b'/usr/local/libexec/gtksnitch-udp-commandline.bpf.o'
UDP_KEY = Struct('=QIHH16s16s')
UDP_COUNTS = Struct('=QQQQII16sII16s')
UDP_ANCESTRY_HEADER = Struct('=II')
UDP_ANCESTOR = Struct('=QII16s')
UDP_PROCESS_NODE_KEY = Struct('=QII')
UDP_COMMANDLINE_HEADER = Struct('=II')
UDP_COMMANDLINE_BUDGET = 1024 * 1024
UDP_PEER_IDLE_NS = 30_000_000_000
SO_NETNS_COOKIE = 71


class UdpCommandLine(NamedTuple):
    arguments: tuple[str, ...] = ()
    truncated: bool = False


class UdpPeerSample(NamedTuple):
    sent: int
    received: int
    identity: str
    uid: int | None
    last_seen_ns: int
    pid: int = 0
    process: str = ''
    executable: str = ''
    parent_pid: int = 0
    parent_name: str = ''
    parent_executable: str = ''
    ancestors: tuple[tuple[int, str], ...] = ()
    ancestry_complete: bool = False
    ancestor_executables: tuple[str, ...] = ()
    command_line: UdpCommandLine = UdpCommandLine()
    ancestor_command_lines: tuple[UdpCommandLine, ...] = ()


def accountable_uid(owner_uid, desktop_uid):
    return (owner_uid == desktop_uid
            or owner_uid <= SYSTEM_UID_MAX
            or DYNAMIC_UID_MIN <= owner_uid <= DYNAMIC_UID_MAX)


def kernel_process_name(raw):
    name = raw.partition(b'\x00')[0].decode('utf-8', errors='replace')
    return ''.join(char for char in name if char.isprintable()).strip()


def kernel_process_ancestry(buffer, uid):
    count, complete = UDP_ANCESTRY_HEADER.unpack_from(buffer)
    available = (len(buffer) - UDP_ANCESTRY_HEADER.size) // UDP_ANCESTOR.size
    ancestors = []
    for index in range(min(count, available)):
        offset = UDP_ANCESTRY_HEADER.size + index * UDP_ANCESTOR.size
        _, pid, owner, name = UDP_ANCESTOR.unpack_from(buffer, offset)
        if not pid or not accountable_uid(owner, uid):
            break
        ancestors.append((pid, kernel_process_name(name)))
    return tuple(ancestors), bool(complete) and len(ancestors) == count


def kernel_executable_paths(buffer):
    half = len(buffer) // 2
    paths = buffer[:half], buffer[half:]
    return tuple(path.partition(b'\x00')[0].decode('utf-8', errors='replace') for path in paths)


def kernel_command_line(buffer):
    length, truncated = UDP_COMMANDLINE_HEADER.unpack_from(buffer)
    raw = buffer[UDP_COMMANDLINE_HEADER.size:UDP_COMMANDLINE_HEADER.size + length]
    arguments = tuple(argument.decode('utf-8', errors='backslashreplace') for argument in raw.split(b'\x00')[:-1])
    return UdpCommandLine(arguments, bool(truncated or (raw and not raw.endswith(b'\x00'))))


def command_line_from_record(record):
    if not record:
        return UdpCommandLine()
    arguments, truncated = record
    return UdpCommandLine(tuple(arguments), truncated)


class UdpObserver:
    def __init__(self, desktop_uid):
        self.bpf = CDLL('libbpf.so.1', use_errno=True)
        signatures = {
            'bpf_object__open_file': (c_void_p, c_char_p, c_void_p),
            'bpf_object__load': (c_int, c_void_p),
            'bpf_object__find_map_by_name': (c_void_p, c_void_p, c_char_p),
            'bpf_object__find_map_fd_by_name': (c_int, c_void_p, c_char_p),
            'bpf_object__find_program_by_name': (c_void_p, c_void_p, c_char_p),
            'bpf_program__set_autoload': (c_int, c_void_p, c_bool),
            'bpf_program__attach_cgroup': (c_void_p, c_void_p, c_int),
            'bpf_program__attach_lsm': (c_void_p, c_void_p),
            'libbpf_get_error': (c_long, c_void_p),
            'bpf_link__destroy': (c_int, c_void_p),
            'bpf_object__close': (None, c_void_p),
            'bpf_map_update_elem': (c_int, c_int, c_void_p, c_void_p, c_uint64),
            'bpf_map_lookup_elem': (c_int, c_int, c_void_p, c_void_p),
            'bpf_map__reuse_fd': (c_int, c_void_p, c_int),
            'bpf_map__value_size': (c_uint32, c_void_p),
            'bpf_map_lookup_batch': (c_int, c_int, c_void_p, c_void_p, c_void_p,
                                     c_void_p, c_void_p, c_void_p),
        }
        for name, (result, *args) in signatures.items():
            function = getattr(self.bpf, name)
            function.restype, function.argtypes = result, args

        self.links = []
        self.executable_object = None
        self.commandline_object = None
        self.object, attribution = self.load()
        try:
            config_fd = self.bpf.bpf_object__find_map_fd_by_name(self.object, b'host_netns')
            self.check(config_fd, 'find UDP observer settings')
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                netns = create_string_buffer(sock.getsockopt(socket.SOL_SOCKET, SO_NETNS_COOKIE, 8))
            self.check(self.bpf.bpf_map_update_elem(config_fd, byref(c_uint32()), netns, 0),
                       'set the host network namespace')
            self.map_fd = self.bpf.bpf_object__find_map_fd_by_name(self.object, b'udp_peers')
            self.check(self.map_fd, 'find UDP peer counters')
            ancestry_map = self.bpf.bpf_object__find_map_by_name(self.object, b'udp_ancestries')
            self.ancestry_fd = self.bpf.bpf_object__find_map_fd_by_name(self.object, b'udp_ancestries') if ancestry_map else -1
            self.ancestry_size = self.bpf.bpf_map__value_size(ancestry_map) if self.ancestry_fd >= 0 else 0
            cgroup = os.open('/sys/fs/cgroup', os.O_RDONLY | os.O_DIRECTORY)
            try:
                for name in (b'udp_ingress', b'udp_egress'):
                    program = self.bpf.bpf_object__find_program_by_name(self.object, name)
                    if not program:
                        raise OSError(f'Could not find {name.decode()}')
                    link = self.bpf.bpf_program__attach_cgroup(program, cgroup)
                    self.check(self.bpf.libbpf_get_error(link), 'attach UDP observer')
                    self.links.append(link)
                if attribution:
                    program = self.bpf.bpf_object__find_program_by_name(self.object, b'udp_create')
                    link = self.bpf.bpf_program__attach_cgroup(program, cgroup)
                    if self.bpf.libbpf_get_error(link):
                        print('Could not attach UDP socket creator tracking', file=sys.stderr, flush=True)
                    else:
                        self.links.append(link)
                        self.attach_executable_observer()
                        self.attach_commandline_observer(desktop_uid)
            finally:
                os.close(cgroup)
        except OSError:
            self.close()
            raise

    def load_metadata_observer(self, filename, name):
        obj = self.bpf.bpf_object__open_file(filename, None)
        self.check(self.bpf.libbpf_get_error(obj), f'open {name} observer')
        try:
            for map_name in (b'udp_creators', b'udp_ancestries'):
                target = self.bpf.bpf_object__find_map_by_name(obj, map_name)
                source = self.bpf.bpf_object__find_map_fd_by_name(self.object, map_name)
                if not target:
                    raise OSError(f'Could not find {map_name.decode()} for {name}')
                self.check(source, f'find {map_name.decode()}')
                self.check(self.bpf.bpf_map__reuse_fd(target, source), f'share {map_name.decode()}')
            self.check(self.bpf.bpf_object__load(obj), f'load {name} observer')
        except OSError:
            self.bpf.bpf_object__close(obj)
            raise
        return obj

    def attach_executable_observer(self):
        obj = None
        try:
            obj = self.load_metadata_observer(UDP_EXECUTABLE_OBSERVER, 'UDP executable')
            paths = self.bpf.bpf_object__find_map_by_name(obj, b'udp_exec_paths')
            ancestor_paths = self.bpf.bpf_object__find_map_by_name(obj, b'udp_ancestor_paths')
            program = self.bpf.bpf_object__find_program_by_name(obj, b'udp_executable')
            if not all((paths, ancestor_paths, program)):
                raise OSError('Missing UDP executable program or maps')
            path_fd = self.bpf.bpf_object__find_map_fd_by_name(obj, b'udp_exec_paths')
            self.check(path_fd, 'find UDP executable paths')
            ancestor_path_fd = self.bpf.bpf_object__find_map_fd_by_name(obj, b'udp_ancestor_paths')
            self.check(ancestor_path_fd, 'find UDP ancestor executable paths')
            link = self.bpf.bpf_program__attach_lsm(program)
            self.check(self.bpf.libbpf_get_error(link), 'attach UDP executable observer')
        except OSError as error:
            self.bpf.bpf_object__close(obj)
            print(f'UDP executable paths unavailable: {error}', file=sys.stderr, flush=True)
            return
        self.executable_object = obj
        self.executable_fd = path_fd
        self.executable_size = self.bpf.bpf_map__value_size(paths)
        self.ancestor_path_fd = ancestor_path_fd
        self.ancestor_path_size = self.bpf.bpf_map__value_size(ancestor_paths)
        self.links.append(link)

    def attach_commandline_observer(self, desktop_uid):
        obj = None
        try:
            obj = self.load_metadata_observer(UDP_COMMANDLINE_OBSERVER, 'UDP command line')
            lines = self.bpf.bpf_object__find_map_by_name(obj, b'udp_command_lines')
            program = self.bpf.bpf_object__find_program_by_name(obj, b'udp_commandline')
            if not lines or not program:
                raise OSError('Missing UDP command line program or map')
            scope_fd = self.bpf.bpf_object__find_map_fd_by_name(obj, b'udp_args_owner')
            self.check(scope_fd, 'find UDP argument account scope')
            self.check(self.bpf.bpf_map_update_elem(scope_fd, byref(c_uint32()), byref(c_uint32(desktop_uid)), 0),
                       'set UDP argument account scope')
            line_fd = self.bpf.bpf_object__find_map_fd_by_name(obj, b'udp_command_lines')
            self.check(line_fd, 'find UDP command lines')
            link = self.bpf.bpf_program__attach_lsm(program)
            self.check(self.bpf.libbpf_get_error(link), 'attach UDP command line observer')
        except OSError as error:
            self.bpf.bpf_object__close(obj)
            print(f'UDP command lines unavailable: {error}', file=sys.stderr, flush=True)
            return
        self.commandline_object = obj
        self.commandline_fd = line_fd
        self.commandline_size = self.bpf.bpf_map__value_size(lines)
        self.links.append(link)

    def load(self):
        for attribution in (True, False):
            obj = self.bpf.bpf_object__open_file(UDP_OBSERVER, None)
            self.check(self.bpf.libbpf_get_error(obj), 'open UDP observer')
            try:
                creator = self.bpf.bpf_object__find_program_by_name(obj, b'udp_create')
                if creator and not attribution:
                    self.check(self.bpf.bpf_program__set_autoload(creator, False), 'disable UDP creator tracking')
                self.check(self.bpf.bpf_object__load(obj), 'load UDP observer')
                return obj, attribution and bool(creator)
            except OSError:
                self.bpf.bpf_object__close(obj)
                if not attribution:
                    raise
                print('Retrying UDP accounting without socket creator tracking', file=sys.stderr, flush=True)

    @staticmethod
    def check(result, operation):
        if result < 0:
            raise OSError(-result, f'Could not {operation}')

    def close(self):
        for link in self.links:
            self.bpf.bpf_link__destroy(link)
        self.bpf.bpf_object__close(self.commandline_object)
        self.bpf.bpf_object__close(self.executable_object)
        self.bpf.bpf_object__close(self.object)

    def read_ancestor_executables(self, cookie, count, parent, buffer):
        paths = [parent]
        for depth in range(1, count):
            key = create_string_buffer(UDP_PROCESS_NODE_KEY.pack(cookie, depth, 0))
            result = self.bpf.bpf_map_lookup_elem(self.ancestor_path_fd, key, buffer)
            paths.append(buffer.value.decode('utf-8', errors='replace') if not result else '')
        return paths

    def read_command_lines(self, cookie, count, buffer):
        lines = []
        for depth in range(count + 1):
            key = create_string_buffer(UDP_PROCESS_NODE_KEY.pack(cookie, depth, 0))
            result = self.bpf.bpf_map_lookup_elem(self.commandline_fd, key, buffer)
            lines.append(kernel_command_line(buffer) if not result else UdpCommandLine())
        return lines

    def snapshot(self, uid):
        batch_size = 128
        keys = create_string_buffer(batch_size * UDP_KEY.size)
        values = create_string_buffer(batch_size * UDP_COUNTS.size)
        cursor = c_uint32()
        paths = {}
        ancestries = {}
        ancestor_executables = {}
        command_lines = {}
        commandline_budget = UDP_COMMANDLINE_BUDGET
        path_buffer = create_string_buffer(self.executable_size) if self.executable_object else None
        ancestor_path_buffer = create_string_buffer(self.ancestor_path_size) if self.executable_object else None
        ancestry_buffer = create_string_buffer(self.ancestry_size) if self.ancestry_size else None
        commandline_buffer = create_string_buffer(self.commandline_size) if self.commandline_object else None
        cutoff = monotonic_ns() - UDP_PEER_IDLE_NS
        # One additional call can return the final partial batch and ENOENT.
        for batch in range(MAX_CONNTRACK_ROWS // batch_size + 1):
            count = c_uint32(batch_size)
            result = self.bpf.bpf_map_lookup_batch(
                self.map_fd, byref(cursor) if batch else None, byref(cursor), keys, values, byref(count), None,
            )
            if result != -ENOENT:
                self.check(result, 'read UDP peer counters')
            for index in range(count.value):
                cookie, owner, local_port, peer_port, local, peer = UDP_KEY.unpack_from(keys, index * UDP_KEY.size)
                (sent, received, first_seen, last_seen, pid, creator_uid, name,
                 parent_pid, parent_uid, parent_name) = UDP_COUNTS.unpack_from(values, index * UDP_COUNTS.size)
                if last_seen > cutoff and accountable_uid(owner, uid):
                    executable = ''
                    metadata = {}
                    if pid and accountable_uid(creator_uid, uid):
                        process = kernel_process_name(name)
                        # Packet observer records have no direction. Older clients ignore this field.
                        if parent_pid and accountable_uid(parent_uid, uid):
                            metadata = {'parent_pid': parent_pid, 'parent_name': kernel_process_name(parent_name)}
                            if ancestry_buffer is not None:
                                if cookie not in ancestries:
                                    ancestry_result = self.bpf.bpf_map_lookup_elem(
                                        self.ancestry_fd, byref(c_uint64(cookie)), ancestry_buffer,
                                    )
                                    ancestries[cookie] = (kernel_process_ancestry(ancestry_buffer, uid)
                                                          if not ancestry_result else ((), False))
                                tree, complete = ancestries[cookie]
                                if tree and tree[0][0] == parent_pid:
                                    metadata.update(ancestors=tree, ancestry_complete=complete)
                        if path_buffer is not None:
                            if cookie not in paths:
                                result_path = self.bpf.bpf_map_lookup_elem(
                                    self.executable_fd, byref(c_uint64(cookie)), path_buffer,
                                )
                                paths[cookie] = kernel_executable_paths(path_buffer) if not result_path else ('', '')
                            executable, parent_executable = paths[cookie]
                            if 'parent_pid' in metadata and parent_executable:
                                metadata['parent_executable'] = parent_executable
                            if 'ancestors' in metadata:
                                if cookie not in ancestor_executables:
                                    ancestor_executables[cookie] = self.read_ancestor_executables(
                                        cookie, len(metadata['ancestors']), parent_executable, ancestor_path_buffer,
                                    )
                                metadata['ancestor_executables'] = ancestor_executables[cookie]
                        if commandline_buffer is not None and commandline_budget:
                            if cookie not in command_lines:
                                lines = self.read_command_lines(cookie, len(metadata.get('ancestors', ())),
                                                                commandline_buffer)
                                args = {'command_line': lines[0], 'ancestor_command_lines': lines[1:]}
                                command_lines[cookie] = args, len(json.dumps(args))
                            args, size = command_lines[cookie]
                            if size <= commandline_budget:
                                metadata.update(args)
                                commandline_budget -= size
                    else:
                        pid, process = 0, ''
                    yield (str(normalized_ip(local)), local_port, str(normalized_ip(peer)), peer_port,
                           metadata or 'unknown', sent, received, f'udp/{first_seen:x}', f'{cookie:x}', owner, last_seen,
                           pid, process, executable)
            if result == -ENOENT:
                break


def netlink_messages(data):
    offset = 0
    while offset + NL_HEADER.size <= len(data):
        length, kind, flags, sequence, _ = NL_HEADER.unpack_from(data, offset)
        if length < NL_HEADER.size or offset + length > len(data):
            break
        yield kind, flags, sequence, data[offset + NL_HEADER.size:offset + length]
        offset += (length + 3) & ~3


def netlink_attributes(data):
    offset = 0
    attributes = {}
    while offset + NL_ATTRIBUTE.size <= len(data):
        length, kind = NL_ATTRIBUTE.unpack_from(data, offset)
        if length < NL_ATTRIBUTE.size or offset + length > len(data):
            break
        attributes[kind & 0x3fff] = data[offset + NL_ATTRIBUTE.size:offset + length]
        offset += (length + 3) & ~3
    return attributes


def unpack_number(value, fmt, offset=0):
    size = Struct(fmt).size
    return unpack_from(fmt, value, offset)[0] if len(value) >= offset + size else None


def normalized_ip(value):
    address = ip_address(value)
    return getattr(address, 'ipv4_mapped', None) or address


def conntrack_tuple(value):
    attrs = netlink_attributes(value)
    ips = netlink_attributes(attrs.get(1, b''))
    transport = netlink_attributes(attrs.get(2, b''))
    kind = PROTOCOLS.get(unpack_number(transport.get(1, b''), '=B'))
    source = ips.get(1) or ips.get(3)
    destination = ips.get(2) or ips.get(4)
    sport = unpack_number(transport.get(2, b''), '!H')
    dport = unpack_number(transport.get(3, b''), '!H')
    if kind is None or not source or not destination or not sport or not dport:
        return None
    try:
        return kind, (str(normalized_ip(source)), sport), (str(normalized_ip(destination)), dport)
    except ValueError:
        return None


def conntrack_counts(value):
    return unpack_number(netlink_attributes(value).get(2, b''), '!Q')


def conntrack_rows(payload):
    # The fixed nfgenmsg is followed by CTA_* attributes from linux/netfilter/nfnetlink_conntrack.h.
    attrs = netlink_attributes(payload[4:])
    original = conntrack_tuple(attrs.get(1, b''))
    reply = conntrack_tuple(attrs.get(2, b''))
    identifier = unpack_number(attrs.get(12, b''), '!I')  # CTA_ID
    if original is None or reply is None or identifier is None or original[0] != reply[0]:
        return
    if original[0] == 'TCP':
        protoinfo = netlink_attributes(attrs.get(4, b''))
        tcp = netlink_attributes(protoinfo.get(1, b''))
        original_flags = unpack_number(tcp.get(4, b''), '=B')
        reply_flags = unpack_number(tcp.get(5, b''), '=B')
        if original_flags is None or reply_flags is None:
            return
        # A loose midstream pickup gets SACK_PERM and BE_LIBERAL in both directions.
        # It does not establish which peer initiated the session.
        if (original_flags & reply_flags & 0x0a == 0x0a
                or (original_flags | reply_flags) & 0x80):  # Simultaneous open.
            return
    outgoing = conntrack_counts(attrs.get(9, b''))
    incoming = conntrack_counts(attrs.get(10, b''))
    zone = unpack_number(attrs.get(18, b''), '!H') or 0
    identity = f'conntrack/{zone}/{identifier:x}'
    yield original, ('outgoing', outgoing, incoming, identity)
    yield reply, ('incoming', incoming, outgoing, identity)


def conntrack_dump(allowed=None):
    entries = {}
    deadline = monotonic() + .2
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as sock:
        sock.bind((0, 0))
        header = NL_HEADER.pack(20, CT_GET, NLM_F_REQUEST | NLM_F_DUMP, 1, 0)
        sock.sendto(header + b'\x00' * 4, (0, 0))  # AF_UNSPEC includes both IP families.
        while (remaining := deadline - monotonic()) > 0:
            sock.settimeout(remaining)
            data, _, flags, sender = sock.recvmsg(BUFFER_SIZE)
            if sender[0] != 0:
                continue
            if flags & socket.MSG_TRUNC:
                break
            for kind, flags, sequence, payload in netlink_messages(data):
                if sequence != 1:
                    continue
                if flags & NLM_F_DUMP_INTR:
                    return {}
                if kind == NLMSG_ERROR:
                    if error := unpack_number(payload, '=i'):
                        raise OSError(-error, 'Could not read conntrack metadata')
                    continue
                if kind == NLMSG_DONE:
                    return entries if unpack_number(payload, '=i') in (0, None) else {}
                if kind == CT_NEW:
                    for key, value in conntrack_rows(payload):
                        if allowed is not None and key not in allowed:
                            continue
                        if key in entries and entries[key] != value:
                            entries[key] = None  # Ambiguous tuple, for instance across multiple zones.
                        else:
                            entries[key] = value
                    if len(entries) >= MAX_CONNTRACK_ROWS:
                        return {}
    return {}


def relay_socket(uid):
    return f'/run/gtksnitch-udp-{uid}.sock'


def read_udp_accounting():
    frame = bytearray()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        deadline = monotonic() + .8
        client.settimeout(.8)
        client.connect(relay_socket(os.getuid()))
        while (remaining := deadline - monotonic()) > 0:
            client.settimeout(remaining)
            data = client.recv(min(BUFFER_SIZE, RELAY_FRAME_LIMIT + 1 - len(frame)))
            if not data:
                break
            frame.extend(data)
            if len(frame) > RELAY_FRAME_LIMIT:
                raise OSError('UDP accounting reply is too large')
        else:
            raise TimeoutError('UDP accounting reply timed out')
    try:
        entries = {}
        for local, local_port, peer, peer_port, direction, sent, received, identity, *extra in json.loads(frame):
            key = 'UDP', (local, local_port), (peer, peer_port)
            if extra:
                cookie, *owner_and_time = extra
                uid, last_seen_ns, *creator = owner_and_time or (None, 0)
                parent = direction if isinstance(direction, dict) else {}
                entries[(*key, cookie)] = UdpPeerSample(
                    sent, received, identity, uid, last_seen_ns, *creator,
                    parent_pid=parent.get('parent_pid', 0), parent_name=parent.get('parent_name', ''),
                    parent_executable=parent.get('parent_executable', ''),
                    ancestors=tuple(tuple(entry) for entry in parent.get('ancestors', ())),
                    ancestry_complete=parent.get('ancestry_complete', False),
                    ancestor_executables=tuple(parent.get('ancestor_executables', ())),
                    command_line=command_line_from_record(parent.get('command_line')),
                    ancestor_command_lines=tuple(command_line_from_record(line)
                                                 for line in parent.get('ancestor_command_lines', ())),
                )
            else:
                entries[key] = direction, sent, received, identity
        return entries
    except (ValueError, TypeError) as error:
        raise OSError('Invalid UDP accounting reply') from error


def decode_proc_endpoint(value):
    address, port = value.split(':')
    # /proc/net prints IPv4 and each IPv6 word in host byte order.
    packed = b''.join(pack('=I', int(address[i:i + 8], 16)) for i in range(0, len(address), 8))
    return normalized_ip(packed), int(port, 16)


def accountable_udp_tuples(rows, desktop_uid):
    eligible = set()
    excluded = set()
    for row in rows:
        fields = row.split()
        if len(fields) < 10 or fields[3] != '01':  # UDP uses TCP_ESTABLISHED for connected sockets.
            continue
        local, local_port = decode_proc_endpoint(fields[1])
        remote, remote_port = decode_proc_endpoint(fields[2])
        if not local_port or not remote_port or local.is_unspecified or remote.is_unspecified:
            continue
        key = 'UDP', (str(local), local_port), (str(remote), remote_port)
        if accountable_uid(int(fields[7]), desktop_uid) and key not in eligible:
            eligible.add(key)
        else:
            excluded.add(key)
    return eligible - excluded


def desktop_and_system_udp_tuples(uid):
    ipv6_table = Path('/proc/net/udp6')
    with Path('/proc/net/udp').open(encoding='ascii') as ipv4:
        if not ipv6_table.exists():
            return accountable_udp_tuples(ipv4, uid)
        with ipv6_table.open(encoding='ascii') as ipv6:
            return accountable_udp_tuples((row for table in (ipv4, ipv6) for row in table), uid)


def relay_snapshot(uid, observer=None):
    allowed = desktop_and_system_udp_tuples(uid)
    try:
        entries = conntrack_dump(allowed) if allowed else {}
    except OSError as error:
        if observer is None:
            raise
        print(f'Could not sample connected UDP counters: {error}', file=sys.stderr, flush=True)
        entries = {}
    if entries:
        allowed &= desktop_and_system_udp_tuples(uid)
    rows = []
    for key, value in entries.items():
        if key in allowed and value is not None and None not in value:
            _, local, peer = key
            rows.append((*local, *peer, *value))
    if observer is not None:
        try:
            rows.extend(observer.snapshot(uid))
        except OSError as error:
            print(f'Could not sample unconnected UDP peers: {error}', file=sys.stderr, flush=True)
    frame = json.dumps(rows, separators=(',', ':')).encode('ascii')
    if len(frame) > RELAY_FRAME_LIMIT:
        for row in rows:
            if isinstance(row[4], dict):
                row[4].pop('command_line', None)
                row[4].pop('ancestor_command_lines', None)
        frame = json.dumps(rows, separators=(',', ':')).encode('ascii')
    if len(frame) > RELAY_FRAME_LIMIT:
        # Preserve counter snapshots if executable paths make the frame too large.
        compact = []
        for row in rows:
            row = list(row[:13])
            if isinstance(row[4], dict):
                row[4] = {key: value for key, value in row[4].items()
                          if key not in ('parent_executable', 'ancestor_executables')}
            compact.append(row)
        frame = json.dumps(compact, separators=(',', ':')).encode('ascii')
        if len(frame) > RELAY_FRAME_LIMIT:
            for row in compact:
                if isinstance(row[4], dict):
                    row[4].pop('ancestors', None)
                    row[4].pop('ancestry_complete', None)
            frame = json.dumps(compact, separators=(',', ':')).encode('ascii')
    return frame


def serve_udp_accounting(uid, listener, observer):
    updated_at = float('-inf')
    frame = b''
    listener.settimeout(90)
    while True:
        try:
            client, _ = listener.accept()
        except TimeoutError:
            return
        with client:
            _, peer_uid, _ = unpack_from('=iII', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer_uid != uid:
                continue
            if monotonic() - updated_at >= RELAY_CACHE_SECONDS:
                try:
                    frame = relay_snapshot(uid, observer)
                except OSError as error:
                    print(f'Could not sample UDP counters: {error}', file=sys.stderr, flush=True)
                    frame = b''
                updated_at = monotonic()
            try:
                client.settimeout(.2)
                client.sendall(frame)
            except OSError:
                continue


if __name__ == '__main__':
    if os.environ.get('LISTEN_PID') != str(os.getpid()) or os.environ.get('LISTEN_FDS') != '1':
        raise SystemExit('Run the UDP accounting relay via its systemd socket.')
    desktop_uid = int(sys.argv[1])
    try:
        observer = UdpObserver(desktop_uid)
    except (OSError, AttributeError) as error:
        print(f'Unconnected UDP accounting unavailable: {error}', file=sys.stderr, flush=True)
        observer = None
    try:
        with socket.socket(fileno=3) as listener:
            serve_udp_accounting(desktop_uid, listener, observer)
    finally:
        if observer is not None:
            observer.close()
