"""Read the root-owned BPF maps and task iterator for the TLS relay."""

import ctypes
import os
import socket
import sys
from contextlib import ExitStack

from .tls_relay_evidence import (
    GRANT,
    HANDSHAKE,
    RECORD_SIZE,
    TASK,
    RelayTask,
    parse_connect_record,
)

SO_COOKIE = 57


class PinnedRelayEvidence:
    """The privileged verifier opens and keeps one generation of kernel evidence."""

    def __init__(self, native_library, connections, handshakes, grants, live_task):
        native = ctypes.CDLL(os.fspath(native_library))
        native.gtks_evidence_map_open.argtypes = [ctypes.c_char_p, ctypes.c_uint]
        native.gtks_evidence_map_read.argtypes = [ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p]
        native.gtks_evidence_task_open.argtypes = [ctypes.c_char_p]
        native.gtks_evidence_task_read.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
        self._native = native
        with ExitStack() as handles:
            def own(result):
                if result < 0:
                    raise OSError(-result, os.strerror(-result))
                handles.callback(os.close, result)
                return result

            self._connections = own(native.gtks_evidence_map_open(os.fsencode(connections), RECORD_SIZE))
            self._handshakes = own(native.gtks_evidence_map_open(os.fsencode(handshakes), HANDSHAKE.size))
            self._grants = own(native.gtks_evidence_map_open(os.fsencode(grants), GRANT.size))
            self._tasks = own(native.gtks_evidence_task_open(os.fsencode(live_task)))
            self._handles = handles.pop_all()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._handles.close()

    def _map_value(self, descriptor, size, cookie):
        value = ctypes.create_string_buffer(size)
        if self._native.gtks_evidence_map_read(descriptor, cookie, value) == 0:
            return value.raw
        return None

    def connect(self, cookie):
        return parse_connect_record(self._map_value(self._connections, RECORD_SIZE, cookie))

    def handshake(self, client):
        cookie = int.from_bytes(client.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8), sys.byteorder)
        value = self._map_value(self._handshakes, HANDSHAKE.size, cookie)
        return HANDSHAKE.unpack(value) if value else None

    def grant(self, cookie):
        return self._map_value(self._grants, GRANT.size, cookie)

    def task(self, pidfd):
        value = ctypes.create_string_buffer(TASK.size)
        if self._native.gtks_evidence_task_read(self._tasks, pidfd, value, len(value)) == 0:
            return RelayTask(*TASK.unpack(value.raw))
        return None
