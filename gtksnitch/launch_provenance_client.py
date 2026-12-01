"""Query the privileged launch observer using an already-held process descriptor."""

import socket
from struct import Struct
from time import monotonic

from .tls_relay_broker import broker_uid as observer_uid

LAUNCH_REQUEST = Struct('=I32s32s')
LAUNCH_REPLY = Struct('=IIIIII')


def launch_matches(proof, pidfd, pid, uid, deadline):
    """Verify the pinned launcher and first-exec digests for this live process."""
    address, launcher_digest, helper_digest = proof

    def remaining():
        seconds = deadline - monotonic()
        if seconds <= 0:
            raise TimeoutError()
        return seconds

    try:
        launcher = bytes.fromhex(launcher_digest)
        helper = bytes.fromhex(helper_digest)
        if len(launcher) != 32 or len(helper) != 32:
            return False
        request = LAUNCH_REQUEST.pack(1, launcher, helper)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as observer:
            observer.settimeout(remaining())
            observer.connect(address)
            if observer_uid(observer) != 0:
                return False
            observer.settimeout(remaining())
            if socket.send_fds(observer, [request], [pidfd]) != len(request):
                return False
            observer.settimeout(remaining())
            response, _, flags, _ = observer.recvmsg(LAUNCH_REPLY.size)
        if len(response) != LAUNCH_REPLY.size or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            return False
        version, result, observed_uid, creator, _, helper_pid = LAUNCH_REPLY.unpack(response)
        return (version, result, observed_uid, helper_pid) == (1, 0, uid, pid) and creator > 0 and deadline > monotonic()
    except (OSError, ValueError):
        return False
