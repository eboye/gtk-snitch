import os
import socket
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from struct import pack, unpack
from time import monotonic
from unittest.mock import patch

from gtksnitch.launch_provenance_client import launch_matches


class LaunchProvenanceClientTests(unittest.TestCase):
    def test_query_sends_the_existing_pidfd_and_requires_the_expected_live_identity(self):
        pid, uid = os.getpid(), os.getuid()
        with tempfile.TemporaryDirectory() as directory:
            address = str(Path(directory) / 'observer.sock')
            pidfd = os.pidfd_open(pid)
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                    listener.bind(address)
                    listener.listen()
                    listener.settimeout(2)

                    def observer():
                        for claimed_pid in (pid, pid + 1):
                            channel, _ = listener.accept()
                            with channel:
                                packet, descriptors, _, _ = socket.recv_fds(channel, 100, 1)
                                self.assertEqual(unpack('=I32s32s', packet), (1, b'\x11' * 32, b'\x22' * 32))
                                self.assertEqual(len(descriptors), 1)
                                try:
                                    self.assertEqual(os.fstat(descriptors[0]).st_ino, os.fstat(pidfd).st_ino)
                                finally:
                                    os.close(descriptors[0])
                                channel.send(pack('=IIIIII', 1, 0, uid, pid - 1, pid - 1, claimed_pid))

                    with ThreadPoolExecutor(max_workers=1) as workers, patch(
                        'gtksnitch.launch_provenance_client.observer_uid', return_value=0
                    ):
                        task = workers.submit(observer)
                        proof = (address, '11' * 32, '22' * 32)
                        self.assertTrue(launch_matches(proof, pidfd, pid, uid, monotonic() + 2))
                        self.assertFalse(launch_matches(proof, pidfd, pid, uid, monotonic() + 2))
                        task.result(timeout=2)
            finally:
                os.close(pidfd)
