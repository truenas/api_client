# SPDX-License-Identifier: LGPL-3.0-or-later
"""A failed connect must not leave a socket or a thread behind.

The caller gets no client when the constructor raises, so the caller cannot close it.
"""

import os
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from truenas_api_client import Client
from truenas_api_client.exc import ClientException

# A path that ends in "websocket" selects LegacyClient.
SOCKET_NAMES = ("middlewared.sock", "websocket")


class TestConnectFailure(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def test_handshake_timeout_closes_the_connection(self):
        """The server accepts the connection and never answers."""
        for name in SOCKET_NAMES:
            with self.subTest(name=name):
                path = os.path.join(self.dir.name, name)
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(server.close)
                server.bind(path)
                server.listen()
                threads = set(threading.enumerate())

                with self.assertRaisesRegex(
                    ClientException, "Failed connection handshake"
                ):
                    Client(f"ws+unix://{path}", handshake_timeout=0.5)

                conn = server.accept()[0]
                self.addCleanup(conn.close)
                conn.settimeout(5)
                while conn.recv(4096):
                    pass  # Read the handshake request until the client closes the connection.
                for thread in set(threading.enumerate()) - threads:
                    thread.join(5)
                    self.assertFalse(thread.is_alive(), thread.name)

    def test_failed_socket_connect_closes_the_socket(self):
        """There is no server at the path."""
        for name in SOCKET_NAMES:
            with self.subTest(name=name):
                created = []
                real_socket = socket.socket

                def record(*args, **kwargs):
                    sock = real_socket(*args, **kwargs)
                    created.append(sock)
                    return sock

                path = os.path.join(self.dir.name, name)
                with patch("socket.socket", side_effect=record):
                    with self.assertRaises(FileNotFoundError):
                        Client(f"ws+unix://{path}")

                self.assertEqual([sock.fileno() for sock in created], [-1])


if __name__ == "__main__":
    unittest.main()
