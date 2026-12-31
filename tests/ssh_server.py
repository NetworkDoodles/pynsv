"""SSH servers on this computer: a device that answers like EOS, and a jump host before it."""
import socket
import threading
from contextlib import suppress

import paramiko

LOGIN = {"device": ("ci", "device-pw"), "jump": ("hop", "jump-pw")}


class _Rules(paramiko.ServerInterface):
    def __init__(self, server):
        self.server = server

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.server.tried.append((username, password))
        return (paramiko.AUTH_SUCCESSFUL if (username, password) == LOGIN[self.server.role]
                else paramiko.AUTH_FAILED)

    def check_channel_request(self, kind, chanid):
        return (paramiko.OPEN_SUCCEEDED if kind == "session" and self.server.role == "device"
                else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        if self.server.role != "jump":
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        self.server.asked_for.append(destination)
        try:
            self.server.behind[chanid] = socket.create_connection(destination, timeout=3)
        except OSError:
            return paramiko.OPEN_FAILED_CONNECT_FAILED
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        return True


class Server:
    """``role`` is "device" or "jump". Remembers each login tried and each host asked for."""

    def __init__(self, role, key=None):
        self.role, self.key = role, key or paramiko.ECDSAKey.generate()
        self.tried, self.asked_for, self.behind, self.open = [], [], {}, []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        with suppress(Exception):       # a client that leaves halfway is part of the tests
            transport = paramiko.Transport(connection)
            self.open.append(transport)
            transport.add_server_key(self.key)
            transport.start_server(server=_Rules(self))
            while transport.is_active():
                channel = transport.accept(1)
                if channel:
                    work = self._shell if self.role == "device" else self._join
                    threading.Thread(target=work, args=(channel,), daemon=True).start()

    def _shell(self, channel):
        with suppress(Exception):
            channel.send(b"\r\nsw1#")
            line = b""
            while data := channel.recv(1):
                channel.send(b"\r\n" if data in b"\r\n" else data)
                if data not in b"\r\n":
                    line += data
                    continue
                said = ANSWERS.get(line.strip().decode(), "% Invalid input" if line.strip() else "")
                channel.send(f"{said}\r\n".encode() if said else b"")
                channel.send(b"sw1#")
                line = b""

    def _join(self, channel):
        behind = self.behind.pop(channel.get_id())

        def copy(read, write, done):
            with suppress(Exception):
                while data := read(32768):
                    write(data)
            with suppress(Exception):
                done()
        threading.Thread(target=copy, args=(behind.recv, channel.sendall, channel.close),
                         daemon=True).start()
        copy(channel.recv, behind.sendall, behind.close)

    def close(self):
        with suppress(OSError):     # Linux lets one more in unless told; others have no need
            self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()
        for transport in self.open:
            transport.close()


ANSWERS = {
    "term width 32767": "Width set to 32767 columns.",
    "terminal width 511": "Width set to 511 columns.",
    "term len 0": "Pagination disabled.",
    "terminal length 0": "Pagination disabled.",
    "show whoami": "I am sw1",
    "show clock x": "% Ambiguous command",
}
