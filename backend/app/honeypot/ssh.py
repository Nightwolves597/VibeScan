"""The fake SSH server: a real SSH handshake, so bots go on to send their passwords.

It never checks a password against anything, and the "shell" some attackers reach only prints
canned text: no command is run, no file is read, and tunnels and file transfer are refused.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
from pathlib import Path

import asyncssh

from app.honeypot.catalog import SSH_BANNERS
from app.honeypot.listeners import (
    IDLE_S,
    MAX_COMMANDS,
    MAX_TRIES,
    SESSION_S,
    SLOW_S,
    Gate,
)
from app.honeypot.recorder import Recorder, clean_ip

KEY_FILE = "ssh_host_key"

SHELL = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "pwd": "/root",
    "hostname": "web-01",
    "uname": "Linux",
    "uname -a": "Linux web-01 6.8.0-45-generic #45-Ubuntu SMP x86_64 GNU/Linux",
    "ls": "backup.tar.gz  deploy.sh  notes.txt",
    "ls -la": "total 24\ndrwx------  3 root root 4096 .\n-rw-r--r--  1 root root  220 notes.txt",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/bin/false",
    "cat notes.txt": "remember to rotate the db password",
    "w": " 10:14:02 up 41 days,  2:07,  1 user,  load average: 0.08, 0.03, 0.01",
    "uptime": " 10:14:02 up 41 days,  2:07,  1 user,  load average: 0.08, 0.03, 0.01",
    "nproc": "2",
}


def shell_answer(command: str) -> str:
    command = " ".join(command.split())
    if command in SHELL:
        return SHELL[command]
    name = command.split(" ", 1)[0]
    if name in ("cd", "export", "unset", "history", "clear", ":"):
        return ""
    if name == "echo":
        return command[5:].strip("'\"")
    if name in ("wget", "curl"):
        return f"{name}: could not resolve host"
    if name in ("cat", "ls", "rm", "chmod"):
        return f"{name}: cannot access file: No such file or directory"
    return f"-bash: {name[:60]}: command not found"


class _Server(asyncssh.SSHServer):
    def __init__(self, listener: SshListener) -> None:
        self.listener = listener
        self.recorder = listener.recorder
        self.conn: asyncssh.SSHServerConnection | None = None
        self.ip = "unknown"
        self.entered = False
        self.tries = 0

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        peer = conn.get_extra_info("peername")
        self.ip = clean_ip(peer[0]) if peer else "unknown"
        if not self.listener.gate.enter(self.ip):
            conn.abort()
            return
        self.entered = True
        self.listener.connections.add(conn)

    def connection_lost(self, exc: Exception | None) -> None:
        if self.entered:
            self.entered = False
            self.listener.gate.leave(self.ip)
        self.listener.connections.discard(self.conn)

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    async def validate_password(self, username: str, password: str) -> bool:
        if not self.entered:
            return False
        return await self._try(username, password=password)

    def public_key_auth_supported(self) -> bool:
        return True

    async def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        if self.entered:
            await self._try(username, detail=f"Tried SSH key {key.get_fingerprint()}")
        return False

    async def _try(
        self, username: str, password: str | None = None, detail: str | None = None
    ) -> bool:
        self.tries += 1
        client = self.conn.get_extra_info("client_version")
        self.recorder.record(
            self.ip, "login", username=username, password=password, detail=detail, client=client
        )
        if self.recorder.response == "slow":
            await asyncio.sleep(SLOW_S)
        if self.recorder.is_blocked(self.ip):
            self.conn.abort()
            return False
        let_in = self.listener.options["let_in"]
        if (
            password is not None
            and let_in != "never"
            and self.listener.count(self.ip) >= int(let_in)
        ):
            return True
        if self.tries >= MAX_TRIES:
            self.conn.disconnect(asyncssh.DISC_PROTOCOL_ERROR, "Too many authentication failures")
        return False


class SshListener:
    def __init__(self, options: dict[str, str], recorder: Recorder, key_dir: Path) -> None:
        self.options = options
        self.recorder = recorder
        self.gate = Gate(recorder)
        self.key_dir = key_dir
        self.connections: set[asyncssh.SSHServerConnection] = set()
        self.server: asyncssh.SSHAcceptor | None = None
        self._tries: dict[str, int] = {}

    def count(self, ip: str) -> int:
        """Password tries by [ip] since the honeypot started, this one included."""
        if ip not in self._tries and len(self._tries) >= 5000:
            self._tries.pop(next(iter(self._tries)))
        self._tries[ip] = self._tries.get(ip, 0) + 1
        return self._tries[ip]

    def _host_key(self) -> asyncssh.SSHKey:
        """One key for all fake SSH servers here, kept so the fingerprint stays the same."""
        path = self.key_dir / KEY_FILE
        with suppress(OSError, asyncssh.KeyImportError):
            return asyncssh.read_private_key(path)
        key = asyncssh.generate_private_key("ssh-ed25519")
        self.key_dir.mkdir(parents=True, exist_ok=True)
        key.write_private_key(path)
        return key

    async def start(self, host: str, port: int) -> int:
        self.server = await asyncssh.listen(
            host,
            port,
            server_factory=lambda: _Server(self),
            server_host_keys=[self._host_key()],
            server_version=SSH_BANNERS[self.options["banner"]],
            process_factory=self._session,
            login_timeout=120,
            allow_scp=False,
            agent_forwarding=False,
            x11_forwarding=False,
        )
        return self.server.sockets[0].getsockname()[1]

    async def _session(self, process: asyncssh.SSHServerProcess) -> None:
        peer = process.get_extra_info("peername")
        ip = clean_ip(peer[0]) if peer else "unknown"
        with suppress(asyncssh.Error, OSError, TimeoutError, UnicodeError):
            async with asyncio.timeout(SESSION_S):
                if process.command is not None:
                    self.recorder.record(ip, "command", detail=process.command)
                    process.stdout.write(shell_answer(process.command) + "\n")
                else:
                    await self._shell(ip, process)
        process.exit(0)

    async def _shell(self, ip: str, process: asyncssh.SSHServerProcess) -> None:
        process.stdout.write("Last login: Mon from 10.0.0.4\n")
        for _ in range(MAX_COMMANDS):
            process.stdout.write("root@web-01:~# ")
            line = await asyncio.wait_for(process.stdin.readline(), IDLE_S * 4)
            if not line:
                return
            command = line.strip()
            if not command:
                continue
            self.recorder.record(ip, "command", detail=command)
            if command in ("exit", "logout", "quit"):
                return
            if answer := shell_answer(command):
                process.stdout.write(answer + "\n")

    async def stop(self) -> None:
        if self.server is None:
            return
        self.server.close()
        for conn in list(self.connections):
            conn.abort()
        with suppress(TimeoutError):
            await asyncio.wait_for(self.server.wait_closed(), 5)
        self.server = None
