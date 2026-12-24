"""A harmless brute-force run against your own honeypot, to see it work. Loopback only."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlencode

from app.honeypot.pages import LOGINS

HOST = "127.0.0.1"
GUESSES = (
    ("root", "123456"),
    ("root", "root"),
    ("admin", "admin"),
    ("root", "password"),
    ("ubuntu", "ubuntu"),
    ("admin", "admin123"),
    ("pi", "raspberry"),
    ("test", "test"),
    ("root", "toor"),
    ("oracle", "oracle"),
    ("postgres", "postgres"),
    ("root", "qwerty"),
)


async def _talk(port: int, *steps: bytes) -> None:
    """Connect, then before each line wait for the service to say something."""
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        for step in steps:
            await asyncio.wait_for(reader.read(4096), 10)
            writer.write(step)
            await writer.drain()
        await asyncio.wait_for(reader.read(4096), 10)
    finally:
        writer.close()


async def _ssh(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    import asyncssh

    try:
        async with asyncssh.connect(
            HOST,
            port,
            username=user,
            password=password,
            known_hosts=None,
            client_keys=None,
            agent_path=None,
            config=None,
            preferred_auth="password",
        ) as conn:
            await conn.run("uname -a", timeout=10)
    except asyncssh.PermissionDenied:
        pass


async def _web(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    _, path, user_field, password_field = LOGINS[config["options"]["page"]]
    body = urlencode({user_field: user, password_field: password}).encode()
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        writer.write(
            f"POST {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: VibeScan-test\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}"
            "\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        await asyncio.wait_for(reader.read(), 10)
    finally:
        writer.close()


async def _ftp(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    await _talk(port, f"USER {user}\r\n".encode(), f"PASS {password}\r\n".encode())


async def _telnet(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        await asyncio.wait_for(reader.readuntil(b"ogin: "), 10)
        writer.write(user.encode() + b"\r\n")
        await asyncio.wait_for(reader.readuntil(b"Password: "), 10)
        writer.write(password.encode() + b"\r\n")
        await asyncio.wait_for(reader.readuntil(b"incorrect"), 10)
    finally:
        writer.close()


async def _mysql(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    payload = (0x200).to_bytes(4, "little") + bytes(28) + user.encode() + b"\0\0"
    await _talk(port, len(payload).to_bytes(3, "little") + b"\x01" + payload)


async def _redis(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        writer.write(f"AUTH {password}\r\n".encode())
        await asyncio.wait_for(reader.readline(), 10)
    finally:
        writer.close()


async def _custom(port: int, user: str, password: str, config: dict[str, Any]) -> None:
    _, writer = await asyncio.open_connection(HOST, port)
    writer.write(f"hello from the VibeScan test, {user}\r\n".encode())
    await writer.drain()
    writer.close()


Try = Callable[[int, str, str, dict[str, Any]], Awaitable[None]]
TRIES: dict[str, Try] = {
    "ssh": _ssh,
    "web": _web,
    "ftp": _ftp,
    "telnet": _telnet,
    "mysql": _mysql,
    "redis": _redis,
    "custom": _custom,
}


async def attack(config: dict[str, Any], tries: int) -> None:
    for user, password in GUESSES[:tries]:
        await TRIES[config["type"]](config["port"], user, password, config)
