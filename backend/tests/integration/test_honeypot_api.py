"""Honeypots end to end: real listeners on 127.0.0.1, attacked with real clients."""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path

import asyncssh
import pytest
from fastapi.testclient import TestClient

from app.honeypot.catalog import TYPES
from app.main import create_app

H = {"X-VibeScan": "1"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def add(client: TestClient, type_id: str, **body) -> dict:
    body = {"type": type_id, "port": free_port(), **body}
    r = client.post("/api/honeypots", json=body, headers=H)
    assert r.status_code == 201, r.text
    return r.json()


def detail(client: TestClient, pot: dict) -> dict:
    return client.get(f"/api/honeypots/{pot['id']}").json()


def wait_for(client: TestClient, pot: dict, done, seconds: float = 20) -> dict:
    end = time.time() + seconds
    while time.time() < end:
        if done(doc := detail(client, pot)):
            return doc
        time.sleep(0.05)
    raise AssertionError(f"timed out: {detail(client, pot)}")


def run_test_attack(client: TestClient, pot: dict) -> dict:
    assert client.post(f"/api/honeypots/{pot['id']}/test", headers=H).status_code == 202
    return wait_for(client, pot, lambda d: not d["testing"])


def talk(port: int, *lines: bytes) -> bytes:
    """Send each line after the service has said something; return everything it said."""
    out = b""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        for line in lines:
            out += s.recv(4096)
            s.sendall(line)
        while chunk := s.recv(4096):
            out += chunk
    return out


def ssh(port: int, password: str, command: str | None = None) -> str | None:
    """A password login the way a bot does it; None when refused."""
    import asyncio

    async def go() -> str | None:
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port,
                username="root",
                password=password,
                known_hosts=None,
                client_keys=None,
                agent_path=None,
                config=None,
            ) as conn:
                return (await conn.run(command or "whoami")).stdout
        except asyncssh.PermissionDenied:
            return None

    return asyncio.run(go())


@pytest.mark.parametrize("type_id", [t.id for t in TYPES])
def test_every_type_starts_and_records_a_test_attack(client: TestClient, type_id: str) -> None:
    pot = add(client, type_id, alert_after=3)
    assert pot["running"] and pot["error"] is None
    doc = run_test_attack(client, pot)
    assert doc["counts"]["events"] == 4
    assert all(e["test"] and e["ip"] == "127.0.0.1" for e in doc["events"])
    if type_id == "custom":
        assert "hello from the VibeScan test" in doc["events"][0]["detail"]
        return
    assert doc["counts"]["logins"] == 4
    assert doc["counts"]["brute_force"] == 1  # the third try within a minute raised it
    assert [bool(e.get("brute_force")) for e in reversed(doc["events"])] == [
        False,
        False,
        True,
        True,
    ]
    if type_id != "redis":
        assert doc["top_usernames"][0] == {"value": "root", "count": 3}
    if type_id != "mysql":
        assert {"value": "123456", "count": 1} in doc["top_passwords"]


def test_ssh_brute_force_never_gets_in_by_default(client: TestClient) -> None:
    pot = add(client, "ssh")
    assert [ssh(pot["port"], p) for p in ("a", "b", "c", "d", "e", "f")] == [None] * 6
    doc = detail(client, pot)
    assert [e["password"] for e in reversed(doc["events"])] == ["a", "b", "c", "d", "e", "f"]
    assert "AsyncSSH" in doc["events"][0]["client"]
    assert doc["attackers"][0]["brute_force"] is True


def test_ssh_fake_shell_answers_but_runs_nothing(client: TestClient, tmp_path: Path) -> None:
    pot = add(client, "ssh", options={"let_in": "3", "banner": "debian"})
    marker = tmp_path / "pwned"
    assert ssh(pot["port"], "1") is None
    assert ssh(pot["port"], "2") is None
    assert ssh(pot["port"], "3") == "root\n"
    assert "No such file" in ssh(pot["port"], "4", f"cat {marker}; touch {marker}")
    assert not marker.exists()
    commands = [e["detail"] for e in detail(client, pot)["events"] if e["kind"] == "command"]
    assert commands == [f"cat {marker}; touch {marker}", "whoami"]


def test_ssh_refuses_tunnels_and_file_transfer(client: TestClient) -> None:
    import asyncio

    pot = add(client, "ssh", options={"let_in": "3"})
    ssh(pot["port"], "1")
    ssh(pot["port"], "2")

    async def go() -> None:
        async with asyncssh.connect(
            "127.0.0.1",
            pot["port"],
            username="root",
            password="3",
            known_hosts=None,
            client_keys=None,
            agent_path=None,
            config=None,
        ) as conn:
            with pytest.raises(asyncssh.ChannelOpenError):
                await conn.open_connection("127.0.0.1", pot["port"])
            with pytest.raises((asyncssh.Error, OSError)):
                await conn.start_sftp_client()
            with pytest.raises(asyncssh.ChannelListenError):
                await conn.forward_remote_port("", 0, "127.0.0.1", 1)

    asyncio.run(go())


def test_block_drops_the_attacker_and_a_test_attack_is_forgiven(client: TestClient) -> None:
    pot = add(client, "ftp", response="block", alert_after=2)
    login = (b"USER root\r\n", b"PASS x\r\n", b"QUIT\r\n")
    assert b"530 Login incorrect" in talk(pot["port"], *login)
    assert b"530 Login incorrect" not in talk(pot["port"], *login[:2])  # cut off at the limit
    with socket.create_connection(("127.0.0.1", pot["port"]), timeout=5) as s:
        assert s.recv(100) == b""
    doc = detail(client, pot)
    assert doc["refused"] == 1 and doc["attackers"][0]["blocked"] is True

    other = add(client, "ftp", response="block", alert_after=2)
    run_test_attack(client, other)
    assert b"220" in talk(other["port"], b"QUIT\r\n")


def test_hidden_passwords_are_never_stored(client: TestClient, tmp_data_dir: Path) -> None:
    pot = add(client, "ftp", keep_passwords=False)
    talk(pot["port"], b"USER root\r\n", b"PASS my-real-secret\r\n", b"QUIT\r\n")
    doc = detail(client, pot)
    assert doc["events"][0]["password"] == "(hidden)" and doc["top_passwords"] == []
    for path in (tmp_data_dir / "honeypots").iterdir():
        assert b"my-real-secret" not in path.read_bytes()


def test_web_page_bait_and_attack_signs(client: TestClient) -> None:
    pot = add(client, "web", options={"page": "panel"})

    def get(target: str) -> bytes:
        with socket.create_connection(("127.0.0.1", pot["port"]), timeout=5) as s:
            s.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\nUser-Agent: bot\r\n\r\n".encode())
            out = b""
            while chunk := s.recv(4096):
                out += chunk
            return out

    assert b"Admin Panel" in get("/admin")
    assert b"DB_PASSWORD" in get("/.env")
    assert get("/nope").startswith(b"HTTP/1.1 404")
    get("/?id=1%27%20OR%201=1")
    events = detail(client, pot)["events"]
    assert events[0]["detail"].endswith("(SQL injection)")
    assert events[0]["client"] == "bot"


@pytest.mark.parametrize("type_id", ["web", "ftp", "telnet", "mysql", "redis", "ssh", "custom"])
@pytest.mark.parametrize(
    "junk",
    [b"\xff" * 40000, b"*99999\r\n$-5\r\n", b"\xff\xff\xff\x01", b"GET \r\n\r\n", b""],
    ids=["long", "bad-resp", "bad-length", "bad-http", "empty"],
)
def test_junk_never_breaks_a_honeypot(client: TestClient, type_id: str, junk: bytes) -> None:
    pot = add(client, type_id)
    with socket.create_connection(("127.0.0.1", pot["port"]), timeout=5) as s:
        try:
            s.sendall(junk)
            s.shutdown(socket.SHUT_WR)
            while s.recv(4096):
                pass
        except OSError:
            pass  # cut off early
    before = detail(client, pot)["counts"]["events"]
    assert run_test_attack(client, pot)["counts"]["events"] == before + 6


def test_control_characters_and_long_text_are_stored_safely(client: TestClient) -> None:
    pot = add(client, "redis")
    talk_line = b"AUTH " + b"\x1b[31m\xff" + b"A" * 900 + b"\r\n"
    with socket.create_connection(("127.0.0.1", pot["port"]), timeout=5) as s:
        s.sendall(talk_line)
        assert s.recv(100).startswith(b"-WRONGPASS")
    assert len(detail(client, pot)["events"][0]["password"]) == 301


def test_bad_requests_are_explained(client: TestClient) -> None:
    def refused(**body) -> tuple[int, str]:
        r = client.post("/api/honeypots", json={"port": free_port(), **body}, headers=H)
        return r.status_code, r.json()["error"]["code"]

    assert refused(type="nope") == (400, "unknown_type")
    assert refused(type="ssh", options={"let_in": "always"}) == (400, "bad_option")
    assert refused(type="ssh", options={"x": "y"}) == (400, "bad_option")
    assert refused(type="ssh", exposure="network") == (400, "confirm_required")
    assert refused(type="ssh", port=8000) == (400, "own_service")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        assert refused(type="ftp", port=s.getsockname()[1]) == (409, "port_in_use")
    pot = add(client, "ftp")
    assert refused(type="ftp", port=pot["port"]) == (409, "port_in_use")
    assert [p["id"] for p in client.get("/api/honeypots").json()["items"]] == [pot["id"]]
    assert client.get("/api/honeypots/nope").status_code == 404


def test_stop_start_clear_delete(client: TestClient, tmp_data_dir: Path) -> None:
    pot = add(client, "ftp")
    url = f"/api/honeypots/{pot['id']}"
    held = socket.create_connection(("127.0.0.1", pot["port"]), timeout=5)
    assert client.post(f"{url}/stop", headers=H).json()["running"] is False
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", pot["port"]), timeout=1)
    held.close()
    assert client.post(f"{url}/test", headers=H).status_code == 409
    assert client.post(f"{url}/start", headers=H).json()["running"] is True
    run_test_attack(client, pot)
    assert client.delete(f"{url}/events", headers=H).status_code == 204
    assert detail(client, pot)["events"] == []
    assert client.delete(url, headers=H).status_code == 204
    assert client.get("/api/honeypots").json()["items"] == []
    assert list((tmp_data_dir / "honeypots").glob(f"{pot['id']}*")) == []


def test_restart_keeps_the_log_and_starts_only_automatic_ones(settings) -> None:
    with TestClient(create_app(settings), base_url="http://127.0.0.1:8000") as first:
        manual = add(first, "ftp")
        automatic = add(first, "telnet", autostart=True)
        run_test_attack(first, manual)
    folder = settings.data_dir / "honeypots"
    (folder / "damaged.json").write_text("{", encoding="utf-8")
    with (folder / f"{manual['id']}.jsonl").open("a", encoding="utf-8") as f:
        f.write('{"n": 9')  # a crash in the middle of a write
    with TestClient(create_app(settings), base_url="http://127.0.0.1:8000") as second:
        rows = {p["id"]: p for p in second.get("/api/honeypots").json()["items"]}
        assert rows[automatic["id"]]["running"] is True
        assert rows[manual["id"]]["running"] is False
        assert rows[manual["id"]]["counts"]["logins"] == 6
    assert json.loads((folder / f"{manual['id']}.json").read_text("utf-8"))["type"] == "ftp"
