from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

from tests.script_helpers import FakeOllama, closed_port


def test_fake_ollama_serves_tags_version_and_pull_stream():
    lines = [{"status": "pulling manifest"}, {"status": "success"}]
    with FakeOllama(pull_lines=lines, tags=["qwen2.5-coder:1.5b"], version="0.40.5") as fake:
        with urllib.request.urlopen(f"{fake.url}/api/tags", timeout=5) as resp:
            tags = json.loads(resp.read())
        assert tags == {"models": [{"name": "qwen2.5-coder:1.5b", "model": "qwen2.5-coder:1.5b"}]}
        with urllib.request.urlopen(f"{fake.url}/api/version", timeout=5) as resp:
            assert json.loads(resp.read()) == {"version": "0.40.5"}
        req = urllib.request.Request(
            f"{fake.url}/api/pull",
            data=json.dumps({"model": "x", "stream": True}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            streamed = [json.loads(line) for line in resp if line.strip()]
        assert streamed == lines
    assert fake.requests[0] == ("GET", "/api/tags", None)
    assert fake.requests[-1] == ("POST", "/api/pull", {"model": "x", "stream": True})


def test_fake_ollama_chat_status_and_unknown_path():
    with FakeOllama(chat_response={"message": {"content": "{}"}}, chat_status=404) as fake:
        req = urllib.request.Request(
            f"{fake.url}/api/chat",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        else:
            raise AssertionError("expected HTTP 404")


def test_closed_port_refuses_connections():
    port = closed_port()
    sock = socket.socket()
    sock.settimeout(1)
    try:
        assert sock.connect_ex(("127.0.0.1", port)) != 0
    finally:
        sock.close()
