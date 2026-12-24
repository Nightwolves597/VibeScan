"""Loopback calls must bypass system/environment proxies (HTTP_PROXY would swallow 127.0.0.1)."""

from __future__ import annotations

import os

import pytest

from tests.script_helpers import FakeOllama, closed_port, run_script

TAG = "qwen2.5-coder:1.5b"
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


@pytest.fixture
def dead_proxy_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() not in PROXY_VARS}
    dead = f"http://127.0.0.1:{closed_port()}"
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[name] = dead
        env[name.lower()] = dead
    return env


def test_pull_model_ignores_http_proxy(dead_proxy_env):
    with FakeOllama(pull_lines=[{"status": "success"}]) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b", env=dead_proxy_env)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == f"MODEL={TAG}"
    assert fake.requests[-1][:2] == ("POST", "/api/pull")


def test_calibrate_ignores_http_proxy(dead_proxy_env, tmp_path):
    reply = {
        "message": {
            "role": "assistant",
            "content": '{"notes": [{"ref": 1, "explanation": "e", "fix": "f"}], "findings": []}',
        },
        "eval_count": 8,
        "eval_duration": 2_000_000_000,
        "prompt_eval_count": 40,
        "prompt_eval_duration": 1_000_000_000,
    }
    with FakeOllama(chat_response=reply) as fake:
        proc = run_script(
            "calibrate",
            "--url",
            fake.url,
            "--model",
            TAG,
            "--data-dir",
            str(tmp_path),
            env=dead_proxy_env,
        )
    assert proc.returncode == 0, proc.stderr
    assert fake.requests[-1][:2] == ("POST", "/api/chat")


def test_doctor_ignores_http_proxy(dead_proxy_env, tmp_path):
    with FakeOllama(version="0.40.5") as fake:
        proc = run_script(
            "doctor", "--url", fake.url, "--data-dir", str(tmp_path), env=dead_proxy_env
        )
    assert proc.returncode == 0, proc.stderr
    assert "0.40.5" in proc.stdout
    assert ("GET", "/api/version", None) in fake.requests
